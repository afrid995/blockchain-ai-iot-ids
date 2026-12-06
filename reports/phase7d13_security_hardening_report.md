# Phase 7D.13 — Model Security and Backend Reliability Hardening Report

**Project:** Blockchain-Based Provenance and Tamper-Evident Auditing for AI-Driven IoT Intrusion Detection  
**Repository:** `https://github.com/afrid995/blockchain-ai-iot-ids.git`  
**Branch:** `phase7d13-security-hardening` (branched from `master` @ `deaf0278695d09ca17d987e81abe6bb465254a62`)  
**Scope:** Findings **A**, **B**, and **D** from `reports/comprehensive_project_review.md`  

---

## 1. Executive Summary

Phase 7D.13 hardens the backend model provenance gate, lifecycle concurrency control, and Stage 2 error reporting without altering trained ML models, UNSW-NB15 datasets, `ModelRegistry.sol`, or the seven-workspace frontend design:
- **Finding A (Resolved):** Eliminated the pre-deserialization TOCTOU window in `ModelService.load_model()` by introducing bound `AuthorizationEvidence`, reading the artifact into an immutable `bytes` snapshot, validating its SHA-256 against the on-chain authorized digest via `hmac.compare_digest()`, and deserializing strictly from `io.BytesIO(artifact_bytes)`.
- **Finding B (Resolved):** Added a shared `threading.RLock` (`lifecycle_lock`) across `ModelService`, `PredictionService`, `HierarchicalService`, and FastAPI lifecycle/security endpoints, paired with lifecycle epoch tracking (`_lifecycle_epoch`) and atomic inference pipeline snapshots (`get_inference_snapshot()`).
- **Finding D (Resolved):** Replaced silent `except Exception: pass` Stage 2 handlers in `backend/main.py` (`lifespan`, `POST /model/load`, `POST /security/test-scenario` `legitimate`, and `POST /demo/model-replacement/reset?reload=true`) with explicit `stage2_error` payloads, `partial_failure` / `PARTIAL_LOAD` reporting, and `AuditService` logging, while preserving strict binary-only fallback restrictions.

---

## 2. Initial Implementation and Confirmed Findings

1. **Finding A (TOCTOU):** `backend/services/model_service.py` previously checked only `self.verification_status != "VERIFIED"` before calling `joblib.load(self.model_path)` directly on a mutable filesystem path.
2. **Finding B (Lifecycle Races):** `model_service` and `stage2_model_service` in `backend/main.py` had no shared synchronization lock, allowing concurrent `verify()`, `load_model()`, `reset_session()`, and security tests to interleave, and allowing `PredictionService` / `HierarchicalService` to read mutable `is_loaded`, `verification_status`, and `model_pipeline` non-atomically.
3. **Finding D (Silent Stage 2 Failures):** `backend/main.py` contained four `except Exception: pass` blocks around `stage2_model_service.load_model()` / `verify_and_load()`.

---

## 3. Finding A Security Correction

In `backend/services/model_service.py`:
- Added `ModelLoadError(RuntimeError)` with `.status` and `.error_code`.
- Added `MAX_ARTIFACT_SIZE_BYTES = 256 * 1024 * 1024` (256 MiB) safety bound.
- `load_model()` never calls `joblib.load(self.model_path)`. It validates `AuthorizationEvidence`, checks file existence, enforces the size bound both pre-read (`stat().st_size`) and during reading via a **bounded stream read** (`f.read(MAX_ARTIFACT_SIZE_BYTES + 1)` so file growth after `stat()` cannot cause unbounded memory allocation), verifies `hashlib.sha256(artifact_bytes)` against `evidence.trusted_hash` with `hmac.compare_digest()`, and calls `joblib.load(io.BytesIO(artifact_bytes))` inside a `try ... finally` block that closes the `BytesIO` buffer and clears `artifact_bytes`.
- Path-based fallback is strictly prohibited.

---

## 4. Exact-Byte Authorization Mechanism

`AuthorizationEvidence` (`@dataclass(frozen=True)`) binds successful blockchain verification to:
- `model_id`
- `model_version`
- `model_path` (resolved canonical path)
- `trusted_hash` (on-chain `registered_hash` confirmed equal to `local_hash` during `verify()`)
- `verified_at` and `contract_address` (validated against the active `registry_context_provider` / `CONTRACT_ADDRESS`)
- `epoch` (`self._lifecycle_epoch`)

Any `unload_model()`, `reset_session()`, `apply_security_fault_state()`, failed `verify()`, `load_model()` fault, or registry contract context change increments `_lifecycle_epoch` or fails `AuthorizationEvidence.matches(...)`, clearing `_authorized_evidence`, `model_pipeline = None`, and `is_loaded = False`.

---

## 5. Finding B Synchronization Design

- **Locking Primitive:** A single shared `threading.RLock` (`lifecycle_lock`) created in `create_app()` and passed to `model_service`, `stage2_model_service`, and `hierarchical_service` (also stored at `app.state.lifecycle_lock`). Using `threading.RLock` protects both `async def` FastAPI routes and synchronous worker/test threads without `asyncio` event-loop binding issues or AB-BA lock-order deadlocks.
- **Epoch-Guarded Verification:** `ModelService.verify()` captures `start_epoch` under `_lock`, performs network RPC outside `_lock` to avoid holding the lock during I/O, and re-acquires `_lock` to publish `VERIFIED` + `AuthorizationEvidence` *only* if `_lifecycle_epoch == start_epoch` and identity/path are unchanged.
- **Atomic Inference Snapshots:** `PredictionService.predict()` and `HierarchicalService.predict()` capture immutable pipeline references under `_lock` (`get_inference_snapshot()`), release `_lock`, and execute off-chain ML inference (`0` blockchain calls).
- **Concurrency Policy:** An in-flight inference that already captured a valid consistent Stage 1 (+ Stage 2) snapshot is allowed to finish; any subsequent inference after `reset_session()` or tamper lock is rejected immediately with `ModelNotReadyError` (`HTTP 503`).

---

## 6. Shared-Session Limitations

- The application remains a **local single-operator SOC console** with process-global Stage 1 and Stage 2 model state.
- Multiple browser tabs share the same backend authorization state and are **not** isolated per-user sessions.
- Synchronization protects state consistency and prevents torn/stale transitions; it does not implement multi-tenant user accounts or per-session model registries.
- Browser reload behavior (`POST /model/session/reset` on mount) is intentionally preserved.

---

## 7. Finding D Error Handling Correction

- `POST /model/load` (combined `target=None`):
  - Preserves `stage1_ready=True` if Stage 1 succeeds.
  - When Stage 2 is `UNVERIFIED` (not yet verified), keeps `status="LOADED"`, `stage2_ready=False`, `hierarchical_ready=False`, `partial_failure=False`.
  - When Stage 2 is `VERIFIED` and `load_model()` fails (or Stage 2 is in `HASH_MISMATCH`, `NOT_REGISTERED`, `BLOCKCHAIN_UNAVAILABLE`, `FILE_NOT_FOUND`, `SYSTEM_ERROR`), sets `status="PARTIAL_LOAD"`, `partial_failure=True`, `stage2_ready=False`, `hierarchical_ready=False`, logs `MODEL_LOAD_BLOCKED` or `SYSTEM_ERROR`, and populates `stage2_error` (`status`, `error_code`, `message`) without leaking stack traces.
- `POST /security/test-scenario` (`scenario == "legitimate"`): reports `partial_failure`, `stage1_ready`, `stage2_ready`, `hierarchical_ready`, `stage2_error`, `action_taken="PARTIAL_AUTHORIZATION"`, and `downstream_state="PARTIAL"` on Stage 2 failure.
- `lifespan` and `POST /demo/model-replacement/reset?reload=true`: log Stage 2 failures to `AuditService` instead of `pass`.
- Stage 2 integrity/authorization failures keep `stage2_model_service.verification_status` at the failure status (not `UNVERIFIED`/`VERIFIED`), preserving the frontend's strict binary-only fallback block.

---

## 8. Modified Source Files

- [model_service.py](file:///c:/Users/Shaik%20Afrid/OneDrive/Desktop/major_project/backend/services/model_service.py) — `AuthorizationEvidence`, `ModelLoadError`, `MAX_ARTIFACT_SIZE_BYTES`, exact-byte snapshot validation + `io.BytesIO` deserialization, `_lifecycle_epoch`, `get_inference_snapshot()`, `apply_security_fault_state()`, `threading.RLock`.
- [prediction_service.py](file:///c:/Users/Shaik%20Afrid/OneDrive/Desktop/major_project/backend/services/prediction_service.py) — Atomic `get_inference_snapshot()` capture before inference.
- [hierarchical_service.py](file:///c:/Users/Shaik%20Afrid/OneDrive/Desktop/major_project/backend/services/hierarchical_service.py) — Shared `lifecycle_lock` and atomic composite Stage 1 + Stage 2 snapshot capture.
- [main.py](file:///c:/Users/Shaik%20Afrid/OneDrive/Desktop/major_project/backend/main.py) — Shared `lifecycle_lock`, `ModelLoadError` HTTP mapping, explicit Stage 2 error handling in `lifespan`, `/model/load`, `/security/test-scenario`, and `/demo/model-replacement/reset`.
- [test_phase7d13_security_hardening.py](file:///c:/Users/Shaik%20Afrid/OneDrive/Desktop/major_project/tests/test_phase7d13_security_hardening.py) — 21 new regression tests (`A01`–`A11`, `B01`–`B08`, `D01`–`D06`).

---

## 9. API Compatibility

All existing endpoints, request schemas, and core response fields (`success`, `status`, `verification_status`, `is_loaded`, `stage1_ready`, `stage2_ready`, `message`) remain backward compatible. Additive fields on `/model/load` and `/security/test-scenario` (`partial_failure`, `hierarchical_ready`, `stage2_error`) do not break existing callers.

---

## 10. Audit Logging Behavior

`AuditService` records `MODEL_LOAD` (with `exact_byte_snapshot: true`, `snapshot_sha256`), `MODEL_LOAD_BLOCKED` (with `error_code` such as `HASH_MISMATCH`, `FILE_NOT_FOUND`, `NOT_VERIFIED`, `EVIDENCE_CONTEXT_MISMATCH`), and `SYSTEM_ERROR` (`DESERIALIZATION_FAILED`, `STAGE2_UNEXPECTED_LOAD_FAILURE`). No raw model bytes, private keys, or 42-feature payloads are logged. SQLite `backend/data/audit.db` was preserved.

---

## 11. Automated Test Coverage

- **Baseline backend tests:** 129 passed
- **New Phase 7D.13 tests:** 23 passed (`tests/test_phase7d13_security_hardening.py` — covering `A01`–`A11`, `A12` bounded read, `A13` contract-context mismatch, `B01`–`B08`, `D01`–`D06`)
- **Total backend tests:** **152 passed** (`pytest -q`)
- **Frontend tests:** **107 passed** (`vitest run`, 6 files)
- **Total automated tests:** **259 passed**
- **Frontend production build:** **PASS** (`vite build`, 952ms)

---

## 12. Concurrency Test Results

Deterministic barrier and thread-pool tests (`B01`–`B08`) verified:
- In-flight `verify()` cannot overwrite a concurrent `reset_session()` (`B01`).
- `load_model()` and `reset_session()` serialize cleanly without publishing an invalidated model (`B02`).
- Concurrent `verify()`/`load_model()` and `/demo/model-replacement` + `/model/load` never produce `is_loaded=True` with non-`VERIFIED` status (`B03`, `B04`).
- In-flight `HierarchicalService.predict()` completes with its consistent Stage 1 + Stage 2 snapshot while subsequent inference after reset is rejected with `ModelNotReadyError` (`B05`, `B06`).
- Zero deadlocks under concurrent lifecycle operations (`B07`) and zero cross-stage evidence leakage (`B08`).

---

## 13. Model Prediction Compatibility

`test_a11_secure_loading_preserves_canonical_prediction_behavior` verified on authentic UNSW-NB15 testing records (`0, 10, 17`) that `io.BytesIO` snapshot-loaded Stage 1 and Stage 2 produce identical predicted labels, categories, and probabilities (within `1e-4` rounding) to direct `joblib.load()` baselines with `per_flow_blockchain_queries == 0`.

---

## 14. Loading Overhead Measurements

Measured separately with `tracemalloc` and `time.perf_counter()` after `verify()`:
- **Stage 1 (`6.3 MB`):** `4434.32 ms` (includes cold scikit-learn/joblib process import), peak traced memory `76.32 MiB`.
- **Stage 2 (`19.4 MB`):** `430.55 ms`, peak traced memory `95.92 MiB`.

---

## 15. Live Application Validation

Validated end-to-end against live Ganache (`127.0.0.1:8545`), FastAPI (`127.0.0.1:8000`), and Vite (`http://localhost:5173/`) via browser automation across all 7 workspaces, `Record #000018` (Benign, Stage 2 bypassed, `51.08 ms`), `Record #047912` (Attack -> Stage 2 `DoS` + Advisory, `78.70 ms`), replacement test (`HASH_MISMATCH`), locked `HTTP 503` rejection, canonical restoration, re-verification & load, and final `page.reload()` returning to `UNVERIFIED / UNLOADED`.

---

## 16. Model Integrity

Verified unchanged on disk:
- Stage 1 (`ml/artifacts/ids_model.joblib`): `dc5e16889ea247a4aa275f44a1b864c63f190bbdd1d1d4a68f1e1345a252e7c5`
- Stage 2 (`ml/artifacts/attack_classifier.joblib`): `596b98ce0b9ed9bb80c04cea7790d81ec77c6e4470030c32b3739ef007703208`

---

## 17. Dataset Integrity

Verified unchanged on disk:
- Training (`data/raw/UNSW_NB15_training-set.csv`): `734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559`
- Testing (`data/raw/UNSW_NB15_testing-set.csv`): `bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa`

---

## 18. Remaining Security Assumptions

- Local OS/process memory and Python runtime are trusted (an attacker with root/memory write access to the running Python process or `joblib` pickle trust boundary is outside threat scope).
- Ganache RPC (`127.0.0.1:8545`) and `ModelRegistry.sol` registrant keys are trusted local test infrastructure.
- Local SQLite (`backend/data/audit.db`) is not yet hash-chained or on-chain anchored (deferred to Phase 7F / Finding C).

---

## 19. Known Limitations & Phase 7D.14 Follow-Up

- Process-global shared state across browser tabs (single-operator console model).
- Findings **C**, **E**, **F**, **G**, **H**, **I**, **J**, **K** remain untouched per Phase 7D.13 scope.
- **Phase 7D.14 Follow-Up (Recorded in Finding E):**
  1. After `Restore Canonical Model`, `SecuritySolutionOverview.jsx` can keep the Stage 2 sub-tab selected with stale local state until toggling back to Stage 1, even though the global header correctly reflects `UNVERIFIED / UNLOADED`.
  2. In-flight frontend inference responses (`handlePredict`) must be guarded so they cannot overwrite current frontend state after a session reset or authorization invalidation.

---

## 20. Final Git Status

Branch: `phase7d13-security-hardening` (uncommitted working changes for Findings A, B, D, tests, and reports, awaiting user commit/merge authorization).
