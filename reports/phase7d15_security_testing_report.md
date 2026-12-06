# Phase 7D.15 — Security Testing Workspace Enhancement Report

**Project:** Blockchain-Based Provenance and Tamper-Evident Auditing for AI-Driven IoT Intrusion Detection  
**Branch:** `phase7d15-security-testing-enhancement` (branched from `master` @ `2d921264f4462162140d258d8d3847c739ddba30`)  
**Scope:** Finding **G** from `reports/comprehensive_project_review.md`  

---

## 1. Original API / UI Parity Gap

`backend/main.py` already implemented `POST /security/test-scenario` supporting `tampered_stage1`, `tampered_stage2`, `missing_artifact`, `unregistered_version`, and `legitimate`, whereas `frontend/src/components/SecurityTesting.jsx` only exposed Stage 1 replacement (`POST /demo/model-replacement`), unregistered version (`POST /demo/unregistered-version`), and canonical restoration (`POST /demo/model-replacement/reset`). As a result, `tampered_stage2` and `missing_artifact` were unreachable in the UI.

---

## 2. Reused Backend Scenarios & Minimal Refinements

- **Reused Endpoints:** Preserved `POST /demo/model-replacement`, `POST /demo/unregistered-version`, `POST /demo/model-replacement/reset`, and `POST /security/test-scenario` without introducing duplicate endpoints.
- **Minimal Backend Refinements (`backend/main.py`):**
  1. Replaced shared `.tmp_security_demo` directory in `POST /security/test-scenario` with `tempfile.TemporaryDirectory()` so concurrent scenario calls cannot collide on temp files.
  2. Added `MODEL_REPLACEMENT_DETECTED` audit logging for `tampered_stage1` and `tampered_stage2` and `MODEL_LOAD_BLOCKED` audit logging for `missing_artifact` inside `POST /security/test-scenario`.
  3. Extended `POST /demo/model-replacement/reset` to verify canonical Stage 2 SHA-256 (`596b98ce0b9ed9bb80c04cea7790d81ec77c6e4470030c32b3739ef007703208`) alongside Stage 1 (`dc5e16889ea247a4aa275f44a1b864c63f190bbdd1d1d4a68f1e1345a252e7c5`), resetting both models to `UNVERIFIED / UNLOADED`.

---

## 3. Exposed Security Testing Controls & Targets

1. **Stage 1 Model Replacement** (`iot-ids-rf:v1.0.0`) -> `POST /demo/model-replacement` -> `HASH_MISMATCH`, `MODEL_LOAD_BLOCKED`.
2. **Stage 2 Model Replacement** (`iot-ids-attack-classifier:v1.0.0`) -> `POST /security/test-scenario` (`tampered_stage2`) -> `HASH_MISMATCH`, `STAGE2_LOAD_BLOCKED`.
3. **Missing Model Artifact** (`iot-ids-rf:v1.0.0`) -> `POST /security/test-scenario` (`missing_artifact`) -> `FILE_NOT_FOUND`, `MODEL_LOAD_BLOCKED` (labeled explicitly as Stage 1; renders no fabricated digest box).
4. **Unregistered Model Version** (`iot-ids-rf:v9.9.9`) -> `POST /demo/unregistered-version` -> `NOT_REGISTERED`, `MODEL_LOAD_BLOCKED`.
5. **Restore Canonical Models** (`Stage 1 & Stage 2`) -> `POST /demo/model-replacement/reset` -> `CANONICAL_RESTORED` (`UNVERIFIED / UNLOADED`).

*(The internal `legitimate` scenario remains on the backend and is not duplicated in Security Testing since Security Solution owns ordinary verification/loading.)*

---

## 4. Evidence Presentation, Fallback Policy & Synchronization

- **Observed Evidence vs. Expected Policy:** Telemetry clearly separates `Negative Test Passed` (execution success — displayed **only** when `verified === false` and `status === EXPECTED_NEGATIVE_STATUS[scenario]`, otherwise `Unexpected Scenario Outcome` is shown), `Observed Verification` (`HASH_MISMATCH`, `FILE_NOT_FOUND`, `NOT_REGISTERED`), `Loading Gate Enforcement` (`MODEL_LOAD_BLOCKED` / `STAGE2_LOAD_BLOCKED (Blocked / Unloaded)`), `Expected Policy Behavior` (`Expected Policy`, explicitly noting that no live inference probe is executed by the scenario button itself), and `Inference Probe Status`.
- **Canonical Restoration Failure Safety:** `POST /demo/model-replacement/reset` verifies both Stage 1 and Stage 2 canonical SHA-256 digests; if either is missing or corrupted, it invalidates both services under `lifecycle_lock`, logs `MODEL_LOAD_BLOCKED` to `AuditService`, and fails closed with `HTTP 500`.
- **Stage 2 Integrity Fault & Binary Fallback:** When `tampered_stage2` runs, Stage 2 enters `HASH_MISMATCH` (`is_loaded=False`). `POST /predict/hierarchical` fails closed (`HTTP 503`), and the frontend strict allowlist (`stage2OrdinaryUnloaded`) forbids automatic fallback to `/predict`. Meanwhile, if Stage 1 was independently loaded, `POST /predict` (direct Stage 1 binary endpoint) remains independently functional (`test_g17`), while `deriveEngineReadiness()` displays `STAGE 2 FAULT`.
- **Frontend State & Concurrency (`SecurityTesting.jsx`):** Uses `onAuthorizationInvalidate()` before starting any scenario/restoration, disables all 5 buttons while `isRunningTest` is true, and guards async completion with monotonic `scenarioReqRef` so delayed responses cannot overwrite newer results.

---

## 5. Modified Files & Test Coverage

- [main.py](file:///c:/Users/Shaik%20Afrid/OneDrive/Desktop/major_project/backend/main.py)
- [SecurityTesting.jsx](file:///c:/Users/Shaik%20Afrid/OneDrive/Desktop/major_project/frontend/src/components/SecurityTesting.jsx)
- [test_phase7d15_security_testing.py](file:///c:/Users/Shaik%20Afrid/OneDrive/Desktop/major_project/tests/test_phase7d15_security_testing.py) — 5 backend tests (`G01`–`G17`).
- [phase7d15_security_testing.test.jsx](file:///c:/Users/Shaik%20Afrid/OneDrive/Desktop/major_project/frontend/src/test/phase7d15_security_testing.test.jsx) — 4 frontend test suites (`U01`–`U16`).
- [project_review_findings.md](file:///c:/Users/Shaik%20Afrid/OneDrive/Desktop/major_project/reports/project_review_findings.md) — Finding `G` updated to `IMPLEMENTED AND VALIDATED (Phase 7D.15)`.

---

## 6. Known Limitations & Final Git Status

- `missing_artifact` targets Stage 1 (`iot-ids-rf`) only and is explicitly labeled as such.
- Findings `C` (Phase 7F) and `H`–`K` remain out of scope of Phase 7D.15.
- Accepted and merged into `master` at commit `c4fed0f36689b895d3f5f8f8bc9b72ab924420cd` (`feat: expand model security testing scenarios`).
