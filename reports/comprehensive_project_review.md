# Comprehensive Project Application Review

**Project:** Blockchain-Based Provenance and Tamper-Evident Auditing for AI-Driven IoT Intrusion Detection  
**Repository:** `https://github.com/afrid995/blockchain-ai-iot-ids.git`  
**Reviewed Branch & Commit:** `master` (`deaf0278695d09ca17d987e81abe6bb465254a62`)  
**Review Policy:** Strictly Read-Only Assessment — Zero source code, config, model, dataset, contract, or audit database changes performed.

---

## 1. Executive Assessment

The application successfully implements a coherent, working **Security Operations Console** demonstrating two core architectural guarantees:
1. **Decoupled Pre-Load Cryptographic Provenance (`ModelRegistry.sol` + `VerificationService` + `ModelService`):** Both Stage 1 (`iot-ids-rf:v1.0.0`, `ml/artifacts/ids_model.joblib`) and Stage 2 (`iot-ids-attack-classifier:v1.0.0`, `ml/artifacts/attack_classifier.joblib`) start `UNVERIFIED / UNLOADED` on page load (`POST /model/session/reset`) and must be explicitly verified against the local Ganache EVM registry (`0xe78A0F7E598Cc8b0Bb87894B0F60dD2a88d6a8Ab`) before `joblib.load()` is permitted.
2. **Off-Chain Hierarchical Inference (`HierarchicalService`):** Steady-state flow evaluation executes entirely in server RAM (`0` per-flow blockchain queries) over the authentic 42-feature UNSW-NB15 testing partition (`175,341` records), conditionally routing Stage 1 `Attack` predictions to Stage 2 (9 attack categories) and attaching deterministic human-in-the-loop advisories.

At the same time, this code-level review identifies **one P0 security gap** (a TOCTOU window between `verify()` and `joblib.load()` in `ModelService.load_model()`), **two P1 architectural/audit boundaries** (process-global mutable singletons and unanchored local SQLite audit storage), **five P2 functional/UI/ML issues** (silent Stage 2 exception swallowing, stale prediction state across record selection/reset, Dashboard 10-row slice aggregation mislabeled as `"Session Scope"`, unexposed `/security/test-scenario` cases, and dataset/cascade limitations), and **three P3 documentation/backlog items**.

---

## 2. Verified Baseline & Live Environment State

- **Git Baseline:** Branch `master` at commit `deaf0278695d09ca17d987e81abe6bb465254a62`.
- **Blockchain Node:** Local deterministic Ganache (`127.0.0.1:8545`), `ModelRegistry.sol` deployed at `0xe78A0F7E598Cc8b0Bb87894B0F60dD2a88d6a8Ab`, registrant `0x90F8bf6A479f320ead074411a4B0e7944Ea8c9C1`.
- **Canonical Artifact Digests (Verified on Disk):**
  - Stage 1 (`ml/artifacts/ids_model.joblib`, `6,319,677` bytes): `dc5e16889ea247a4aa275f44a1b864c63f190bbdd1d1d4a68f1e1345a252e7c5`
  - Stage 2 (`ml/artifacts/attack_classifier.joblib`, `19,376,646` bytes): `596b98ce0b9ed9bb80c04cea7790d81ec77c6e4470030c32b3739ef007703208`
- **Services:** FastAPI (`http://127.0.0.1:8000`) and React/Vite (`http://localhost:5173/`) running; initial state preserved as `UNVERIFIED / UNLOADED`.

---

## 3. Global UI & Session Lifecycle Review

- **Header (`frontend/src/components/Header.jsx`) & Navigation (`Navigation.jsx`):** 7-tab workspace switcher (`Security Solution`, `Dashboard`, `Intrusion Detection`, `Model Security`, `Security Testing`, `Audit Log`, `Research Results`) keeps all panels mounted so tab switches preserve loaded model state.
- **Session Initialization (`frontend/src/App.jsx:125-153`):** Browser mount/refresh calls `POST /model/session/reset`, unloading both Stage 1 and Stage 2 from RAM and logging `SESSION_RESET` to SQLite.
- **Identified State Gaps:**
  - `App.jsx` does not clear `predictionResult` or `predictionError` when `resetModelSession()` runs, when tamper simulations lock the engine, or when the user selects a new dataset record.

---

## 4. Workspace 1: Security Solution Overview (`SecuritySolutionOverview.jsx`)

- **Behavior:** Displays the Fail-Closed Gate alert, Stage 1 / Stage 2 selector, `VERIFY AUTHORIZED MODEL` -> `LOAD MODEL` controls, digest comparison (`local_hash` vs `registered_hash`), 7-stage lifecycle status, and quick-route cards.
- **Review Observations:**
  - Correctly clears `localVerifyResults` when backend `verification_status !== 'VERIFIED'` (`lines 30-40`).
  - Receives `predictionResult` from `App.jsx` (`line 20`), which remains populated even after a session reset or tamper lock until a new prediction is executed.

---

## 5. Workspace 2: Dashboard (`Dashboard.jsx` & `AnalyticsSection.jsx`)

- **Behavior:** Renders 4 system status cards, a `Detection & Verification Summary` panel, `AnalyticsSection`, and `Recent Security Events` (latest 10 rows).
- **Review Findings:**
  - **Finding F (Summary Slice & Scope Mismatch):** `Dashboard.jsx:41,46` computes `aggregatePredictions(auditEvents)` and `aggregateVerifications(auditEvents)` strictly over `auditEvents` (the 10-row paginated slice from `limit = 10, offset = 0`), while `auditTotal` (`line 173`) shows the full SQLite table count across all historical runs, and `line 143` labels the panel `"Session Scope"`.
  - **Silent 2,000-Event Cap:** `AnalyticsSection` receives `analyticsEvents` via `api.getAllAuditEvents(500)` (`frontend/src/api/client.js:95`), which stops fetching at `maxEvents = 2000`.

---

## 6. Workspace 3: Intrusion Detection (`IntrusionDetection.jsx`)

- **Behavior:** Server-paginated explorer over `UNSW_NB15_testing-set.csv` (`175,341` records, `pageSize = 25`, `totalPages = 7,014`) with pre-inference filters (`proto`, `service`, `state`, `search`), random record picker, custom JSON toggle, 42-feature viewer, hierarchical prediction output, deterministic advisory card, and post-inference ground-truth comparison.
- **Review Finding:**
  - **Finding E (Stale Prediction Display):** `handleDatasetRowClick` (`lines 188-198`) updates `selectedPreset` and `activeFlowData`, but never clears `predictionResult` or `predictionError` in `App.jsx`. Selecting another record leaves the previous flow's verdict and confidence displayed next to the new flow's telemetry and ground truth.

---

## 7. Workspace 4: Model Security (`ModelSecurity.jsx`)

- **Behavior:** Displays contract address, registrant address, registration timestamp, artifact size, Stage 1 / Stage 2 toggle, and 64-hex SHA-256 comparison with copy controls.
- **Review Observation:** Accurately reflects live `ModelRegistry.sol` metadata and verification states (`VERIFIED`, `HASH_MISMATCH`, `NOT_REGISTERED`, `BLOCKCHAIN_UNAVAILABLE`, `UNVERIFIED`).

---

## 8. Workspace 5: Security Testing (`SecurityTesting.jsx`)

- **Behavior:** Provides 3 actions wired to `/demo/model-replacement`, `/demo/unregistered-version`, and `/demo/model-replacement/reset`. Ephemeral candidate copies are created in a temporary directory and deleted immediately, preserving canonical `.joblib` files.
- **Review Finding:**
  - **Finding G (API / UI Parity Gap):** `backend/main.py:335-473` implements `POST /security/test-scenario` with five scenarios (`tampered_stage1`, `tampered_stage2`, `unregistered_version`, `missing_artifact`, `legitimate`), but `tampered_stage2` and `missing_artifact` are not exposed anywhere in `SecurityTesting.jsx`.

---

## 9. Workspace 6: Operational Audit Log (`AuditLog.jsx`)

- **Behavior:** Paginated viewer over `backend/data/audit.db` (`security_events` table) with event-type dropdown filtering (`10` event types) and an `Inspect` modal showing formatted details and raw JSON.
- **Review Observation:** Privacy boundary is enforced (`HierarchicalService` and `PredictionService` exclude raw 42-feature vectors from `details`). Storage boundary is local SQLite without cryptographic anchoring (see Section 11).

---

## 10. Workspace 7: Research Results (`ResearchResults.jsx`)

- **Behavior:** Displays static offline benchmark metrics on the full `175,341`-record UNSW-NB15 testing set:
  - Stage 1: `90.30%` Accuracy, `98.78%` Precision, `86.82%` Recall, `92.41%` F1, `97.71%` Specificity, `2.29%` FPR, `98.60%` ROC-AUC.
  - Stage 2: `76.18%` Standalone Accuracy, `77.50%` Weighted F1, `53.06%` Oracle Macro F1, `53.41%` Oracle Balanced Accuracy, `51.43%` Hierarchical Routed Macro F1, `51.20%` Hierarchical Balanced Accuracy.
  - Latency Profile (`ResearchResults.jsx`): `5.65 ms` SHA-256, `20.31 ms` Pre-Load Verification Gate, `32.06 ms` Hierarchical Inference (`21.04 ms` Stage 1, `23.09 ms` Stage 2), `0` per-flow blockchain queries.
  - Cascade Error Analysis: `175,341` flows -> `70,448` Benign, `104,893` routed to Stage 2 (`103,611` true attacks + `1,282` benign FP); `76,870` correctly categorized, `26,741` confused; `Fuzzers` routed `4,664 / 18,184` (`25.65%`), `13,520` FN (`85.95%` of Stage 1 FN, `14.83%` E2E recall).

---

## 11. Backend Security & Lifecycle Boundaries

1. **Pre-Deserialization TOCTOU Window (Finding A — P0):** In `backend/services/model_service.py:101-121`, `load_model()` checks only `if self.verification_status != "VERIFIED":` and then calls `joblib.load(self.model_path)` without re-hashing `self.model_path` or comparing it against `self.last_verification_result["local_hash"]` immediately prior to `joblib.load()`.
2. **Global Singleton State (Finding B — P1):** `model_service` and `stage2_model_service` in `backend/main.py` are process-global singletons. Any tab or client invoking `/model/session/reset`, `/demo/model-replacement`, or `/security/test-scenario` mutates shared global state for all users.
3. **Unanchored Local SQLite Audit Store (Finding C — P1):** `backend/services/audit_service.py` explicitly documents: *"It is NOT by itself blockchain tamper-proof or cryptographically anchored."* Rows lack hash chaining (`prev_hash`/`entry_hash`) or on-chain root anchoring.
4. **Silent Stage 2 Exception Swallowing (Finding D — P2):** `backend/main.py:282-283` (`target=None` load) and `backend/main.py:450-451` (`legitimate` scenario) swallow Stage 2 exceptions with `except Exception: pass`.
5. **Ground-Truth & Query Isolation (Verified Sound):** `PredictionService` (`lines 79-81`) and `HierarchicalService` (`lines 145-147`) strip `id`, `label`, `attack_cat` before inference; `HierarchicalService` (`lines 150-200`) verifies `per_flow_blockchain_queries == 0`.

---

## 12. Dataset, ML Pipeline & Research Consistency

- **Dataset Integrity (Verified Directly):**
  - `data/raw/UNSW_NB15_training-set.csv`: `(82332, 45)`, 42 feature columns + `id`, `attack_cat`, `label`.
  - `data/raw/UNSW_NB15_testing-set.csv`: `(175341, 45)`, identical column schema.
  - **Train/Test Feature Overlap (Finding H):** Exact unique 42-feature row overlap between training and testing sets is **`1,302` rows**.
- **Metadata Consistency:** `ml/artifacts/model_metadata.json` (`TN=54,718`, `FP=1,282`, `FN=15,730`, `TP=103,611`) and `ml/artifacts/attack_classifier_metadata.json` (`53.06%` Macro F1, `53.41%` Balanced Accuracy, `Worms` train count `44`) match `reports/phase7b_3_hierarchical_ids_evaluation_report.md` and `ResearchResults.jsx` identically.
- **Cross-Document Latency & Directory Drift (Finding I):** `README.md:113-119` reports Phase 4/7B latency (`27.23 ms` verification, `39.16 ms` Stage 1, `52.40 ms` hierarchical), whereas `ResearchResults.jsx` reports `20.31 ms` verification, `21.04 ms` Stage 1, `32.06 ms` hierarchical. `README.md:130-152` also still lists deleted `StatusBadge.jsx` and omits 6 active frontend components.

---

## 13. Verified Operational Examples (`A`–`G`)

| Case | Scenario | Authentic Record / Endpoint | Observed Behavior |
| :---: | :--- | :--- | :--- |
| **A** | **Benign Flow (Stage 2 Bypassed)** | `Record #000018` (`TCP`, `http`, `FIN`, `0.3936s`, `18` pkts, `1,956` B) | Stage 1: `BENIGN / Normal Flow` (`57.0%`, `69.16 ms`), Stage 2: `Bypassed`, Advisory: `Normal` (`Informational`/`Low`), Ground Truth: `Normal (Label 0)` |
| **B** | **True Attack (Stage 1 + Stage 2)** | Live hierarchical pipeline (`103,611` TP routed; `76,870` exact Stage 2 matches) | Stage 1 routes `Attack` -> Stage 2 predicts attack family + attaches deterministic advisory |
| **C** | **Stage 1 Correct, Stage 2 Misclassified** | `Record #047912` (`DDP`, `-`, `INT`, `0.000009s (<10µs)`, `2` pkts, `200` B) | Stage 1: `ATTACK / Malicious Flow` (`98.9%`, `102.31 ms`), Stage 2: `DoS` (`44.0%`), Advisory: `DoS` (`High`/`High`), Ground Truth: `Backdoor (Label 1)` |
| **D** | **Stage 1 False Positive (Verified in Memory)** | `Record #000001` (`id=1`, `tcp`, `-`, `FIN`, `0.121478s`, `10` pkts, `430` B) | Stage 1 predicts `Attack` (`75.00%` attack prob), Stage 2 predicts `DoS`, Ground Truth: `Normal (Label 0)` (`1,282` total test FP) |
| **E** | **Stage 1 False Negative (Verified in Memory)** | `Record #048024` (`id=48024`, `tcp`, `ftp`, `FIN`, `0.758792s`, `24` pkts, `2,274` B) | Stage 1 predicts `Benign` (`36.22%` attack prob / `63.78%` benign conf), Stage 2 bypassed, Ground Truth: `Fuzzers (Label 1)` (`15,730` total test FN) |
| **F** | **Fail-Closed Tamper Rejection** | `POST /demo/model-replacement` | Ephemeral byte mutation triggers `HASH_MISMATCH`, unloads models, blocks `/predict` with `HTTP 503` |
| **G** | **Canonical Restoration** | `POST /demo/model-replacement/reset` | Restores `UNVERIFIED / UNLOADED` fail-closed state requiring explicit re-verification & load |

---

## 14. Review of Existing Walkthrough Explanation

`reports/complete_application_working_explanation.md` accurately explains startup, the 7 workspaces, API mappings, `Record #000018`, and `Record #047912`. One minor nuance (**Finding J**): it echoes the UI's `"Session Scope"` wording without noting that `audit.db` persists across restarts and that Dashboard summary cards currently aggregate only the 10-row `auditEvents` page.

---

## 15. Classified Findings Register

See [project_review_findings.md](file:///c:/Users/Shaik%20Afrid/OneDrive/Desktop/major_project/reports/project_review_findings.md) for the complete `A`–`K` table with priorities, exact file/line evidence, recommended corrections, and `PENDING USER APPROVAL` status.

---

## 16. Recommended Changes (Awaiting Approval)

1. **P0:** Close the `ModelService.load_model()` TOCTOU window by re-hashing `self.model_path` immediately before `joblib.load()`.
2. **P1:** Guard global model state transitions with an async lock (or document single-operator boundary) and optionally add SHA-256 hash chaining to `AuditService` (Phase 7F).
3. **P2:** Surface Stage 2 load errors instead of `pass`, clear stale `predictionResult` on record change/session reset, fix Dashboard `Session Scope` & 10-row aggregation, and expose `tampered_stage2` / `missing_artifact` in `SecurityTesting.jsx`.
4. **P3:** Sync `README.md` directory tree and latency provenance notes.

---

## 17. Components Explicitly Preserved Without Modification

- Trained canonical models (`ml/artifacts/ids_model.joblib`, `ml/artifacts/attack_classifier.joblib`) and metadata JSONs.
- Immutable UNSW-NB15 raw datasets (`data/raw/UNSW_NB15_training-set.csv`, `data/raw/UNSW_NB15_testing-set.csv`).
- Smart contract (`blockchain/contracts/ModelRegistry.sol`) and deployment config (`blockchain/deployment/deployment.json`).
- Existing research reports, experiment scripts, and `backend/data/audit.db`.

---

## 18. Phased Improvement Roadmap

- **Phase 8A (Security & Reliability Hardening):** Findings A, B, D.
- **Phase 8B (Frontend State & Metrics Accuracy):** Findings E, F, G.
- **Phase 8C (Tamper-Evident Audit Chaining — Optional):** Finding C.
- **Phase 8D (Documentation Sync):** Findings I, J.

---

## 19. Recommended Implementation Order

`Finding A (TOCTOU)` -> `Finding D (Stage 2 Error Logging)` -> `Finding E (Stale Prediction Reset)` -> `Finding F (Dashboard Aggregation & Scope)` -> `Finding G (Security Testing Parity)` -> `Finding B (Concurrency Lock)` -> `Finding I & J (Docs)` -> `Finding C (Optional Audit Hash Chaining)`.

---

## 20. Open Questions for User Decision

1. Should **Finding C** (hash-chained / on-chain anchored audit logs) be implemented in a future Phase 7F/8C, or kept as a documented local SQLite boundary?
2. Should **Finding G** expose `tampered_stage2` and `missing_artifact` in `SecurityTesting.jsx` or remove the unused `/security/test-scenario` route?
3. For **Finding H**, should `1,302` overlapping train/test rows and `Fuzzers` recall remain strictly documented as baseline benchmark behavior (recommended for thesis reproducibility) rather than retraining models?
