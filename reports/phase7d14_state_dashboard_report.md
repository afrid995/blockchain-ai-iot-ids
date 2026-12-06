# Phase 7D.14 — Application State and Dashboard Accuracy Report

**Project:** Blockchain-Based Provenance and Tamper-Evident Auditing for AI-Driven IoT Intrusion Detection  
**Branch:** `phase7d14-state-dashboard-accuracy` (branched from `master` @ `790ab8b20ace44d0aeb1276ee5034e568ed716c5`)  
**Scope:** Findings **E** and **F** from `reports/comprehensive_project_review.md`  

---

## 1. Executive Summary

Phase 7D.14 resolves two functional correctness issues without redesigning the UI or altering Phase 7D.13 backend security guarantees:
- **Finding E (Resolved):** Prevented stale prediction results and delayed/obsolete inference responses from appearing alongside newly selected inputs or invalidated authorization states; fixed stale Stage 2 local verification state after canonical model restoration in `SecuritySolutionOverview.jsx` and `ModelSecurity.jsx`; and unified engine readiness derivation across `Header.jsx`, `Dashboard.jsx`, and `IntrusionDetection.jsx`.
- **Finding F (Resolved):** Added a read-only `GET /audit/summary` endpoint in FastAPI backed by `AuditService.get_summary()` so Dashboard summary cards reflect the **complete SQLite operational audit history** (`Operational Audit History`) instead of the 10-row `auditEvents` pagination slice, while clearly labeling the bounded `2,000`-event window used by `AnalyticsSection.jsx`.

---

## 2. Confirmed Original Issues

1. **Stale Prediction State & Delayed Response Races (Finding E):**
   - `IntrusionDetection.jsx` (`handleDatasetRowClick`, random flow selection, mode switching, and custom JSON edits) did not clear `predictionResult` or `predictionError`.
   - `App.jsx` had no monotonic request ID or input/authorization epoch guards in `handlePredict`, allowing an in-flight older prediction or 503 error to overwrite newer results, trigger fallback after invalidation, or repopulate the UI after session reset.
   - `SecuritySolutionOverview.jsx` and `ModelSecurity.jsx` fell back to `modelStatus` when `stage2Status` was absent, and `activeVerify` could fall back to a stale `VERIFIED` `lastVerifyResult` after canonical restoration.
2. **Dashboard Scope & 10-Row Slice Aggregation (Finding F):**
   - `Dashboard.jsx` computed `aggregatePredictions(auditEvents)` and `aggregateVerifications(auditEvents)` over the 10-row `auditEvents` page while showing `auditTotal` from the full SQLite table under a misleading `"Session Scope"` badge.
   - `AnalyticsSection.jsx` labeled bounded (`maxEvents = 2000`) charts as `"Session Analytics"` without indicating truncation when `total > 2000`.

---

## 3. State Management & Request Invalidation Changes (Finding E)

- **`frontend/src/App.jsx`:**
  - Added `authEpochRef`, `inputRevisionRef`, `predictRequestIdRef`, and `summaryRequestIdRef`, plus synced refs (`modelStatusRef`, `stage2StatusRef`, `isModelLoadedRef`).
  - Added `handleInvalidatePredictionInput()` (bumps `inputRevisionRef` and `predictRequestIdRef`, clears `predictionResult`, `predictionError`, and `isPredicting`).
  - In `handlePredict()`, `isObsolete()` checks `reqId !== predictRequestIdRef.current || startAuthEpoch !== authEpochRef.current || startInputRev !== inputRevisionRef.current` before initiating binary-only fallback, setting `predictionResult`, or setting `predictionError`.
  - `loadAll()` bumps `authEpochRef` and clears active predictions and stale `lastVerifyResult` whenever `!s1Loaded || statusData?.verification_status !== 'VERIFIED'` *(superseded on Stage 2 by the accepted binary-only persistence correction below: ordinary Stage 2 `UNVERIFIED` / `VERIFIED`-unloaded states preserve valid Stage 1 binary-only predictions, while Stage 2 fault states invalidate them)*, and sets `health(null)` if `getHealth()` fails.
  - Tab navigation (`setActiveTab`) does not invalidate `inputRevisionRef`, preserving valid predictions across workspace switches.
- **`frontend/src/components/IntrusionDetection.jsx`:**
  - Invokes `onInputInvalidate?.()` on dataset row clicks, random record selection, mode toggles (`Dataset` <-> `Custom JSON`), and custom JSON edits.
  - Displays `<selectedPreset> Not Yet Analyzed` / `Custom Flow JSON Not Yet Analyzed` when `!predictionResult`.

---

## 4. Stage 2 State Synchronization & Engine Readiness

- **`frontend/src/components/SecuritySolutionOverview.jsx` & `ModelSecurity.jsx`:**
  - Removed `|| modelStatus` fallback for Stage 2 (`const activeStatus = isStage1 ? modelStatus : stage2Status;`).
  - Guarded `activeVerify` / `matchingVerifyResult` so a cached `VERIFIED` result is never shown when backend `verification_status !== 'VERIFIED'`.
  - Added `verifyReqRef` in `SecuritySolutionOverview.jsx` so delayed verification responses cannot overwrite newer state.
- **`frontend/src/utils/engineReadiness.js`:**
  - Centralized `deriveEngineReadiness(health, modelStatus, stage2Status)` used by `Header.jsx`, `Dashboard.jsx`, and `IntrusionDetection.jsx`, distinguishing `Backend Unavailable`, `Stage 2 Fault (<status>)`, `Engine Locked (<status>)`, `Verified (Unloaded)`, `Stage 1 Ready (Binary Only)`, and `Hierarchical Ready (S1 + S2)`.

---

## 5. Summary Endpoint & Dashboard Metric Scopes (Finding F)

- **Backend (`AuditService.get_summary()` & `GET /audit/summary`):**
  - Executes a single read-only SQLite snapshot streaming `PREDICTION` and verification rows in bounded `500`-row `fetchmany(500)` batches so large audit databases do not materialize all raw rows in memory at once.
  - Never counts `ADVISORY_RECOMMENDATION` as a second prediction and never classifies unknown/corrupt verdicts as benign or attack (tallies them under `other_predictions`).
  - Never writes audit events, mutates model state, or queries blockchain (`0` queries).
- **Analytics Pagination (`getAllAuditEvents`):**
  - Deduplicates `event_id`s across `ORDER BY id DESC` offset pages (`maxEvents = 2000`) to prevent duplicate entries if new events are inserted during pagination. *(Note: `OFFSET`-based pagination can still skip an entry at a page boundary if concurrent insertions shift offsets between requests; keyset cursor pagination is left for future improvement if needed.)*
- **Dashboard Metric Scopes:**
  - **Summary Cards (`Operational Audit History`):** Complete SQLite store (`GET /audit/summary`). When `summaryError` occurs, displays an alert and `'—'` (or labels cached values as `Cached History (Refresh Failed)`) rather than fabricating zeros.
  - **Analytics Charts (`Operational Analytics & Audit Distribution`):** Bounded newest-first window (`maxEvents = 2000` via `GET /audit/events`), explicitly displaying `Latest <N> of <Total> (Bounded)` when `totalEventsCount > events.length`.
  - **Recent Security Events Table:** Latest 10-event page from `GET /audit/events`, independent of historical summary aggregation and Audit Log filters.

---

## 6. Modified Source Files & API Changes

- [audit_service.py](file:///c:/Users/Shaik%20Afrid/OneDrive/Desktop/major_project/backend/services/audit_service.py) — Added `_classify_prediction_row()` and `get_summary()`.
- [schemas.py](file:///c:/Users/Shaik%20Afrid/OneDrive/Desktop/major_project/backend/schemas.py) — Added `AuditSummaryResponse`.
- [main.py](file:///c:/Users/Shaik%20Afrid/OneDrive/Desktop/major_project/backend/main.py) — Added `GET /audit/summary`.
- [client.js](file:///c:/Users/Shaik%20Afrid/OneDrive/Desktop/major_project/frontend/src/api/client.js) — Added `getAuditSummary()` and `truncated` / `maxEvents` metadata on `getAllAuditEvents()`.
- [engineReadiness.js](file:///c:/Users/Shaik%20Afrid/OneDrive/Desktop/major_project/frontend/src/utils/engineReadiness.js) — New shared readiness derivation helper.
- [App.jsx](file:///c:/Users/Shaik%20Afrid/OneDrive/Desktop/major_project/frontend/src/App.jsx) — Request/epoch invalidation guards, `auditSummary` loading, `health(null)` on disconnect.
- [Header.jsx](file:///c:/Users/Shaik%20Afrid/OneDrive/Desktop/major_project/frontend/src/components/Header.jsx) — Readiness posture display.
- [IntrusionDetection.jsx](file:///c:/Users/Shaik%20Afrid/OneDrive/Desktop/major_project/frontend/src/components/IntrusionDetection.jsx) — Input invalidation hooks, neutral awaiting state, readiness badge.
- [SecuritySolutionOverview.jsx](file:///c:/Users/Shaik%20Afrid/OneDrive/Desktop/major_project/frontend/src/components/SecuritySolutionOverview.jsx) — Stage isolation, stale `verifyResult` guard, `verifyReqRef`.
- [ModelSecurity.jsx](file:///c:/Users/Shaik%20Afrid/OneDrive/Desktop/major_project/frontend/src/components/ModelSecurity.jsx) — Stage isolation and stale `verifyResult` guard.
- [Dashboard.jsx](file:///c:/Users/Shaik%20Afrid/OneDrive/Desktop/major_project/frontend/src/components/Dashboard.jsx) — Full-history summary consumption and explicit scope/error states.
- [AnalyticsSection.jsx](file:///c:/Users/Shaik%20Afrid/OneDrive/Desktop/major_project/frontend/src/components/AnalyticsSection.jsx) — Bounded-window disclosure.
- **Test & Merge Acceptance Update:**
  - `loadAll()` preserves valid Stage 1 binary-only predictions when Stage 2 is ordinarily `UNVERIFIED` or `VERIFIED` (unloaded), and invalidates predictions only when Stage 1 is unverified/unloaded, Stage 2 enters a fault status (`HASH_MISMATCH`, `NOT_REGISTERED`, `BLOCKCHAIN_UNAVAILABLE`, `FILE_NOT_FOUND`, `SYSTEM_ERROR`), or a reset/tamper begins.
  - Final Phase 7D.14 new tests: **4** backend tests (`tests/test_phase7d14_audit_summary.py`) + **8** frontend test suites (`frontend/src/test/phase7d14_state_dashboard.test.jsx`), totaling `271 passed` (`156` backend + `115` frontend).
  - Accepted and merged into `master` at commit `2d921264f4462162140d258d8d3847c739ddba30` (`fix: synchronize application state and correct audit analytics`).

---

## 7. Known Limitations

- Process-global backend state remains a single-operator console model (Phase 7D.13).
- Findings **C**, **G**, **H**, **I**, **J**, **K** remain out of scope for Phase 7D.14.
