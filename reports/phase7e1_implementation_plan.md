# Phase 7E.1 — Phase 7E.2–7E.8 Implementation Plan

**Baseline:** `master @ a7a7a6a3fac81b481929bfa817426640ba20d76d`

---

## 1. Subphase Execution Sequence (`7E.2`–`7E.8`)

| Subphase | Objective | Key Deliverables & Files | Acceptance Criteria |
| :---: | :--- | :--- | :--- |
| **7E.2** | Canonical Event Serialization & Hash Chaining | Add `core/audit_integrity.py` (canonical serializer + SHA-256 chain helpers); update `backend/services/audit_service.py` with `sequence`, `previous_hash`, `entry_hash`, `stream_id`, `schema_version`, `integrity_scope`, `AUDIT_MIGRATION_BASELINE` migration (`audit.db` legacy preserved). | Deterministic hashes across platforms; atomic `BEGIN IMMEDIATE` sequencing; legacy `1,325` rows preserved; unit tests pass. |
| **7E.3** | Blockchain Audit Anchor Contract | Add `blockchain/contracts/AuditAnchorRegistry.sol`; extend `blockchain/scripts/compile.py` & `deploy.py` (preserving `ModelRegistry.sol` untouched); add `AuditAnchorClient` methods in `core/blockchain.py`. | Monotonic sequence & `previousAnchorHash` enforced on-chain; owner-only submission; contract tests pass. |
| **7E.4** | Backend Anchoring & Integrity Verification | Add `backend/services/audit_integrity_service.py` + `backend/routers/audit_integrity.py` (or endpoints in `main.py`), `schemas.py`, `config.py`. | `GET /audit/integrity/status`, `POST /audit/integrity/verify`, `POST /audit/anchors`, `GET /audit/anchors*` pass; idempotent recovery & `0` per-flow queries preserved. |
| **7E.5** | Audit Log & Dashboard UI Integration | Update `frontend/src/api/client.js`, `AuditLog.jsx`, `Dashboard.jsx`, `App.jsx`. | `Audit Log` displays verified vs pending vs tampered states accurately (no stale green badges); `Dashboard` shows concise integrity summary. |
| **7E.6** | Controlled Audit Tampering Demonstrations | Add disposable-DB tampering test suite & `SecurityTesting.jsx` audit-tamper demo scenarios (`T01`–`T17`, strictly isolated from live `audit.db`). | All `T01`–`T17` scenarios pass without mutating live `backend/data/audit.db`. |
| **7E.7** | Audit Security & Performance Experiments | Add `experiments/audit_integrity_experiment.py` comparing Baseline A, Baseline B, and Proposed anchoring. | Reproducible latency, gas, storage, and `0` per-flow query results exported. |
| **7E.8** | Regression Validation & Acceptance | Full `pytest -q`, `vitest run`, `vite build`, live + 5-viewport visual checks, updated `reports/`. | Zero regressions on `293` inherited tests + all new Phase 7E tests passing. |

---

## 2. Approved Design Decisions (Finalized for `7E.2`+)

1. **Migration:** Preserve historical records as `LEGACY_UNPROTECTED` and introduce an explicit `AUDIT_MIGRATION_BASELINE` event with a deterministic `legacy_snapshot_digest` and independent local recomputation (without claiming pre-migration integrity).
2. **Audit Write Failure Policy:** Fail explicitly (`AUDIT_WRITE_FAILED`, `HTTP 500`) when mandatory audit persistence fails, preserving fail-closed authorization/loaded/reset states.
3. **Anchoring Policy:** Manual anchoring only in the initial Phase 7E implementation (no background anchoring scheduler).
4. **Deployment Metadata Layout:** Separate audit anchor deployment metadata, subject to Phase 7E.3 compatibility review.
