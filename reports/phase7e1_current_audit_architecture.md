# Phase 7E.1 — Current Audit Architecture & SQLite Analysis

**Baseline:** `master @ a7a7a6a3fac81b481929bfa817426640ba20d76d`  
**Inspection Mode:** Strictly Read-Only (`sqlite3` URI `?mode=ro` + direct source inspection)

---

## 1. Audit Architecture Overview

- **Persistence Engine (`backend/services/audit_service.py`):** `AuditService` initializes `backend/data/audit.db` (`_init_db()`, lines `34-63`), opens connections with `PRAGMA journal_mode=WAL;` (`_get_connection()`, lines `28-32`), and inserts rows via `log_event()` (lines `65-119`).
- **API Consumers (`backend/main.py`):**
  - `GET /audit/events` (`list_audit_events`, line `558`) -> `AuditService.get_events(limit, offset, event_type)`
  - `GET /audit/summary` (`get_audit_summary`, line `573`) -> `AuditService.get_summary()`
  - `GET /audit/events/{event_id}` (`get_audit_event`, line `578`) -> `AuditService.get_event(event_id)`
- **Frontend Consumers:** `frontend/src/api/client.js` -> `App.jsx` -> `AuditLog.jsx` (paginated table + JSON modal), `Dashboard.jsx` (5 full-history cards from `/audit/summary` + 10 recent events), `AnalyticsSection.jsx` (bounded `2,000`-event window + 4 charts via `frontend/src/utils/analytics.js`).
- **Bypass Paths:** None in the production FastAPI paths — every operational audit write goes through `AuditService.log_event()`. (`backend/data/phase7b_5_evaluation_audit.db` is a separate historical experiment artifact.)
- **Write Failure Behavior:** `AuditService.log_event()` has **no** `try/except` wrapper; SQLite write errors raise `sqlite3.Error` to the caller (caught only in `main.py` lifespan/load/generic error handlers).

---

## 2. Complete Audit Event Inventory (10 Supported Types)

| Event Type | Producing Service & Function (Lines) | Triggering Operation | Status Values | Associated Model | Related / Multi-Event Behavior |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `MODEL_VERIFICATION` | `VerificationService.verify()` (`verification_service.py:159`) | `POST /model/verify`, `verify_and_load()` | `SUCCESS` | Stage 1 or Stage 2 | Single event; logs `verification_latency_ms`. |
| `MODEL_VERIFICATION_FAILURE` | `VerificationService.verify()` (`verification_service.py:83,159`) | Hash mismatch, not registered, missing file, RPC offline | `WARNING` / `ERROR` | Stage 1 or Stage 2 | Single event; `verification_status` holds fault code. |
| `MODEL_LOAD` | `ModelService.load_model()` (`model_service.py:332`) | `POST /model/load` | `SUCCESS` | Stage 1 or Stage 2 | Follows `MODEL_VERIFICATION`; records `exact_byte_snapshot`, `snapshot_sha256`. |
| `MODEL_LOAD_BLOCKED` | `ModelService` (`193,229,260,277,297,317,393`), `PredictionService` (`55`), `HierarchicalService` (`128`), `SecurityTestingService` (`209,284,333,376,394`), `main.py` (`381`) | Load/inference blocked fail-closed or missing artifact scenario | `WARNING` / `ERROR` | Stage 1, Stage 2, or `s1+s2` | Single event; logs rejection reason / `error_code`. |
| `PREDICTION` | `PredictionService.predict()` (`98`), `HierarchicalService.predict()` (`220`) | `POST /predict`, `POST /predict/hierarchical` | `SUCCESS` | `iot-ids-rf` | Paired with `ADVISORY_RECOMMENDATION` in hierarchical mode; **0 raw 42-feature vectors**. |
| `ADVISORY_RECOMMENDATION` | `HierarchicalService.predict()` (`251`) | `POST /predict/hierarchical` | `SUCCESS` | Stage 2 (if invoked) or Stage 1 | Links back via `details.prediction_event_id`. |
| `MODEL_REPLACEMENT_DETECTED` | `SecurityTestingService` (`69,110,284`) | `tampered_stage1`, `tampered_stage2`, `/demo/model-replacement` | `WARNING` | Stage 1 or Stage 2 | Precedes or accompanies `MODEL_VERIFICATION_FAILURE`. |
| `MODEL_RESTORED` | `SecurityTestingService.reset_canonical_models()` (`450`) | `POST /demo/model-replacement/reset` | `SUCCESS` | `iot-ids-rf` | Logs `CANONICAL_RESTORED` or `AUTHORIZED_AND_LOADED`. |
| `SESSION_RESET` | `main.py:reset_model_session()` (`441`) | `POST /model/session/reset` | `SUCCESS` | `iot-ids-rf` | Unloads both Stage 1 and Stage 2. |
| `SYSTEM_ERROR` | `ModelService` (`351,374`), `SecurityTestingService` (`169,423`), `main.py` (`147,159,168,219,366`) | Unexpected deserialization, Stage 2 load, or unhandled route error | `ERROR` | Target or `system` | Fallback error audit record. |

All events use `str(uuid.uuid4())` for `event_id` and `datetime.datetime.now(datetime.timezone.utc).isoformat()` for `timestamp`.

---

## 3. Read-Only SQLite Inspection (`backend/data/audit.db`)

- **File Size:** `1,110,016` bytes (~1.06 MiB); **Journal Mode:** `wal`.
- **Table `security_events` (12 columns):** `id INTEGER PRIMARY KEY AUTOINCREMENT`, `event_id TEXT UNIQUE NOT NULL`, `timestamp TEXT NOT NULL`, `event_type TEXT NOT NULL`, `model_id TEXT`, `model_version TEXT`, `verification_status TEXT`, `prediction TEXT`, `inference_latency_ms REAL`, `verification_latency_ms REAL`, `status TEXT NOT NULL`, `details_json TEXT`.
- **Indexes:** `sqlite_autoindex_security_events_1`, `idx_events_event_id`, `idx_events_timestamp`, `idx_events_type`.
- **Observed Statistics:** `1,325` rows (`id` `1..1,325`, `0` ID gaps, `0` non-monotonic timestamps, `0` malformed JSON payloads).
- **Event Distribution:** `MODEL_VERIFICATION` (`224`), `MODEL_LOAD` (`223`), `PREDICTION` (`221`), `SESSION_RESET` (`199`), `ADVISORY_RECOMMENDATION` (`190`), `MODEL_VERIFICATION_FAILURE` (`108`), `MODEL_LOAD_BLOCKED` (`78`), `MODEL_RESTORED` (`45`), `MODEL_REPLACEMENT_DETECTED` (`34`), `SYSTEM_ERROR` (`3`).
- **Ordering Limitation:** Neither `event_id` (random UUIDv4) nor `timestamp` (wall-clock UTC, non-unique under concurrent calls or NTP adjustments) provides cryptographic ordering; a dedicated monotonic integer `sequence` column is required for hash chaining.

---

## 4. Current Audit Security Limitations (`A`–`J`)

Ordinary SQLite persistence has **no** independent integrity commitment, so a local attacker or disk corruption can silently execute any of `(A)` modifying an event, `(B)` deleting an event, `(C)` inserting an unauthorized row, `(D)` altering `id`/ordering, `(E)` truncating recent history, `(F)` replacing `audit.db` wholesale, `(G)` altering `timestamp`, `(H)` editing `details_json`, `(I)` altering `event_id`, or `(J)` altering fields read by `GET /audit/summary` — with **zero detection** by the current application.
