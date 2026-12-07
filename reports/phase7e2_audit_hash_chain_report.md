# Phase 7E.2 — Canonical Event Serialization and Audit Hash-Chaining Report

**Branch:** `phase7e2-audit-hash-chain` (branched from `phase7e1-audit-architecture`, `master @ a7a7a6a3fac81b481929bfa817426640ba20d76d`)

---

## 1. Approved Design Decisions Implemented

- **Canonical Serialization & SHA-256 Hash Chain:** Implemented in `core/audit_integrity.py`.
- **Explicit Migration Baseline & Legacy Snapshot Commitment:** Preserves all pre-Phase 7E rows as `LEGACY_UNPROTECTED` without rewriting original payloads, computes a streaming SHA-256 `legacy_snapshot_digest` over all legacy rows ordered by `id ASC`, and records `AUDIT_MIGRATION_BASELINE` at `sequence = 1`.
- **Audit Write Failure Policy:** Added `AuditWriteError` (`AUDIT_WRITE_FAILED`, `HTTP 500`) across `AuditService`, `ModelService`, `HierarchicalService`, and `backend/main.py` without recursive audit-error logging loops.
- **Deferred Scope Respected:** Zero blockchain contract deployment, zero anchoring transactions, zero background anchoring, and zero new frontend integrity controls implemented.

---

## 2. Canonical Serialization & Committed Fields (`core/audit_integrity.py`)

- **Domain Separators:**
  - Event commitment: `AUDIT_DOMAIN_SEPARATOR = b"IOT_IDS_AUDIT_V1\x00"` (`schema_version = 1`)
  - Legacy snapshot commitment: `LEGACY_SNAPSHOT_DOMAIN_SEPARATOR = b"IOT_IDS_LEGACY_SNAPSHOT_V1\x00"` (`snapshot_schema_version = 1`)
- **Encoding Rules:** UTF-8 `json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)`. Rejects duplicate JSON keys, invalid JSON, `NaN`/`Infinity`, and unsupported Python types (`set`, `tuple`, `bytes`, custom objects). Distinguishes `None` (`null`), `""`, and `bool` vs `int`; normalizes IEEE `-0.0` to `0.0`. *(Boundary: Python `sort_keys=True` canonical JSON versioned as `schema_version = 1`, rather than cross-language RFC 8785 JCS scientific float formatting.)*
- **Committed Event Fields (16):** `schema_version`, `stream_id`, `sequence`, `row_id` (SQLite `id`), `event_id`, `timestamp`, `event_type`, `status`, `model_id`, `model_version`, `verification_status`, `prediction`, `inference_latency_ms`, `verification_latency_ms`, `details`, `previous_hash`.

### Fixed Test Vector (`H07`)
- **Inputs:** `schema_version = 1`, `stream_id = "0123456789abcdef0123456789abcdef"`, `sequence = 1`, `row_id = 1`, `event_id = "11111111-2222-4333-8444-555555555555"`, `timestamp = "2026-12-07T00:00:00+00:00"`, `event_type = "AUDIT_MIGRATION_BASELINE"`, `status = "SUCCESS"`, `model_id = None`, `model_version = None`, `verification_status = None`, `prediction = None`, `inference_latency_ms = None`, `verification_latency_ms = None`, `details = {"empty": "", "flag": True, "unicode": "αβγ"}`, `previous_hash = "0" * 64`.
- **On-Chain Stream Key (`stream_id_to_bytes32(stream_id)`):** `3eb1bd439947eb762998e566ccc2e099c791118b2f40579cc4f7da2b5061b7f9`
- **Canonical UTF-8 JSON Bytes:** `{"details":{"empty":"","flag":true,"unicode":"αβγ"},"event_id":"11111111-2222-4333-8444-555555555555","event_type":"AUDIT_MIGRATION_BASELINE","inference_latency_ms":null,"model_id":null,"model_version":null,"prediction":null,"previous_hash":"0000000000000000000000000000000000000000000000000000000000000000","row_id":1,"schema_version":1,"sequence":1,"status":"SUCCESS","stream_id":"0123456789abcdef0123456789abcdef","timestamp":"2026-12-07T00:00:00+00:00","verification_latency_ms":null,"verification_status":null}`
- **Domain-Separated SHA-256 Input:** `b"IOT_IDS_AUDIT_V1\x00" + canonical_bytes`
- **Expected SHA-256 Digest (`entry_hash`):** `0a61ee964953b3d8a7253119c2a11eff2f3a024c9666a3ad88bf2d8db6743cf3`

---

## 3. Persistent Stream Identity, Migration & Concurrency (`backend/services/audit_service.py`)

- **Stream Identity:** Persistent `stream_id` (`uuid4().hex`) stored in `audit_stream_meta` (`id = 1`). Missing or inconsistent metadata raises `AuditMigrationError` explicitly instead of silently creating a fresh history. `stream_id_to_bytes32(stream_id)` validates the non-empty identifier (`<= 128` printable ASCII chars), encodes it as UTF-8, and computes `hashlib.sha256(validated.encode("utf-8")).digest()` (32 bytes) for separate `AuditAnchorRegistry.sol` contract deployment metadata in Phase 7E.3 (`ModelRegistry.sol` remains untouched).
- **Atomic Migration:** Runs inside `AuditService._write_lock` + SQLite `BEGIN IMMEDIATE`, adding `stream_id`, `schema_version`, `sequence`, `previous_hash`, `entry_hash`, `integrity_scope`, and unique partial index `idx_events_stream_seq ON security_events (stream_id, sequence) WHERE sequence IS NOT NULL`. Legacy row counts are computed dynamically (never hardcoded).
- **Atomic Chained Appends & Lock Order:** `lifecycle_lock -> AuditService._write_lock -> SQLite BEGIN IMMEDIATE`. Validates `audit_stream_meta` head consistency, inserts row, binds final `row_id` into `compute_event_commitment`, updates `entry_hash` and `audit_stream_meta`, and commits atomically (`log_events_batch` groups `PREDICTION` + `ADVISORY_RECOMMENDATION` in one transaction). Never holds SQLite locks across blockchain RPC or `await`.
- **Local Verification (`verify_local_integrity()`):** Uses a `BEGIN DEFERRED` read snapshot to recompute `legacy_snapshot_digest` and every chained `entry_hash` from stored columns, returning `LOCAL_CHAIN_VALID` / `LOCAL_CHAIN_INVALID` / `VERIFICATION_ERROR`, `LEGACY_SNAPSHOT_MATCH` / `LEGACY_SNAPSHOT_MISMATCH`, and `anchoring_status = "UNANCHORED_HISTORY"`.

---

## 4. Modified & Created Files

- `core/audit_integrity.py` *(new)*
- `backend/services/audit_service.py` *(modified)*
- `backend/services/model_service.py` *(modified — `MODEL_LOAD` audit write before publishing loaded state)*
- `backend/services/hierarchical_service.py` *(modified — atomic `log_events_batch`)*
- `backend/main.py` *(modified — `AuditWriteError` -> `HTTP 500` `AUDIT_WRITE_FAILED` without recursive logging, including `/model/load`)*
- `tests/conftest.py` *(new — permanent pytest operational `audit.db` isolation guard)*
- `tests/test_dataset_service.py` *(modified — isolated `TemporaryDirectory` `audit_db_path`)*
- `tests/test_audit_hash_chain.py` *(new — 7 test functions covering `H01`–`H47`)*
- `tests/test_audit_failure_safety.py` *(new — 12 fault-injection & isolation tests `F01`–`F12`)*
- `.gitignore` *(modified — ignore `backend/data/backups/`)*
- `reports/phase7e1_tamper_evident_audit_design.md`, `reports/phase7e1_implementation_plan.md` *(updated with approved decisions)*

---

## 5. Known Security Limitations

- Local hash chaining without an on-chain anchor (`AuditAnchorRegistry.sol`, Phase 7E.3/7E.4) cannot detect a complete local rewrite of both `security_events` and `audit_stream_meta` (`H31`). Finding C remains **partially addressed** and pending manual-only blockchain anchoring.
- Cryptographic hash-chain integrity proves post-write consistency of recorded fields, not event truthfulness or genuine operational origin (for example, test-generated events written prior to DB isolation remain distinguishable only by provenance/history disclosure; future controlled research experiments must use isolated databases).
