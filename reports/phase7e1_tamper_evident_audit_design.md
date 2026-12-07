# Phase 7E.1 — Tamper-Evident Audit Architecture & Design Specification

**Baseline:** `master @ a7a7a6a3fac81b481929bfa817426640ba20d76d`  
**Status:** Design Accepted with Refinements (Phase 7E.2 Implementing Serialization, Hash Chain, & Migration)

---

## 1. Canonical Event Serialization & SHA-256 Hash Chain

### 1.1 Canonical Serialization Rules
- **Domain Separation & Schema Versioning:** `AUDIT_DOMAIN_SEPARATOR = b"IOT_IDS_AUDIT_V1\x00"`, `schema_version = 1`, persistent per-stream `stream_id` (`uuid4().hex` persisted in `audit_stream_meta` and mapped via `stream_id_to_bytes32()` for on-chain keys).
- **Canonical JSON Encoding:** UTF-8 bytes of `json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)` (rejecting `NaN`/`Infinity` non-finite floats).
- **Type Normalization:**
  - `None` -> JSON `null`; `bool` -> JSON `true`/`false`; `int` -> JSON integer; `float` -> normalized finite JSON float (matching persisted SQLite `REAL`).
  - `details_json`: parsed via `json.loads(...)` into a dict and re-serialized recursively with `sort_keys=True`, avoiding whitespace/key-order drift. Empty strings preserved as `""`.
  - Committed fields (`payload`, 16 fields): `schema_version`, `stream_id`, `sequence`, `row_id`, `event_id`, `timestamp`, `event_type`, `status`, `model_id`, `model_version`, `verification_status`, `prediction`, `inference_latency_ms`, `verification_latency_ms`, `details`, `previous_hash`.

### 1.2 Sequential Hash Chain
- **Genesis Hash:** `GENESIS_HASH = "0" * 64`; **Initial Sequence:** `1`.
- **Entry Hash Formula:** `entry_hash = sha256(DOMAIN_SEPARATOR + canonical_json_bytes).hexdigest().lower()`.
- **Continuity:** Row `sequence = k` commits `previous_hash = entry_hash(k - 1)` (or `GENESIS_HASH` for `k = 1`). Any modified committed field, deleted row, inserted row, reordered `sequence`, or inconsistent `previous_hash` breaks recomputation; rewriting local hashes is caught by comparing against on-chain `AuditAnchorRegistry.sol` commitments.

---

## 2. Database Transaction, Concurrency & Historical Migration

### 2.1 Atomic Insertion & Lock Ordering
1. **Lock Ordering:** `lifecycle_lock` (if held by caller) -> `AuditService._write_lock` (`threading.RLock`) -> SQLite `BEGIN IMMEDIATE` transaction -> read `MAX(sequence)` & `chain_head_hash` -> assign `next_seq = head + 1` -> compute `canonical_bytes` & `entry_hash` -> `INSERT` row with `UNIQUE(stream_id, sequence)` -> `COMMIT`.
2. **Deadlock & Async Safety:** No SQLite write transaction is ever held during blockchain RPC calls or `await` expressions. Concurrent writers serialize cleanly under `AuditService._write_lock` + `BEGIN IMMEDIATE` in `WAL` mode.

### 2.2 Historical Audit Migration Analysis (Options A, B, C)
- **Option A (Preserve Legacy Unprotected + Chain New Events):** Existing rows (`1..1,325`) receive `integrity_scope = 'LEGACY_UNPROTECTED'`, `sequence = NULL`, `previous_hash = NULL`, `entry_hash = NULL`; cryptographic chaining starts at `sequence = 1` for new Phase 7E events.
- **Option B (Explicit Migration Baseline Commitment):** Preserves legacy rows as `LEGACY_UNPROTECTED` and additionally records one immutable `AUDIT_MIGRATION_BASELINE` event at `sequence = 1` containing `{legacy_row_count, legacy_max_id, legacy_snapshot_digest}` (explicitly disclosing it certifies state *from migration onward*, not pre-migration integrity).
- **Option C (Retroactively Hash Legacy Rows):** Rejected — risks misleadingly implying historical rows were tamper-evident before Phase 7E.
- **Recommendation:** **Option A + explicit `AUDIT_MIGRATION_BASELINE` disclosure** — preserves all `1,325` rows, records a deterministic `legacy_snapshot_digest`, keeps `GET /audit/summary` and `GET /audit/events` 100% backward compatible, and clearly separates `LEGACY_UNPROTECTED` rows from `CHAINED` / `ANCHORED` rows.

---

## 3. Blockchain Anchor Contract (`AuditAnchorRegistry.sol`)

Separate from `ModelRegistry.sol` (which remains unmodified):
- **Stored Checkpoint (`AnchorRecord`):** `bytes32 streamId`, `uint256 anchorIndex`, `uint256 committedSequence`, `bytes32 chainHeadHash`, `bytes32 previousAnchorHash`, `uint16 schemaVersion`, `address anchorer`, `uint256 anchoredAt`.
- **Contract-Enforced Invariants:** `onlyOwner` submission, `committedSequence > lastCommittedSequence[streamId]` (strictly monotonic), `previousAnchorHash == lastChainHeadHash[streamId]`, `chainHeadHash != bytes32(0)`, append-only checkpoint array + `AnchorSubmitted` event. Zero raw payloads, predictions, or 42-feature vectors stored on-chain.

---

## 4. Anchoring Policy, Failure Recovery & Verification

- **Anchoring Policy (Manual Only in Initial Implementation):** Explicit operator-triggered anchoring (`POST /audit/anchors`) **outside** `/predict*` (`0` per-flow blockchain queries preserved), with no background anchoring scheduler.
- **Failure & Idempotent Recovery:** Store local `audit_anchors` table (`PENDING_SUBMIT`, `CONFIRMED`, `FAILED`). Never mark rows `ANCHORED` on submission alone; verify transaction receipt + read back `getAnchor()` from `AuditAnchorRegistry.sol`. On restart or duplicate retry, reconcile against on-chain `AuditAnchorRegistry.sol` as the authoritative source of truth.
- **Independent Verification Procedure:** Re-read `security_events` from `sequence = 1`, recompute canonical serialization and `entry_hash` from raw stored columns (never trusting cached hashes), verify sequence/previous-hash continuity, query all on-chain anchors from `AuditAnchorRegistry.sol`, and confirm every anchored `committedSequence` matches its recomputed `entry_hash`.
- **Machine-Readable Status Codes:**
  - `VERIFIED_ANCHORED_HISTORY`
  - `PENDING_UNANCHORED_HISTORY` (local chain valid; unanchored tail exists — never reported as blockchain-verified)
  - `LEGACY_UNPROTECTED_HISTORY`
  - `TAMPERING_DETECTED`
  - `BLOCKCHAIN_UNAVAILABLE` (never reported as confirmed tampering)
  - `VERIFICATION_ERROR`
- **Audit Write Failure Policy:** Fail-explicit/fail-closed — a prediction or security operation must **not** be reported as audited if SQLite audit persistence fails (`AuditWriteError` -> `HTTP 500`, without returning `status="SUCCESS"`).

---

## 5. Proposed APIs, UI, Tampering Demos, Phase 8 & Benchmarks

- **Proposed API Endpoints (Additive; preserving `/audit/events`, `/audit/events/{id}`, `/audit/summary`):**
  - `GET /audit/integrity/status` (fast local + cached/last-known posture)
  - `POST /audit/integrity/verify` (full recomputation + on-chain anchor verification)
  - `POST /audit/anchors` (anchor pending chained events)
  - `GET /audit/anchors` and `GET /audit/anchors/{anchor_id}`
- **UI Design:** `Audit Log` becomes primary integrity workspace (Integrity Status + Anchored/Pending counts + Latest Anchor + `Verify Audit Integrity` + `Anchor Pending Records` + Verification Result + Event Table + Inspection Modal); `Dashboard` adds 1 concise Integrity Status indicator without duplicating charts.
- **Controlled Tampering Scenarios (`T01`–`T17` on disposable DB copies only):**
  - `T01` Unmodified anchored history -> `VERIFIED_ANCHORED_HISTORY`
  - `T02`–`T09` Modified details, modified timestamp, deleted row, inserted row, altered sequence, fraudulent local chain rewrite, truncated anchored history, divergent DB replacement -> `TAMPERING_DETECTED`
  - `T10` Valid pending unanchored records -> `PENDING_UNANCHORED_HISTORY`
  - `T11` Modified pending unanchored history -> `TAMPERING_DETECTED` (unless rewritten pre-anchor, which is disclosed in Threat Model)
  - `T12`–`T13` Blockchain unavailable / changed deployment context -> `BLOCKCHAIN_UNAVAILABLE` / context mismatch
  - `T14`–`T17` Interrupted anchor tx, duplicate anchor, concurrent inserts, process restart -> idempotent recovery & continuity.
- **Future Phase 8 Compatibility:** Future flow-level prevention events (`PREVENTION_DECISION`, `SIMULATED_FLOW_ALLOWED`, `SIMULATED_FLOW_REJECTED`, `PREVENTION_POLICY_ERROR`) will write through `AuditService.log_event()` referencing `prediction_event_id` and automatically inherit Phase 7E hash-chaining and anchoring.
- **Performance Evaluation Plan (Phase 7E.7):** Compare Baseline A (plain SQLite), Baseline B (local SHA-256 chain), and Proposed (SQLite chain + `AuditAnchorRegistry.sol` anchoring) across `N=100`/`1,000` events (`5` warmup, `3` repeats) measuring insert/serialization/hashing/anchoring/verification latency, gas, DB growth, and verifying `0` steady-state per-flow blockchain queries.
