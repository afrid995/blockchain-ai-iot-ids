# Phase 7E.1 — Audit Threat Model

**Baseline:** `master @ a7a7a6a3fac81b481929bfa817426640ba20d76d`

---

## 1. Protection Boundary & Core Distinctions

- **Tamper Evidence vs. Tamper Prevention:** Phase 7E provides **tamper evidence** (detecting post-write alterations against on-chain commitments), **not** physical tamper prevention on a compromised local filesystem.
- **Audit Integrity vs. Event Truthfulness:** A valid hash chain + blockchain anchor proves that recorded bytes have not changed *since commitment*, **not** that an originally logged event was factually accurate if the application itself was compromised before writing.
- **Prototype Environment Boundary:** Local Ganache (`127.0.0.1:8545`) is a deterministic research prototype EVM, **not** an independently governed public blockchain.

---

## 2. In-Scope Threats & Trust Assumptions

### In-Scope Threats
1. Unauthorized modification of stored audit fields (`event_type`, `timestamp`, `prediction`, `details_json`, `event_id`, `status`, model metadata).
2. Unauthorized deletion of committed audit rows or truncation of anchored history.
3. Unauthorized insertion of fabricated rows inside committed history.
4. Modification of committed event sequence numbers.
5. Recalculation of a fraudulent local SQLite hash chain after tampering.
6. Replacement of `backend/data/audit.db` with a divergent copy.

### Trust Assumptions
1. Collision- and preimage-resistance of SHA-256 (`hashlib.sha256`).
2. Integrity of the running verification software and canonical serialization logic.
3. Trusted `AuditAnchorRegistry.sol` deployment address (`deployment.json` / environment config).
4. Integrity of previously confirmed on-chain anchor checkpoints.
5. Authorized anchoring process and protected blockchain signing credentials (Ganache Account #0 in prototype).

---

## 3. Compromise Analysis & Guarantee Classification

| Threat / Failure Mode | Classification | Analysis |
| :--- | :---: | :--- |
| **Post-anchor SQLite modification, deletion, insertion, or reordering** | **Guaranteed** *(under trust assumptions)* | Recomputing canonical serialization + hash chain against the on-chain `chainHeadHash` & `committedSequence` deterministically detects any mismatch or missing/extra row. |
| **Fraudulent local hash-chain rewrite or divergent DB replacement** | **Guaranteed** *(for anchored prefix)* | Local recomputation matches local chain, but diverges from the immutable on-chain `AuditAnchorRegistry.sol` checkpoint. |
| **Modification of pending unanchored events** | **Conditionally Supported** | Local hash-chain tampering without chain recomputation is detected; if an attacker rewrites both pending rows and pending local hashes *before* anchoring, detection requires anchoring first. |
| **Pre-migration legacy records (`1..1,325`)** | **Unsupported** | Historical rows written before Phase 7E cannot be retroactively proven unmodified prior to migration. |
| **Local application compromise before `log_event()`** | **Unsupported** | Compromised app code can record false events before hashing. |
| **Blockchain owner-key compromise, Ganache reset, contract redeployment, or EVM rollback** | **Unsupported** | Invalidates the on-chain trust root; independent verification detects context change (`CONTRACT_NOT_FOUND` / `DEPLOYMENT_MISMATCH`) if expected address is pinned. |
