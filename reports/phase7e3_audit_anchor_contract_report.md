# Phase 7E.3 — Blockchain Audit Anchor Smart Contract Report

**Branch:** `phase7e3-audit-anchor-contract` (branched from `master @ 0d1a69a89faf86370f0a7d2cefe1af7c544fcc62`)  
**Status:** Phase 7E.3 Implementation Complete (Contract, Tooling, Python Client & Tests; No Anchoring APIs/UI Yet)

---

## 1. Contract Objectives & Scope Boundary
`AuditAnchorRegistry.sol` provides an independent, append-only, owner-authorized on-chain checkpoint registry for off-chain SQLite audit hash chains. `ModelRegistry.sol` and `blockchain/deployment/deployment.json` remain completely untouched. No operational anchoring APIs, `audit_anchors` SQLite tables, or UI controls are added in Phase 7E.3.

---

## 2. Final Solidity Structure & Storage (`blockchain/contracts/AuditAnchorRegistry.sol`)
- **Compiler:** Solidity `^0.8.20` (compiled with `solc 0.8.20`, default optimization disabled).
- **State Variables:**
  - `address public owner` (set to `msg.sender` in constructor; single owner-key trust assumption).
  - `uint16 public constant SUPPORTED_SCHEMA_VERSION = 1`.
  - `mapping(bytes32 => AnchorRecord[]) private _streamAnchors` (internal 0-based array; external 1-based `anchorIndex`).
- **Stored Struct (`AnchorRecord`, 8 compact fields):**
  - `bytes32 streamId`, `uint256 anchorIndex` (1-based: `1, 2, 3, ...`), `uint256 committedSequence`, `bytes32 chainHeadHash`, `bytes32 previousAnchorHash` (previous checkpoint's `chainHeadHash`, or `bytes32(0)` for first anchor), `uint16 schemaVersion`, `address anchorer`, `uint256 anchoredAt`.
- **Function Signatures:**
  - `submitAnchor(bytes32 streamId, uint256 committedSequence, bytes32 chainHeadHash, bytes32 previousAnchorHash, uint16 schemaVersion) external onlyOwner returns (uint256 anchorIndex)`
  - `getAnchor(bytes32 streamId, uint256 anchorIndex) external view returns (AnchorRecord memory)`
  - `getLatestAnchor(bytes32 streamId) external view returns (AnchorRecord memory)`
  - `getAnchorCount(bytes32 streamId) external view returns (uint256)`
  - `hasAnchors(bytes32 streamId) external view returns (bool)`
- **Event:** `AnchorSubmitted(bytes32 indexed streamId, uint256 indexed anchorIndex, uint256 committedSequence, bytes32 chainHeadHash, bytes32 previousAnchorHash, uint16 schemaVersion, address anchorer, uint256 anchoredAt)`.

---

## 3. Authorization, Invariants & Conversions
- **Authorization & Immutability:** `onlyOwner` on `submitAnchor`; public view getters; zero overwrite, delete, reset, ownership-transfer, or model-governance functions.
- **Enforced Invariants:** Non-zero `streamId`, `committedSequence > 0`, non-zero `chainHeadHash`, `schemaVersion == SUPPORTED_SCHEMA_VERSION`, `previousAnchorHash == bytes32(0)` on first anchor, strictly increasing `committedSequence` (rejecting duplicates, conflicts, and lower sequences), `previousAnchorHash == prev.chainHeadHash`, consistent `schemaVersion`, `chainHeadHash != prev.chainHeadHash` at higher sequences, and isolated per-stream histories.
- **Stream & Hash Conversions:**
  - `stream_id_to_bytes32(stream_id)`: `hashlib.sha256(validated.encode("utf-8")).digest()` (`0123456789abcdef0123456789abcdef` -> `3eb1bd439947eb762998e566ccc2e099c791118b2f40579cc4f7da2b5061b7f9`).
  - `chain_head_hex_to_bytes32(hex_digest)`: raw `bytes.fromhex(...)` without double-hashing (`0a61ee964953b3d8a7253119c2a11eff2f3a024c9666a3ad88bf2d8db6743cf3`).

---

## 4. Compilation, Deployment & Python Client
- **Compilation (`blockchain/scripts/compile.py`):** Preserves `compile_contract()` for `ModelRegistry.sol` and adds `compile_audit_anchor_contract()` (`--contract audit_anchor` / `--contract all`) producing `blockchain/artifacts/AuditAnchorRegistry.json`.
- **Safe Deployment (`blockchain/scripts/deploy_audit_anchor.py`):** Writes separate metadata to `blockchain/deployment/audit_anchor_deployment.json` (ignored via `.gitignore`). Refuses to silently overwrite mismatched/missing existing deployments unless `--force-redeploy` is explicitly passed; when `--force-redeploy` is used, it preserves the prior metadata in a timestamped backup (`audit_anchor_deployment.backup_<timestamp>.json`) and discloses that checkpoint continuity is not claimed on the replacement contract.
  - **Recorded Metadata Fields:** `metadata_schema_version = 1`, `contract_name`, `contract_version`, `solc_version`, `rpc_context`, `deployment_tx_hash`, `deployment_block_number`, `deployment_block_hash`, `gas_used`, `deployed_at_utc`.
  - **Actively Verified Fields (`validate_deployment_context()`):** `contract_address`, `chain_id`, `genesis_block_hash`, `runtime_bytecode_sha256`, and `owner_address`.
- **Python Client (`core/audit_anchor_client.py`, re-exported in `core/blockchain.py`):** `AuditAnchorClient` + typed `AuditAnchorError` (`AUDIT_BLOCKCHAIN_UNAVAILABLE`, `AUDIT_CONTRACT_NOT_FOUND`, `AUDIT_DEPLOYMENT_MISMATCH`, `INVALID_STREAM_ID`, `INVALID_CHAIN_HEAD_HASH`, `INVALID_ANCHOR_SEQUENCE`, `ANCHOR_TRANSACTION_REVERTED`, `ANCHOR_RECEIPT_TIMEOUT`, `ANCHOR_RECEIPT_FAILED`, `ANCHOR_READBACK_MISMATCH`, `ANCHOR_NOT_FOUND`). `submit_anchor()` enforces 6-step confirmation (submit -> wait receipt -> `status == 1` -> `AnchorSubmitted` event emitter & all event fields -> `get_anchor()` read-back -> full field & timestamp equality check).

---

## 5. Limitations & Phase 7E.4 Integration Requirements
- **Trust Boundary:** On-chain contract validates submitted checkpoint metadata, not off-chain SQLite row existence or row-by-row continuity. Ganache resets can reproduce deterministic keys/addresses, so Phase 7E.4 must retain independent expected stream identity and trusted checkpoint references.
- **Finding C:** Remains **partially addressed** until Phase 7E.4 implements independent anchored-history verification and manual anchoring APIs.
- **Modified/Created Files:** `blockchain/contracts/AuditAnchorRegistry.sol`, `blockchain/artifacts/AuditAnchorRegistry.json`, `blockchain/scripts/compile.py`, `blockchain/scripts/deploy_audit_anchor.py`, `core/audit_anchor_client.py`, `core/blockchain.py`, `backend/config.py`, `tests/test_audit_anchor_contract.py`, `tests/test_audit_anchor_client.py`, `reports/phase7e3_audit_anchor_contract_report.md`, `reports/phase7e3_validation_report.md`, `reports/README.md`, `reports/phase7e2_validation_report.md`.
