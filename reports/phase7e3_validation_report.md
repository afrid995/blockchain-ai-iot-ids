# Phase 7E.3 — Validation Report

**Branch:** `phase7e3-audit-anchor-contract`  
**Date:** 2026-12-07

---

## 1. Contract & Client Test Mapping (`C01`–`C30` & `B01`–`B23`)

### Smart Contract Tests (`tests/test_audit_anchor_contract.py` — Isolated `EthereumTesterProvider`)
- `C01`–`C04`: `test_c01_to_c04_compile_deploy_owner_and_authorization` (`solc 0.8.20` compilation, independent deployment, `owner == accounts[0]`, unauthorized `accounts[1]` revert).
- `C05`–`C11`: `test_c05_to_c11_first_anchor_and_input_invariants` (1-based `anchorIndex == 1`, zero `streamId`/`sequence`/`chainHeadHash` rejections, unsupported `schemaVersion == 2`, non-zero initial `previousAnchorHash` rejection).
- `C12`–`C18` & `C27`: `test_c12_to_c18_subsequent_anchors_and_monotonicity_invariants` (duplicate/lower/conflicting sequence rejections, wrong `previousAnchorHash`, unchanged `chainHeadHash` rejection, prior history preserved after reverts).
- `C19`–`C30`: `test_c19_to_c30_streams_retrieval_events_immutability_and_interface` (unknown stream, index `0`/out-of-range reverts, multi-stream isolation, non-owner public reads, `AnchorSubmitted` event equality, ABI function set excluding overwrite/delete/reset).

### Python Client & E2E Tests (`tests/test_audit_anchor_client.py`)
- `B01`–`B04`: `test_b01_to_b04_conversions_and_input_validation` (fixed `stream_id_to_bytes32` and `chain_head_hex_to_bytes32` vectors, invalid stream/hash rejections).
- `B05`–`B13`: `test_b05_to_b13_submission_readback_retrieval_and_reverts` (real `EthereumTesterProvider` empty-stream `ANCHOR_NOT_FOUND`, 6-step `submit_anchor` confirmation, latest/historical retrieval, revert handling).
- `B14`–`B19`: `test_b14_to_b19_failure_modes_and_context_validation` (unreachable RPC `AUDIT_BLOCKCHAIN_UNAVAILABLE`, EOA `AUDIT_CONTRACT_NOT_FOUND`, `AUDIT_DEPLOYMENT_MISMATCH` safe refusal, `--force-redeploy` backup & continuity disclosure, targeted mocks for `ANCHOR_RECEIPT_TIMEOUT`, `ANCHOR_RECEIPT_FAILED`, missing `AnchorSubmitted` event, and `ANCHOR_READBACK_MISMATCH`).
- `B20`–`B23`: `test_b20_to_b23_isolation_from_model_registry_and_audit_appends` (`ModelRegistry` independence, `0` blockchain calls in `AuditService.log_event()`).
- **E2E SQLite Chain -> Contract:** `test_end_to_end_local_sqlite_chain_to_contract_and_gas_measurements` (isolated `AuditService` chain `seq 1..4` -> anchor #1 -> `seq 5..6` -> anchor #2, full read-back verification).

---

## 2. Initial Gas Measurements (`solc 0.8.20`, Optimization Disabled)
Measured on `EthereumTesterProvider` (gas units only; not public-network monetary fees):
- `AuditAnchorRegistry` Deployment: `1,333,133` gas
- First Anchor (Stream 1): `188,036` gas
- Subsequent Anchor #2 (Stream 1): `198,131` gas
- Subsequent Anchor #3 (Stream 1): `198,131` gas
- First Anchor (Stream 2): `188,036` gas

---

## 3. Optional Local Ganache Smoke Test (`http://127.0.0.1:8545`, `chain_id = 1337`)
- **Existing `ModelRegistry` Preserved:** `0x81920CAF1F99Bb0f7D72Fdfba840cff21d63CcC5` (`stage1_verified = True`, `stage2_verified = True`).
- **AuditAnchorRegistry Deployed (Local Runtime Metadata):** `0xDe2f00CCfEefAdD1Ecc87BE765cf46AC901A6AC8` (tx `0xa17dfabafafec70adfc9558a048dcb0ab2188da6034c10ccaeb4a7ecd3da77a7`, block `106`, `1,333,133` gas).
- **Isolated Smoke Checkpoint (`stream_id = smoke-test-phase7e3-0001`):** tx `0x57e438ac6325eb20352cab0fa70ac984abd705f2703c05b3d00029c3c41cac6c`, block `107`, `188,036` gas, `anchor_index = 1` (operational stream `b9c2b0ad4df64816a251fd09fb43fc5c` untouched).

---

## 4. Operational DB Preservation, Artifacts & Regression Suite
- **Operational `backend/data/audit.db` (`?mode=ro`):** `1,338` rows (`1,325` `LEGACY_UNPROTECTED`, `13` `CHAINED`, `chain_head_sequence = 13`), identical pre- and post-regression.
- **Canonical Artifact Digests:** All 4 SHA-256 digests unchanged; `ModelRegistry.sol` and `deployment.json` unchanged.
- **Regression Suite:**
  - Backend (`pytest -q`): **199 passed** (`0` failed, `0` skipped, `67.08s`; `190` inherited + `4` contract test groups `C01`–`C30` in `tests/test_audit_anchor_contract.py` + `5` client/E2E tests `B01`–`B23` in `tests/test_audit_anchor_client.py`).
  - Frontend (`npm --prefix frontend test -- --run`): **125 passed across 9 test files** (`0` failed, `10.63s`).
  - Total: **324 passed**.
  - Production Build (`npm --prefix frontend run build`): **PASS** (`vite v6.4.5`, 42 modules transformed in `865ms`).
