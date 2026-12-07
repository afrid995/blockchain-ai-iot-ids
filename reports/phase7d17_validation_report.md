# Phase 7D.17 — Validation Report

**Branch:** `phase7d17-project-organization` (from `master @ c4e81fc086dded93e2136c1fe166fd1d158bec5b`)  
**Date:** 2026-12-07

---

## 1. Automated Regression & Build Results

- **Backend (`pytest -q`):** **168 passed** (`161` inherited + `7` new tests in `tests/test_unified_registration_and_security_service.py` covering `O16`–`O29`).
- **Frontend (`npm --prefix frontend test -- --run`):** **125 passed across 9 test files** (`119` inherited + `6` new tests in `frontend/src/test/project_organization_alignment.test.jsx` covering `O01`–`O15`).
- **Total Automated Tests:** **293 passed** (`0` failed, `0` skipped).
- **Production Build (`npm --prefix frontend run build`):** **PASS** (`vite v6.4.5`, 42 modules transformed in `851ms`).

---

## 2. Live Application & Responsive Visual Validation (`http://localhost:5173/`)

Executed via browser automation across all **7 workspaces** at `1920x1080`, `1440x900`, `1366x768`, `768x1024`, and `390x844` (`35/35` cells) with **zero console errors**, **zero horizontal overflow**, and **zero clipped controls**:
- Verified `Security Solution`, `Dashboard`, and `Research Results` across all 5 viewports (`0` horizontal scroll, `0` clipped controls).
- Verified `Model Security`, `Intrusion Detection`, `Security Testing`, and `Audit Log` across all 5 viewports (`0` horizontal scroll; narrow tables constrain cleanly inside horizontal scroll wrappers; `Canonical Recovery` buttons stack cleanly at `390x844`).
- Verified new 7-tab navigation order (`Security Solution` default landing -> `Model Security` -> `Intrusion Detection` -> `Dashboard` -> `Security Testing` -> `Audit Log` -> `Research Results`).
- Verified Stage 1 + Stage 2 authorization & loading, `Header.jsx` `HIERARCHICAL READY` + dual-model active indicator, and `Model Security` 64-hex inspection.
- Verified `#000018` (Benign, Stage 2 bypassed), `#048933` (selection clears prior prediction -> Attack `Exploits` `89.9%` from raw `0.89948977`), Dashboard full-history summary + deduplicated analytics charts, and preserved `#048933` state on tab return.
- Verified all 4 negative security scenarios (`Stage 1 Replacement`, `Stage 2 Replacement`, `Missing Artifact`, `Unregistered Version`) and separated `Canonical Recovery` (`Restore Canonical Model` + `Return to Security Solution`), followed by fresh verification/loading and resumed authorized inference on `#048933`.
- Verified `Audit Log` event inspection and `Research Results` 8-section sequence + Phase 7D.16 overlap table.
- Reloaded `http://localhost:5173/` at the end, returning both models cleanly to `UNVERIFIED / UNLOADED (ENGINE LOCKED)`.

---

## 3. Walkthrough Screenshots (`reports/application_walkthrough/phase7d17/`)

1. `01_security_solution_initial.png`
2. `02_security_solution_authorized.png`
3. `03_model_security.png`
4. `04_intrusion_detection_benign.png`
5. `05_intrusion_detection_attack.png`
6. `06_dashboard.png`
7. `07_security_testing_negative_result.png`
8. `08_security_testing_recovery.png`
9. `09_audit_log.png`
10. `10_research_results.png`

---

## 4. Canonical Integrity & Unified Registration Validation

- **Live Unified Registration (`python -m blockchain.scripts.register_model --target all --rpc-url http://127.0.0.1:8545`):** Exited `0`, registering both `iot-ids-rf:v1.0.0` and `iot-ids-attack-classifier:v1.0.0` on `0xe78A0F7E598Cc8b0Bb87894B0F60dD2a88d6a8Ab`.
- **Canonical SHA-256 Digests Unchanged:**
  - `ml/artifacts/ids_model.joblib`: `dc5e16889ea247a4aa275f44a1b864c63f190bbdd1d1d4a68f1e1345a252e7c5`
  - `ml/artifacts/attack_classifier.joblib`: `596b98ce0b9ed9bb80c04cea7790d81ec77c6e4470030c32b3739ef007703208`
  - `data/raw/UNSW_NB15_training-set.csv`: `734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559`
  - `data/raw/UNSW_NB15_testing-set.csv`: `bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa`
- **Per-Flow Blockchain Queries:** `0` during inference.

---

## 5. Scenario Coverage Mapping (`O01`–`O29`)

| Scenarios | Automated Test / Validation | File |
| :--- | :--- | :--- |
| `O01`–`O03` | `O01/O02/O03: enforces the approved 7-tab navigation order with Security Solution first` | `frontend/src/test/project_organization_alignment.test.jsx` |
| `O04`–`O05` | Existing tab persistence + live browser check (`#048933` preserved across Dashboard navigation) | `frontend/src/test/phase7d14_state_dashboard.test.jsx` + Live UI |
| `O06` | `O06: Header accurately distinguishes Stage 1-only vs full hierarchical Stage 1 + Stage 2 readiness` | `frontend/src/test/project_organization_alignment.test.jsx` |
| `O07`–`O08` | `O07/O08: Security Solution retains Verify/Load and links to Model Security with full 64-hex inspection` | `frontend/src/test/project_organization_alignment.test.jsx` |
| `O09`–`O11` | `O09/O10/O11: Dashboard preserves full-history summary, removes duplicate bounded count cards, and retains charts/latency` | `frontend/src/test/project_organization_alignment.test.jsx` |
| `O12`–`O13` | `O12/O13: Security Testing separates 4 negative scenarios from Canonical Recovery and keeps recovery accessible` | `frontend/src/test/project_organization_alignment.test.jsx` |
| `O14`–`O15` | `O14/O15: Research Results presents all 8 scientific sections and Phase 7D.16 overlap sensitivity` | `frontend/src/test/project_organization_alignment.test.jsx` |
| `O16`–`O19` | `test_o16_o17_o18_unified_registration_stage1_stage2_and_all` | `tests/test_unified_registration_and_security_service.py` |
| `O20` | `test_o20_mismatched_onchain_hash_rejected` | `tests/test_unified_registration_and_security_service.py` |
| `O21` | `test_o21_unauthorized_local_artifact_rejected` | `tests/test_unified_registration_and_security_service.py` |
| `O22` | `test_o22_missing_artifact_and_unavailable_blockchain` | `tests/test_unified_registration_and_security_service.py` |
| `O23` | `test_o23_legacy_register_phase2_model_compatibility` | `tests/test_unified_registration_and_security_service.py` |
| `O24` | `test_o24_reports_readme_links_resolve` | `tests/test_unified_registration_and_security_service.py` |
| `O25`–`O29` | `test_o25_to_o29_security_testing_service_parity_and_boundaries` | `tests/test_unified_registration_and_security_service.py` |
