# Phase 7D.15 Validation Report

**Branch:** `phase7d15-security-testing-enhancement`  
**Date:** 2026-12-06  

---

## 1. Automated Test Results

| Suite | Command | Result |
| :--- | :--- | :--- |
| **Full Backend Regression Suite** | `.\.venv\Scripts\python.exe -m pytest -q` | **161 passed** (`156` baseline + `5` new tests in `tests/test_phase7d15_security_testing.py` covering `G01`–`G17`) |
| **Full Frontend Vitest Suite** | `npm --prefix frontend test -- --run` | **119 passed** across 8 test files in 10.95s (`115` baseline + `4` new test suites in `frontend/src/test/phase7d15_security_testing.test.jsx` covering `U01`–`U16`) |
| **Frontend Production Build** | `npm --prefix frontend run build` | **PASS** (`vite build` in 807ms; 42 modules) |
| **Total Automated Tests** | Combined Backend + Frontend | **280 passed** |

---

## 2. Canonical SHA-256 Integrity

- Stage 1 (`ids_model.joblib`): `dc5e16889ea247a4aa275f44a1b864c63f190bbdd1d1d4a68f1e1345a252e7c5` (**VERIFIED**)
- Stage 2 (`attack_classifier.joblib`): `596b98ce0b9ed9bb80c04cea7790d81ec77c6e4470030c32b3739ef007703208` (**VERIFIED**)
- Training Dataset: `734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559` (**VERIFIED**)
- Testing Dataset: `bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa` (**VERIFIED**)

---

## 3. Live Browser & Visual Validation Summary

- **Desktop (`1440x900`):**
  - Initial `UNVERIFIED / UNLOADED (ENGINE LOCKED)` -> Verified & loaded Stage 1 & Stage 2 (`HIERARCHICAL READY`).
  - `Record #000018` -> `HTTP 200` (`BENIGN / Normal Flow`).
  - `Run Stage 1 Replacement` -> `HASH_MISMATCH`, `MODEL_LOAD_BLOCKED`, prior prediction cleared, inference probe `POST /predict/hierarchical` -> `HTTP 503`.
  - `Restore Canonical Model` -> `UNVERIFIED / UNLOADED`, re-verified & loaded Stage 1 & Stage 2.
  - `Run Stage 2 Replacement` -> `HASH_MISMATCH`, `STAGE2_LOAD_BLOCKED`, header `LOADED (STAGE 2 FAULT)`, inference probe `POST /predict/hierarchical` -> `HTTP 503` with `binaryFallbackTriggered=false`.
  - `Test Missing Artifact` -> `FILE_NOT_FOUND` (Stage 1), `hash-comparison-box` absent.
  - `Test Unregistered (v9.9.9)` -> `NOT_REGISTERED`.
  - Restored, re-verified & loaded both models -> `Record #047912` -> `HTTP 200` (`ATTACK / Malicious Flow` `98.9%` + `DoS` `44.0%`).
  - Audit Log & Dashboard confirmed `MODEL_REPLACEMENT_DETECTED`, `MODEL_LOAD_BLOCKED`, `MODEL_VERIFICATION_FAILURE`, `MODEL_RESTORED` (`Total Audit Events: 1196`, `Total Predictions: 205`, `Provenance Checks: 298`).
  - Final `page.reload()` restored `UNVERIFIED / UNLOADED (ENGINE LOCKED)`.
- **Mobile (`390x844`):** Zero horizontal document overflow (`375.2px` inside `390px`), all 5 buttons unclipped, 64-hex digests cleanly wrapped, `0` unexpected console errors.
