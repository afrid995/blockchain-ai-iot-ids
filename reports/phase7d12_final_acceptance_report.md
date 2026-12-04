# Phase 7D.12 — Final Acceptance Review & Stabilization Report

**Project Title:** Blockchain-Based Provenance and Tamper-Evident Auditing for AI-Driven IoT Intrusion Detection  
**Repository:** `https://github.com/afrid995/blockchain-ai-iot-ids.git`  
**Branch:** `feature/ui-unslop-operations-console`  
**Date:** December 4, 2026  

---

## 1. Executive Summary

Phase 7D.12 UI Unslop, stabilization, and closure checks are complete. All trained ML models, UNSW-NB15 datasets, `ModelRegistry.sol` smart contracts, and experimental research results remain strictly untouched.

---

## 2. Mobile Overflow Correction (`390 × 844`)

- **Before:** At `390×844`, `Intrusion Detection` had `+203 px` horizontal document overflow (`scrollWidth - clientWidth = 203`).
- **Root Causes Identified:**
  1. `.console-grid-2col` used `1fr` (`minmax(auto, 1fr)`), allowing wide child tables to expand grid tracks.
  2. The `CANONICAL SHA-256 DIGEST` `<span>` in `IntrusionDetection.jsx` rendered on a single unwrapped 64-hex line.
- **Fixes Applied:**
  1. Updated `.console-grid-2col` to `minmax(0, 1fr)` and added `min-width: 0; max-width: 100%;` on grid/form containers in `frontend/src/index.css`.
  2. Added `break-all` (`overflow-wrap: anywhere; word-break: break-all`) to the `CANONICAL SHA-256 DIGEST` element in `frontend/src/components/IntrusionDetection.jsx`.
- **After:** Verified in live browser at `390×844` — `document.documentElement.scrollWidth - document.documentElement.clientWidth === 0` (`0 px` document overflow) across **all 7 workspaces**, with `.traffic-table-container` scrolling internally (`286 px` viewport container scrolling `468 px` table).

---

## 3. Strict Binary Fallback Authorization

- **Backend Policy (`backend/services/hierarchical_service.py`):** `/predict/hierarchical` enforces `is_loaded` and `verification_status == 'VERIFIED'` for both Stage 1 and Stage 2, returning HTTP `503` (`ModelNotReadyError`) if either model is unverified or unloaded. `/predict` requires Stage 1 verified & loaded.
- **Strict Allowlist (`frontend/src/App.jsx`):** Fallback from `/predict/hierarchical` to `/predict` is permitted **only** when ALL three conditions hold:
  1. `modelStatus?.verification_status === 'VERIFIED' && isModelLoaded` (Stage 1 is verified and loaded).
  2. `!stage2Status?.is_loaded && (s2Status === 'UNVERIFIED' || s2Status === 'VERIFIED')` (Stage 2 is simply unloaded/unverified under explicit lifecycle policy, with no integrity, registration, RPC, or missing-file fault).
  3. `hierErr instanceof ApiError && hierErr.status === 503` with a Stage-2/not-ready message (excluding `HASH_MISMATCH`, `NOT_REGISTERED`, `BLOCKCHAIN_UNAVAILABLE`, `FILE_NOT_FOUND`, `tamper`, `mismatch`).
- **Explicit Mode Disclosure (`frontend/src/components/IntrusionDetection.jsx`):** Binary fallback responses are tagged `binary_only_mode: true` and render an explicit `Binary-Only Mode (Stage 1 Only)` notice (`data-testid="binary-only-notice"`).
- **Verified Denied Cases (`frontend/src/test/stabilization_regression.test.jsx`):** Confirmed `api.predict` is **not** called and fail-closed error is displayed for `HASH_MISMATCH`, `NOT_REGISTERED`, `BLOCKCHAIN_UNAVAILABLE`, `FILE_NOT_FOUND`, `HTTP 400`, `HTTP 422`, `HTTP 500`, unexpected network failure (`status === 0`), and unknown error payloads.

---

## 4. Stage 1 & Stage 2 Metadata Isolation Regression Results

Verified in `frontend/src/test/stabilization_regression.test.jsx`:
1. Stage 1 (`iot-ids-rf`, `6,319,677 bytes`, `dc5e1688...`) and Stage 2 (`iot-ids-attack-classifier`, `19,376,646 bytes`, `596b98ce...`) metadata, hashes, sizes, and verification statuses are strictly isolated.
2. Out-of-order async verification responses across rapid stage switching in `SecuritySolutionOverview.jsx` do not leak across stages.
3. Stale `localVerifyResults` are automatically cleared when `SecurityTesting` resets backend verification state.

---

## 5. Responsive Browser Validation

| Viewport | Nav Behavior | Horizontal Overflow (`scrollWidth - clientWidth`) | Tables & Controls |
| :--- | :--- | :---: | :--- |
| **1920 × 1080** | Single row | **0 px** (all 7 workspaces) | Contained, readable |
| **1440 × 900** | Single row | **0 px** (all 7 workspaces) | Contained, readable |
| **1366 × 768** | Single row | **0 px** (all 7 workspaces) | Contained, readable |
| **1280 × 720** | Single row | **0 px** (all 7 workspaces) | Contained, readable |
| **768 × 1024** | Clean 2-row wrap | **0 px** (all 7 workspaces) | Table scroll wrappers active |
| **390 × 844** | 2-column wrap | **0 px** (all 7 workspaces) | `.traffic-table-container` & `.table-responsive` scroll internally |

---

## 6. Operational & Security Scenario Validation (14 Scenarios)

| # | Scenario | Observed Result | Status |
| :---: | :--- | :--- | :---: |
| **1** | **Initial Unverified State** | `UNVERIFIED`, `Model: UNLOADED`, `LOAD MODEL` disabled, Fail-Closed Gate active | **PASS** |
| **2** | **Verified but Unloaded** | `VERIFIED`, `Model: UNLOADED`, `LOAD MODEL` enabled | **PASS** |
| **3** | **Loaded & Active** | `VERIFIED`, `Model: LOADED`, `MODEL LOADED & ACTIVE`, `ENGINE READY` | **PASS** |
| **4** | **Benign Prediction** | Record `#000018` → `BENIGN / Normal Flow` (`57.0%`), `Stage 2: Bypassed`, Ground Truth `Normal (Label 0)` | **PASS** |
| **5** | **Malicious Binary Prediction** | Record `#047912` (binary-only) → `ATTACK / Malicious Flow` (`98.85%`), Ground Truth `Backdoor (Label 1)` | **PASS** |
| **6** | **Full Hierarchical Classification** | Record `#047912` → Stage 1 `ATTACK` (`98.9%`), Stage 2 `DoS` (`44.0%`), `SECURITY ADVISORY: DoS` | **PASS** |
| **7** | **Binary-Only Operation** | Stage 1 loaded & Stage 2 unloaded → `Binary-Only Mode (Stage 1 Only)` notice (`data-testid="binary-only-notice"`) | **PASS** |
| **8** | **Controlled Model Replacement** | `HASH_MISMATCH`, `Model Loading: BLOCKED`, `Inference: DISABLED (HTTP 503 Fail-Closed)` | **PASS** |
| **9** | **Unregistered Model Version** | `REJECTED: NOT_REGISTERED (v9.9.9)`, `Model Loading: BLOCKED` | **PASS** |
| **10** | **Canonical Restoration** | Restores canonical SHA-256 `dc5e1688...`, resets to `UNVERIFIED / UNLOADED` | **PASS** |
| **11** | **Browser Refresh & Session Reset** | Reloading page resets to `UNVERIFIED / UNLOADED` (`POST /model/session/reset`) | **PASS** |
| **12** | **Blockchain Unavailable** | Ganache stopped → `BLOCKCHAIN_UNAVAILABLE — MODEL LOAD BLOCKED (FAIL-CLOSED)`, `LOAD MODEL` disabled | **PASS** |
| **13** | **Backend Unavailable** | Uvicorn stopped → `Backend Connection Alert` banner rendered cleanly | **PASS** |
| **14** | **Audit States (Populated & Empty)** | Live populated (`927` events) + filtered (`SYSTEM_ERROR` → `3` events) in browser; isolated empty audit state (`empty-audit-state`) verified in `App.test.jsx` without modifying `backend/data/audit.db` | **PASS** |

---

## 7. Backend Warning Investigation (`129 passed, 2483 warnings`)

- **2,482 `DeprecationWarning`s:** `joblib/numpy_pickle.py:207` (`Setting the shape on a NumPy array has been deprecated in NumPy 2.5`) during `joblib.load()` across 7 test files.
- **1 `DeprecationWarning`:** `starlette/testclient.py:37` (`anyio.abc.BlockingPortal alias is deprecated`).
- **0** application-generated, resource, or compatibility error warnings.

---

## 8. Final Regression Validation, Build & Integrity

- **Backend Pytest (`.\.venv\Scripts\python.exe -m pytest -q`):** **129 passed**, 2,483 third-party deprecation warnings.
- **Frontend Vitest (`npm --prefix frontend test -- --run`):** **6 test files, 107 passed** (`8.27s`).
- **Frontend Production Build (`npm --prefix frontend run build`):** **PASS** (`vite v6.4.5`, 41 modules, `dist/assets/index-BMmziMzF.js` `265.27 kB`, `684ms`).
- **Cryptographic Integrity (Unchanged):**
  - Stage 1 Model (`ml/artifacts/ids_model.joblib`): `dc5e16889ea247a4aa275f44a1b864c63f190bbdd1d1d4a68f1e1345a252e7c5`
  - Stage 2 Model (`ml/artifacts/attack_classifier.joblib`): `596b98ce0b9ed9bb80c04cea7790d81ec77c6e4470030c32b3739ef007703208`
  - Training Dataset (`data/raw/UNSW_NB15_training-set.csv`): `734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559`
  - Testing Dataset (`data/raw/UNSW_NB15_testing-set.csv`): `bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa`

---

## 9. Application Startup Status & Remaining Limitations

- **Application Startup Status:** Normal local stack restored and running — Ganache (`127.0.0.1:8545`), `ModelRegistry.sol` deployed (`0xe78A0F7E598Cc8b0Bb87894B0F60dD2a88d6a8Ab`), Stage 1 & Stage 2 registered, FastAPI (`http://127.0.0.1:8000`), and Vite (`http://localhost:5173/`) serving normally in `UNVERIFIED / UNLOADED` initial state.
- **Remaining Limitations:** None for UI/responsiveness; third-party `joblib`/`starlette` deprecation warnings remain upstream until future dependency upgrades.
- **Acceptance Recommendation:** **ACCEPT** — Ready for stable local checkpoint commit on `feature/ui-unslop-operations-console`.
