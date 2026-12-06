# Project Cleanup & Repository Housekeeping Report

**Project:** Blockchain-Based Provenance and Tamper-Evident Auditing for AI-Driven IoT Intrusion Detection  
**Repository:** `https://github.com/afrid995/blockchain-ai-iot-ids.git`  
**Branch / Commit:** `master` (`a09dcf248b3ee79e72a6cff955425d6930a29ea8`)  
**Date:** December 6, 2026  

---

## 1. Initial Repository State & Size Breakdown

- **Initial Project Size:** `725.64 MB` (`760,893,055 bytes`) across `26,433` files.
- **Directory Breakdown (Initial):**
  - `.venv/` (Python 3.12 virtual environment): `19,909` files, `475.23 MB`
  - `frontend/node_modules/`: `5,181` files, `86.29 MB`
  - `data/raw/` (UNSW-NB15 CSVs): `2` files, `45.47 MB`
  - `dist_packages/` (untracked portable package archive): `2` files, `40.93 MB`
  - `.git/` (repository history): `989` files, `37.26 MB`
  - `ml/artifacts/` (Stage 1 & Stage 2 models + metadata): `6` files, `24.52 MB`
  - `reports/` (research & phase reports + `5.08 MB` screenshots): `150` files, `10.84 MB` (`0` exact duplicate files)
  - `.agents/skills/unslop/`: `16` files, `1.38 MB`
  - `backend/` (including `audit.db` `0.93 MB`): `25` files, `1.19 MB`
  - `tests/`: `35` files, `0.89 MB`
  - `experiments/`: `20` files, `0.31 MB`
  - `scripts/`: `6` files, `0.20 MB`
  - `core/`: `10` files, `0.07 MB`
  - `blockchain/`: `12` files, `0.05 MB`
  - `frontend/dist/`: `3` files, `0.30 MB`
  - `.pytest_cache/`: `5` files, `0.01 MB`
  - `.runtime/` (abandoned startup automation logs/state): `3` files, `2.47 KB`
  - `.sf/` (unrelated Salesforce CLI cache): `1` file, `244 B`
  - Project `__pycache__/` (8 dirs): `57` files, `1.13 MB`

---

## 2. Files Removed vs. Retained

### Safe Immediate Removals Executed (`12` directories, `69` files, `1,511,420 bytes` / `1.44 MB` recovered)
1. `.runtime/` (`processes.json`, `logs/ganache.log`, `logs/ganache.err.log`) — `2.47 KB` (abandoned startup automation artifact, permanently removed).
2. `.sf/` (`orgs/.../catalog.json`) — `244 B` (unrelated Salesforce CLI cache, permanently removed).
3. `.pytest_cache/` (`5` files) — `15.1 KB` (regenerated during final `pytest` verification).
4. `frontend/dist/` (`3` files) — `304.7 KB` (regenerated during final `vite build` verification).
5. Project `__pycache__/` (`8` directories, `57` `.pyc` files) — `1.13 MB` (regenerated during final `pytest` and live backend execution).

### Approved Obsolete Frontend Files Removed (`9` tracked files)
1. `frontend/src/components/ArchitectureDemo.jsx`
2. `frontend/src/components/ArchitectureWorkflow.jsx`
3. `frontend/src/components/LiveTest.jsx`
4. `frontend/src/components/ModelProvenance.jsx`
5. `frontend/src/components/PredictionForm.jsx`
6. `frontend/src/components/ResearchMetrics.jsx`
7. `frontend/src/components/SecurityDemo.jsx`
8. `frontend/src/components/StatusBadge.jsx`
9. `frontend/src/utils/flowPresets.json`
*(Note: Active `ResearchMetrics` export in `frontend/src/components/ResearchResults.jsx` is preserved.)*

### Files Retained (`40.93 MB`)
- **User-Owned Distribution Archive:** `dist_packages/` (`40.93 MB`: `iot-ids-blockchain-portable-20261204_151717.zip` + manifest) preserved per user instruction.

### Duplicate & Unused Python Analysis
- **Duplicate Files in `reports/`:** `0` exact duplicates found.
- **Standalone Python Research Scripts:** `scripts/analyze_multiclass_feasibility.py`, `scripts/run_phase6a_experiments.py`, `scripts/run_phase6b_experiments.py`, `scripts/run_phase6c_synthesis.py`, `experiments/multiclass_attack_classifier.py`, and `experiments/response_recommendation_evaluation.py` are CLI-executed research scripts and were preserved.

---

## 3. `.gitignore` Improvements

Added targeted rules to `.gitignore` without hiding any source files or research evidence:
- Local environment files: `.env`, `frontend/.env`, `.env.local`, `*.env.local`
- Runtime/log artifacts: `.runtime/`, `*.log`, `npm-debug.log*`
- Distribution & build/coverage artifacts: `dist_packages/`, `coverage/`, `.eslintcache`, `frontend/dist/`

---

## 4. Final Size & File Count

- **Final Project Size (after regression test/build regeneration & obsolete file removal):** `725.40 MB` (`760,640,422 bytes`) across `26,402` files (`31` fewer files than initial `26,433` files).

---

## 5. Validation, Automated Tests & Cryptographic Integrity

- **Backend Pytest (`.\.venv\Scripts\python.exe -m pytest -q`):** **129 passed**, `2,483` third-party deprecation warnings (`76.61s`; no backend files modified afterward).
- **Frontend Vitest (`npm --prefix frontend test -- --run`):** **6 test files, 107 passed** (`23.09s`, executed after removing the 9 obsolete frontend files).
- **Frontend Production Build (`npm --prefix frontend run build`):** **PASS** (`vite v6.4.5`, 41 modules, `dist/assets/index-BMmziMzF.js` `265.27 kB`, `975ms`, executed after removing the 9 obsolete frontend files).
- **Live Browser Validation (`http://localhost:5173/`):** Verified all 7 workspaces (`Security Solution`, `Dashboard`, `Intrusion Detection`, `Model Security`, `Security Testing`, `Audit Log`, `Research Results`) render cleanly with zero console errors or failed requests, and confirmed `UNVERIFIED / UNLOADED` initial state.
- **Model & Dataset SHA-256 Hashes (Unchanged):**
  - Stage 1 (`ml/artifacts/ids_model.joblib`): `dc5e16889ea247a4aa275f44a1b864c63f190bbdd1d1d4a68f1e1345a252e7c5`
  - Stage 2 (`ml/artifacts/attack_classifier.joblib`): `596b98ce0b9ed9bb80c04cea7790d81ec77c6e4470030c32b3739ef007703208`
  - Training (`data/raw/UNSW_NB15_training-set.csv`): `734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559`
  - Testing (`data/raw/UNSW_NB15_testing-set.csv`): `bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa`

---

## 6. Final Git Status & Known Limitations

- **Final Git Status:** Committed housekeeping changes on `master` (`chore: remove obsolete frontend files and improve gitignore`, not pushed to GitHub per instruction); `blockchain/deployment/deployment.json` remains locally preserved and uncommitted.
- **Known Limitations:** `dist_packages/` (`40.93 MB`) remains preserved locally per user instruction.
