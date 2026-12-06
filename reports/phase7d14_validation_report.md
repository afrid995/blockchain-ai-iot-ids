# Phase 7D.14 Validation Report

**Branch:** `phase7d14-state-dashboard-accuracy`  
**Date:** 2026-12-06  

---

## 1. Automated Test Results

| Suite | Command | Result |
| :--- | :--- | :--- |
| **Full Backend Regression Suite** | `.\.venv\Scripts\python.exe -m pytest -q` | **156 passed** in 87.59s (152 baseline + 4 new tests in `tests/test_phase7d14_audit_summary.py` covering `F01`–`F10`, `F15`–`F17`) |
| **Full Frontend Vitest Suite** | `npm --prefix frontend test -- --run` | **115 passed** across 7 test files in 9.38s (107 baseline + 8 new test cases in `frontend/src/test/phase7d14_state_dashboard.test.jsx` covering `E01`–`E20`, `F11`–`F14`) |
| **Frontend Production Build** | `npm --prefix frontend run build` | **PASS** (`vite build` in 725ms; 42 modules) |
| **Total Automated Tests** | Combined Backend + Frontend | **271 passed** |

---

## 2. Canonical SHA-256 & Live SQLite Cross-Check

- Stage 1 (`ids_model.joblib`): `dc5e16889ea247a4aa275f44a1b864c63f190bbdd1d1d4a68f1e1345a252e7c5` (**VERIFIED**)
- Stage 2 (`attack_classifier.joblib`): `596b98ce0b9ed9bb80c04cea7790d81ec77c6e4470030c32b3739ef007703208` (**VERIFIED**)
- Training Dataset: `734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559` (**VERIFIED**)
- Testing Dataset: `bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa` (**VERIFIED**)
- Live `GET /audit/summary` matched `AuditService(settings.AUDIT_DB_PATH).get_summary()` identically (`1133` events, `199` predictions: `64` benign / `135` attack, `281` verifications: `188` verified / `93` failed before browser test run; `1143` events, `201` predictions: `65` benign / `136` attack, `283` verifications: `190` verified / `93` failed observed on Dashboard after browser test actions).

---

## 3. Live Browser & Visual Validation

- **Desktop (`1440x900`) & All 7 Workspaces:**
  - Verified initial `UNVERIFIED / UNLOADED (ENGINE LOCKED)` -> Stage 1 & Stage 2 verified/loaded -> `(HIERARCHICAL READY)`.
  - `Record #000018` -> `BENIGN / Normal Flow` (`57.0%`, `Stage 2 Bypassed`).
  - Selected `Record #047912` without analyzing -> previous benign prediction cleared immediately (`Record #047912 Not Yet Analyzed`).
  - Analyzed `Record #047912` -> `ATTACK / Malicious Flow` (`98.9%`), Stage 2 `DoS` (`44.0%`), Ground Truth `Backdoor (Label 1)`.
  - Tab navigation (`Dashboard` -> `Intrusion Detection`) preserved valid prediction.
  - `Dashboard` displayed `Operational Audit History` badge and exact SQLite full-history totals (`201` predictions, `65` benign, `136` attack, `283` provenance checks, `1143` total events).
  - `Run Replacement Test` cleared active prediction & locked inference (`HTTP 503`).
  - `Restore Canonical Model` immediately updated Stage 2 in `Security Solution` to `UNLOADED (Locked Fail-Closed)` / `UNVERIFIED` without tab switching or reload.
  - Final `page.reload()` restored `UNVERIFIED / UNLOADED (ENGINE LOCKED)` with `0` console errors.
- **Mobile (`390x844`):** Zero horizontal document scrollbar on `Dashboard` and `Intrusion Detection` (`body` and `main` measured `375px`, wide tables clipped cleanly inside `286px` scroll containers).
