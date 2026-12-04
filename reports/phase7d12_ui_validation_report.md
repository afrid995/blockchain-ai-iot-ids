# Phase 7D.12 — UI Validation & Verification Report

**Project:** Blockchain-Based Provenance and Tamper-Evident Auditing for AI-Driven IoT Intrusion Detection  
**Branch:** `feature/ui-unslop-operations-console`  
**Date:** December 4, 2026  

---

## 1. Automated Test & Build Results

| Check | Command | Result | Details |
| :--- | :--- | :---: | :--- |
| **Frontend Test Suite** | `npm --prefix frontend test -- --run` | **95 / 95 PASS** | All 5 test files (`analytics.test.js`, `App.test.jsx`, `architecture_workflow.test.jsx`, `dataset_workbench.test.jsx`, `solution_workflow.test.jsx`) passed. |
| **Frontend Production Build** | `npm --prefix frontend run build` | **PASS (0 errors)** | Vite 6.4.5 built 41 modules in `661ms` (`dist/assets/index-CeMV7311.js`, `264.38 kB`). |
| **Backend Test Suite** | `.\.venv\Scripts\python.exe -m pytest -q` | **129 / 129 PASS** | Executed against `.venv` Python 3.12.4 (`129 passed, 2483 warnings in 44.55s`). |

---

## 2. Backend Pytest Verification

```text
.\.venv\Scripts\python.exe -m pytest -q
129 passed, 2483 warnings in 44.55s
```

---

## 3. Live Browser Validation (`1440×900`)

Validated against live local stack (`npx ganache --wallet.deterministic`, `uvicorn backend.main:app`, `vite` on `http://localhost:5173/`):

1. **Navigation & Header:** All 7 tabs render on a single horizontal row (`y=157, h=35`) with zero wrapping or clipping. Single status dot on verification pill.
2. **Explicit Verification & Load Lifecycle:** Verified `UNVERIFIED / UNLOADED` on initial load → `VERIFY AUTHORIZED MODEL` → `VERIFIED / UNLOADED` → `LOAD MODEL` → `LOADED & ACTIVE`.
3. **Dashboard:** System Status Grid, Detection & Verification Summary, Session Analytics & Audit Distribution, and Recent Security Events render cleanly with no horizontal table overflow.
4. **Intrusion Detection:** Verified `ENGINE READY`, UNSW-NB15 dataset browsing (`Record #047912`), Stage 1 + Stage 2 hierarchical prediction (`ATTACK / Malicious Flow` → `DoS`), Security Advisory, and post-inference Ground Truth (`Backdoor (Label 1)`).
5. **Model Security:** Zero horizontal overflow on `Binary Path`, `Registry Contract`, and `Registrant Address`; Stage 1 (`6,319,677 bytes`, `dc5e1688...`) and Stage 2 (`19,376,646 bytes`, `596b98ce...`) display distinct metadata and hashes cleanly.
6. **Security Testing:** Dark-theme semantic buttons render with high contrast; `Run Replacement Test` triggers `HASH_MISMATCH` (`HTTP 503 Fail-Closed`); `Restore Canonical Model` displays `Canonical Artifact Restored (Re-Verification Required)`.
7. **Audit Log:** UTC timestamps (`YYYY-MM-DD HH:MM:SS`), `SESSION_RESET` filter option, and `Inspect` modal with structured details and `Raw JSON` toggle verified.
8. **Research Results:** Stage 1 & Stage 2 benchmark tables, latency profiling, and cascade error analysis render cleanly without duplicate `Session Analytics`.

---

## 4. Accessibility Checks Performed

- Verified visible `:focus-visible` keyboard focus ring (`2px solid #38bdf8`).
- Verified `@media (prefers-reduced-motion: reduce)` support.
- Verified semantic status communication uses text labels + icons in addition to color.
- Verified copy-to-clipboard buttons include `aria-label` and `title` attributes.

---

## 5. Before & After Screenshot Evidence

- **Before (`reports/phase7d12_ui_evidence/before/`):** 13 PNG captures (`01_landing_unverified.png` through `13_research_results_analytics.png`).
- **After (`reports/phase7d12_ui_evidence/after/`):** 16 PNG captures (`01_landing_unverified.png` through `16_research_results_cascade.png`).

---

## 6. Model & Dataset Integrity Verification

- `ml/artifacts/ids_model.joblib`: `dc5e16889ea247a4aa275f44a1b864c63f190bbdd1d1d4a68f1e1345a252e7c5` (**MATCH**)
- `ml/artifacts/attack_classifier.joblib`: `596b98ce0b9ed9bb80c04cea7790d81ec77c6e4470030c32b3739ef007703208` (**MATCH**)
- `data/raw/UNSW_NB15_training-set.csv`: `734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559` (**MATCH**)
- `data/raw/UNSW_NB15_testing-set.csv`: `bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa` (**MATCH**)
