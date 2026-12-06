# Phase 7D.16 — Validation Report

**Branch:** `phase7d16-research-documentation` (branched from `master` at `c4fed0f36689b895d3f5f8f8bc9b72ab924420cd`)
**Date:** 2026-12-06
**Scope:** Documentation, reproducible dataset/research audit, demonstration guide, and walkthrough screenshot refresh (Findings H, I, J). **Zero application source code changes.**

---

## 1. Reproducible Dataset & Research Consistency Verification

Executed `experiments/phase7d16_dataset_research_audit.py` (exit code `0`, read-only against canonical `.csv` and `.joblib` artifacts):

- **Training Set (`data/raw/UNSW_NB15_training-set.csv`):** `82,332` rows, `45` columns (`42` features: `3` categorical + `39` numerical).
- **Testing Set (`data/raw/UNSW_NB15_testing-set.csv`):** `175,341` rows, `45` columns.
- **Exact 42-Feature Train/Test Overlap:** `1,302` shared unique feature vectors affecting `8,541 / 82,332` (`10.37%`) training rows and `10,279 / 175,341` (`5.86%`) testing rows (`1,023 / 1,302` binary label agreement; `755 / 1,302` attack category agreement; `8,421 / 175,341` exact 42-feature + `(label, attack_cat)` matches).
- **Overlap Sensitivity (Canonical Models, No Retraining):**
  - Full Test (`175,341`): Stage 1 Accuracy `90.30%`, F1 `92.41%`, ROC-AUC `98.60%` | Full Hierarchical Accuracy `75.05%`, Macro F1 `49.74%`.
  - Non-Overlapping Subset (`165,062`): Stage 1 Accuracy `90.06%`, F1 `92.10%`, ROC-AUC `98.56%` | Full Hierarchical Accuracy `74.83%`, Macro F1 `49.50%`.
  - Overlapping Subset (`10,279`): Stage 1 Accuracy `94.14%`, F1 `96.35%`, ROC-AUC `99.40%` | Full Hierarchical Accuracy `78.45%`, Macro F1 `39.84%`.
- **Fuzzers Cascade Bottleneck:** `4,664 / 18,184` routed (`25.65%`), `13,520` missed by Stage 1 (`74.35%`), end-to-end TP `2,696` (`14.83%`).
- **Verified Demonstration Records:** `#000018` (Benign, `Normal`), `#048933` (Attack, `Exploits` exact match), `#047912` (Attack, Stage 2 `DoS` vs GT `Backdoor`), `#000001` (FP, Stage 2 `DoS` vs GT `Normal`), `#048024` (FN, Stage 1 `Benign` vs GT `Fuzzers`).

---

## 2. Canonical Artifact & Dataset Integrity Check

Verified via PowerShell `Get-FileHash -Algorithm SHA256` after all documentation edits and browser captures:

| Artifact | SHA-256 Digest | Status |
| :--- | :--- | :--- |
| `ml/artifacts/ids_model.joblib` | `dc5e16889ea247a4aa275f44a1b864c63f190bbdd1d1d4a68f1e1345a252e7c5` | Unchanged |
| `ml/artifacts/attack_classifier.joblib` | `596b98ce0b9ed9bb80c04cea7790d81ec77c6e4470030c32b3739ef007703208` | Unchanged |
| `data/raw/UNSW_NB15_training-set.csv` | `734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559` | Unchanged |
| `data/raw/UNSW_NB15_testing-set.csv` | `bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa` | Unchanged |

---

## 3. Walkthrough Screenshot Verification (`reports/application_walkthrough/phase7d16/`)

All `15` `1440x900` screenshots captured cleanly from the live application (`http://localhost:5173/`) with zero console errors:

1. `01_initial_locked_solution.png` (`109,010` bytes)
2. `02_authorized_loaded_solution.png` (`103,922` bytes)
3. `03_dashboard_full_history.png` (`135,853` bytes)
4. `04_benign_000018.png` (`170,981` bytes)
5. `05_cleared_selection_048933.png` (`147,342` bytes)
6. `06_correct_attack_048933.png` (`206,257` bytes)
7. `07_incorrect_stage2_047912.png` (`205,578` bytes)
8. `08_model_security.png` (`131,920` bytes)
9. `09_stage1_replacement.png` (`214,446` bytes)
10. `10_canonical_restored.png` (`173,953` bytes)
11. `11_stage2_replacement.png` (`219,354` bytes)
12. `12_missing_artifact.png` (`202,090` bytes)
13. `13_unregistered_version.png` (`209,634` bytes)
14. `14_audit_log_inspect.png` (`123,280` bytes)
15. `15_research_results.png` (`166,883` bytes)

---

## 4. Live Service & Source Scope Verification

- **Live `/health` Check (`http://127.0.0.1:8000/health`):** `{"status":"degraded","application_status":"running","blockchain_status":"connected","model_status":"unloaded (UNVERIFIED)"}` — confirming the live application was cleanly returned to its normal initial locked state with Ganache connected.
- **Git Working Tree Scope (`git status --short`):** Only `README.md`, `reports/*`, and `experiments/phase7d16_dataset_research_audit.py` (plus pre-existing `blockchain/deployment/deployment.json`) are modified/untracked. Zero changes to `backend/`, `frontend/src/`, `ml/`, `data/`, `core/`, or `blockchain/contracts/`.
- **Inherited Regression Baseline (Accepted at `c4fed0f36689b895d3f5f8f8bc9b72ab924420cd`):** `Backend: 161 passed`, `Frontend: 119 passed`, `Total: 280 passed`, `Production build: PASS` (not re-executed in Phase 7D.16 as zero application source files were modified).
