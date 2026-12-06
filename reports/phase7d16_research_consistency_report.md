# Phase 7D.16 — Research Consistency & Dataset Investigation Report

**Project:** Blockchain-Based Provenance and Tamper-Evident Auditing for AI-Driven IoT Intrusion Detection  
**Branch:** `phase7d16-research-documentation` (from `master` @ `c4fed0f36689b895d3f5f8f8bc9b72ab924420cd`)  
**Reproducible Audit Script:** [phase7d16_dataset_research_audit.py](file:///c:/Users/Shaik%20Afrid/OneDrive/Desktop/major_project/experiments/phase7d16_dataset_research_audit.py)  

---

## 1. Canonical Dataset & Model Provenance

- **Training Partition (`data/raw/UNSW_NB15_training-set.csv`):** `82,332` rows, `45` columns (`42` input features: `3` categorical [`proto`, `service`, `state`], `39` numerical; excluded `id`, `label`, `attack_cat`), SHA-256 `734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559` (`15,380,800` bytes).
- **Testing Partition (`data/raw/UNSW_NB15_testing-set.csv`):** `175,341` rows, `45` columns (identical schema), SHA-256 `bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa` (`32,293,018` bytes).
- **Stage 1 (`ml/artifacts/ids_model.joblib`):** `dc5e16889ea247a4aa275f44a1b864c63f190bbdd1d1d4a68f1e1345a252e7c5` (`6,319,677` bytes).
- **Stage 2 (`ml/artifacts/attack_classifier.joblib`):** `596b98ce0b9ed9bb80c04cea7790d81ec77c6e4470030c32b3739ef007703208` (`19,376,646` bytes).

---

## 2. Train / Test 42-Feature Overlap Investigation (Finding H)

Using exact tuple equality across all 42 input features (`ml/preprocess.py` feature order):
- **Within-partition duplicate occurrences:** `28,386` intra-training duplicate rows (`82,332` total -> `53,946` unique 42-feature vectors) and `74,301` intra-testing duplicate rows (`175,341` total -> `101,040` unique 42-feature vectors).
- **Shared unique 42-feature vectors between partitions:** `1,302`.
- **Affected training records:** `8,541 / 82,332` (`10.37%`).
- **Affected testing records:** `10,279 / 175,341` (`5.86%`).
- **Exact definitions for label agreement and conflicting/mixed labels:** For each shared unique 42-feature vector $k$, let $L_{\text{train}}(k)$ and $L_{\text{test}}(k)$ be the sets of `label` values observed across all rows with vector $k$ in training and testing respectively (and analogously $C_{\text{train}}(k), C_{\text{test}}(k)$ for `attack_cat`).
  - **Exact agreement:** $L_{\text{train}}(k) = L_{\text{test}}(k)$ (`1,023 / 1,302` shared vectors for binary `label`) and $C_{\text{train}}(k) = C_{\text{test}}(k)$ (`755 / 1,302` shared vectors for `attack_cat`).
  - **Conflicting / mixed labels:** $L_{\text{train}}(k) \neq L_{\text{test}}(k)$ (`279 / 1,302` for binary `label`) and $C_{\text{train}}(k) \neq C_{\text{test}}(k)$ (`547 / 1,302` for `attack_cat`) — occurring either because a feature vector has different labels across partitions or multiple distinct labels within the same partition.
- **Testing records matching both 42 features and `(label, attack_cat)` in training:** `8,421 / 175,341`.
- **Origin & Interpretation Boundary:** The origin of identical feature tuples cannot be determined from the supplied UNSW-NB15 CSV files alone (short/zero-duration network flows can naturally produce identical 42-feature summaries, alongside benchmark partitioning effects). Overlap sensitivity therefore does **not** prove the complete absence of data leakage, and higher accuracy on the overlapping subset (`94.14%` vs. `90.06%`) is **not** claimed to be a causal effect of duplication without further controlled study.

---

## 3. Overlap Sensitivity Analysis (Existing Canonical Models, No Retraining)

| Evaluation Population | Rows ($N$) | Binary Class Distribution (`Attack` / `Benign`) | Stage 1 Acc | Stage 1 Prec | Stage 1 Rec | Stage 1 F1 | Stage 1 FPR | Full Hier Acc (10-class) | Full Hier Macro F1 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **A. Full Testing Set** | `175,341` | `119,341` / `56,000` (`68.06%` / `31.94%`) | `90.30%` | `98.78%` | `86.82%` | `92.41%` | `2.29%` | `75.05%` | `49.74%` |
| **B. Non-Overlapping Test Rows** | `165,062` | `110,801` / `54,261` (`67.13%` / `32.87%`) | `90.06%` | `98.70%` | `86.33%` | `92.10%` | `2.33%` | `74.83%` | `49.50%` |
| **C. Overlapping Test Rows** | `10,279` | `8,540` / `1,739` (`83.08%` / `16.92%`) | `94.14%` | `99.77%` | `93.16%` | `96.35%` | `1.04%` | `78.45%` | `39.84%` |

- **Macro-F1 Label Averaging Policy:** Computed via `sklearn.metrics.f1_score(y_true, y_pred, average="macro", zero_division=0)` across the unique `attack_cat` labels present in `(y_true ∪ y_pred)` for each evaluation population. Removing all `10,279` overlapping test rows shifts Stage 1 Accuracy by `-0.24` percentage points (`90.30%` -> `90.06%`) and Full Hierarchical Accuracy by `-0.22` pp (`75.05%` -> `74.83%`).

---

## 4. Training Methodology & Research Metrics Verification

- **Training Pipeline (`ml/train.py`, `ml/preprocess.py`):**
  - Strictly excludes `id`, `label`, `attack_cat` from model inputs.
  - Fits `ReplaceInfTransformer` -> `SimpleImputer(median)` -> `StandardScaler()` (numeric) and `SimpleImputer("missing")` -> `OneHotEncoder(handle_unknown="ignore")` (categorical) strictly on `X_train` (`82,332` rows for Stage 1; `45,332` attack-only rows for Stage 2 with `class_weight="balanced"`, `random_state=42`).
- **Stage 1 Confusion Matrix (`N = 175,341`):** `TN = 54,718`, `FP = 1,282`, `FN = 15,730`, `TP = 103,611` (`ROC-AUC = 98.60%`).
- **Stage 2 & Hierarchical Metrics:** Standalone/Oracle Stage 2 (`N = 119,341`): `76.18%` Acc, `53.06%` Macro F1, `77.50%` Weighted F1, `53.41%` Balanced Acc. Operational Routed Stage 2 (`N = 103,611` true attacks routed): `51.43%` Macro F1, `51.20%` Balanced Acc. Full 10-class Hierarchical (`N = 175,341`): `75.05%` Acc, `49.74%` Macro F1.
- **Cascade & Minority Limitations:** Stage 1 routes only `4,664 / 18,184` (`25.65%`) of `Fuzzers`, missing `13,520` (`74.35%`), yielding `14.83%` end-to-end `Fuzzers` recall (`2,696` E2E TP). Attacks missed by Stage 1 are never seen by Stage 2 and cannot be recovered downstream. Minority classes (`Worms`: 44 train rows, `15.38%` E2E recall; `Analysis`: `2.95%` E2E recall) remain weak. Confidence scores reflect Random Forest vote proportions, not guaranteed correctness.
- **`ResearchResults.jsx` Audit:** All displayed Stage 1, Stage 2, Latency (`5.65 ms` SHA-256, `20.31 ms` gate, `32.06 ms` hierarchical inference, `0` per-flow queries), and Fuzzers cascade numbers match `reports/phase7b_3_hierarchical_ids_evaluation_report.md` and `ml/artifacts/*_metadata.json` identically. Two distinct latency benchmark runs (`experiments/backend_latency_experiment.py` in `README.md` vs `experiments/hierarchical_ids_evaluation.py` in `ResearchResults.jsx`) are now explicitly distinguished in `README.md`.

---

## 5. Verified Authentic Demonstration Records (`UNSW_NB15_testing-set.csv`)

| Case | Scenario | Record ID | Flow Summary | Stage 1 | Stage 2 | Ground Truth |
| :---: | :--- | :---: | :--- | :--- | :--- | :--- |
| **A** | **Correct Benign** | `#000018` | `tcp`, `http`, `FIN`, `0.3936s`, `18` pkts, `1,956` B | `Benign` (`57.0%`) | `Bypassed` (`Normal`) | `Normal` (`0`) |
| **B** | **Correct Attack + Stage 2** | `#048933` | `tcp`, `http`, `FIN`, `0.5060s`, `38` pkts, `26,996` B | `Attack` (`100.0%`) | `Exploits` (`89.9%`) | `Exploits` (`1`) |
| **C** | **Correct Attack, Wrong Stage 2** | `#047912` | `ddp`, `-`, `INT`, `0.000009s`, `2` pkts, `200` B | `Attack` (`98.9%`) | `DoS` (`44.0%`) | `Backdoor` (`1`) |
| **D** | **Stage 1 False Positive** | `#000001` | `tcp`, `-`, `FIN`, `0.1215s`, `10` pkts, `430` B | `Attack` (`75.0%`) | `DoS` (`33.1%`) | `Normal` (`0`) |
| **E** | **Stage 1 False Negative** | `#048024` | `tcp`, `ftp`, `FIN`, `0.7588s`, `24` pkts, `2,274` B | `Benign` (`63.8%`) | `Bypassed` (`Normal`) | `Fuzzers` (`1`) |
