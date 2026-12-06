"""Phase 7D.16 Read-Only Dataset Consistency, Overlap Sensitivity, and Record Verification Script.

Strictly read-only: does not modify models, datasets, or audit.db.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

ROOT = Path(__file__).resolve().parent.parent
TRAIN_CSV = ROOT / "data/raw/UNSW_NB15_training-set.csv"
TEST_CSV = ROOT / "data/raw/UNSW_NB15_testing-set.csv"
S1_PATH = ROOT / "ml/artifacts/ids_model.joblib"
S2_PATH = ROOT / "ml/artifacts/attack_classifier.joblib"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().lower()


def normalize_frame_for_hash(df: pd.DataFrame, cols: list[str]) -> pd.Series:
    """Create deterministic per-row tuple/string keys across all 42 feature columns."""
    sub = df[cols].copy()
    for c in sub.columns:
        if pd.api.types.is_object_dtype(sub[c]) or pd.api.types.is_string_dtype(sub[c]):
            sub[c] = sub[c].fillna("__NAN__").astype(str)
        else:
            sub[c] = sub[c].astype(float)
    return pd.util.hash_pandas_object(sub, index=False)


def main() -> None:
    print("=== 1. CANONICAL SHA-256 DIGESTS ===")
    for label, p in [
        ("Stage 1", S1_PATH),
        ("Stage 2", S2_PATH),
        ("Training CSV", TRAIN_CSV),
        ("Testing CSV", TEST_CSV),
    ]:
        print(f"{label}: {sha256_file(p)} ({p.stat().st_size:,} bytes)")

    tr = pd.read_csv(TRAIN_CSV)
    te = pd.read_csv(TEST_CSV)
    assert list(tr.columns) == list(te.columns)
    feat_cols = [c for c in tr.columns if c not in ("id", "label", "attack_cat")]
    cat_cols = list(tr[feat_cols].select_dtypes(include=["object", "category"]).columns)
    num_cols = list(tr[feat_cols].select_dtypes(include=["number"]).columns)

    print("\n=== 2. DATASET SCHEMA & CLASS BALANCES ===")
    print(f"Training rows: {len(tr):,}, cols: {tr.shape[1]}, features: {len(feat_cols)} (cat={len(cat_cols)}: {cat_cols}, num={len(num_cols)})")
    print(f"Testing rows:  {len(te):,}, cols: {te.shape[1]}")
    print("Train attack_cat:", tr["attack_cat"].value_counts().to_dict())
    print("Test attack_cat: ", te["attack_cat"].value_counts().to_dict())

    print("\n=== 3. EXACT 42-FEATURE OVERLAP ANALYSIS ===")
    # Use exact tuple keys to avoid any hash collision ambiguity
    tr_tuples = list(tr[feat_cols].itertuples(index=False, name=None))
    te_tuples = list(te[feat_cols].itertuples(index=False, name=None))
    tr_unique = set(tr_tuples)
    te_unique = set(te_tuples)
    shared_unique = tr_unique & te_unique

    tr_in_shared = np.array([t in shared_unique for t in tr_tuples])
    te_in_shared = np.array([t in shared_unique for t in te_tuples])

    print(f"Unique 42-feature vectors in train: {len(tr_unique):,} (intra-train duplicates: {len(tr) - len(tr_unique):,})")
    print(f"Unique 42-feature vectors in test:  {len(te_unique):,} (intra-test duplicates:  {len(te) - len(te_unique):,})")
    print(f"Shared unique 42-feature vectors:   {len(shared_unique):,}")
    print(f"Affected training records: {int(tr_in_shared.sum()):,} / {len(tr):,} ({tr_in_shared.mean()*100:.2f}%)")
    print(f"Affected testing records:  {int(te_in_shared.sum()):,} / {len(te):,} ({te_in_shared.mean()*100:.2f}%)")

    # Label & attack_cat agreement across shared vectors
    tr_shared_df = tr.loc[tr_in_shared, feat_cols + ["label", "attack_cat"]].copy()
    te_shared_df = te.loc[te_in_shared, feat_cols + ["label", "attack_cat"]].copy()
    tr_shared_df["_k"] = [t for t, keep in zip(tr_tuples, tr_in_shared) if keep]
    te_shared_df["_k"] = [t for t, keep in zip(te_tuples, te_in_shared) if keep]

    tr_grp = tr_shared_df.groupby("_k").agg(
        tr_labels=("label", lambda s: set(s)),
        tr_cats=("attack_cat", lambda s: set(s)),
    )
    te_grp = te_shared_df.groupby("_k").agg(
        te_labels=("label", lambda s: set(s)),
        te_cats=("attack_cat", lambda s: set(s)),
    )
    joined = tr_grp.join(te_grp, how="inner")
    bin_exact_agree = int((joined["tr_labels"] == joined["te_labels"]).sum())
    bin_conflict = int(len(joined) - bin_exact_agree)
    cat_exact_agree = int((joined["tr_cats"] == joined["te_cats"]).sum())
    cat_conflict = int(len(joined) - cat_exact_agree)
    print(f"Shared vectors binary label exact agreement: {bin_exact_agree:,} / {len(joined):,} (conflicts/mixed: {bin_conflict:,})")
    print(f"Shared vectors attack_cat exact agreement:   {cat_exact_agree:,} / {len(joined):,} (conflicts/mixed: {cat_conflict:,})")

    # Identical feature+label+attack_cat pairs across partitions
    full_cols = feat_cols + ["label", "attack_cat"]
    tr_full_set = set(tr[full_cols].itertuples(index=False, name=None))
    te_full_tuples = list(te[full_cols].itertuples(index=False, name=None))
    te_exact_feat_label_matches = sum(1 for x in te_full_tuples if x in tr_full_set)
    print(f"Testing records matching BOTH 42 features AND (label, attack_cat) in train: {te_exact_feat_label_matches:,} / {len(te):,}")

    print("\n=== 4. CANONICAL MODEL & OVERLAP SENSITIVITY EVALUATION ===")
    m1 = joblib.load(S1_PATH)
    m2 = joblib.load(S2_PATH)

    X_te = te[feat_cols]
    y_te_bin = te["label"].astype(int).to_numpy()
    y_te_cat = te["attack_cat"].astype(str).to_numpy()

    p1 = m1.predict(X_te).astype(int)
    prob1 = m1.predict_proba(X_te)[:, 1]

    # Hierarchical predictions on full test set
    hier_pred = np.full(len(te), "Normal", dtype=object)
    atk_mask = p1 == 1
    hier_pred[atk_mask] = m2.predict(X_te.loc[atk_mask]).astype(object)

    for pop_name, mask in [
        ("A. Full Testing Set", np.ones(len(te), dtype=bool)),
        ("B. Non-Overlapping Test Records", ~te_in_shared),
        ("C. Overlapping Test Records", te_in_shared),
    ]:
        yb = y_te_bin[mask]
        pb = p1[mask]
        pr = prob1[mask]
        cm = confusion_matrix(yb, pb, labels=[0, 1])
        tn, fp, fn, tp = cm.ravel()
        acc = accuracy_score(yb, pb) * 100
        prec = precision_score(yb, pb, zero_division=0) * 100
        rec = recall_score(yb, pb, zero_division=0) * 100
        f1 = f1_score(yb, pb, zero_division=0) * 100
        fpr = (fp / (fp + tn) * 100) if (fp + tn) > 0 else 0.0
        auc = roc_auc_score(yb, pr) * 100 if len(np.unique(yb)) == 2 else float("nan")
        h_acc = accuracy_score(y_te_cat[mask], hier_pred[mask]) * 100
        h_mf1 = f1_score(y_te_cat[mask], hier_pred[mask], average="macro", zero_division=0) * 100
        print(
            f"{pop_name} (N={int(mask.sum()):,}, Attack={int((yb==1).sum()):,}, Benign={int((yb==0).sum()):,}): "
            f"S1 Acc={acc:.2f}%, Prec={prec:.2f}%, Rec={rec:.2f}%, F1={f1:.2f}%, FPR={fpr:.2f}%, AUC={auc:.2f}%, "
            f"CM=[TN={tn:,}, FP={fp:,}, FN={fn:,}, TP={tp:,}] | Full Hier Acc={h_acc:.2f}%, Hier MacroF1={h_mf1:.2f}%"
        )

    # Fuzzers cascade check
    fuzz_mask = y_te_cat == "Fuzzers"
    fuzz_routed = int((fuzz_mask & (p1 == 1)).sum())
    fuzz_missed = int((fuzz_mask & (p1 == 0)).sum())
    fuzz_e2e_tp = int((fuzz_mask & (hier_pred == "Fuzzers")).sum())
    print(
        f"Fuzzers Cascade: True={int(fuzz_mask.sum()):,}, Routed={fuzz_routed:,} ({fuzz_routed/fuzz_mask.sum()*100:.2f}%), "
        f"Missed={fuzz_missed:,} ({fuzz_missed/fuzz_mask.sum()*100:.2f}%), E2E TP={fuzz_e2e_tp:,} ({fuzz_e2e_tp/fuzz_mask.sum()*100:.2f}%)"
    )

    print("\n=== 5. VERIFIED DEMONSTRATION RECORDS ===")
    p2_all = np.empty(len(te), dtype=object)
    p2_all[atk_mask] = hier_pred[atk_mask]
    prob2_all = np.zeros(len(te), dtype=float)
    s2_classes = list(m2.classes_)
    s2_probs = m2.predict_proba(X_te.loc[atk_mask])
    for pos, idx in enumerate(np.where(atk_mask)[0]):
        cls_name = str(hier_pred[idx])
        prob2_all[idx] = float(s2_probs[pos, s2_classes.index(cls_name)])

    def show_rec(label_name: str, row_idx: int) -> None:
        r = te.loc[row_idx]
        s1_c = prob1[row_idx] if p1[row_idx] == 1 else (1.0 - prob1[row_idx])
        print(
            f"{label_name}: id=#{int(r['id']):06d} (0-idx={row_idx}), proto={r['proto']}, service={r['service']}, state={r['state']}, "
            f"dur={r['dur']}, pkts={int(r['spkts']+r['dpkts'])}, bytes={int(r['sbytes']+r['dbytes'])} | "
            f"S1={'Attack' if p1[row_idx]==1 else 'Benign'} ({s1_c*100:.2f}%), S2={hier_pred[row_idx]} ({prob2_all[row_idx]*100:.2f}%), "
            f"GT={r['attack_cat']} (label={int(r['label'])})"
        )

    show_rec("Case A (Benign)", 17)      # id=18
    # Find a clean high-confidence correctly classified Generic/Exploits/DoS attack
    good_atk = np.where((y_te_bin == 1) & (p1 == 1) & (hier_pred == y_te_cat) & (y_te_cat == "Exploits") & (prob1 >= 0.90) & (prob2_all >= 0.75))[0]
    if len(good_atk) > 0:
        show_rec("Case B (Correct Attack+S2)", int(good_atk[0]))
    show_rec("Case C (Wrong S2)", 47911) # id=47912
    show_rec("Case D (FP)", 0)           # id=1
    show_rec("Case E (FN)", 48023)       # id=48024


if __name__ == "__main__":
    main()
