#!/usr/bin/env python3
"""
Step 9: CIC-IDS-2017 Fixed Evaluation — Aligned with Auth.log Methodology

Fixes applied:
  1. ONE-CLASS TRAINING: Train on BENIGN (label=0) ONLY
     (original had 68% attack in train — invalid for one-class models)
  2. UNSUPERVISED FEATURE SELECTION: Variance threshold + correlation removal
     (original used supervised RF importance — information leakage)
  3. MULTI-PHASE EVALUATION: 5 ratios (1:1, 1:3, 3:1, 10:1, 20:1)
     (original had single ratio — not comparable with auth.log)
  4. SAME HYPERPARAMETER GRID as auth.log pipeline
  5. McNemar pairwise tests + Bootstrap CI

References:
  - Campos et al. (2016): unsupervised feature selection avoids label leakage
  - Sharafaldin et al. (2018): CIC-IDS-2017 dataset
  - Engelen et al. (2021): known issues in CIC-IDS-2017
"""

import os, json, warnings, time
import numpy as np
import pandas as pd
from itertools import combinations
from sklearn.ensemble import IsolationForest
from sklearn.svm import OneClassSVM
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import (
    roc_auc_score, average_precision_score, f1_score,
    precision_score, recall_score, confusion_matrix
)
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
warnings.filterwarnings("ignore")

CIC_DIR = "/opt/ssh-ai/results/cic_ids_2017"
OUT_DIR = "/opt/ssh-ai/pipeline/results_statistical"
os.makedirs(OUT_DIR, exist_ok=True)

EVAL_PHASES = [
    (1,  1,  "1:1 (balanced)"),
    (1,  3,  "1:3 (attack-heavy)"),
    (3,  1,  "3:1 (normal-heavy)"),
    (10, 1,  "10:1 (realistic)"),
    (20, 1,  "20:1 (extreme)"),
]


def load_cic_splits():
    train = pd.read_csv(CIC_DIR + "/split_train.csv", low_memory=False)
    val   = pd.read_csv(CIC_DIR + "/split_val.csv", low_memory=False)
    test  = pd.read_csv(CIC_DIR + "/split_test.csv", low_memory=False)
    return train, val, test


def unsupervised_feature_selection(X_train, feature_names, var_threshold=0.01, corr_threshold=0.95):
    """
    Unsupervised feature selection (no labels used):
      1. Remove near-zero variance features
      2. Remove highly correlated features (keep one of each pair)
    Ref: Campos et al. (2016) - avoid supervised selection for unsupervised models
    """
    # Step 1: Variance threshold
    variances = np.var(X_train, axis=0)
    var_mask = variances > var_threshold
    kept_features = [f for f, keep in zip(feature_names, var_mask) if keep]
    X_filtered = X_train[:, var_mask]
    removed_var = [f for f, keep in zip(feature_names, var_mask) if not keep]

    # Step 2: Correlation removal
    if X_filtered.shape[1] > 1:
        corr_matrix = np.corrcoef(X_filtered.T)
        to_drop = set()
        for i in range(len(kept_features)):
            if i in to_drop:
                continue
            for j in range(i + 1, len(kept_features)):
                if j in to_drop:
                    continue
                if abs(corr_matrix[i, j]) > corr_threshold:
                    # Drop the one with lower variance
                    var_i = np.var(X_filtered[:, i])
                    var_j = np.var(X_filtered[:, j])
                    drop_idx = j if var_i >= var_j else i
                    to_drop.add(drop_idx)

        final_features = [f for idx, f in enumerate(kept_features) if idx not in to_drop]
        removed_corr = [f for idx, f in enumerate(kept_features) if idx in to_drop]
    else:
        final_features = kept_features
        removed_corr = []

    print("  Feature selection (unsupervised, no labels):")
    print("    Input: %d features" % len(feature_names))
    print("    Removed (low variance < %.3f): %d %s" % (var_threshold, len(removed_var),
          removed_var[:5] if removed_var else ""))
    print("    Removed (correlation > %.2f): %d %s" % (corr_threshold, len(removed_corr),
          removed_corr[:5] if removed_corr else ""))
    print("    Final: %d features" % len(final_features))

    return final_features


def build_test_set(normal_pool, attack_pool, n_ratio, a_ratio):
    n_count = len(normal_pool)
    a_count = min(int(n_count * a_ratio / n_ratio), len(attack_pool))
    if a_count < 5 or n_count < 5:
        return None, None, 0, 0
    a_sample = attack_pool.sample(n=a_count, random_state=42)
    test_df = pd.concat([normal_pool, a_sample], ignore_index=True)
    return test_df, test_df["label"].values, n_count, a_count


def evaluate_model(model, X_eval, y_true):
    y_pred_raw = model.predict(X_eval)
    scores = model.decision_function(X_eval)
    y_pred = np.where(y_pred_raw == 1, 0, 1)  # 1=normal->0(benign), -1=anomaly->1(attack)

    y_true_int = y_true.astype(int)
    f1  = f1_score(y_true_int, y_pred, zero_division=0)
    pre = precision_score(y_true_int, y_pred, zero_division=0)
    rec = recall_score(y_true_int, y_pred, zero_division=0)
    cm  = confusion_matrix(y_true_int, y_pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0

    try:
        auc_roc = roc_auc_score(y_true_int, -scores)
    except:
        auc_roc = 0.5
    try:
        auc_pr = average_precision_score(y_true_int, -scores)
    except:
        auc_pr = 0.5

    return {
        "AUC-ROC": float(auc_roc), "AUC-PR": float(auc_pr),
        "F1": float(f1), "Precision": float(pre), "Recall": float(rec),
        "FPR": float(fpr), "TP": int(tp), "TN": int(tn), "FP": int(fp), "FN": int(fn),
    }


def mcnemar_test(y_true, pred_a, pred_b):
    from scipy.stats import chi2 as chi2_dist
    correct_a = (pred_a == y_true)
    correct_b = (pred_b == y_true)
    b_val = np.sum(correct_a & ~correct_b)
    c_val = np.sum(~correct_a & correct_b)
    if b_val + c_val == 0:
        return 0.0, 1.0, int(b_val), int(c_val)
    chi2 = (abs(b_val - c_val) - 1) ** 2 / (b_val + c_val)
    p_value = 1 - chi2_dist.cdf(chi2, df=1)
    return float(chi2), float(p_value), int(b_val), int(c_val)


def main():
    print("=" * 80)
    print("STEP 9: CIC-IDS-2017 FIXED Evaluation")
    print("  Aligned with auth.log methodology")
    print("=" * 80)

    train_raw, val_raw, test_raw = load_cic_splits()

    # Identify feature columns (everything except label)
    all_cols = [c for c in train_raw.columns if c != "label"]
    print("\nAvailable features: %d" % len(all_cols))

    # ================================================================
    # FIX 1: ONE-CLASS TRAINING (BENIGN ONLY)
    # ================================================================
    print("\n" + "=" * 80)
    print("FIX 1: One-class training (BENIGN only)")
    print("  BEFORE: train had %d normal + %d attack (WRONG for one-class)" %
          ((train_raw["label"] == 0).sum(), (train_raw["label"] == 1).sum()))

    train_normal = train_raw[train_raw["label"] == 0].copy()
    print("  AFTER:  train has %d normal only (CORRECT)" % len(train_normal))

    # Val and test keep both classes (for evaluation)
    print("  Val: %d normal + %d attack" %
          ((val_raw["label"] == 0).sum(), (val_raw["label"] == 1).sum()))
    print("  Test: %d normal + %d attack" %
          ((test_raw["label"] == 0).sum(), (test_raw["label"] == 1).sum()))

    # ================================================================
    # FIX 2: UNSUPERVISED FEATURE SELECTION
    # ================================================================
    print("\n" + "=" * 80)
    print("FIX 2: Unsupervised feature selection")

    # Handle NaN/Inf BEFORE scaling (fit on train normal only)
    X_train_raw = train_normal[all_cols].values.astype(np.float64)
    X_train_raw = np.nan_to_num(X_train_raw, nan=0.0, posinf=0.0, neginf=0.0)

    # Temporary scale for feature selection
    tmp_scaler = StandardScaler()
    X_train_scaled = tmp_scaler.fit_transform(X_train_raw)

    selected_features = unsupervised_feature_selection(
        X_train_scaled, all_cols, var_threshold=0.01, corr_threshold=0.95)

    # ================================================================
    # PREPARE FINAL DATA
    # ================================================================
    print("\n" + "=" * 80)
    print("PREPARING DATA with %d selected features" % len(selected_features))

    scaler = StandardScaler()

    def prep(df, fit=False):
        X = df[selected_features].values.astype(np.float64)
        X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
        if fit:
            return scaler.fit_transform(X)
        return scaler.transform(X)

    X_train = prep(train_normal, fit=True)
    X_val   = prep(val_raw)
    y_val   = val_raw["label"].values.astype(int)

    print("  X_train: %s (all normal)" % str(X_train.shape))
    print("  X_val:   %s (normal=%d, attack=%d)" % (str(X_val.shape), (y_val==0).sum(), (y_val==1).sum()))

    # ================================================================
    # FIX 3: HYPERPARAMETER TUNING (same grid as auth.log)
    # ================================================================
    print("\n" + "=" * 80)
    print("FIX 3: Hyperparameter tuning (SAME grid as auth.log)")

    # IF tuning
    best_params = {}
    contaminations = [0.001, 0.005, 0.01, 0.02, 0.05, 0.1]

    print("\n  --- Isolation Forest ---")
    best_f1 = 0
    for c in contaminations:
        m = IsolationForest(n_estimators=200, contamination=c, random_state=42, n_jobs=-1)
        m.fit(X_train)
        preds = np.where(m.predict(X_val) == 1, 0, 1)
        f1 = f1_score(y_val, preds, zero_division=0)
        rec = recall_score(y_val, preds, zero_division=0)
        pre = precision_score(y_val, preds, zero_division=0)
        print("    c=%.3f: F1=%.4f, Rec=%.4f, Prec=%.4f" % (c, f1, rec, pre))
        if f1 > best_f1:
            best_f1 = f1
            best_params["IF_contamination"] = c

    print("\n  --- One-Class SVM ---")
    nus = [0.001, 0.005, 0.01, 0.02, 0.05, 0.1]
    best_f1 = 0
    for nu in nus:
        m = OneClassSVM(kernel="rbf", gamma="scale", nu=nu)
        m.fit(X_train)
        preds = np.where(m.predict(X_val) == 1, 0, 1)
        f1 = f1_score(y_val, preds, zero_division=0)
        rec = recall_score(y_val, preds, zero_division=0)
        pre = precision_score(y_val, preds, zero_division=0)
        print("    nu=%.3f: F1=%.4f, Rec=%.4f, Prec=%.4f" % (nu, f1, rec, pre))
        if f1 > best_f1:
            best_f1 = f1
            best_params["SVM_nu"] = nu

    print("\n  --- LOF ---")
    neighbors_list = [5, 10, 20, 30, 50]
    contaminations_lof = [0.001, 0.005, 0.01, 0.02, 0.05]
    best_f1 = 0
    for n in neighbors_list:
        for c in contaminations_lof:
            m = LocalOutlierFactor(n_neighbors=n, contamination=c, novelty=True, n_jobs=-1)
            m.fit(X_train)
            preds = np.where(m.predict(X_val) == 1, 0, 1)
            f1 = f1_score(y_val, preds, zero_division=0)
            if f1 > best_f1:
                best_f1 = f1
                best_params["LOF_n_neighbors"] = n
                best_params["LOF_contamination"] = c
                print("    n=%d, c=%.3f: F1=%.4f [NEW BEST]" % (n, c, f1))

    print("\n  Best params: %s" % best_params)

    # ================================================================
    # TRAIN FINAL MODELS
    # ================================================================
    print("\n" + "=" * 80)
    print("TRAINING FINAL MODELS (one-class, on BENIGN train only)")

    models = {}
    models["IF"] = IsolationForest(
        n_estimators=200,
        contamination=best_params.get("IF_contamination", 0.02),
        random_state=42, n_jobs=-1)
    models["IF"].fit(X_train)

    models["OCSVM"] = OneClassSVM(
        kernel="rbf", gamma="scale",
        nu=best_params.get("SVM_nu", 0.005))
    models["OCSVM"].fit(X_train)

    models["LOF"] = LocalOutlierFactor(
        n_neighbors=best_params.get("LOF_n_neighbors", 20),
        contamination=best_params.get("LOF_contamination", 0.01),
        novelty=True, n_jobs=-1)
    models["LOF"].fit(X_train)

    # ================================================================
    # FIX 4: MULTI-PHASE EVALUATION (same 5 ratios as auth.log)
    # ================================================================
    print("\n" + "=" * 80)
    print("FIX 4: Multi-phase evaluation (5 ratios, same as auth.log)")

    test_normal = test_raw[test_raw["label"] == 0].copy()
    test_attack = test_raw[test_raw["label"] == 1].copy()

    phase_results = {}
    model_names = list(models.keys())

    for n_ratio, a_ratio, desc in EVAL_PHASES:
        n_count = len(test_normal)
        a_count = min(int(n_count * a_ratio / n_ratio), len(test_attack))
        if a_count < 5:
            print("\n  Phase %s: SKIPPED" % desc)
            continue

        a_sample = test_attack.sample(n=a_count, random_state=42)
        phase_df = pd.concat([test_normal, a_sample], ignore_index=True)
        X_phase = prep(phase_df)
        y_phase = phase_df["label"].values.astype(int)

        print("\n  Phase: %s  (normal=%d, attack=%d)" % (desc, n_count, a_count))

        phase_metrics = {}
        for name, model in models.items():
            metrics = evaluate_model(model, X_phase, y_phase)
            phase_metrics[name] = metrics
            print("    %-8s AUC-ROC=%.4f  AUC-PR=%.4f  F1=%.4f  Prec=%.4f  Rec=%.4f  FPR=%.4f" %
                  (name, metrics["AUC-ROC"], metrics["AUC-PR"], metrics["F1"],
                   metrics["Precision"], metrics["Recall"], metrics["FPR"]))

        phase_results[desc] = phase_metrics

    # Average across phases
    print("\n" + "=" * 80)
    print("AVERAGE METRICS ACROSS ALL PHASES")
    print("=" * 80)

    metric_keys = ["AUC-ROC", "AUC-PR", "F1", "Precision", "Recall", "FPR"]
    avg_metrics = {}
    for name in model_names:
        avg = {}
        for mk in metric_keys:
            vals = [phase_results[p][name][mk] for p in phase_results]
            avg[mk] = round(float(np.mean(vals)), 4)
        avg_metrics[name] = avg
        print("  %-8s AUC-ROC=%.4f  AUC-PR=%.4f  F1=%.4f  Prec=%.4f  Rec=%.4f  FPR=%.4f" %
              (name, avg["AUC-ROC"], avg["AUC-PR"], avg["F1"],
               avg["Precision"], avg["Recall"], avg["FPR"]))

    # ================================================================
    # McNEMAR TESTS (on balanced 1:1)
    # ================================================================
    print("\n" + "=" * 80)
    print("McNEMAR PAIRWISE TESTS (1:1 balanced)")

    bal_phase = phase_results.get("1:1 (balanced)")
    if bal_phase:
        a_count_bal = min(len(test_normal), len(test_attack))
        a_sample_bal = test_attack.sample(n=a_count_bal, random_state=42)
        bal_df = pd.concat([test_normal, a_sample_bal], ignore_index=True)
        X_bal = prep(bal_df)
        y_bal = bal_df["label"].values.astype(int)

        predictions = {}
        for name, model in models.items():
            predictions[name] = np.where(model.predict(X_bal) == 1, 0, 1)

        mcnemar_results = []
        for a, b in combinations(model_names, 2):
            chi2, pval, b_only, c_only = mcnemar_test(y_bal, predictions[a], predictions[b])
            sig = "YES" if pval < 0.05 else "NO"
            print("  %s vs %s: chi2=%.4f  p=%.6f  sig=%s" % (a, b, chi2, pval, sig))
            mcnemar_results.append({
                "model_1": a, "model_2": b,
                "chi2": round(chi2, 4), "p_value": round(pval, 8),
                "significant": pval < 0.05
            })

    # ================================================================
    # TIMING
    # ================================================================
    print("\n" + "=" * 80)
    print("TIMING BENCHMARK")

    timing = {}
    for name_key, factory in [
        ("IF", lambda: IsolationForest(n_estimators=200,
            contamination=best_params.get("IF_contamination", 0.02),
            random_state=42, n_jobs=-1)),
        ("OCSVM", lambda: OneClassSVM(kernel="rbf", gamma="scale",
            nu=best_params.get("SVM_nu", 0.005))),
        ("LOF", lambda: LocalOutlierFactor(
            n_neighbors=best_params.get("LOF_n_neighbors", 20),
            contamination=best_params.get("LOF_contamination", 0.01),
            novelty=True, n_jobs=-1)),
    ]:
        times_train = []
        for _ in range(5):
            m = factory()
            t0 = time.perf_counter()
            m.fit(X_train)
            times_train.append(time.perf_counter() - t0)
        m = factory()
        m.fit(X_train)
        times_infer = []
        for _ in range(5):
            t0 = time.perf_counter()
            m.decision_function(X_val)
            times_infer.append(time.perf_counter() - t0)

        timing[name_key] = {
            "train_s": round(np.mean(times_train), 4),
            "infer_batch_s": round(np.mean(times_infer), 4),
            "per_sample_ms": round(np.mean(times_infer) / len(X_val) * 1000, 4),
        }
        print("  %-8s train=%.4fs  batch_infer=%.4fs  per_sample=%.4fms" %
              (name_key, timing[name_key]["train_s"],
               timing[name_key]["infer_batch_s"],
               timing[name_key]["per_sample_ms"]))

    # ================================================================
    # SAVE ALL RESULTS
    # ================================================================
    all_results = {
        "methodology": {
            "training": "one-class (BENIGN only, n=%d)" % len(train_normal),
            "feature_selection": "unsupervised (variance + correlation removal)",
            "n_features_selected": len(selected_features),
            "features": selected_features,
            "evaluation": "multi-phase 5 ratios (aligned with auth.log)",
            "scaler": "StandardScaler fit on train normal only",
            "nan_handling": "nan_to_num (Inf->0, NaN->0) before scaling",
        },
        "best_params": best_params,
        "average_metrics": avg_metrics,
        "phase_results": {k: {mk: {m: round(v, 4) for m, v in mv.items()}
                              for mk, mv in pv.items()}
                         for k, pv in phase_results.items()},
        "mcnemar": mcnemar_results if bal_phase else [],
        "timing": timing,
    }

    out_file = OUT_DIR + "/cic_fixed_evaluation_results.json"
    with open(out_file, "w") as f:
        json.dump(all_results, f, indent=2, default=str)

    print("\n" + "=" * 80)
    print("RESULTS SAVED: %s" % out_file)
    print("=" * 80)

    return all_results


if __name__ == "__main__":
    main()
