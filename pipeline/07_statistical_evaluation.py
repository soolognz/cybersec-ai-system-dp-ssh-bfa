#!/usr/bin/env python3
"""
Step 7: Statistical Evaluation & Research-Grade Analysis (14-feature baseline)

Comprehensive evaluation following peer-reviewed methodology for
unsupervised anomaly detection models (IF, OCSVM, LOF).

Implements:
  Part 1 — Bootstrap Confidence Intervals (Efron & Tibshirani 1993)
  Part 2 — McNemar Pairwise Tests (Dietterich 1998)
  Part 3 — Friedman Test + Nemenyi Post-hoc (Demsar 2006)
  Part 4 — Training / Inference Time Benchmark
  Part 5 — Unsupervised-Specific Evaluation:
     5a. Score distribution analysis (normal vs attack)
     5b. Threshold-free vs threshold-dependent metrics
     5c. FPR @ fixed Recall = 0.95 (operational metric, Sommer & Paxson 2010)
     5d. Precision@n (Campos et al. 2016)
     5e. Contamination sensitivity analysis
     5f. Random & rule-based baseline comparison

References:
  [1] Campos et al. (2016). On the evaluation of unsupervised outlier
      detection. Data Mining and Knowledge Discovery, 30(4), 891-927.
  [2] Emmott et al. (2015). A systematic construction of anomaly detection
      benchmarks from real data. arXiv:1503.01158.
  [3] Goldstein & Uchida (2016). A comparative evaluation of unsupervised
      anomaly detection algorithms. PLoS ONE, 11(4).
  [4] Sommer & Paxson (2010). Outside the Closed World. IEEE S&P.
  [5] Davis & Goadrich (2006). The relationship between PR and ROC. ICML.
  [6] Saito & Rehmsmeier (2015). The PR plot is more informative. PLoS ONE.
  [7] Demsar (2006). Statistical comparisons of classifiers. JMLR 7.
  [8] Dietterich (1998). Approximate statistical tests. Neural Comp. 10(7).
  [9] Efron & Tibshirani (1993). An Introduction to the Bootstrap.
"""

import os, sys, json, time, warnings
import numpy as np
import pandas as pd
import joblib
from itertools import combinations
from sklearn.ensemble import IsolationForest
from sklearn.svm import OneClassSVM
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import (
    roc_auc_score, average_precision_score, f1_score,
    precision_score, recall_score, confusion_matrix, roc_curve
)
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns
warnings.filterwarnings("ignore")

BASE_DIR = "/opt/ssh-ai/pipeline"
OUT_DIR  = os.path.join(BASE_DIR, "results_statistical")
os.makedirs(OUT_DIR, exist_ok=True)

FEATURE_COLS_14 = [
    "fail_count", "unique_usernames", "fail_rate",
    "avg_time_between_events", "min_time_between_events",
    "invalid_user_count", "unique_ports", "max_retries_flag",
    "event_density", "username_entropy", "has_accepted",
    "pam_fail_count", "disconnect_count", "total_events",
]

EVAL_PHASES = [
    (1,  1,  "1:1 (balanced)"),
    (1,  3,  "1:3 (attack-heavy)"),
    (3,  1,  "3:1 (normal-heavy)"),
    (10, 1,  "10:1 (realistic)"),
    (20, 1,  "20:1 (extreme)"),
]


# =========================================================================
# Data loading (same split logic as 03_train_and_evaluate.py)
# =========================================================================
def load_and_split():
    sim = pd.read_csv(os.path.join(BASE_DIR, "data", "simulation_features.csv"),
                      parse_dates=["window_start"])
    hp  = pd.read_csv(os.path.join(BASE_DIR, "data", "honeypot_features.csv"),
                      parse_dates=["window_start"])
    sim_sorted = sim.sort_values("window_start").reset_index(drop=True)
    n = len(sim_sorted)
    train_end = int(n * 0.70)
    val_end   = int(n * 0.85)

    sim_train = sim_sorted.iloc[:train_end]
    sim_val   = sim_sorted.iloc[train_end:val_end]
    sim_test  = sim_sorted.iloc[val_end:]

    hp_atk = hp[hp["label"] == "attack"].sort_values("window_start").reset_index(drop=True)
    hp_mid = len(hp_atk) // 2
    hp_val_pool  = hp_atk.iloc[:hp_mid]
    hp_test_pool = hp_atk.iloc[hp_mid:]

    return sim_train, sim_val, sim_test, hp_val_pool, hp_test_pool


def build_test_set(sim_test, hp_pool, n_ratio, a_ratio):
    n_count = len(sim_test)
    a_count = min(int(n_count * a_ratio / n_ratio), len(hp_pool))
    if a_count < 10:
        return None, None
    hp_sample = hp_pool.sample(n=a_count, random_state=42)
    return pd.concat([sim_test, hp_sample], ignore_index=True), a_count


def train_models(X_train, best_params):
    """Train 3 models and return dict."""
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
        n_neighbors=best_params.get("LOF_n_neighbors", 5),
        contamination=best_params.get("LOF_contamination", 0.01),
        novelty=True, n_jobs=-1)
    models["LOF"].fit(X_train)
    return models


# =========================================================================
# PART 1: Bootstrap Confidence Intervals
# Ref: Efron & Tibshirani (1993), percentile method
# =========================================================================
def bootstrap_ci(models, scaler, sim_test, hp_pool, n_boot=1000, ci=95):
    """Stratified bootstrap CI on balanced (1:1) test set."""
    print("\n" + "=" * 70)
    print("PART 1: Bootstrap %d%% Confidence Intervals  (n=%d iterations)" % (ci, n_boot))
    print("Ref: Efron & Tibshirani (1993), percentile bootstrap")
    print("=" * 70)

    test_df, _ = build_test_set(sim_test, hp_pool, 1, 1)
    X_test = scaler.transform(test_df[FEATURE_COLS_14].values)
    y_test = test_df["label"].values
    y_bin  = np.where(y_test == "attack", 1, 0)

    normal_idx = np.where(y_bin == 0)[0]
    attack_idx = np.where(y_bin == 1)[0]

    alpha = (100 - ci) / 2
    results = {}
    rng = np.random.RandomState(42)

    for name, model in models.items():
        scores = model.decision_function(X_test)
        preds  = np.where(model.predict(X_test) == 1, "normal", "attack")

        boot_metrics = {m: [] for m in ["AUC-ROC", "AUC-PR", "F1", "Precision", "Recall", "FPR"]}

        for b in range(n_boot):
            idx_n = rng.choice(normal_idx, size=len(normal_idx), replace=True)
            idx_a = rng.choice(attack_idx, size=len(attack_idx), replace=True)
            idx   = np.concatenate([idx_n, idx_a])

            yb   = y_bin[idx]
            sb   = scores[idx]
            pb   = preds[idx]
            yb_s = y_test[idx]

            try:
                boot_metrics["AUC-ROC"].append(roc_auc_score(yb, -sb))
            except:
                boot_metrics["AUC-ROC"].append(np.nan)
            try:
                boot_metrics["AUC-PR"].append(average_precision_score(yb, -sb))
            except:
                boot_metrics["AUC-PR"].append(np.nan)
            boot_metrics["F1"].append(f1_score(yb_s, pb, pos_label="attack", zero_division=0))
            boot_metrics["Precision"].append(precision_score(yb_s, pb, pos_label="attack", zero_division=0))
            boot_metrics["Recall"].append(recall_score(yb_s, pb, pos_label="attack", zero_division=0))
            cm = confusion_matrix(yb_s, pb, labels=["normal", "attack"])
            tn, fp, fn, tp = cm.ravel()
            boot_metrics["FPR"].append(fp / (fp + tn) if (fp + tn) > 0 else 0)

        model_res = {}
        print("\n  %s:" % name)
        for mk in boot_metrics:
            vals = np.array([v for v in boot_metrics[mk] if not np.isnan(v)])
            lo = np.percentile(vals, alpha)
            hi = np.percentile(vals, 100 - alpha)
            mu = np.mean(vals)
            model_res[mk] = {"mean": round(mu, 6), "ci_lo": round(lo, 6), "ci_hi": round(hi, 6)}
            print("    %-12s  %.4f  [%.4f, %.4f]" % (mk, mu, lo, hi))

        results[name] = model_res

    return results


# =========================================================================
# PART 2: McNemar Pairwise Tests
# Ref: Dietterich (1998); McNemar (1947)
# =========================================================================
def mcnemar_test(y_true, pred_a, pred_b):
    """McNemar test for two classifiers on same test set."""
    correct_a = (pred_a == y_true)
    correct_b = (pred_b == y_true)
    b_val = np.sum(correct_a & ~correct_b)   # A right, B wrong
    c_val = np.sum(~correct_a & correct_b)   # A wrong, B right
    # Continuity-corrected McNemar
    if b_val + c_val == 0:
        return 0.0, 1.0, int(b_val), int(c_val)
    chi2 = (abs(b_val - c_val) - 1) ** 2 / (b_val + c_val)
    from scipy.stats import chi2 as chi2_dist
    p_value = 1 - chi2_dist.cdf(chi2, df=1)
    return float(chi2), float(p_value), int(b_val), int(c_val)


def run_mcnemar(models, scaler, sim_test, hp_pool):
    print("\n" + "=" * 70)
    print("PART 2: McNemar Pairwise Tests (14f auth.log)")
    print("Ref: Dietterich (1998), continuity-corrected McNemar")
    print("=" * 70)

    test_df, _ = build_test_set(sim_test, hp_pool, 1, 1)
    X_test = scaler.transform(test_df[FEATURE_COLS_14].values)
    y_test = test_df["label"].values

    predictions = {}
    for name, model in models.items():
        predictions[name] = np.where(model.predict(X_test) == 1, "normal", "attack")

    pairs = list(combinations(models.keys(), 2))
    results = []
    for a, b in pairs:
        chi2, pval, b_only, c_only = mcnemar_test(y_test, predictions[a], predictions[b])
        sig = "YES" if pval < 0.05 else "NO"
        print("  %s vs %s:  chi2=%.4f  p=%.6f  sig@0.05=%s  (b=%d, c=%d)" %
              (a, b, chi2, pval, sig, b_only, c_only))
        results.append({
            "model_1": a, "model_2": b,
            "chi2": round(chi2, 4), "p_value": round(pval, 8),
            "only_m1_correct": b_only, "only_m2_correct": c_only,
            "significant_0.05": pval < 0.05,
        })
    return results


# =========================================================================
# PART 3: Friedman Test + Nemenyi Post-hoc
# Ref: Demsar (2006), JMLR 7
# =========================================================================
def run_friedman(models, scaler, sim_test, hp_pool):
    print("\n" + "=" * 70)
    print("PART 3: Friedman Test Across 5 Evaluation Phases")
    print("Ref: Demsar (2006), Friedman rank test + Nemenyi post-hoc")
    print("=" * 70)

    model_names = list(models.keys())
    # Collect F1 per phase per model
    phase_f1 = {name: [] for name in model_names}
    phase_auc = {name: [] for name in model_names}

    for n_ratio, a_ratio, desc in EVAL_PHASES:
        test_df, a_count = build_test_set(sim_test, hp_pool, n_ratio, a_ratio)
        if test_df is None:
            continue
        X = scaler.transform(test_df[FEATURE_COLS_14].values)
        y = test_df["label"].values
        y_bin = np.where(y == "attack", 1, 0)

        for name, model in models.items():
            pred = np.where(model.predict(X) == 1, "normal", "attack")
            scores = model.decision_function(X)
            f1 = f1_score(y, pred, pos_label="attack", zero_division=0)
            try:
                auc = roc_auc_score(y_bin, -scores)
            except:
                auc = 0.5
            phase_f1[name].append(f1)
            phase_auc[name].append(auc)

    # Friedman test on F1
    from scipy.stats import friedmanchisquare
    f1_arrays = [np.array(phase_f1[n]) for n in model_names]
    stat_f1, p_f1 = friedmanchisquare(*f1_arrays)
    print("\n  Friedman on F1 across %d phases:" % len(EVAL_PHASES))
    print("    chi2=%.4f  p=%.6f  significant@0.05=%s" % (stat_f1, p_f1, "YES" if p_f1 < 0.05 else "NO"))

    # Friedman test on AUC-ROC
    auc_arrays = [np.array(phase_auc[n]) for n in model_names]
    stat_auc, p_auc = friedmanchisquare(*auc_arrays)
    print("  Friedman on AUC-ROC across %d phases:" % len(EVAL_PHASES))
    print("    chi2=%.4f  p=%.6f  significant@0.05=%s" % (stat_auc, p_auc, "YES" if p_auc < 0.05 else "NO"))

    # Average ranks (Demsar 2006)
    print("\n  Average Ranks (lower = better):")
    k = len(model_names)
    N = len(EVAL_PHASES)

    for metric_name, metric_dict in [("F1", phase_f1), ("AUC-ROC", phase_auc)]:
        ranks_matrix = np.zeros((N, k))
        for i in range(N):
            vals = [metric_dict[model_names[j]][i] for j in range(k)]
            # Higher is better -> rank descending (rank 1 = best)
            order = np.argsort(-np.array(vals))
            for rank, idx in enumerate(order):
                ranks_matrix[i, idx] = rank + 1
        avg_ranks = ranks_matrix.mean(axis=0)
        print("    %s:" % metric_name)
        for j, name in enumerate(model_names):
            print("      %-8s  avg_rank=%.2f" % (name, avg_ranks[j]))

    # Nemenyi critical difference (k=3, N=5, alpha=0.05)
    # q_alpha from Table in Demsar (2006): q_0.05 for k=3 = 2.343
    q_alpha = 2.343
    cd = q_alpha * np.sqrt(k * (k + 1) / (6 * N))
    print("\n  Nemenyi Critical Difference (alpha=0.05): CD=%.4f" % cd)
    print("  Models with avg rank difference < CD are NOT significantly different.")

    return {
        "friedman_f1": {"chi2": round(stat_f1, 4), "p": round(p_f1, 6)},
        "friedman_auc": {"chi2": round(stat_auc, 4), "p": round(p_auc, 6)},
        "nemenyi_cd": round(cd, 4),
        "phase_f1": {n: [round(v, 4) for v in phase_f1[n]] for n in model_names},
        "phase_auc": {n: [round(v, 4) for v in phase_auc[n]] for n in model_names},
    }


# =========================================================================
# PART 4: Training / Inference Time Benchmark
# =========================================================================
def benchmark_timing(sim_train, scaler, best_params, sim_test, hp_pool):
    print("\n" + "=" * 70)
    print("PART 4: Training & Inference Time Benchmark")
    print("=" * 70)

    X_train = scaler.transform(sim_train[FEATURE_COLS_14].values)
    test_df, _ = build_test_set(sim_test, hp_pool, 1, 1)
    X_test = scaler.transform(test_df[FEATURE_COLS_14].values)

    configs = {
        "IF": lambda: IsolationForest(
            n_estimators=200,
            contamination=best_params.get("IF_contamination", 0.02),
            random_state=42, n_jobs=-1),
        "OCSVM": lambda: OneClassSVM(
            kernel="rbf", gamma="scale",
            nu=best_params.get("SVM_nu", 0.005)),
        "LOF": lambda: LocalOutlierFactor(
            n_neighbors=best_params.get("LOF_n_neighbors", 5),
            contamination=best_params.get("LOF_contamination", 0.01),
            novelty=True, n_jobs=-1),
    }

    results = {}
    n_repeats = 5
    for name, factory in configs.items():
        # Training time
        train_times = []
        for _ in range(n_repeats):
            m = factory()
            t0 = time.perf_counter()
            m.fit(X_train)
            t1 = time.perf_counter()
            train_times.append(t1 - t0)

        # Inference time (decision_function + predict)
        m = factory()
        m.fit(X_train)
        infer_times = []
        for _ in range(n_repeats):
            t0 = time.perf_counter()
            m.decision_function(X_test)
            m.predict(X_test)
            t1 = time.perf_counter()
            infer_times.append(t1 - t0)

        # Per-sample inference
        single_times = []
        for _ in range(min(100, len(X_test))):
            t0 = time.perf_counter()
            m.decision_function(X_test[0:1])
            t1 = time.perf_counter()
            single_times.append(t1 - t0)

        r = {
            "train_mean_s":    round(np.mean(train_times), 4),
            "train_std_s":     round(np.std(train_times), 4),
            "batch_infer_s":   round(np.mean(infer_times), 4),
            "batch_infer_std": round(np.std(infer_times), 4),
            "per_sample_ms":   round(np.mean(single_times) * 1000, 4),
            "per_sample_std":  round(np.std(single_times) * 1000, 4),
            "train_samples":   X_train.shape[0],
            "test_samples":    X_test.shape[0],
        }
        results[name] = r
        print("  %-8s  train=%.3fs (±%.3f)  batch_infer=%.3fs (±%.3f)  per_sample=%.3fms (±%.3f)" %
              (name, r["train_mean_s"], r["train_std_s"],
               r["batch_infer_s"], r["batch_infer_std"],
               r["per_sample_ms"], r["per_sample_std"]))

    return results


# =========================================================================
# PART 5: Proper Unsupervised Evaluation Methodology
# Ref: Campos (2016), Emmott (2015), Goldstein (2016), Sommer (2010)
# =========================================================================

def unsupervised_evaluation(models, scaler, sim_test, hp_pool):
    print("\n" + "=" * 70)
    print("PART 5: Unsupervised-Specific Evaluation Methodology")
    print("=" * 70)

    test_df, _ = build_test_set(sim_test, hp_pool, 1, 1)
    X_test = scaler.transform(test_df[FEATURE_COLS_14].values)
    y_test = test_df["label"].values
    y_bin  = np.where(y_test == "attack", 1, 0)
    n_anomalies = y_bin.sum()

    results = {}

    # ---- 5a. Score Distribution Analysis ----
    print("\n  --- 5a. Score Distribution Analysis ---")
    fig, axes = plt.subplots(1, 3, figsize=(18, 5))
    score_stats = {}
    for idx, (name, model) in enumerate(models.items()):
        scores = model.decision_function(X_test)
        s_normal = scores[y_bin == 0]
        s_attack = scores[y_bin == 1]

        # Overlap coefficient (Weitzman 1970)
        bins = np.linspace(min(scores), max(scores), 100)
        hist_n, _ = np.histogram(s_normal, bins=bins, density=True)
        hist_a, _ = np.histogram(s_attack, bins=bins, density=True)
        overlap = np.sum(np.minimum(hist_n, hist_a)) * (bins[1] - bins[0])

        score_stats[name] = {
            "normal_mean": round(float(np.mean(s_normal)), 4),
            "normal_std":  round(float(np.std(s_normal)), 4),
            "attack_mean": round(float(np.mean(s_attack)), 4),
            "attack_std":  round(float(np.std(s_attack)), 4),
            "overlap_coeff": round(float(overlap), 4),
        }
        print("    %s: normal=%.4f±%.4f  attack=%.4f±%.4f  overlap=%.4f" %
              (name, np.mean(s_normal), np.std(s_normal),
               np.mean(s_attack), np.std(s_attack), overlap))

        axes[idx].hist(s_normal, bins=50, alpha=0.6, color="blue", label="Normal", density=True)
        axes[idx].hist(s_attack, bins=50, alpha=0.6, color="red", label="Attack", density=True)
        axes[idx].set_title("%s (overlap=%.3f)" % (name, overlap), fontsize=12, fontweight="bold")
        axes[idx].set_xlabel("Anomaly Score")
        axes[idx].set_ylabel("Density")
        axes[idx].legend()
        axes[idx].grid(alpha=0.3)

    plt.suptitle("Score Distributions: Normal vs Attack", fontsize=14, fontweight="bold", y=1.02)
    plt.tight_layout()
    plt.savefig(os.path.join(OUT_DIR, "score_distributions.png"), dpi=150, bbox_inches="tight")
    plt.close()
    results["score_distributions"] = score_stats

    # ---- 5b. Threshold-free vs threshold-dependent metrics ----
    print("\n  --- 5b. Threshold-free vs Threshold-dependent Metrics ---")
    print("  Ref: Davis & Goadrich (2006); Saito & Rehmsmeier (2015)")
    threshold_results = {}
    for name, model in models.items():
        scores = model.decision_function(X_test)
        preds  = np.where(model.predict(X_test) == 1, "normal", "attack")

        # Threshold-free
        auc_roc = roc_auc_score(y_bin, -scores)
        auc_pr  = average_precision_score(y_bin, -scores)

        # Threshold-dependent (at model default)
        f1  = f1_score(y_test, preds, pos_label="attack", zero_division=0)
        pre = precision_score(y_test, preds, pos_label="attack", zero_division=0)
        rec = recall_score(y_test, preds, pos_label="attack", zero_division=0)

        # Optimal F1 threshold
        fpr_curve, tpr_curve, thresholds_roc = roc_curve(y_bin, -scores)
        # Sweep thresholds for optimal F1
        best_f1_opt, best_thr = 0, 0
        neg_scores = -scores
        sorted_thr = np.sort(np.unique(neg_scores))
        # Subsample for speed
        step = max(1, len(sorted_thr) // 200)
        for thr in sorted_thr[::step]:
            yp = np.where(neg_scores >= thr, 1, 0)
            f1_t = f1_score(y_bin, yp, zero_division=0)
            if f1_t > best_f1_opt:
                best_f1_opt = f1_t
                best_thr = thr

        threshold_results[name] = {
            "AUC-ROC": round(auc_roc, 4), "AUC-PR": round(auc_pr, 4),
            "F1_default": round(f1, 4), "Prec_default": round(pre, 4), "Rec_default": round(rec, 4),
            "F1_optimal": round(best_f1_opt, 4),
        }
        print("    %-8s  AUC-ROC=%.4f  AUC-PR=%.4f  |  F1(default)=%.4f  F1(optimal)=%.4f" %
              (name, auc_roc, auc_pr, f1, best_f1_opt))
    results["threshold_metrics"] = threshold_results

    # ---- 5c. FPR @ Recall = 0.95 (operational metric) ----
    print("\n  --- 5c. FPR @ Fixed Recall = 0.95 ---")
    print("  Ref: Sommer & Paxson (2010) — operational metric for NIDS")
    fpr_at_recall = {}
    for name, model in models.items():
        scores = model.decision_function(X_test)
        neg_scores = -scores
        sorted_thr = np.sort(np.unique(neg_scores))
        step = max(1, len(sorted_thr) // 500)
        best_fpr = 1.0
        for thr in sorted_thr[::step]:
            yp = np.where(neg_scores >= thr, 1, 0)
            rec_t = recall_score(y_bin, yp, zero_division=0)
            if rec_t >= 0.95:
                cm = confusion_matrix(y_bin, yp, labels=[0, 1])
                tn, fp, fn, tp = cm.ravel()
                fpr_t = fp / (fp + tn) if (fp + tn) > 0 else 0
                if fpr_t < best_fpr:
                    best_fpr = fpr_t
        fpr_at_recall[name] = round(best_fpr, 6)
        print("    %-8s  FPR@Recall>=0.95 = %.4f  (%.2f%%)" % (name, best_fpr, best_fpr * 100))
    results["fpr_at_recall_95"] = fpr_at_recall

    # ---- 5d. Precision@n (Campos et al. 2016) ----
    print("\n  --- 5d. Precision@n (n=%d actual anomalies) ---" % n_anomalies)
    print("  Ref: Campos et al. (2016) — P@n: precision among top-n ranked samples")
    pat_n = {}
    for name, model in models.items():
        scores = model.decision_function(X_test)
        # Lower score = more anomalous; rank ascending
        ranked_idx = np.argsort(scores)
        top_n = ranked_idx[:n_anomalies]
        true_pos_in_top_n = y_bin[top_n].sum()
        p_at_n = true_pos_in_top_n / n_anomalies
        pat_n[name] = round(float(p_at_n), 4)
        print("    %-8s  P@%d = %.4f  (%d/%d correct in top-n)" %
              (name, n_anomalies, p_at_n, true_pos_in_top_n, n_anomalies))
    results["precision_at_n"] = pat_n

    # ---- 5e. Contamination Sensitivity ----
    print("\n  --- 5e. Contamination Sensitivity Analysis ---")
    print("  Pitfall: contamination implicitly encodes expected anomaly rate")
    print("  Ref: Goldstein & Uchida (2016); Emmott et al. (2015)")
    contam_values = [0.001, 0.005, 0.01, 0.02, 0.05, 0.1, 0.15, 0.2]
    X_train_for_contam = scaler.transform(
        load_and_split()[0][FEATURE_COLS_14].values)
    contam_results = {}
    print("    Contamination ->  IF F1     IF AUC-PR")
    for c in contam_values:
        m = IsolationForest(n_estimators=200, contamination=c, random_state=42, n_jobs=-1)
        m.fit(X_train_for_contam)
        pred = np.where(m.predict(X_test) == 1, "normal", "attack")
        scores = m.decision_function(X_test)
        f1_c = f1_score(y_test, pred, pos_label="attack", zero_division=0)
        auc_pr_c = average_precision_score(y_bin, -scores)
        contam_results[str(c)] = {"F1": round(f1_c, 4), "AUC-PR": round(auc_pr_c, 4)}
        print("    c=%-6.3f       %.4f    %.4f" % (c, f1_c, auc_pr_c))
    results["contamination_sensitivity"] = contam_results

    # ---- 5f. Random & Rule-based Baselines ----
    print("\n  --- 5f. Baseline Comparisons ---")
    print("  Ref: Emmott et al. (2015) — always compare against baselines")

    # Random baseline
    rng = np.random.RandomState(42)
    random_scores = rng.rand(len(y_bin))
    random_auc = roc_auc_score(y_bin, random_scores)
    random_pr  = average_precision_score(y_bin, random_scores)
    print("    Random baseline:       AUC-ROC=%.4f  AUC-PR=%.4f" % (random_auc, random_pr))

    # Rule-based: fail_rate > threshold
    fail_rate_raw = test_df["fail_rate"].values
    best_rule_f1, best_rule_thr = 0, 0
    for thr in np.arange(0, 1.01, 0.05):
        rule_pred = np.where(fail_rate_raw > thr, "attack", "normal")
        f1_r = f1_score(y_test, rule_pred, pos_label="attack", zero_division=0)
        if f1_r > best_rule_f1:
            best_rule_f1 = f1_r
            best_rule_thr = thr
    rule_auc = roc_auc_score(y_bin, fail_rate_raw)
    rule_pr  = average_precision_score(y_bin, fail_rate_raw)
    print("    Rule (fail_rate>%.2f): AUC-ROC=%.4f  AUC-PR=%.4f  F1=%.4f" %
          (best_rule_thr, rule_auc, rule_pr, best_rule_f1))

    # fail_count > threshold
    fail_count_raw = test_df["fail_count"].values
    fc_auc = roc_auc_score(y_bin, fail_count_raw)
    fc_pr  = average_precision_score(y_bin, fail_count_raw)
    best_fc_f1, best_fc_thr = 0, 0
    for thr in range(0, 20):
        rule_pred = np.where(fail_count_raw > thr, "attack", "normal")
        f1_r = f1_score(y_test, rule_pred, pos_label="attack", zero_division=0)
        if f1_r > best_fc_f1:
            best_fc_f1 = f1_r
            best_fc_thr = thr
    print("    Rule (fail_count>%d):  AUC-ROC=%.4f  AUC-PR=%.4f  F1=%.4f" %
          (best_fc_thr, fc_auc, fc_pr, best_fc_f1))

    print("\n    ML Model comparison:")
    for name in models:
        m = threshold_results[name]
        print("    %-8s              AUC-ROC=%.4f  AUC-PR=%.4f  F1=%.4f" %
              (name, m["AUC-ROC"], m["AUC-PR"], m["F1_default"]))

    results["baselines"] = {
        "random": {"AUC-ROC": round(random_auc, 4), "AUC-PR": round(random_pr, 4)},
        "rule_fail_rate": {"AUC-ROC": round(rule_auc, 4), "AUC-PR": round(rule_pr, 4),
                           "F1": round(best_rule_f1, 4), "threshold": best_rule_thr},
        "rule_fail_count": {"AUC-ROC": round(fc_auc, 4), "AUC-PR": round(fc_pr, 4),
                            "F1": round(best_fc_f1, 4), "threshold": best_fc_thr},
    }

    return results


# =========================================================================
# MAIN
# =========================================================================
def main():
    print("=" * 70)
    print("STEP 7: Statistical Evaluation & Research-Grade Analysis")
    print("  Features: 14 (locked baseline for thesis comparison)")
    print("=" * 70)

    sim_train, sim_val, sim_test, hp_val_pool, hp_test_pool = load_and_split()
    print("Data loaded: train=%d  val=%d  test_normal=%d  test_attack_pool=%d" %
          (len(sim_train), len(sim_val), len(sim_test), len(hp_test_pool)))

    # Load best params from eval_14f_results
    params_file = os.path.join(BASE_DIR, "data", "eval_14f_results.json")
    if os.path.exists(params_file):
        with open(params_file) as f:
            saved = json.load(f)
        best_params = saved.get("best_params", {})
    else:
        best_params = {"IF_contamination": 0.02, "SVM_nu": 0.005,
                       "LOF_n_neighbors": 5, "LOF_contamination": 0.01}
    print("Params: %s" % best_params)

    # Scale and train
    scaler = StandardScaler()
    X_train = scaler.fit_transform(sim_train[FEATURE_COLS_14].values)
    models = train_models(X_train, best_params)

    all_results = {}

    # Part 1
    all_results["bootstrap_ci"] = bootstrap_ci(
        models, scaler, sim_test, hp_test_pool, n_boot=2000, ci=95)

    # Part 2
    all_results["mcnemar"] = run_mcnemar(models, scaler, sim_test, hp_test_pool)

    # Part 3
    all_results["friedman"] = run_friedman(models, scaler, sim_test, hp_test_pool)

    # Part 4
    all_results["timing"] = benchmark_timing(
        sim_train, scaler, best_params, sim_test, hp_test_pool)

    # Part 5
    all_results["unsupervised_eval"] = unsupervised_evaluation(
        models, scaler, sim_test, hp_test_pool)

    # Save
    out_file = os.path.join(OUT_DIR, "statistical_evaluation_results.json")
    with open(out_file, "w") as f:
        json.dump(all_results, f, indent=2, default=str)
    print("\n" + "=" * 70)
    print("ALL RESULTS SAVED TO: %s" % out_file)
    print("Charts saved to: %s" % OUT_DIR)
    print("=" * 70)

    return all_results


if __name__ == "__main__":
    main()
