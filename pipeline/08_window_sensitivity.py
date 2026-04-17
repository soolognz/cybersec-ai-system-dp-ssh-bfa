#!/usr/bin/env python3
"""
Step 8: Window Size Sensitivity Analysis

Tests how the sliding time window parameter affects model performance.
The window size (default=2 min) was chosen by domain intuition; this
script provides empirical justification required by peer review.

Windows tested: 30s, 60s, 120s (current), 300s, 600s

For each window size:
  1. Re-compute features from raw labeled data
  2. Apply same time-based 70/15/15 split
  3. Train IF, OCSVM, LOF with tuned hyperparameters
  4. Evaluate on balanced (1:1) test set
  5. Record AUC-ROC, AUC-PR, F1, Precision, Recall, FPR

Output:
  - results_statistical/window_sensitivity_results.json
  - results_statistical/window_sensitivity_chart.png

References:
  - Sperotto et al. (2009): 5-minute windows for SSH flow analysis
  - Hofstede et al. (2014): flow-level timing features at various granularities
  - Ingham & Inoue (2007): effect of aggregation window on IDS accuracy
"""

import os, json, warnings, time
import numpy as np
import pandas as pd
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

WINDOW_SIZES = [0.5, 1, 2, 5, 10]  # minutes


def compute_features_for_window(df, time_window_minutes):
    """
    Compute 14 per-window features for given window size.
    Adapted from 02_feature_engineering.py, but parameterized.
    """
    features_list = []
    if df.empty:
        return pd.DataFrame()

    ssh_events = df[df["event_type"].isin([
        "accepted", "failed", "invalid_user", "disconnect",
        "pam_auth_failure", "max_retries", "connection"
    ])].copy()
    if ssh_events.empty:
        return pd.DataFrame()

    ssh_events = ssh_events.sort_values(["ip", "timestamp"]).reset_index(drop=True)

    for ip, ip_group in ssh_events.groupby("ip"):
        ip_group = ip_group.sort_values("timestamp").reset_index(drop=True)
        if len(ip_group) == 0:
            continue

        window_delta = pd.Timedelta(minutes=time_window_minutes)
        max_time = ip_group["timestamp"].iloc[-1]
        current_start = ip_group["timestamp"].iloc[0]

        while current_start <= max_time:
            current_end = current_start + window_delta
            window = ip_group[
                (ip_group["timestamp"] >= current_start) &
                (ip_group["timestamp"] < current_end)
            ]
            if len(window) == 0:
                remaining = ip_group[ip_group["timestamp"] >= current_end]
                if len(remaining) > 0:
                    current_start = remaining["timestamp"].iloc[0]
                else:
                    break
                continue

            total = len(window)
            fail_count = len(window[window["event_type"] == "failed"])
            usernames = window[window["username"].notna()]["username"]
            unique_usernames = usernames.nunique()
            fail_rate = fail_count / total if total > 0 else 0

            if total > 1:
                time_diffs = window["timestamp"].diff().dt.total_seconds().dropna()
                avg_time = time_diffs.mean()
                min_time = time_diffs.min()
            else:
                avg_time = float(time_window_minutes * 60)
                min_time = float(time_window_minutes * 60)

            invalid_user_count = 0
            if "invalid_user" in window.columns:
                invalid_user_count = int(window["invalid_user"].fillna(False).astype(bool).sum())

            unique_ports = window["port"].dropna().nunique() if "port" in window.columns else 0
            max_retries_flag = 1 if (window["event_type"] == "max_retries").any() else 0

            duration = (window["timestamp"].max() - window["timestamp"].min()).total_seconds()
            event_density = total / (duration / 60) if duration > 0 else float(total) * 60.0

            if unique_usernames > 1:
                username_counts = usernames.value_counts(normalize=True)
                username_entropy = -np.sum(username_counts * np.log2(username_counts + 1e-10))
            else:
                username_entropy = 0.0

            has_accepted = 1 if (window["event_type"] == "accepted").any() else 0
            pam_fail_count = len(window[window["event_type"] == "pam_auth_failure"])
            disconnect_count = len(window[window["event_type"] == "disconnect"])

            labels = window["label"].value_counts()
            majority_label = labels.index[0]

            features_list.append({
                "ip": ip,
                "window_start": current_start,
                "fail_count": fail_count,
                "unique_usernames": unique_usernames,
                "fail_rate": fail_rate,
                "avg_time_between_events": avg_time,
                "min_time_between_events": min_time,
                "invalid_user_count": invalid_user_count,
                "unique_ports": unique_ports,
                "max_retries_flag": max_retries_flag,
                "event_density": event_density,
                "username_entropy": username_entropy,
                "has_accepted": has_accepted,
                "pam_fail_count": pam_fail_count,
                "disconnect_count": disconnect_count,
                "total_events": total,
                "label": majority_label,
                "source_file": window["source_file"].iloc[0],
            })
            current_start = current_end

    return pd.DataFrame(features_list)


def evaluate_window(sim_features, hp_features, best_params):
    """Train and evaluate 3 models on given features. Returns metrics dict."""
    sim_sorted = sim_features.sort_values("window_start").reset_index(drop=True)
    n = len(sim_sorted)
    if n < 20:
        return None

    train_end = int(n * 0.70)
    sim_train = sim_sorted.iloc[:train_end]
    sim_test  = sim_sorted.iloc[int(n * 0.85):]

    hp_atk = hp_features[hp_features["label"] == "attack"]
    if len(hp_atk) == 0 or len(sim_test) == 0:
        return None

    hp_sorted = hp_atk.sort_values("window_start").reset_index(drop=True)
    hp_test_pool = hp_sorted.iloc[len(hp_sorted) // 2:]

    atk_n = min(len(sim_test), len(hp_test_pool))
    if atk_n < 5:
        return None

    hp_sample = hp_test_pool.sample(n=atk_n, random_state=42)
    test_df = pd.concat([sim_test, hp_sample], ignore_index=True)

    scaler = StandardScaler()
    X_train = scaler.fit_transform(sim_train[FEATURE_COLS_14].values)
    X_test  = scaler.transform(test_df[FEATURE_COLS_14].values)
    y_test  = test_df["label"].values
    y_bin   = np.where(y_test == "attack", 1, 0)

    configs = {
        "IF": IsolationForest(
            n_estimators=200,
            contamination=best_params.get("IF_contamination", 0.02),
            random_state=42, n_jobs=-1),
        "OCSVM": OneClassSVM(
            kernel="rbf", gamma="scale",
            nu=best_params.get("SVM_nu", 0.005)),
        "LOF": LocalOutlierFactor(
            n_neighbors=best_params.get("LOF_n_neighbors", 5),
            contamination=best_params.get("LOF_contamination", 0.01),
            novelty=True, n_jobs=-1),
    }

    results = {}
    for name, model in configs.items():
        model.fit(X_train)
        scores = model.decision_function(X_test)
        preds  = np.where(model.predict(X_test) == 1, "normal", "attack")

        try:
            auc_roc = roc_auc_score(y_bin, -scores)
        except:
            auc_roc = 0.5
        try:
            auc_pr = average_precision_score(y_bin, -scores)
        except:
            auc_pr = 0.5

        f1  = f1_score(y_test, preds, pos_label="attack", zero_division=0)
        pre = precision_score(y_test, preds, pos_label="attack", zero_division=0)
        rec = recall_score(y_test, preds, pos_label="attack", zero_division=0)
        cm  = confusion_matrix(y_test, preds, labels=["normal", "attack"])
        tn, fp, fn, tp = cm.ravel()
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0

        results[name] = {
            "AUC-ROC": round(auc_roc, 4), "AUC-PR": round(auc_pr, 4),
            "F1": round(f1, 4), "Precision": round(pre, 4),
            "Recall": round(rec, 4), "FPR": round(fpr, 4),
        }

    return results, len(sim_train), atk_n


def main():
    print("=" * 70)
    print("STEP 8: Window Size Sensitivity Analysis")
    print("=" * 70)

    # Load raw labeled data
    honeypot = pd.read_csv(os.path.join(BASE_DIR, "data", "honeypot_labeled.csv"),
                           parse_dates=["timestamp"])
    simulation = pd.read_csv(os.path.join(BASE_DIR, "data", "simulation_labeled.csv"),
                             parse_dates=["timestamp"])

    print("Raw data: honeypot=%d events, simulation=%d events" %
          (len(honeypot), len(simulation)))

    # Load best params
    params_file = os.path.join(BASE_DIR, "data", "eval_14f_results.json")
    if os.path.exists(params_file):
        with open(params_file) as f:
            saved = json.load(f)
        best_params = saved.get("best_params", {})
    else:
        best_params = {"IF_contamination": 0.02, "SVM_nu": 0.005,
                       "LOF_n_neighbors": 5, "LOF_contamination": 0.01}

    all_results = {}
    for w in WINDOW_SIZES:
        print("\n" + "-" * 60)
        print("  Window size: %s minutes" % w)
        print("-" * 60)

        t0 = time.perf_counter()
        sim_feat = compute_features_for_window(simulation, w)
        hp_feat  = compute_features_for_window(honeypot, w)
        feat_time = time.perf_counter() - t0

        n_sim = len(sim_feat)
        n_hp  = len(hp_feat)
        n_hp_atk = len(hp_feat[hp_feat["label"] == "attack"]) if n_hp > 0 else 0
        print("  Features: sim=%d  hp=%d (attack=%d)  [computed in %.1fs]" %
              (n_sim, n_hp, n_hp_atk, feat_time))

        result = evaluate_window(sim_feat, hp_feat, best_params)
        if result is None:
            print("  SKIPPED (insufficient data)")
            continue

        metrics, train_n, test_atk = result
        all_results[str(w)] = {
            "window_minutes": w,
            "sim_features": n_sim,
            "hp_features": n_hp,
            "train_samples": train_n,
            "test_attack_samples": test_atk,
            "models": metrics,
        }

        for name in ["IF", "OCSVM", "LOF"]:
            m = metrics[name]
            print("  %-8s  AUC-ROC=%.4f  AUC-PR=%.4f  F1=%.4f  Prec=%.4f  Rec=%.4f  FPR=%.4f" %
                  (name, m["AUC-ROC"], m["AUC-PR"], m["F1"],
                   m["Precision"], m["Recall"], m["FPR"]))

    # Summary table
    print("\n" + "=" * 70)
    print("SUMMARY: Window Size Impact")
    print("=" * 70)

    windows_done = sorted(all_results.keys(), key=lambda x: float(x))
    print("\n  %-8s" % "Window", end="")
    for mk in ["AUC-ROC", "AUC-PR", "F1"]:
        for model_name in ["IF", "OCSVM", "LOF"]:
            print("  %s_%s" % (model_name, mk[:3]), end="")
    print()

    for w in windows_done:
        print("  %-8s" % (w + "min"), end="")
        for mk in ["AUC-ROC", "AUC-PR", "F1"]:
            for model_name in ["IF", "OCSVM", "LOF"]:
                val = all_results[w]["models"][model_name][mk]
                print("  %8.4f" % val, end="")
        print()

    # Generate chart
    print("\nGenerating sensitivity chart...")
    fig, axes = plt.subplots(1, 3, figsize=(18, 6))
    colors = {"IF": "#2196F3", "OCSVM": "#FF9800", "LOF": "#4CAF50"}
    metrics_to_plot = ["AUC-ROC", "AUC-PR", "F1"]

    for ax, mk in zip(axes, metrics_to_plot):
        for model_name in ["IF", "OCSVM", "LOF"]:
            x_vals = []
            y_vals = []
            for w in windows_done:
                x_vals.append(float(w))
                y_vals.append(all_results[w]["models"][model_name][mk])
            ax.plot(x_vals, y_vals, "o-", label=model_name,
                    color=colors[model_name], linewidth=2, markersize=8)

        ax.set_xlabel("Window Size (minutes)", fontsize=12)
        ax.set_ylabel(mk, fontsize=12)
        ax.set_title("%s vs Window Size" % mk, fontsize=13, fontweight="bold")
        ax.legend(fontsize=10)
        ax.grid(alpha=0.3)
        ax.set_xticks([float(w) for w in windows_done])
        ax.set_xticklabels([w + "m" for w in windows_done])

    plt.suptitle("Window Size Sensitivity Analysis (14 features)",
                 fontsize=15, fontweight="bold", y=1.02)
    plt.tight_layout()
    plt.savefig(os.path.join(OUT_DIR, "window_sensitivity_chart.png"),
                dpi=150, bbox_inches="tight")
    plt.close()

    # Feature count per window
    fig2, ax2 = plt.subplots(figsize=(10, 5))
    sim_counts = [all_results[w]["sim_features"] for w in windows_done]
    hp_counts  = [all_results[w]["hp_features"] for w in windows_done]
    x_pos = range(len(windows_done))
    width = 0.35
    ax2.bar([x - width/2 for x in x_pos], sim_counts, width, label="Simulation (normal)", color="#2196F3")
    ax2.bar([x + width/2 for x in x_pos], hp_counts, width, label="Honeypot (attack)", color="#F44336")
    ax2.set_xlabel("Window Size (minutes)", fontsize=12)
    ax2.set_ylabel("Number of Feature Vectors", fontsize=12)
    ax2.set_title("Data Granularity vs Window Size", fontsize=13, fontweight="bold")
    ax2.set_xticks(list(x_pos))
    ax2.set_xticklabels([w + "m" for w in windows_done])
    ax2.legend(fontsize=10)
    ax2.grid(axis="y", alpha=0.3)
    plt.tight_layout()
    plt.savefig(os.path.join(OUT_DIR, "window_data_counts.png"), dpi=150)
    plt.close()

    # Save results
    out_file = os.path.join(OUT_DIR, "window_sensitivity_results.json")
    with open(out_file, "w") as f:
        json.dump(all_results, f, indent=2)

    print("\nResults saved to: %s" % out_file)
    print("Charts saved to: %s" % OUT_DIR)

    return all_results


if __name__ == "__main__":
    main()
