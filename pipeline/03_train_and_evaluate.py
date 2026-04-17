#!/usr/bin/env python3
"""
Step 3: Train and Evaluate 3 Anomaly Detection Models.

METHODOLOGY (locked):
=====================
This script performs the canonical 3-model baseline COMPARISON on
**14 per-window features ONLY**. This is Step 1 of the thesis
methodology: compare IF / OCSVM / LOF on an equal footing to select
a winner.

The IF production upgrade (+5 cumulative cross-window features =
19 total) is a SEPARATE workflow. Do NOT add cumulative features to
FEATURE_COLS_14 below and do NOT run the 19-feature set through this
script — that would conflate comparison and upgrade steps.

Data splits (no leakage):
- Training: 70% of simulation features (chronological first 70%), normal only
- Validation: 15% of simulation (next 15%) + honeypot attack (1:1 for tuning)
- Test: 15% of simulation (last 15%) + honeypot attack at MULTIPLE RATIOS

Multi-phase evaluation for fairness and reliability:
  Phase 1: 1:1  (balanced), Phase 2: 1:3  (attack-heavy),
  Phase 3: 3:1  (normal-heavy), Phase 4: 10:1 (realistic),
  Phase 5: 20:1 (extreme)
Final ranking: average metrics across all phases.

Metrics: AUC-ROC, AUC-PR, F1-Score, Precision, Recall, FPR

Outputs:
- pipeline/models/isolation_forest_14f_model.pkl
- pipeline/models/one_class_svm_14f_model.pkl
- pipeline/models/lof_14f_model.pkl
- pipeline/models/scaler_14f.pkl
- pipeline/data/eval_14f_results.json  (canonical file for thesis)

NOTE: feature_cols.json (19 features) is intentionally NOT overwritten
because it is used by 05_dynamic_threshold.py and 06_realtime_monitor.py
for the 19-feature IF production workflow.

References:
- Liu, F.T., Ting, K.M., & Zhou, Z.H. (2008). "Isolation Forest."
  IEEE ICDM, pp. 413-422. DOI: 10.1109/ICDM.2008.17
- Scholkopf, B. et al. (2001). "Estimating the support of a high-dimensional
  distribution." Neural Computation, 13(7). DOI: 10.1162/089976601750264965
- Breunig, M.M. et al. (2000). "LOF: Identifying Density-Based Local Outliers."
  ACM SIGMOD, pp. 93-104. DOI: 10.1145/342009.335388
"""

import pandas as pd
import numpy as np
import os
import json
import joblib
from sklearn.ensemble import IsolationForest
from sklearn.svm import OneClassSVM
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    confusion_matrix, roc_auc_score, average_precision_score
)
import warnings
warnings.filterwarnings('ignore')

BASE_DIR = "/opt/ssh-ai/pipeline"

# ============================================================
# LOCKED: 14 per-window features for 3-model COMPARISON only.
# DO NOT add cumulative features here.
# ============================================================
FEATURE_COLS_14 = [
    "fail_count",
    "unique_usernames",
    "fail_rate",
    "avg_time_between_events",
    "min_time_between_events",
    "invalid_user_count",
    "unique_ports",
    "max_retries_flag",
    "event_density",
    "username_entropy",
    "has_accepted",
    "pam_fail_count",
    "disconnect_count",
    "total_events",
]
FEATURE_COLS = FEATURE_COLS_14

# Evaluation phases: (normal_ratio, attack_ratio, description)
EVAL_PHASES = [
    (1,  1,  "1:1 (balanced)"),
    (1,  3,  "1:3 (attack-heavy)"),
    (3,  1,  "3:1 (normal-heavy)"),
    (10, 1,  "10:1 (realistic)"),
    (20, 1,  "20:1 (extreme)"),
]


def prepare_datasets():
    """Prepare train/validation datasets and test pools using TIME-BASED splits."""
    sim_features = pd.read_csv(os.path.join(BASE_DIR, 'data', 'simulation_features.csv'),
                               parse_dates=['window_start'])
    honeypot_features = pd.read_csv(os.path.join(BASE_DIR, 'data', 'honeypot_features.csv'),
                                    parse_dates=['window_start'])

    sim_sorted = sim_features.sort_values('window_start').reset_index(drop=True)
    n = len(sim_sorted)
    train_end = int(n * 0.70)
    val_end = int(n * 0.85)

    sim_train = sim_sorted.iloc[:train_end]
    sim_val = sim_sorted.iloc[train_end:val_end]
    sim_test = sim_sorted.iloc[val_end:]

    print(f"Simulation time-based split:")
    print(f"  Train: {len(sim_train)} samples ({sim_train['window_start'].min()} to {sim_train['window_start'].max()})")
    print(f"  Val:   {len(sim_val)} samples ({sim_val['window_start'].min()} to {sim_val['window_start'].max()})")
    print(f"  Test:  {len(sim_test)} samples ({sim_test['window_start'].min()} to {sim_test['window_start'].max()})")

    honeypot_attack = honeypot_features[honeypot_features['label'] == 'attack']
    print(f"\nHoneypot attack available: {len(honeypot_attack)} samples")

    honeypot_attack_sorted = honeypot_attack.sort_values('window_start').reset_index(drop=True)
    hp_mid = len(honeypot_attack_sorted) // 2
    hp_val_pool = honeypot_attack_sorted.iloc[:hp_mid]
    hp_test_pool = honeypot_attack_sorted.iloc[hp_mid:]

    # Validation: 1:1 for stable tuning
    val_attack_count = min(len(sim_val), len(hp_val_pool))
    hp_val_sample = hp_val_pool.sample(n=val_attack_count, random_state=42)
    val_set = pd.concat([sim_val, hp_val_sample], ignore_index=True)

    print(f"\nValidation set (1:1 for tuning):")
    print(f"  Normal: {len(sim_val)} | Attack: {val_attack_count} | Total: {len(val_set)}")
    print(f"\nTest pools:")
    print(f"  Normal pool: {len(sim_test)} samples")
    print(f"  Attack pool: {len(hp_test_pool)} samples")

    return sim_train, val_set, sim_test, hp_test_pool


def build_test_set(sim_test, hp_test_pool, normal_ratio, attack_ratio):
    """Build a test set at a specific normal:attack ratio."""
    normal_count = len(sim_test)
    attack_count = min(int(normal_count * attack_ratio / normal_ratio), len(hp_test_pool))

    if attack_count < 10:
        return None, None, 0, 0

    hp_sample = hp_test_pool.sample(n=attack_count, random_state=42)
    test_df = pd.concat([sim_test, hp_sample], ignore_index=True)
    return test_df, test_df['label'].values, normal_count, attack_count


def evaluate_model(model, X_eval, y_true):
    """Evaluate a model and return all metrics."""
    y_pred_raw = model.predict(X_eval)
    scores = model.decision_function(X_eval)
    y_pred = np.where(y_pred_raw == 1, 'normal', 'attack')

    acc = accuracy_score(y_true, y_pred)
    prec = precision_score(y_true, y_pred, pos_label='attack', zero_division=0)
    rec = recall_score(y_true, y_pred, pos_label='attack', zero_division=0)
    f1 = f1_score(y_true, y_pred, pos_label='attack', zero_division=0)

    cm = confusion_matrix(y_true, y_pred, labels=['normal', 'attack'])
    tn, fp, fn, tp = cm.ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0

    y_binary = np.where(y_true == 'attack', 1, 0)
    try:
        auc_roc = roc_auc_score(y_binary, -scores)
    except Exception:
        auc_roc = 0.0
    try:
        auc_pr = average_precision_score(y_binary, -scores)
    except Exception:
        auc_pr = 0.0

    return {
        'Accuracy': acc, 'Precision': prec, 'Recall': rec,
        'F1-Score': f1, 'FPR': fpr, 'AUC-ROC': auc_roc, 'AUC-PR': auc_pr,
        'TP': int(tp), 'TN': int(tn), 'FP': int(fp), 'FN': int(fn),
    }


def tune_on_validation(X_train, X_val, y_val):
    """Tune hyperparameters using VALIDATION set only."""
    print("\n" + "=" * 60)
    print("HYPERPARAMETER TUNING (on validation set only)")
    print("=" * 60)

    best_params = {}

    contaminations = [0.001, 0.005, 0.01, 0.02, 0.05, 0.1]
    print("\n--- Isolation Forest ---")
    best_f1 = 0
    for c in contaminations:
        model = IsolationForest(n_estimators=200, contamination=c, random_state=42, n_jobs=-1)
        model.fit(X_train)
        y_pred = np.where(model.predict(X_val) == 1, 'normal', 'attack')
        f1 = f1_score(y_val, y_pred, pos_label='attack', zero_division=0)
        rec = recall_score(y_val, y_pred, pos_label='attack', zero_division=0)
        prec = precision_score(y_val, y_pred, pos_label='attack', zero_division=0)
        print(f"  contamination={c:.3f}: F1={f1:.4f}, Recall={rec:.4f}, Prec={prec:.4f}")
        if f1 > best_f1:
            best_f1 = f1
            best_params['IF_contamination'] = c

    nus = [0.001, 0.005, 0.01, 0.02, 0.05, 0.1]
    print("\n--- One-Class SVM ---")
    best_f1 = 0
    for nu in nus:
        model = OneClassSVM(kernel='rbf', gamma='scale', nu=nu)
        model.fit(X_train)
        y_pred = np.where(model.predict(X_val) == 1, 'normal', 'attack')
        f1 = f1_score(y_val, y_pred, pos_label='attack', zero_division=0)
        rec = recall_score(y_val, y_pred, pos_label='attack', zero_division=0)
        prec = precision_score(y_val, y_pred, pos_label='attack', zero_division=0)
        print(f"  nu={nu:.3f}: F1={f1:.4f}, Recall={rec:.4f}, Prec={prec:.4f}")
        if f1 > best_f1:
            best_f1 = f1
            best_params['SVM_nu'] = nu

    neighbors_list = [5, 10, 20, 30, 50]
    contaminations_lof = [0.001, 0.005, 0.01, 0.02, 0.05]
    print("\n--- LOF ---")
    best_f1 = 0
    for n in neighbors_list:
        for c in contaminations_lof:
            model = LocalOutlierFactor(n_neighbors=n, contamination=c, novelty=True, n_jobs=-1)
            model.fit(X_train)
            y_pred = np.where(model.predict(X_val) == 1, 'normal', 'attack')
            f1 = f1_score(y_val, y_pred, pos_label='attack', zero_division=0)
            if f1 > best_f1:
                best_f1 = f1
                best_params['LOF_n_neighbors'] = n
                best_params['LOF_contamination'] = c
                print(f"  n={n}, c={c:.3f}: F1={f1:.4f} [NEW BEST]")

    print(f"\nBest parameters: {best_params}")
    return best_params


def multi_phase_evaluation(models, scaler, sim_test, hp_test_pool):
    """
    Evaluate models across multiple test ratios (phases).
    Each phase represents a different real-world scenario.
    Final score = average across all phases.
    """
    print("\n" + "=" * 70)
    print("MULTI-PHASE EVALUATION")
    print("Evaluate at multiple ratios for fairness and reliability")
    print("=" * 70)

    phase_results = {}
    metric_keys = ['AUC-ROC', 'AUC-PR', 'F1-Score', 'Precision', 'Recall', 'FPR', 'Accuracy']

    for phase_idx, (n_ratio, a_ratio, desc) in enumerate(EVAL_PHASES, 1):
        test_df, y_test, n_count, a_count = build_test_set(
            sim_test, hp_test_pool, n_ratio, a_ratio
        )
        if test_df is None:
            print(f"\n  Phase {phase_idx}: {desc} - SKIPPED (not enough data)")
            continue

        X_test = scaler.transform(test_df[FEATURE_COLS].values)
        anomaly_pct = a_count / (n_count + a_count) * 100

        print(f"\n{'-' * 70}")
        print(f"  PHASE {phase_idx}: {desc}")
        print(f"  Normal: {n_count} | Attack: {a_count} | Anomaly rate: {anomaly_pct:.1f}%")
        print(f"{'-' * 70}")

        phase_metrics = {}
        for name, model in models.items():
            metrics = evaluate_model(model, X_test, y_test)
            phase_metrics[name] = metrics

            print(f"  {name:20s}: AUC-ROC={metrics['AUC-ROC']:.4f}  "
                  f"AUC-PR={metrics['AUC-PR']:.4f}  "
                  f"F1={metrics['F1-Score']:.4f}  "
                  f"Prec={metrics['Precision']:.4f}  "
                  f"Rec={metrics['Recall']:.4f}  "
                  f"FPR={metrics['FPR']:.4f}")

        phase_results[desc] = phase_metrics

    # Compute AVERAGE across all phases
    print("\n" + "=" * 70)
    print("FINAL RESULTS: Average across all phases")
    print("=" * 70)

    model_names = list(models.keys())
    avg_metrics = {}

    for name in model_names:
        avg = {}
        for mk in metric_keys:
            values = [phase_results[phase][name][mk] for phase in phase_results]
            avg[mk] = float(np.mean(values))
        avg_metrics[name] = avg

    header = f"  {'Model':20s}"
    for mk in metric_keys:
        header += f"  {mk:>10s}"
    print(header)
    print("  " + "-" * (20 + 12 * len(metric_keys)))

    for name in model_names:
        row = f"  {name:20s}"
        for mk in metric_keys:
            row += f"  {avg_metrics[name][mk]:>10.4f}"
        print(row)

    best_by_auc = max(avg_metrics, key=lambda k: avg_metrics[k]['AUC-ROC'])
    best_by_f1 = max(avg_metrics, key=lambda k: avg_metrics[k]['F1-Score'])
    print(f"\n  >>> Best by avg AUC-ROC: {best_by_auc} ({avg_metrics[best_by_auc]['AUC-ROC']:.4f})")
    print(f"  >>> Best by avg F1-Score: {best_by_f1} ({avg_metrics[best_by_f1]['F1-Score']:.4f})")

    return phase_results, avg_metrics


def main():
    print("=" * 60)
    print("STEP 3 [14-FEATURE BASELINE]: Train and Evaluate 3 AI Models")
    print("=" * 60)
    print(f"FEATURE SET LOCKED TO {len(FEATURE_COLS_14)} features for fair comparison.")
    print("(IF 19-feature production upgrade is a separate workflow.)")

    # Prepare datasets
    print("\n[1/5] Preparing datasets (time-based split, no leakage)...")
    sim_train, val_set, sim_test, hp_test_pool = prepare_datasets()

    # Scale features
    print("\n[2/5] Scaling features (fit on training data only)...")
    scaler = StandardScaler()
    X_train = scaler.fit_transform(sim_train[FEATURE_COLS].values)
    X_val = scaler.transform(val_set[FEATURE_COLS].values)
    y_val = val_set['label'].values

    print(f"  Training: {X_train.shape} (all normal)")
    print(f"  Validation: {X_val.shape} (normal:{(y_val=='normal').sum()}, attack:{(y_val=='attack').sum()})")

    # Tune hyperparameters
    print("\n[3/5] Tuning hyperparameters on validation set...")
    best_params = tune_on_validation(X_train, X_val, y_val)

    # Train final models
    print("\n[4/5] Training final models...")
    models = {}

    print("  Training Isolation Forest...")
    models['Isolation Forest'] = IsolationForest(
        n_estimators=200,
        contamination=best_params.get('IF_contamination', 0.02),
        random_state=42, n_jobs=-1
    )
    models['Isolation Forest'].fit(X_train)

    print("  Training One-Class SVM...")
    models['One-Class SVM'] = OneClassSVM(
        kernel='rbf', gamma='scale',
        nu=best_params.get('SVM_nu', 0.005)
    )
    models['One-Class SVM'].fit(X_train)

    print("  Training LOF...")
    models['LOF'] = LocalOutlierFactor(
        n_neighbors=best_params.get('LOF_n_neighbors', 20),
        contamination=best_params.get('LOF_contamination', 0.01),
        novelty=True, n_jobs=-1
    )
    models['LOF'].fit(X_train)

    # Multi-phase evaluation
    print("\n[5/5] Multi-phase evaluation...")
    phase_results, avg_metrics = multi_phase_evaluation(
        models, scaler, sim_test, hp_test_pool
    )

    # Save with explicit _14f suffix to avoid clobbering 19f production artifacts
    os.makedirs(os.path.join(BASE_DIR, 'models'), exist_ok=True)
    joblib.dump(models['Isolation Forest'],
                os.path.join(BASE_DIR, 'models', 'isolation_forest_14f_model.pkl'))
    joblib.dump(models['One-Class SVM'],
                os.path.join(BASE_DIR, 'models', 'one_class_svm_14f_model.pkl'))
    joblib.dump(models['LOF'],
                os.path.join(BASE_DIR, 'models', 'lof_14f_model.pkl'))
    joblib.dump(scaler, os.path.join(BASE_DIR, 'models', 'scaler_14f.pkl'))

    # Save canonical results file (thesis references this path)
    results = {
        'feature_count': 14,
        'features': FEATURE_COLS_14,
        'best_params': best_params,
        'average_metrics': avg_metrics,
        'phase_results': phase_results,
    }
    with open(os.path.join(BASE_DIR, 'data', 'eval_14f_results.json'), 'w') as f:
        json.dump(results, f, indent=2)

    # Deliberately NOT writing feature_cols.json — it holds the 19-feature
    # production list used by 05_dynamic_threshold and 06_realtime_monitor.

    print("\n" + "=" * 60)
    print("DATASET STATISTICS")
    print("=" * 60)
    print(f"Training: {X_train.shape[0]} samples (70% simulation, time-ordered, all normal)")
    print(f"Validation: {X_val.shape[0]} samples (1:1, tuning only)")
    print(f"Test pool: {len(sim_test)} normal + {len(hp_test_pool)} attack")
    print(f"Evaluation: {len(EVAL_PHASES)} phases at ratios: "
          + ", ".join(f"{n}:{a}" for n, a, _ in EVAL_PHASES))
    print(f"Features: {len(FEATURE_COLS_14)} (per-window baseline, LOCKED)")
    print(f"Params (tuned on validation): {best_params}")
    print(f"\nOutputs:")
    print(f"  - pipeline/models/isolation_forest_14f_model.pkl")
    print(f"  - pipeline/models/one_class_svm_14f_model.pkl")
    print(f"  - pipeline/models/lof_14f_model.pkl")
    print(f"  - pipeline/models/scaler_14f.pkl")
    print(f"  - pipeline/data/eval_14f_results.json")

    return avg_metrics, phase_results, best_params


if __name__ == '__main__':
    avg_metrics, phase_results, best_params = main()
