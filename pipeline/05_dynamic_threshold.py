#!/usr/bin/env python3
"""
Step 5: Dynamic Threshold for Early Prediction + Real-time Detection.

KEY DIFFERENTIATOR: Early prediction of brute-force attacks.

Algorithm: Adaptive EWMA-based threshold
- Maintains per-IP EWMA of anomaly scores
- The threshold itself is computed from the EWMA score (not just variance)
- When EWMA trends downward (toward anomalous), a WARNING is issued
  BEFORE the raw score crosses the hard attack boundary
- This provides early warning: the trend indicates an attack is developing

References:
- Roberts, S.W. (1959). "Control Chart Tests Based on Geometric Moving Averages."
  Technometrics, 1(3), pp. 239-250. (EWMA theory)
- Liu, F.T., Ting, K.M., & Zhou, Z.H. (2008). "Isolation Forest."
  IEEE ICDM, pp. 413-422.
- Sperotto, A., et al. (2010). "An Overview of IP Flow-Based Intrusion Detection."
  IEEE Communications Surveys & Tutorials, 12(3), pp. 343-356.

Three-tier classification:
  NORMAL  : EWMA score is well within normal range
  WARNING : EWMA score is trending toward anomalous (EARLY PREDICTION)
  ATTACK  : Raw score is definitively anomalous
"""

import pandas as pd
import numpy as np
import os
import json
import joblib
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import warnings
warnings.filterwarnings('ignore')

BASE_DIR = "/opt/ssh-ai/pipeline"

with open(os.path.join(BASE_DIR, 'data', 'feature_cols.json'), 'r') as f:
    FEATURE_COLS = json.load(f)


class DynamicThresholdDetector:
    """
    EWMA-based dynamic threshold detector for early brute-force prediction.

    The key insight: instead of using a fixed threshold, we track the
    EXPONENTIALLY WEIGHTED MOVING AVERAGE of each IP's anomaly scores.
    When the EWMA trends downward (scores becoming more anomalous),
    we issue an early warning even before the raw score definitively
    crosses the attack boundary. This provides a genuine early prediction.
    """

    def __init__(self, model, scaler, alpha=0.3,
                 warning_quantile=0.05, attack_quantile=0.01):
        """
        Args:
            model: Trained anomaly detection model
            scaler: Fitted StandardScaler
            alpha: EWMA smoothing (0-1). Higher = more weight to recent scores
            warning_quantile: percentile of training scores for warning threshold
            attack_quantile: percentile of training scores for hard attack threshold
        """
        self.model = model
        self.scaler = scaler
        self.alpha = alpha
        self.warning_quantile = warning_quantile
        self.attack_quantile = attack_quantile

        self.warning_threshold = None
        self.attack_threshold = None
        self.score_mean = None
        self.score_std = None
        self.ip_states = {}

    def calibrate(self, X_train_scaled):
        """
        Calibrate thresholds from normal training data scores.
        Uses quantiles of the training score distribution.
        """
        scores = self.model.decision_function(X_train_scaled)
        self.score_mean = float(np.mean(scores))
        self.score_std = float(np.std(scores))

        # Warning threshold: percentile-based (e.g., 5th percentile of normal)
        self.warning_threshold = float(np.percentile(scores, self.warning_quantile * 100))
        # Attack threshold: stricter (e.g., 1st percentile of normal)
        self.attack_threshold = float(np.percentile(scores, self.attack_quantile * 100))

        print(f"  Calibration on {len(scores)} normal training samples:")
        print(f"    Score range: [{scores.min():.4f}, {scores.max():.4f}]")
        print(f"    Score mean: {self.score_mean:.4f}, std: {self.score_std:.4f}")
        print(f"    WARNING threshold (p{self.warning_quantile*100:.0f}): {self.warning_threshold:.4f}")
        print(f"    ATTACK threshold  (p{self.attack_quantile*100:.0f}): {self.attack_threshold:.4f}")

    def update_ip_state(self, ip, score):
        """Update EWMA state for a specific IP."""
        if ip not in self.ip_states:
            self.ip_states[ip] = {'ewma': score, 'count': 1}
        else:
            state = self.ip_states[ip]
            state['ewma'] = self.alpha * score + (1 - self.alpha) * state['ewma']
            state['count'] += 1

    def classify(self, raw_score, ip=None):
        """
        Three-tier classification using both raw score and EWMA:

        1. ATTACK: raw_score < attack_threshold
           → Definitive anomaly, immediate action needed
        2. WARNING: EWMA < warning_threshold (but raw score not yet at attack level)
           → EARLY PREDICTION: the trend is becoming anomalous
        3. NORMAL: neither condition met
        """
        # Update EWMA
        if ip:
            self.update_ip_state(ip, raw_score)

        # Tier 1: Hard attack boundary (raw score)
        if raw_score < self.attack_threshold:
            return 'attack', 'CRITICAL'

        # Tier 2: Early warning based on EWMA trend
        if ip and ip in self.ip_states:
            ewma = self.ip_states[ip]['ewma']
            if ewma < self.warning_threshold:
                return 'warning', 'WARNING'

        # Tier 3: Normal
        return 'normal', 'OK'

    def predict_batch(self, X_raw, ips=None):
        """Predict for batch. X_raw is UNSCALED features."""
        X_scaled = self.scaler.transform(X_raw)
        scores = self.model.decision_function(X_scaled)
        results = []

        for i, score in enumerate(scores):
            ip = ips[i] if ips is not None else None
            label, alert_level = self.classify(float(score), ip)
            results.append({
                'label': label,
                'score': float(score),
                'alert_level': alert_level,
                'ewma': self.ip_states.get(ip, {}).get('ewma', float(score)) if ip else float(score),
            })

        return results


def prepare_data():
    """Load data with same splits as training (time-based)."""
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

    honeypot_attack = honeypot_features[honeypot_features['label'] == 'attack']
    hp_sorted = honeypot_attack.sort_values('window_start').reset_index(drop=True)
    hp_mid = len(hp_sorted) // 2
    hp_val_pool = hp_sorted.iloc[:hp_mid]
    hp_test_pool = hp_sorted.iloc[hp_mid:]

    val_attack = hp_val_pool.sample(n=min(len(sim_val)*3, len(hp_val_pool)), random_state=42)
    test_attack = hp_test_pool.sample(n=min(len(sim_test)*3, len(hp_test_pool)), random_state=99)

    val_set = pd.concat([sim_val, val_attack], ignore_index=True)
    test_set = pd.concat([sim_test, test_attack], ignore_index=True)

    return sim_train, val_set, test_set


def main():
    print("=" * 60)
    print("STEP 5: Dynamic Threshold for Early Prediction")
    print("=" * 60)

    sim_train, val_set, test_set = prepare_data()

    scaler = joblib.load(os.path.join(BASE_DIR, 'models', 'scaler.pkl'))
    if_model = joblib.load(os.path.join(BASE_DIR, 'models', 'isolation_forest_model.pkl'))
    X_train_scaled = scaler.transform(sim_train[FEATURE_COLS].values)

    # Tune dynamic threshold on VALIDATION set
    print("\n" + "=" * 60)
    print("TUNING DYNAMIC THRESHOLD ON VALIDATION SET")
    print("=" * 60)

    X_val = val_set[FEATURE_COLS].values
    y_val = val_set['label'].values
    ips_val = val_set['ip'].values

    configs = [
        {'alpha': 0.2, 'wq': 0.05, 'aq': 0.01},
        {'alpha': 0.3, 'wq': 0.05, 'aq': 0.01},
        {'alpha': 0.3, 'wq': 0.03, 'aq': 0.005},
        {'alpha': 0.4, 'wq': 0.05, 'aq': 0.01},
        {'alpha': 0.5, 'wq': 0.05, 'aq': 0.01},
        {'alpha': 0.3, 'wq': 0.10, 'aq': 0.02},
        {'alpha': 0.5, 'wq': 0.03, 'aq': 0.005},
    ]

    best_f1 = 0
    best_config = None

    for cfg in configs:
        detector = DynamicThresholdDetector(
            if_model, scaler,
            alpha=cfg['alpha'],
            warning_quantile=cfg['wq'],
            attack_quantile=cfg['aq']
        )
        detector.calibrate(X_train_scaled)

        preds = detector.predict_batch(X_val, ips_val)
        y_pred = ['attack' if r['label'] in ('attack', 'warning') else 'normal' for r in preds]

        f1 = f1_score(y_val, y_pred, pos_label='attack', zero_division=0)
        rec = recall_score(y_val, y_pred, pos_label='attack', zero_division=0)
        prec = precision_score(y_val, y_pred, pos_label='attack', zero_division=0)
        warnings_count = sum(1 for r in preds if r['label'] == 'warning')
        attacks_count = sum(1 for r in preds if r['label'] == 'attack')

        print(f"  alpha={cfg['alpha']}, wq={cfg['wq']}, aq={cfg['aq']}: "
              f"F1={f1:.4f}, Rec={rec:.4f}, Prec={prec:.4f}, "
              f"Warnings={warnings_count}, Attacks={attacks_count}")

        if f1 > best_f1:
            best_f1 = f1
            best_config = cfg

    print(f"\nBest config (on validation): {best_config} (F1={best_f1:.4f})")

    # Final evaluation on HELD-OUT TEST SET
    print("\n" + "=" * 60)
    print("FINAL EVALUATION ON HELD-OUT TEST SET")
    print("=" * 60)

    detector = DynamicThresholdDetector(
        if_model, scaler,
        alpha=best_config['alpha'],
        warning_quantile=best_config['wq'],
        attack_quantile=best_config['aq']
    )
    detector.calibrate(X_train_scaled)

    X_test = test_set[FEATURE_COLS].values
    y_test = test_set['label'].values
    ips_test = test_set['ip'].values

    # Sort test set by IP and time for proper EWMA behavior
    test_sorted = test_set.sort_values(['ip', 'window_start']).reset_index(drop=True)
    X_test_sorted = test_sorted[FEATURE_COLS].values
    y_test_sorted = test_sorted['label'].values
    ips_test_sorted = test_sorted['ip'].values

    preds = detector.predict_batch(X_test_sorted, ips_test_sorted)

    pred_labels = [r['label'] for r in preds]
    y_pred_binary = ['attack' if l in ('attack', 'warning') else 'normal' for l in pred_labels]

    print(f"\nPrediction distribution:")
    print(f"  Normal:  {pred_labels.count('normal')}")
    print(f"  Warning: {pred_labels.count('warning')} (EARLY PREDICTIONS)")
    print(f"  Attack:  {pred_labels.count('attack')}")

    acc = accuracy_score(y_test_sorted, y_pred_binary)
    prec = precision_score(y_test_sorted, y_pred_binary, pos_label='attack', zero_division=0)
    rec = recall_score(y_test_sorted, y_pred_binary, pos_label='attack', zero_division=0)
    f1 = f1_score(y_test_sorted, y_pred_binary, pos_label='attack', zero_division=0)
    cm = confusion_matrix(y_test_sorted, y_pred_binary, labels=['normal', 'attack'])
    tn, fp, fn, tp = cm.ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0

    print(f"\nMetrics (warning+attack = positive):")
    print(f"  Accuracy:  {acc:.4f}")
    print(f"  Precision: {prec:.4f}")
    print(f"  Recall:    {rec:.4f}")
    print(f"  F1-Score:  {f1:.4f}")
    print(f"  FPR:       {fpr:.4f}")
    print(f"  TP={tp}, TN={tn}, FP={fp}, FN={fn}")

    # Early warning analysis
    print("\n" + "=" * 60)
    print("EARLY WARNING ANALYSIS")
    print("=" * 60)

    attack_idx = np.where(np.array(y_test_sorted) == 'attack')[0]
    total_attacks = len(attack_idx)
    early_warnings = sum(1 for i in attack_idx if pred_labels[i] == 'warning')
    confirmed_attacks = sum(1 for i in attack_idx if pred_labels[i] == 'attack')
    missed_attacks = sum(1 for i in attack_idx if pred_labels[i] == 'normal')

    # False warnings: normal samples flagged as warning
    normal_idx = np.where(np.array(y_test_sorted) == 'normal')[0]
    false_warnings = sum(1 for i in normal_idx if pred_labels[i] == 'warning')

    print(f"  Total actual attacks: {total_attacks}")
    print(f"  Caught as EARLY WARNING: {early_warnings} ({early_warnings/total_attacks*100:.1f}%)")
    print(f"  Caught as CONFIRMED ATTACK: {confirmed_attacks} ({confirmed_attacks/total_attacks*100:.1f}%)")
    print(f"  Missed (False Negative): {missed_attacks} ({missed_attacks/total_attacks*100:.1f}%)")
    detected = early_warnings + confirmed_attacks
    if detected > 0:
        print(f"  Early prediction rate: {early_warnings/detected*100:.1f}% of detected attacks were predicted early")
    print(f"\n  False warnings on normal traffic: {false_warnings}/{len(normal_idx)} ({false_warnings/len(normal_idx)*100:.1f}%)")

    # Save config
    detector_config = {
        'model_type': 'Isolation Forest',
        'alpha': best_config['alpha'],
        'warning_quantile': best_config['wq'],
        'attack_quantile': best_config['aq'],
        'warning_threshold': detector.warning_threshold,
        'attack_threshold': detector.attack_threshold,
        'score_mean': detector.score_mean,
        'score_std': detector.score_std,
        'feature_cols': FEATURE_COLS,
    }
    with open(os.path.join(BASE_DIR, 'models', 'dynamic_threshold_config.json'), 'w') as f:
        json.dump(detector_config, f, indent=2)

    # Chart
    print("\nGenerating charts...")
    scores_list = [r['score'] for r in preds]
    ewma_list = [r['ewma'] for r in preds]

    fig, axes = plt.subplots(2, 1, figsize=(14, 10))

    # Plot 1: Raw scores colored by actual label
    colors_actual = ['red' if y == 'attack' else 'blue' for y in y_test_sorted]
    axes[0].scatter(range(len(scores_list)), scores_list, c=colors_actual, alpha=0.3, s=5)
    axes[0].axhline(y=detector.warning_threshold, color='orange', linestyle='--',
                    label=f'Warning Threshold ({detector.warning_threshold:.4f})', linewidth=1.5)
    axes[0].axhline(y=detector.attack_threshold, color='red', linestyle='--',
                    label=f'Attack Threshold ({detector.attack_threshold:.4f})', linewidth=1.5)
    axes[0].set_ylabel('Anomaly Score', fontsize=12)
    axes[0].set_title('Anomaly Scores: Blue=Normal, Red=Attack', fontsize=13, fontweight='bold')
    axes[0].legend(fontsize=10)
    axes[0].grid(alpha=0.3)

    # Plot 2: EWMA scores for sample attack IP
    attack_ips = test_sorted[test_sorted['label'] == 'attack']['ip'].value_counts()
    if len(attack_ips) > 0:
        sample_ip = attack_ips.index[0]
        ip_mask = test_sorted['ip'] == sample_ip
        ip_idx = [i for i in range(len(preds)) if ip_mask.iloc[i]]
        ip_scores = [scores_list[i] for i in ip_idx]
        ip_ewma = [ewma_list[i] for i in ip_idx]
        ip_pred_labels = [pred_labels[i] for i in ip_idx]

        colors_pred = ['green' if l == 'normal' else ('orange' if l == 'warning' else 'red')
                       for l in ip_pred_labels]

        axes[1].plot(range(len(ip_scores)), ip_scores, 'b-', alpha=0.4, label='Raw Score')
        axes[1].plot(range(len(ip_ewma)), ip_ewma, 'k-', linewidth=2, label='EWMA')
        axes[1].scatter(range(len(ip_scores)), ip_scores, c=colors_pred, s=40, zorder=5)
        axes[1].axhline(y=detector.warning_threshold, color='orange', linestyle='--',
                        label='Warning Threshold', linewidth=1.5)
        axes[1].axhline(y=detector.attack_threshold, color='red', linestyle='--',
                        label='Attack Threshold', linewidth=1.5)
        axes[1].set_xlabel('Event Window Index', fontsize=12)
        axes[1].set_ylabel('Score', fontsize=12)
        axes[1].set_title(f'EWMA Trend for IP: {sample_ip}\n'
                          f'(Green=Normal, Orange=Early Warning, Red=Attack)',
                          fontsize=13, fontweight='bold')
        axes[1].legend(fontsize=9)
        axes[1].grid(alpha=0.3)

    plt.tight_layout()
    plt.savefig(os.path.join(BASE_DIR, 'charts', '07_dynamic_threshold.png'), dpi=150)
    plt.close()

    print(f"Charts saved. Config saved to models/dynamic_threshold_config.json")
    return detector, best_config


if __name__ == '__main__':
    detector, best_config = main()
