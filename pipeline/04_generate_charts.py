#!/usr/bin/env python3
"""
Step 4: Generate comparison charts and visualizations.
- Multi-phase evaluation charts (per-phase + average)
- Confusion matrices
- ROC curves + Precision-Recall curves
- Feature importance
- Summary table
"""

import pandas as pd
import numpy as np
import os
import json
import joblib
from sklearn.metrics import (
    confusion_matrix, roc_curve, auc,
    precision_recall_curve, average_precision_score, roc_auc_score
)
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import seaborn as sns
import warnings
warnings.filterwarnings('ignore')

BASE_DIR = "/opt/ssh-ai/pipeline"
CHARTS_DIR = os.path.join(BASE_DIR, 'charts')

with open(os.path.join(BASE_DIR, 'data', 'feature_cols.json'), 'r') as f:
    FEATURE_COLS = json.load(f)

with open(os.path.join(BASE_DIR, 'data', 'model_metrics.json'), 'r') as f:
    avg_metrics = json.load(f)

with open(os.path.join(BASE_DIR, 'data', 'phase_results.json'), 'r') as f:
    phase_results = json.load(f)


def prepare_test_data():
    """Recreate the 1:1 balanced test set for ROC/PR curves and confusion matrices."""
    sim_features = pd.read_csv(os.path.join(BASE_DIR, 'data', 'simulation_features.csv'),
                               parse_dates=['window_start'])
    honeypot_features = pd.read_csv(os.path.join(BASE_DIR, 'data', 'honeypot_features.csv'),
                                    parse_dates=['window_start'])

    sim_sorted = sim_features.sort_values('window_start').reset_index(drop=True)
    n = len(sim_sorted)
    train_end = int(n * 0.70)
    sim_train = sim_sorted.iloc[:train_end]
    sim_test = sim_sorted.iloc[int(n * 0.85):]

    honeypot_attack = honeypot_features[honeypot_features['label'] == 'attack']
    hp_sorted = honeypot_attack.sort_values('window_start').reset_index(drop=True)
    hp_test_pool = hp_sorted.iloc[len(hp_sorted) // 2:]

    # 1:1 for curves
    attack_count = min(len(sim_test), len(hp_test_pool))
    hp_sample = hp_test_pool.sample(n=attack_count, random_state=42)
    test_set = pd.concat([sim_test, hp_sample], ignore_index=True)

    scaler = joblib.load(os.path.join(BASE_DIR, 'models', 'scaler.pkl'))
    X_test = scaler.transform(test_set[FEATURE_COLS].values)
    y_test = test_set['label'].values

    return X_test, y_test, sim_train, scaler


def main():
    print("Generating charts...")
    os.makedirs(CHARTS_DIR, exist_ok=True)

    X_test, y_test, sim_train, scaler = prepare_test_data()
    X_train = scaler.transform(sim_train[FEATURE_COLS].values)

    models = {
        'Isolation Forest': joblib.load(os.path.join(BASE_DIR, 'models', 'isolation_forest_model.pkl')),
        'One-Class SVM': joblib.load(os.path.join(BASE_DIR, 'models', 'one_class_svm_model.pkl')),
        'LOF': joblib.load(os.path.join(BASE_DIR, 'models', 'lof_model.pkl')),
    }

    colors = {'Isolation Forest': '#2196F3', 'One-Class SVM': '#FF9800', 'LOF': '#4CAF50'}
    y_binary = np.where(y_test == 'attack', 1, 0)

    # ===================================================================
    # 1. AVERAGE METRICS across all phases (main comparison chart)
    # ===================================================================
    print("  [1/8] Average metrics bar chart...")
    metric_names = ['AUC-ROC', 'AUC-PR', 'F1-Score', 'Precision', 'Recall']
    fig, ax = plt.subplots(figsize=(14, 6))
    x = np.arange(len(metric_names))
    width = 0.25

    for i, (name, color) in enumerate(colors.items()):
        values = [avg_metrics[name][m] for m in metric_names]
        bars = ax.bar(x + i * width, values, width, label=name, color=color, edgecolor='white')
        for bar, val in zip(bars, values):
            ax.text(bar.get_x() + bar.get_width() / 2., bar.get_height() + 0.005,
                    f'{val:.4f}', ha='center', va='bottom', fontsize=8, fontweight='bold')

    ax.set_ylabel('Score', fontsize=12)
    ax.set_title('Average Performance Across 5 Evaluation Phases\n'
                 '(1:1, 1:3, 3:1, 10:1, 20:1 ratios)', fontsize=14, fontweight='bold')
    ax.set_xticks(x + width)
    ax.set_xticklabels(metric_names, fontsize=11)
    ax.legend(fontsize=11)
    ax.set_ylim(0.75, 1.05)
    ax.grid(axis='y', alpha=0.3)
    plt.tight_layout()
    plt.savefig(os.path.join(CHARTS_DIR, '01_average_metrics.png'), dpi=150)
    plt.close()

    # ===================================================================
    # 2. Per-phase comparison (multi-panel line chart)
    # ===================================================================
    print("  [2/8] Per-phase performance charts...")
    phases = list(phase_results.keys())
    phase_labels = [p.split(' ')[0] for p in phases]  # "1:1", "1:3", etc.

    fig, axes = plt.subplots(1, 3, figsize=(18, 6))
    metric_to_plot = ['AUC-PR', 'F1-Score', 'Precision']
    titles = ['AUC-PR per Phase', 'F1-Score per Phase', 'Precision per Phase']

    for ax, mk, title in zip(axes, metric_to_plot, titles):
        for name, color in colors.items():
            values = [phase_results[p][name][mk] for p in phases]
            ax.plot(phase_labels, values, 'o-', label=name, color=color, linewidth=2, markersize=8)
        ax.set_xlabel('Test Ratio (Normal:Attack)', fontsize=11)
        ax.set_ylabel(mk, fontsize=11)
        ax.set_title(title, fontsize=12, fontweight='bold')
        ax.legend(fontsize=9)
        ax.grid(alpha=0.3)

    plt.suptitle('Model Performance per Evaluation Phase', fontsize=14, fontweight='bold', y=1.02)
    plt.tight_layout()
    plt.savefig(os.path.join(CHARTS_DIR, '02_per_phase_performance.png'), dpi=150, bbox_inches='tight')
    plt.close()

    # ===================================================================
    # 3. Confusion matrices (1:1 balanced for clarity)
    # ===================================================================
    print("  [3/8] Confusion matrices (1:1 balanced)...")
    fig, axes = plt.subplots(1, 3, figsize=(18, 5))
    for idx, (name, model) in enumerate(models.items()):
        y_pred = np.where(model.predict(X_test) == 1, 'normal', 'attack')
        cm = confusion_matrix(y_test, y_pred, labels=['normal', 'attack'])

        sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', ax=axes[idx],
                    xticklabels=['Normal', 'Attack'], yticklabels=['Normal', 'Attack'],
                    annot_kws={'size': 14})
        axes[idx].set_title(f'{name}', fontsize=13, fontweight='bold')
        axes[idx].set_ylabel('Actual', fontsize=11)
        axes[idx].set_xlabel('Predicted', fontsize=11)

    plt.suptitle('Confusion Matrices (Phase 1: 1:1 Balanced)', fontsize=15, fontweight='bold', y=1.02)
    plt.tight_layout()
    plt.savefig(os.path.join(CHARTS_DIR, '03_confusion_matrices.png'), dpi=150, bbox_inches='tight')
    plt.close()

    # ===================================================================
    # 4. ROC curves
    # ===================================================================
    print("  [4/8] ROC curves...")
    fig, ax = plt.subplots(figsize=(8, 8))
    for name, model in models.items():
        scores = model.decision_function(X_test)
        fpr_curve, tpr_curve, _ = roc_curve(y_binary, -scores)
        roc_auc = auc(fpr_curve, tpr_curve)
        ax.plot(fpr_curve, tpr_curve, label=f'{name} (AUC = {roc_auc:.4f})',
                color=colors[name], linewidth=2)

    ax.plot([0, 1], [0, 1], 'k--', alpha=0.5, linewidth=1)
    ax.set_xlabel('False Positive Rate', fontsize=12)
    ax.set_ylabel('True Positive Rate', fontsize=12)
    ax.set_title('ROC Curves Comparison', fontsize=14, fontweight='bold')
    ax.legend(fontsize=11, loc='lower right')
    ax.grid(alpha=0.3)
    plt.tight_layout()
    plt.savefig(os.path.join(CHARTS_DIR, '04_roc_curves.png'), dpi=150)
    plt.close()

    # ===================================================================
    # 5. Precision-Recall curves
    # ===================================================================
    print("  [5/8] Precision-Recall curves...")
    fig, ax = plt.subplots(figsize=(8, 8))
    for name, model in models.items():
        scores = model.decision_function(X_test)
        prec_curve, rec_curve, _ = precision_recall_curve(y_binary, -scores)
        ap = average_precision_score(y_binary, -scores)
        ax.plot(rec_curve, prec_curve, label=f'{name} (AP = {ap:.4f})',
                color=colors[name], linewidth=2)

    ax.set_xlabel('Recall', fontsize=12)
    ax.set_ylabel('Precision', fontsize=12)
    ax.set_title('Precision-Recall Curves', fontsize=14, fontweight='bold')
    ax.legend(fontsize=11, loc='lower left')
    ax.grid(alpha=0.3)
    ax.set_xlim([0, 1.05])
    ax.set_ylim([0, 1.05])
    plt.tight_layout()
    plt.savefig(os.path.join(CHARTS_DIR, '05_precision_recall_curves.png'), dpi=150)
    plt.close()

    # ===================================================================
    # 6. Feature importance
    # ===================================================================
    print("  [6/8] Feature importance (Isolation Forest)...")
    if_model = models['Isolation Forest']
    base_scores = if_model.decision_function(X_test)
    importances = []
    for i, feat in enumerate(FEATURE_COLS):
        X_perm = X_test.copy()
        np.random.seed(42)
        X_perm[:, i] = np.random.permutation(X_perm[:, i])
        perm_scores = if_model.decision_function(X_perm)
        imp = np.mean(np.abs(base_scores - perm_scores))
        importances.append(imp)

    importance_df = pd.DataFrame({
        'Feature': FEATURE_COLS, 'Importance': importances
    }).sort_values('Importance', ascending=True)

    fig, ax = plt.subplots(figsize=(10, 7))
    ax.barh(importance_df['Feature'], importance_df['Importance'], color='#2196F3', edgecolor='white')
    ax.set_xlabel('Importance (Permutation-based)', fontsize=12)
    ax.set_title('Feature Importance - Isolation Forest', fontsize=14, fontweight='bold')
    ax.grid(axis='x', alpha=0.3)
    plt.tight_layout()
    plt.savefig(os.path.join(CHARTS_DIR, '06_feature_importance.png'), dpi=150)
    plt.close()
    importance_df.to_csv(os.path.join(BASE_DIR, 'data', 'feature_importance.csv'), index=False)

    # ===================================================================
    # 7. AUC-PR heatmap (phase x model)
    # ===================================================================
    print("  [7/8] AUC-PR heatmap...")
    model_names = list(models.keys())
    heatmap_data = []
    for phase in phases:
        row = [phase_results[phase][m]['AUC-PR'] for m in model_names]
        heatmap_data.append(row)

    fig, ax = plt.subplots(figsize=(10, 6))
    hm_df = pd.DataFrame(heatmap_data, index=[p.split('(')[0].strip() for p in phases], columns=model_names)
    sns.heatmap(hm_df, annot=True, fmt='.4f', cmap='YlOrRd_r', ax=ax,
                vmin=0.5, vmax=1.0, annot_kws={'size': 12})
    ax.set_title('AUC-PR Across Evaluation Phases\n(Lower values = harder scenario)',
                 fontsize=14, fontweight='bold')
    ax.set_ylabel('Phase (Normal:Attack ratio)', fontsize=11)
    plt.tight_layout()
    plt.savefig(os.path.join(CHARTS_DIR, '07_aucpr_heatmap.png'), dpi=150)
    plt.close()

    # ===================================================================
    # 8. Summary table
    # ===================================================================
    print("  [8/8] Summary table...")
    fig, ax = plt.subplots(figsize=(16, 5))
    ax.axis('off')

    headers = ['Model', 'AUC-ROC', 'AUC-PR', 'F1-Score', 'Precision', 'Recall', 'FPR']
    table_data = []
    for name in model_names:
        m = avg_metrics[name]
        table_data.append([
            name, f"{m['AUC-ROC']:.4f}", f"{m['AUC-PR']:.4f}",
            f"{m['F1-Score']:.4f}", f"{m['Precision']:.4f}",
            f"{m['Recall']:.4f}", f"{m['FPR']:.4f}",
        ])

    table = ax.table(cellText=table_data, colLabels=headers, cellLoc='center', loc='center')
    table.auto_set_font_size(False)
    table.set_fontsize(11)
    table.scale(1.2, 1.8)

    for j in range(len(headers)):
        table[0, j].set_facecolor('#2196F3')
        table[0, j].set_text_props(color='white', fontweight='bold')

    best_idx = max(range(len(model_names)),
                   key=lambda i: avg_metrics[model_names[i]]['AUC-ROC'])
    for j in range(len(headers)):
        table[best_idx + 1, j].set_facecolor('#E3F2FD')

    ax.set_title('Average Model Performance (Across 5 Phases: 1:1, 1:3, 3:1, 10:1, 20:1)',
                 fontsize=14, fontweight='bold', pad=20)
    plt.tight_layout()
    plt.savefig(os.path.join(CHARTS_DIR, '08_summary_table.png'), dpi=150, bbox_inches='tight')
    plt.close()

    print(f"\nAll charts saved to {CHARTS_DIR}/")
    for f in sorted(os.listdir(CHARTS_DIR)):
        if f.endswith('.png') and f[:2].isdigit():
            print(f"  {f}")

    print("\n" + "=" * 60)
    print("FEATURE IMPORTANCE RANKING (Isolation Forest)")
    print("=" * 60)
    for _, row in importance_df.sort_values('Importance', ascending=False).iterrows():
        print(f"  {row['Feature']:30s} : {row['Importance']:.6f}")


if __name__ == '__main__':
    main()
