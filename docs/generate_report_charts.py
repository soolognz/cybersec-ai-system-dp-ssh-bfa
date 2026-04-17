#!/usr/bin/env python3
"""Generate professional comparison charts for capstone report."""

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import matplotlib.gridspec as gridspec
import numpy as np
import seaborn as sns
import os

OUTPUT_DIR = "/opt/ssh-ai/pipeline/charts/report"
os.makedirs(OUTPUT_DIR, exist_ok=True)

# ============================================================
# DATA
# ============================================================
models = ['Isolation Forest', 'One-Class SVM', 'LOF']
model_short = ['IF', 'OC-SVM', 'LOF']
colors = ['#2196F3', '#FF5722', '#4CAF50']  # Blue, Red, Green
colors_light = ['#BBDEFB', '#FFCCBC', '#C8E6C9']

# Overall metrics
metrics_overall = {
    'AUC-ROC':   [0.9832, 0.9989, 0.9963],
    'AUC-PR':    [0.8238, 0.9893, 0.9624],
    'F1-Score':  [0.9239, 0.9540, 0.9592],
    'Precision': [0.8693, 0.9161, 0.9250],
    'Recall':    [0.9979, 0.9998, 0.9998],
    'Accuracy':  [0.9812, 0.9899, 0.9911],
}

# FPR
fpr_vals = [0.0258, 0.0148, 0.0129]

# Phase results - F1
phase_labels = ['1:1\n(Cân bằng)', '1:3\n(Nhiều tấn công)', '3:1\n(Nhiều bình thường)', '10:1\n(Thực tế)', '20:1\n(Cực đoan)']
f1_phases = {
    'IF':     [0.9854, 0.9923, 0.9626, 0.8852, 0.7941],
    'OC-SVM': [0.9927, 0.9969, 0.9783, 0.9310, 0.8710],
    'LOF':    [0.9936, 0.9972, 0.9809, 0.9391, 0.8852],
}

# Phase results - AUC-ROC
auc_phases = {
    'IF':     [0.9834, 0.9833, 0.9832, 0.9831, 0.9833],
    'OC-SVM': [0.9991, 0.9985, 0.9991, 0.9990, 0.9988],
    'LOF':    [0.9966, 0.9958, 0.9966, 0.9965, 0.9962],
}

# Phase results - Precision
prec_phases = {
    'IF':     [0.9747, 0.9914, 0.9278, 0.7941, 0.6585],
    'OC-SVM': [0.9855, 0.9951, 0.9574, 0.8710, 0.7714],
    'LOF':    [0.9872, 0.9957, 0.9626, 0.8852, 0.7941],
}

# AUC-PR by anomaly ratio
anomaly_ratios = ['2%', '5%', '10%', '20%', '50%']
aucpr_ratio = {
    'IF':     [0.3580, 0.5850, 0.7282, 0.8578, 0.9582],
    'OC-SVM': [0.9255, 0.9693, 0.9866, 0.9949, 0.9988],
    'LOF':    [0.7794, 0.8936, 0.9510, 0.9783, 0.9945],
}

# Confusion matrix at 1:1 phase
cm_data = {
    'IF':     {'TP': 540, 'TN': 528, 'FP': 14, 'FN': 2},
    'OC-SVM': {'TP': 542, 'TN': 534, 'FP': 8,  'FN': 0},
    'LOF':    {'TP': 542, 'TN': 535, 'FP': 7,  'FN': 0},
}

plt.rcParams.update({
    'font.size': 12,
    'axes.titlesize': 14,
    'axes.labelsize': 12,
    'xtick.labelsize': 11,
    'ytick.labelsize': 11,
    'legend.fontsize': 11,
    'figure.dpi': 200,
    'savefig.dpi': 200,
    'savefig.bbox': 'tight',
    'savefig.pad_inches': 0.2,
})

# ============================================================
# CHART 1: Overall Metrics Comparison (Grouped Bar)
# ============================================================
fig, ax = plt.subplots(figsize=(14, 7))
metric_names = list(metrics_overall.keys())
x = np.arange(len(metric_names))
width = 0.25

for i, (model, color) in enumerate(zip(model_short, colors)):
    vals = [metrics_overall[m][i] for m in metric_names]
    bars = ax.bar(x + i * width, vals, width, label=model, color=color, edgecolor='white', linewidth=0.8)
    for bar, val in zip(bars, vals):
        ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.003,
                f'{val:.4f}', ha='center', va='bottom', fontsize=9, fontweight='bold')

ax.set_ylabel('Score')
ax.set_title('So sánh hiệu năng tổng thể của 3 mô hình phát hiện bất thường', fontsize=15, fontweight='bold', pad=15)
ax.set_xticks(x + width)
ax.set_xticklabels(metric_names, fontsize=12)
ax.set_ylim(0.78, 1.025)
ax.legend(loc='lower left', framealpha=0.9, fontsize=12)
ax.grid(axis='y', alpha=0.3, linestyle='--')
ax.spines['top'].set_visible(False)
ax.spines['right'].set_visible(False)
fig.savefig(f'{OUTPUT_DIR}/01_overall_metrics_comparison.png')
plt.close()
print("✓ Chart 1: Overall metrics comparison")

# ============================================================
# CHART 2: Confusion Matrices
# ============================================================
fig, axes = plt.subplots(1, 3, figsize=(18, 5.5))
fig.suptitle('Ma trận nhầm lẫn (Confusion Matrix) — Kịch bản 1:1 (Cân bằng)', fontsize=15, fontweight='bold', y=1.02)

for idx, (name, short, color, ax) in enumerate(zip(models, model_short, colors, axes)):
    d = cm_data[short]
    cm = np.array([[d['TN'], d['FP']], [d['FN'], d['TP']]])
    total = cm.sum()

    sns.heatmap(cm, annot=False, fmt='d', cmap='Blues' if idx == 0 else ('Oranges' if idx == 1 else 'Greens'),
                xticklabels=['Normal', 'Attack'], yticklabels=['Normal', 'Attack'],
                ax=ax, cbar=False, linewidths=2, linecolor='white',
                vmin=0, vmax=542)

    for i in range(2):
        for j in range(2):
            val = cm[i][j]
            pct = val / total * 100
            label_map = {(0,0): 'TN', (0,1): 'FP', (1,0): 'FN', (1,1): 'TP'}
            text_color = 'white' if val > 200 else 'black'
            ax.text(j + 0.5, i + 0.35, f'{label_map[(i,j)]} = {val}', ha='center', va='center',
                    fontsize=14, fontweight='bold', color=text_color)
            ax.text(j + 0.5, i + 0.65, f'({pct:.1f}%)', ha='center', va='center',
                    fontsize=11, color=text_color)

    ax.set_xlabel('Dự đoán (Predicted)', fontsize=12)
    ax.set_ylabel('Thực tế (Actual)', fontsize=12)
    ax.set_title(f'{name}', fontsize=13, fontweight='bold', pad=10)

plt.tight_layout()
fig.savefig(f'{OUTPUT_DIR}/02_confusion_matrices.png')
plt.close()
print("✓ Chart 2: Confusion matrices")

# ============================================================
# CHART 3: F1-Score across phases (Line chart)
# ============================================================
fig, ax = plt.subplots(figsize=(12, 7))
x = np.arange(len(phase_labels))

for short, color, marker in zip(['IF', 'OC-SVM', 'LOF'], colors, ['o', 's', '^']):
    vals = f1_phases[short]
    ax.plot(x, vals, color=color, marker=marker, markersize=10, linewidth=2.5, label=short, zorder=5)
    for xi, val in zip(x, vals):
        ax.annotate(f'{val:.4f}', (xi, val), textcoords="offset points",
                   xytext=(0, 12), ha='center', fontsize=9, fontweight='bold', color=color)

ax.set_xticks(x)
ax.set_xticklabels(phase_labels, fontsize=11)
ax.set_ylabel('F1-Score', fontsize=13)
ax.set_title('F1-Score theo các kịch bản tỉ lệ Normal:Attack', fontsize=15, fontweight='bold', pad=15)
ax.set_ylim(0.75, 1.01)
ax.legend(fontsize=12, loc='lower left')
ax.grid(True, alpha=0.3, linestyle='--')
ax.spines['top'].set_visible(False)
ax.spines['right'].set_visible(False)
ax.fill_between(x, 0.75, [min(f1_phases['IF'][i], f1_phases['OC-SVM'][i], f1_phases['LOF'][i]) for i in range(5)],
                alpha=0.05, color='red')
fig.savefig(f'{OUTPUT_DIR}/03_f1_across_phases.png')
plt.close()
print("✓ Chart 3: F1 across phases")

# ============================================================
# CHART 4: AUC-PR Sensitivity to Anomaly Ratio
# ============================================================
fig, ax = plt.subplots(figsize=(12, 7))
x = np.arange(len(anomaly_ratios))

for short, color, marker in zip(['IF', 'OC-SVM', 'LOF'], colors, ['o', 's', '^']):
    vals = aucpr_ratio[short]
    ax.plot(x, vals, color=color, marker=marker, markersize=10, linewidth=2.5, label=short, zorder=5)
    for xi, val in zip(x, vals):
        ax.annotate(f'{val:.4f}', (xi, val), textcoords="offset points",
                   xytext=(0, 12), ha='center', fontsize=9, fontweight='bold', color=color)

ax.set_xticks(x)
ax.set_xticklabels(anomaly_ratios, fontsize=12)
ax.set_xlabel('Tỉ lệ bất thường trong tập test', fontsize=13)
ax.set_ylabel('AUC-PR', fontsize=13)
ax.set_title('Độ nhạy AUC-PR theo tỉ lệ bất thường (Anomaly Ratio Sensitivity)', fontsize=15, fontweight='bold', pad=15)
ax.set_ylim(0.25, 1.08)
ax.legend(fontsize=12, loc='lower right')
ax.grid(True, alpha=0.3, linestyle='--')
ax.spines['top'].set_visible(False)
ax.spines['right'].set_visible(False)
fig.savefig(f'{OUTPUT_DIR}/04_aucpr_sensitivity.png')
plt.close()
print("✓ Chart 4: AUC-PR sensitivity")

# ============================================================
# CHART 5: Precision across phases
# ============================================================
fig, ax = plt.subplots(figsize=(12, 7))
x = np.arange(len(phase_labels))

for short, color, marker in zip(['IF', 'OC-SVM', 'LOF'], colors, ['o', 's', '^']):
    vals = prec_phases[short]
    ax.plot(x, vals, color=color, marker=marker, markersize=10, linewidth=2.5, label=short, zorder=5)
    for xi, val in zip(x, vals):
        ax.annotate(f'{val:.4f}', (xi, val), textcoords="offset points",
                   xytext=(0, 12), ha='center', fontsize=9, fontweight='bold', color=color)

ax.set_xticks(x)
ax.set_xticklabels(phase_labels, fontsize=11)
ax.set_ylabel('Precision', fontsize=13)
ax.set_title('Precision theo các kịch bản tỉ lệ Normal:Attack', fontsize=15, fontweight='bold', pad=15)
ax.set_ylim(0.60, 1.03)
ax.legend(fontsize=12, loc='lower left')
ax.grid(True, alpha=0.3, linestyle='--')
ax.spines['top'].set_visible(False)
ax.spines['right'].set_visible(False)
fig.savefig(f'{OUTPUT_DIR}/05_precision_across_phases.png')
plt.close()
print("✓ Chart 5: Precision across phases")

# ============================================================
# CHART 6: Radar Chart
# ============================================================
fig, ax = plt.subplots(figsize=(9, 9), subplot_kw=dict(polar=True))
radar_metrics = ['AUC-ROC', 'AUC-PR', 'F1-Score', 'Precision', 'Recall', '1 - FPR']
radar_data = {
    'IF':     [0.9832, 0.8238, 0.9239, 0.8693, 0.9979, 1 - 0.0258],
    'OC-SVM': [0.9989, 0.9893, 0.9540, 0.9161, 0.9998, 1 - 0.0148],
    'LOF':    [0.9963, 0.9624, 0.9592, 0.9250, 0.9998, 1 - 0.0129],
}

angles = np.linspace(0, 2 * np.pi, len(radar_metrics), endpoint=False).tolist()
angles += angles[:1]

for short, color, color_l in zip(['IF', 'OC-SVM', 'LOF'], colors, colors_light):
    vals = radar_data[short] + radar_data[short][:1]
    ax.plot(angles, vals, color=color, linewidth=2.5, label=short, marker='o', markersize=7)
    ax.fill(angles, vals, alpha=0.1, color=color)

ax.set_xticks(angles[:-1])
ax.set_xticklabels(radar_metrics, fontsize=12, fontweight='bold')
ax.set_ylim(0.78, 1.01)
ax.set_yticks([0.80, 0.85, 0.90, 0.95, 1.00])
ax.set_yticklabels(['0.80', '0.85', '0.90', '0.95', '1.00'], fontsize=9, color='gray')
ax.set_title('Biểu đồ Radar — So sánh đa chiều 3 mô hình', fontsize=15, fontweight='bold', pad=25)
ax.legend(loc='lower right', bbox_to_anchor=(1.15, -0.05), fontsize=12)
fig.savefig(f'{OUTPUT_DIR}/06_radar_comparison.png')
plt.close()
print("✓ Chart 6: Radar chart")

# ============================================================
# CHART 7: FPR Comparison (Horizontal Bar)
# ============================================================
fig, ax = plt.subplots(figsize=(10, 4))
y = np.arange(3)
fpr_pct = [v * 100 for v in fpr_vals]
bars = ax.barh(y, fpr_pct, color=colors, edgecolor='white', height=0.5)
for bar, val in zip(bars, fpr_pct):
    ax.text(bar.get_width() + 0.05, bar.get_y() + bar.get_height()/2,
            f'{val:.2f}%', ha='left', va='center', fontsize=13, fontweight='bold')
ax.set_yticks(y)
ax.set_yticklabels(model_short, fontsize=13, fontweight='bold')
ax.set_xlabel('Tỉ lệ dương tính giả — FPR (%)', fontsize=13)
ax.set_title('So sánh False Positive Rate (FPR) — Thấp hơn = Tốt hơn', fontsize=14, fontweight='bold', pad=15)
ax.set_xlim(0, 3.5)
ax.grid(axis='x', alpha=0.3, linestyle='--')
ax.spines['top'].set_visible(False)
ax.spines['right'].set_visible(False)
ax.invert_yaxis()
fig.savefig(f'{OUTPUT_DIR}/07_fpr_comparison.png')
plt.close()
print("✓ Chart 7: FPR comparison")

# ============================================================
# CHART 8: Summary Table as Image
# ============================================================
fig, ax = plt.subplots(figsize=(16, 8))
ax.axis('off')

col_labels = ['Chỉ số', 'Isolation Forest', 'One-Class SVM', 'LOF', 'Mô hình tốt nhất']
row_data = [
    ['AUC-ROC',   '0.9832', '0.9989', '0.9963', 'OC-SVM'],
    ['AUC-PR',    '0.8238', '0.9893', '0.9624', 'OC-SVM'],
    ['F1-Score',  '0.9239', '0.9540', '0.9592', 'LOF'],
    ['Precision', '0.8693', '0.9161', '0.9250', 'LOF'],
    ['Recall',    '0.9979', '0.9998', '0.9998', 'OC-SVM / LOF'],
    ['FPR',       '2.58%',  '1.48%',  '1.29%',  'LOF'],
    ['Accuracy',  '0.9812', '0.9899', '0.9911', 'LOF'],
]

table = ax.table(cellText=row_data, colLabels=col_labels, loc='center', cellLoc='center')
table.auto_set_font_size(False)
table.set_fontsize(13)
table.scale(1.0, 2.2)

# Style header
for j in range(len(col_labels)):
    cell = table[0, j]
    cell.set_facecolor('#1565C0')
    cell.set_text_props(color='white', fontweight='bold', fontsize=13)

# Style best values
best_map = {
    0: 2, 1: 2, 2: 3, 3: 3, 4: 2, 5: 3, 6: 3  # column index of best model (1=IF, 2=SVM, 3=LOF)
}
best_map2 = {4: 3}  # tie cases

for i in range(len(row_data)):
    # Alternate row colors
    bg = '#F5F5F5' if i % 2 == 0 else 'white'
    for j in range(len(col_labels)):
        cell = table[i + 1, j]
        cell.set_facecolor(bg)
        if j == 0:
            cell.set_text_props(fontweight='bold')

    # Highlight best
    best_col = best_map.get(i)
    if best_col is not None:
        cell = table[i + 1, best_col]
        cell.set_facecolor('#E8F5E9')
        cell.set_text_props(fontweight='bold', color='#2E7D32')
    best_col2 = best_map2.get(i)
    if best_col2 is not None:
        cell = table[i + 1, best_col2]
        cell.set_facecolor('#E8F5E9')
        cell.set_text_props(fontweight='bold', color='#2E7D32')

    # Last column
    cell = table[i + 1, 4]
    cell.set_text_props(fontweight='bold', color='#1565C0')

ax.set_title('Bảng tổng hợp so sánh hiệu năng 3 mô hình phát hiện bất thường SSH',
             fontsize=16, fontweight='bold', pad=20)
fig.savefig(f'{OUTPUT_DIR}/08_summary_table.png')
plt.close()
print("✓ Chart 8: Summary table")

# ============================================================
# CHART 9: AUC-PR Heatmap (models x anomaly ratios)
# ============================================================
fig, ax = plt.subplots(figsize=(12, 5))
heatmap_data = np.array([aucpr_ratio['IF'], aucpr_ratio['OC-SVM'], aucpr_ratio['LOF']])

sns.heatmap(heatmap_data, annot=True, fmt='.4f', cmap='RdYlGn',
            xticklabels=anomaly_ratios, yticklabels=model_short,
            ax=ax, vmin=0.3, vmax=1.0, linewidths=2, linecolor='white',
            annot_kws={'fontsize': 13, 'fontweight': 'bold'},
            cbar_kws={'label': 'AUC-PR Score'})
ax.set_xlabel('Tỉ lệ bất thường (Anomaly Ratio)', fontsize=13)
ax.set_ylabel('Mô hình', fontsize=13)
ax.set_title('Heatmap AUC-PR theo tỉ lệ bất thường — Đánh giá độ ổn định mô hình',
             fontsize=14, fontweight='bold', pad=15)
ax.tick_params(labelsize=12)
fig.savefig(f'{OUTPUT_DIR}/09_aucpr_heatmap.png')
plt.close()
print("✓ Chart 9: AUC-PR heatmap")

# ============================================================
# CHART 10: Combined multi-panel figure (key highlights)
# ============================================================
fig = plt.figure(figsize=(20, 24))
gs = gridspec.GridSpec(3, 2, hspace=0.35, wspace=0.3)

# Panel A: Overall metrics bar
ax1 = fig.add_subplot(gs[0, 0])
metric_names_short = ['AUC-ROC', 'AUC-PR', 'F1', 'Prec.', 'Recall', 'Acc.']
x = np.arange(len(metric_names_short))
width = 0.25
for i, (short, color) in enumerate(zip(model_short, colors)):
    vals = [metrics_overall[m][i] for m in metrics_overall.keys()]
    bars = ax1.bar(x + i * width, vals, width, label=short, color=color, edgecolor='white')
    for bar, val in zip(bars, vals):
        ax1.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.002,
                f'{val:.3f}', ha='center', va='bottom', fontsize=7, fontweight='bold')
ax1.set_xticks(x + width)
ax1.set_xticklabels(metric_names_short)
ax1.set_ylim(0.80, 1.02)
ax1.set_title('(a) Hiệu năng tổng thể', fontweight='bold')
ax1.legend(fontsize=9)
ax1.grid(axis='y', alpha=0.3, linestyle='--')
ax1.spines['top'].set_visible(False)
ax1.spines['right'].set_visible(False)

# Panel B: Radar
ax2 = fig.add_subplot(gs[0, 1], polar=True)
for short, color in zip(['IF', 'OC-SVM', 'LOF'], colors):
    vals = radar_data[short] + radar_data[short][:1]
    ax2.plot(angles, vals, color=color, linewidth=2, label=short, marker='o', markersize=5)
    ax2.fill(angles, vals, alpha=0.08, color=color)
ax2.set_xticks(angles[:-1])
ax2.set_xticklabels(radar_metrics, fontsize=9, fontweight='bold')
ax2.set_ylim(0.78, 1.01)
ax2.set_yticks([0.80, 0.85, 0.90, 0.95, 1.00])
ax2.set_yticklabels(['', '0.85', '', '0.95', ''], fontsize=8, color='gray')
ax2.set_title('(b) So sánh đa chiều (Radar)', fontweight='bold', pad=20)
ax2.legend(loc='lower right', bbox_to_anchor=(1.2, -0.05), fontsize=9)

# Panel C: F1 across phases
ax3 = fig.add_subplot(gs[1, 0])
x = np.arange(len(phase_labels))
for short, color, marker in zip(['IF', 'OC-SVM', 'LOF'], colors, ['o', 's', '^']):
    ax3.plot(x, f1_phases[short], color=color, marker=marker, markersize=8, linewidth=2, label=short)
ax3.set_xticks(x)
ax3.set_xticklabels(phase_labels, fontsize=9)
ax3.set_ylabel('F1-Score')
ax3.set_ylim(0.75, 1.01)
ax3.set_title('(c) F1-Score theo tỉ lệ Normal:Attack', fontweight='bold')
ax3.legend(fontsize=9)
ax3.grid(True, alpha=0.3, linestyle='--')
ax3.spines['top'].set_visible(False)
ax3.spines['right'].set_visible(False)

# Panel D: AUC-PR sensitivity
ax4 = fig.add_subplot(gs[1, 1])
x = np.arange(len(anomaly_ratios))
for short, color, marker in zip(['IF', 'OC-SVM', 'LOF'], colors, ['o', 's', '^']):
    ax4.plot(x, aucpr_ratio[short], color=color, marker=marker, markersize=8, linewidth=2, label=short)
ax4.set_xticks(x)
ax4.set_xticklabels(anomaly_ratios)
ax4.set_xlabel('Tỉ lệ bất thường')
ax4.set_ylabel('AUC-PR')
ax4.set_ylim(0.25, 1.08)
ax4.set_title('(d) Độ nhạy AUC-PR theo tỉ lệ bất thường', fontweight='bold')
ax4.legend(fontsize=9, loc='lower right')
ax4.grid(True, alpha=0.3, linestyle='--')
ax4.spines['top'].set_visible(False)
ax4.spines['right'].set_visible(False)

# Panel E: Confusion matrices
for idx, (short, color_map) in enumerate(zip(['IF', 'OC-SVM', 'LOF'], ['Blues', 'Oranges', 'Greens'])):
    ax = fig.add_subplot(gs[2, 0]) if idx == 0 else fig.add_subplot(gs[2, 0]) if False else None
# Actually let's do CM in a single subplot with 3 sub-axes
ax_cm = fig.add_subplot(gs[2, :])
ax_cm.axis('off')
ax_cm.set_title('(e) Ma trận nhầm lẫn — Kịch bản 1:1 (Cân bằng)', fontweight='bold', fontsize=13, pad=10)

# Create inset axes for 3 confusion matrices
from mpl_toolkits.axes_grid1 import make_axes_locatable
for idx, (short, full_name, cmap_name) in enumerate(zip(['IF', 'OC-SVM', 'LOF'], models, ['Blues', 'Oranges', 'Greens'])):
    left = 0.05 + idx * 0.33
    inset_ax = fig.add_axes([left + 0.02, 0.04, 0.27, 0.25])
    d = cm_data[short]
    cm = np.array([[d['TN'], d['FP']], [d['FN'], d['TP']]])
    sns.heatmap(cm, annot=False, cmap=cmap_name, ax=inset_ax, cbar=False,
                xticklabels=['Normal', 'Attack'], yticklabels=['Normal', 'Attack'],
                linewidths=2, linecolor='white', vmin=0, vmax=542)
    for i in range(2):
        for j in range(2):
            val = cm[i][j]
            label_map = {(0,0): 'TN', (0,1): 'FP', (1,0): 'FN', (1,1): 'TP'}
            text_color = 'white' if val > 200 else 'black'
            inset_ax.text(j + 0.5, i + 0.35, f'{label_map[(i,j)]}={val}', ha='center', va='center',
                         fontsize=10, fontweight='bold', color=text_color)
    inset_ax.set_title(full_name, fontsize=11, fontweight='bold')
    inset_ax.set_xlabel('Dự đoán')
    inset_ax.set_ylabel('Thực tế' if idx == 0 else '')

fig.suptitle('ĐÁNH GIÁ SO SÁNH 3 MÔ HÌNH PHÁT HIỆN BẤT THƯỜNG SSH', fontsize=18, fontweight='bold', y=0.98)
fig.savefig(f'{OUTPUT_DIR}/10_combined_report.png')
plt.close()
print("✓ Chart 10: Combined multi-panel report")

print(f"\n{'='*50}")
print(f"Đã tạo xong tất cả biểu đồ tại: {OUTPUT_DIR}/")
print(f"{'='*50}")

