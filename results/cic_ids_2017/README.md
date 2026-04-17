# CIC-IDS-2017 Evaluation Results

Trained models + metrics for SSH-Patator detection from CIC-IDS-2017 Tuesday capture.

## Files

| File | Content |
|---|---|
| processed_ssh_flows.csv | SSH-relevant network flows extracted from Tuesday capture |
| split_train.csv | Chronological train split |
| split_val.csv | Validation split (hyper-parameter tuning) |
| split_test.csv | Test split (final evaluation) |
| selected_features.json | List of features selected for modeling |
| feature_importance.csv | Feature importance ranking |
| models/isolation_forest_model.pkl | Trained IF (best: tuned for CIC) |
| models/ocsvm_model.pkl | Trained One-Class SVM |
| models/lof_model.pkl | Trained Local Outlier Factor |
| models/feature_scaler.pkl | StandardScaler fit on training |
| model_comparison.csv | Per-model AUC-ROC, F1, precision, recall, FPR |
| mcnemar_pairwise.csv | Pairwise McNemar tests for model differences |
| roc_curves.png, pr_curves.png | ROC + PR curves |
| metrics_comparison.png | Bar chart per-model metrics |

## Headline result

| Model | AUC-ROC | F1 | Precision | Recall | FPR |
|---|---|---|---|---|---|
| OCSVM | 0.9997 | 0.9969 | 0.9959 | 0.9979 | 0.0090 |
| LOF | 0.9679 | 0.9823 | 0.9854 | 0.9793 | 0.0314 |
| IF | 0.9565 | 0.9559 | 0.9955 | 0.9193 | 0.0090 |

**Note:** Different ranking from auth.log evaluation. CIC features are network flow statistics
(packet/byte/timing); auth.log features are syslog event counters. OCSVM RBF kernel fits flow
distribution well; IF dominates auth.log. See thesis Chapter 4 for full discussion.

## To reproduce

CIC processing scripts live in \`/opt/ssh-ai/scripts/cic/\`:
- \`cic_loader.py\` — load + filter CIC CSVs
- \`cic_features.py\` — extract SSH-relevant features

Both came from the cybersec-capst capstone project; adapt to current paths if rerunning.
