"""
CIC-IDS-2017 Feature Engineering
=================================
Feature selection and behavioral feature engineering for the CIC-IDS-2017 dataset
(78 original flow-level features).

Two stages:
1. **Derived behavioral features** — engineer ratio/interaction features that
   capture SSH brute-force signatures at the network layer (small packets,
   rapid connections, TCP window asymmetry, high push-flag ratio).
2. **Feature selection** — RF importance ranking on the enriched feature set.

Design rationale (Sprint 8 / CIC quality fix):
- Raw CIC features are flow-level statistics; SSH brute-force is a *behavioral*
  pattern. Derived ratios amplify the signal-to-noise ratio.
- ``Destination Port`` is harmful for one-class models (IF/OCSVM/LOF):
  constant=22 for SSH, provides zero anomaly signal. Excluded from the
  unsupervised feature set (kept only for supervised RF ranking).
- The CSV lacks Source IP / Timestamp, so per-IP time-window aggregation
  (as in auth.log) is impossible — this is a structural dataset limitation
  documented in Sommer & Paxson (2010).

References:
    - Kurniabudi et al. (2020): CICIDS-2017 Feature Analysis with Information Gain
    - Engelen et al. (2021): Troubleshooting an IDS Dataset (CIC-IDS-2017)
    - Sommer & Paxson (2010): Outside the Closed World (NIDS limitations)
"""

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder
from typing import List, Tuple

from src.utils.logger import setup_logger

logger = setup_logger("cic_features")

# ---------------------------------------------------------------------------
# Pre-selected RAW features based on domain knowledge and literature.
# These are candidates BEFORE derived feature engineering.
# ---------------------------------------------------------------------------
CIC_SELECTED_FEATURES = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Mean",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Fwd Header Length",
    "Bwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "Average Packet Size",
    "Avg Fwd Segment Size",
    "Avg Bwd Segment Size",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward",
    "Active Mean",
    "Idle Mean",
]

# Features to EXCLUDE from one-class anomaly detection models.
# Destination Port is constant (22) for SSH flows — provides no anomaly
# signal for IF/OCSVM/LOF but misleads RF feature selection (26% importance
# comes from supervised label visibility, not unsupervised structure).
FEATURES_EXCLUDE_UNSUPERVISED = {"Destination Port"}


def get_cic_features() -> List[str]:
    """Return pre-selected CIC-IDS-2017 feature names."""
    return CIC_SELECTED_FEATURES.copy()


def get_cic_features_unsupervised() -> List[str]:
    """Return features suitable for unsupervised anomaly detection models.

    Excludes ``Destination Port`` (constant=22 for SSH, harmful for one-class).
    """
    return [f for f in CIC_SELECTED_FEATURES
            if f not in FEATURES_EXCLUDE_UNSUPERVISED]


# ---------------------------------------------------------------------------
# Derived behavioral features — amplify SSH brute-force signal
# ---------------------------------------------------------------------------

def engineer_behavioral_features(df: pd.DataFrame) -> pd.DataFrame:
    """
    Engineer derived features that capture SSH brute-force behavioral signatures
    at the network-flow level.

    SSH brute-force flows differ from benign traffic in several measurable ways:
    - **Small packets**: auth attempt payloads are tiny (~45 bytes avg vs ~124 benign)
    - **Low backward payload**: server rejection messages are short
    - **TCP window asymmetry**: attacker has large Init_Win_fwd, server has small Init_Win_bwd
    - **High PSH ratio**: frequent data pushes for auth attempts
    - **Short inter-arrival**: rapid successive connection attempts
    - **More active data packets**: higher act_data_pkt_fwd relative to total

    These derived ratios amplify the signal that raw features carry weakly.
    All computations are row-wise (safe to call before train/test split).

    References:
        - Lee & Stolfo (2000): derived statistical features (ratios, rates)
          are essential for IDS — raw features alone miss behavioral patterns.
        - Hynek et al. (2020): engineered SSH-specific derived features from
          flow statistics, including server response packet size patterns.
        - Najafabadi et al. (2015): domain-driven feature engineering from
          aggregated NetFlow data improves SSH brute-force detection.
        - Iglesias & Zseby (2015): carefully selected derived features
          outperform full raw feature sets for network anomaly detection.

    Args:
        df: DataFrame with raw CIC-IDS-2017 features (columns must be stripped).

    Returns:
        DataFrame with original + derived columns appended.
    """
    df = df.copy()
    eps = 1e-8  # avoid division by zero

    total_pkts = (df.get("Total Fwd Packets", 0)
                  + df.get("Total Backward Packets", 0)).clip(lower=eps)
    total_bytes = (df.get("Total Length of Fwd Packets", 0)
                   + df.get("Total Length of Bwd Packets", 0))

    # --- Packet-size features (brute-force = small packets) ---
    df["bytes_per_packet"] = total_bytes / total_pkts
    df["fwd_bwd_bytes_ratio"] = (
        df.get("Total Length of Fwd Packets", 0)
        / df.get("Total Length of Bwd Packets", pd.Series(eps, index=df.index)).clip(lower=eps)
    )

    # --- TCP flag ratios (brute-force = high PSH, low FIN) ---
    df["psh_packet_ratio"] = df.get("PSH Flag Count", 0) / total_pkts
    df["fin_packet_ratio"] = df.get("FIN Flag Count", 0) / total_pkts
    df["rst_packet_ratio"] = df.get("RST Flag Count", 0) / total_pkts

    # --- Fwd/Bwd asymmetry (brute-force = asymmetric traffic) ---
    df["fwd_bwd_packet_ratio"] = (
        df.get("Total Fwd Packets", 0)
        / df.get("Total Backward Packets", pd.Series(eps, index=df.index)).clip(lower=eps)
    )

    # --- TCP window asymmetry (brute-force: large fwd window, tiny bwd window) ---
    init_fwd = df.get("Init_Win_bytes_forward", pd.Series(0, index=df.index))
    init_bwd = df.get("Init_Win_bytes_backward", pd.Series(eps, index=df.index)).clip(lower=eps)
    df["init_win_ratio"] = init_fwd / init_bwd

    # --- Flow intensity (brute-force = rapid short flows) ---
    flow_dur = df.get("Flow Duration", pd.Series(eps, index=df.index)).clip(lower=eps)
    df["packets_per_us"] = total_pkts / flow_dur  # packets per microsecond
    df["active_data_ratio"] = (
        df.get("act_data_pkt_fwd", 0)
        / df.get("Total Fwd Packets", pd.Series(eps, index=df.index)).clip(lower=eps)
    )

    # --- Backward payload indicator (server response size) ---
    df["bwd_payload_small"] = (
        df.get("Bwd Packet Length Mean", pd.Series(0, index=df.index)) < 100
    ).astype(np.float64)

    # Replace any inf/nan from division
    derived_cols = get_derived_feature_names()
    for col in derived_cols:
        if col in df.columns:
            df[col] = df[col].replace([np.inf, -np.inf], np.nan)

    n_derived = sum(1 for c in derived_cols if c in df.columns)
    logger.info(f"Engineered {n_derived} behavioral features from raw CIC flows")

    return df


def get_derived_feature_names() -> List[str]:
    """Return the names of all derived behavioral features."""
    return [
        "bytes_per_packet",
        "fwd_bwd_bytes_ratio",
        "psh_packet_ratio",
        "fin_packet_ratio",
        "rst_packet_ratio",
        "fwd_bwd_packet_ratio",
        "init_win_ratio",
        "packets_per_us",
        "active_data_ratio",
        "bwd_payload_small",
    ]


def get_all_cic_features_with_derived() -> List[str]:
    """Return raw features (excluding Destination Port) + derived features."""
    return get_cic_features_unsupervised() + get_derived_feature_names()


def get_ssh_filtered_features() -> List[str]:
    """Return features for port-22 filtered SSH traffic + derived features.

    After filtering to Destination Port == 22, that column becomes constant
    and must be excluded. This returns the optimal feature set for SSH-specific
    anomaly detection on network flows.
    """
    return get_cic_features_unsupervised() + get_derived_feature_names()


def select_features_by_importance(
    df: pd.DataFrame,
    features: List[str],
    label_col: str = "label",
    top_k: int = 25,
    random_state: int = 42,
) -> Tuple[List[str], pd.DataFrame]:
    """
    Select top-K features using Random Forest feature importance.

    IMPORTANT: This function should be called on TRAINING DATA ONLY to avoid
    data leakage. The selected feature list is then applied to val/test.

    Args:
        df: Training DataFrame (must contain `features` and `label_col`)
        features: Candidate feature column names
        label_col: Label column name (binary 0/1 or string labels)
        top_k: Number of top features to select
        random_state: Random seed

    Returns:
        (selected_feature_names, importance_df)
    """
    y_raw = df[label_col].values
    if y_raw.dtype.kind in ("U", "O"):  # string labels
        le = LabelEncoder()
        y = le.fit_transform(y_raw)
    else:
        y = y_raw.astype(int)

    # Subsample for speed (RF on 300K samples is slow)
    sample_size = min(50000, len(df))
    idx = np.random.RandomState(random_state).choice(
        len(df), sample_size, replace=False
    )

    X_sample = df.iloc[idx][features].values
    y_sample = y[idx]

    rf = RandomForestClassifier(
        n_estimators=100, max_depth=10, random_state=random_state, n_jobs=-1
    )
    rf.fit(X_sample, y_sample)

    importances = pd.DataFrame({
        "feature": features,
        "importance": rf.feature_importances_,
    }).sort_values("importance", ascending=False)

    selected = importances.head(top_k)["feature"].tolist()
    logger.info(f"Selected top-{top_k} features by RF importance")
    logger.info(f"Top 10: {importances.head(10)['feature'].tolist()}")

    return selected, importances


def validate_features(df: pd.DataFrame, features: List[str]) -> List[str]:
    """Validate that requested features exist in the DataFrame."""
    available = [f for f in features if f in df.columns]
    missing = set(features) - set(available)
    if missing:
        logger.warning(f"Features not found in data: {missing}")
    return available
