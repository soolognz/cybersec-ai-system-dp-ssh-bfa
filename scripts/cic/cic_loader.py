"""
CIC-IDS-2017 Dataset Loader
============================
Loads and preprocesses the CIC-IDS-2017 network flow dataset.
Focuses on SSH-Patator and Web Attack Brute Force subsets.

References:
    - Sharafaldin et al. (2018): Toward Generating a New IDS Dataset
    - Engelen et al. (2021): Troubleshooting the CICIDS2017 Dataset
"""

import os
import pandas as pd
import numpy as np
from typing import List, Optional

from src.utils.logger import setup_logger

logger = setup_logger("cic_loader")

# Attack labels relevant to brute-force detection
BRUTE_FORCE_LABELS = ["SSH-Patator", "FTP-Patator", "Web Attack \x96 Brute Force"]
ALL_ATTACK_LABELS = [
    "SSH-Patator", "FTP-Patator", "Web Attack \x96 Brute Force",
    "Web Attack \x96 XSS", "Web Attack \x96 Sql Injection",
    "DoS Hulk", "DoS GoldenEye", "DoS slowloris", "DoS Slowhttptest",
    "DDoS", "PortScan", "Bot", "Infiltration", "Heartbleed",
]


def _clean_column_names(df: pd.DataFrame) -> pd.DataFrame:
    """Strip whitespace from column names."""
    df.columns = df.columns.str.strip()
    return df


def _handle_invalid_values(df: pd.DataFrame) -> pd.DataFrame:
    """
    Replace Inf/-Inf with NaN. NaN imputation is deferred to the pipeline
    AFTER the train/test split (using train medians only) to avoid data
    leakage. This was changed in Q9 — the previous in-loader median fill
    leaked test-set statistics into training.

    Ref: Engelen et al. (2021) - documented Infinity values in CIC-IDS-2017.
    Ref: Kaufman et al. (2012) - leakage prevention via fit/apply pattern.
    """
    numeric_cols = df.select_dtypes(include=[np.number]).columns

    # Row-wise: replace infinity with NaN. Safe before split (no statistics).
    df[numeric_cols] = df[numeric_cols].replace([np.inf, -np.inf], np.nan)

    nan_counts = df[numeric_cols].isna().sum()
    total_nan = nan_counts.sum()
    if total_nan > 0:
        logger.info(
            f"Found {total_nan} NaN/Inf values across "
            f"{(nan_counts > 0).sum()} columns "
            f"(imputation deferred to pipeline post-split)"
        )

    return df


def _remove_duplicates(df: pd.DataFrame) -> pd.DataFrame:
    """Remove duplicate rows (known issue in CIC-IDS-2017)."""
    original_len = len(df)
    df = df.drop_duplicates()
    removed = original_len - len(df)
    if removed > 0:
        logger.info(f"Removed {removed} duplicate rows ({removed/original_len*100:.1f}%)")
    return df


def load_single_csv(file_path: str) -> pd.DataFrame:
    """Load a single CIC-IDS-2017 CSV file with basic cleaning."""
    logger.info(f"Loading {os.path.basename(file_path)}...")

    df = pd.read_csv(file_path, encoding="utf-8", low_memory=False)
    df = _clean_column_names(df)
    df = _handle_invalid_values(df)
    df = _remove_duplicates(df)

    # Standardize label column
    if "Label" in df.columns:
        df["Label"] = df["Label"].str.strip()

    logger.info(f"  Loaded {len(df)} records, {df.columns.size} features")
    if "Label" in df.columns:
        logger.info(f"  Labels: {df['Label'].value_counts().to_dict()}")

    return df


def load_cic_dataset(
    data_dir: str = None,
    files: List[str] = None,
    brute_force_only: bool = True,
) -> pd.DataFrame:
    """
    Load CIC-IDS-2017 dataset files.

    Args:
        data_dir: Directory containing CSV files
        files: Specific files to load. If None, loads all.
        brute_force_only: If True, filter to brute-force related attacks + BENIGN

    Returns:
        Combined DataFrame
    """
    if data_dir is None:
        from src.utils.config import PROJECT_ROOT
        data_dir = os.path.join(PROJECT_ROOT, "dataset", "CIC-IDS-2017")

    if files is None:
        files = [f for f in os.listdir(data_dir) if f.endswith(".csv")]

    dfs = []
    for fname in files:
        fpath = os.path.join(data_dir, fname)
        if os.path.isfile(fpath):
            df = load_single_csv(fpath)
            df["source_file"] = fname
            dfs.append(df)

    if not dfs:
        raise FileNotFoundError(f"No CSV files found in {data_dir}")

    combined = pd.concat(dfs, ignore_index=True)
    logger.info(f"Combined dataset: {len(combined)} records")

    if brute_force_only and "Label" in combined.columns:
        # Keep BENIGN + brute-force attacks
        mask = combined["Label"].isin(["BENIGN"] + BRUTE_FORCE_LABELS)
        filtered = combined[mask].copy()
        logger.info(
            f"Filtered to brute-force relevant: {len(filtered)} records "
            f"(from {len(combined)})"
        )
        logger.info(f"  Labels: {filtered['Label'].value_counts().to_dict()}")
        return filtered.reset_index(drop=True)

    return combined


def load_ssh_patator(
    data_dir: str = None,
    ssh_only: bool = False,
    port_filter: bool = False,
) -> pd.DataFrame:
    """
    Load the Tuesday file containing SSH-Patator attacks.

    Args:
        data_dir: Dataset directory.
        ssh_only: If True, filter to ONLY SSH-Patator + BENIGN (exclude
            FTP-Patator and Web Attack Brute Force). Recommended for
            thesis SSH-specific evaluation.
        port_filter: If True, further filter to Destination Port == 22 only.
            This dramatically improves Precision/F1 by removing non-SSH
            benign traffic (DNS, HTTP, HTTPS) that dilutes the attack signal.
            Attack rate increases from ~0.77% to ~68%. Destination Port
            becomes constant after filtering and should be excluded from
            features.

            Justified by service-specific anomaly detection literature:
            - Kruegel et al. (2002): per-service anomaly models outperform
              generic models because normal behavior differs across services.
            - Hellemons et al. (2012) SSHCure: SSH-specific flow-based IDS
              that filters to port 22 before applying detection logic.
            - Sperotto et al. (2009): SSH brute-force has distinct flow-level
              signatures only meaningful within SSH traffic context.
    """
    df = load_cic_dataset(
        data_dir=data_dir,
        files=["Tuesday-WorkingHours.pcap_ISCX.csv"],
        brute_force_only=True,
    )
    if ssh_only and "Label" in df.columns:
        mask = df["Label"].isin(["BENIGN", "SSH-Patator"])
        before = len(df)
        df = df[mask].reset_index(drop=True)
        logger.info(
            f"SSH-only filter: {before} -> {len(df)} records "
            f"(removed {before - len(df)} non-SSH attacks)"
        )
        logger.info(f"  Labels: {df['Label'].value_counts().to_dict()}")

    if port_filter and "Destination Port" in df.columns:
        before = len(df)
        df = df[df["Destination Port"] == 22].reset_index(drop=True)
        logger.info(
            f"Port-22 filter: {before} -> {len(df)} records "
            f"(kept only SSH traffic on port 22)"
        )
        if "Label" in df.columns:
            label_dist = df["Label"].value_counts().to_dict()
            attack_n = sum(v for k, v in label_dist.items() if k != "BENIGN")
            logger.info(
                f"  Labels: {label_dist} "
                f"(attack rate: {attack_n / len(df) * 100:.1f}%)"
            )
    return df


def load_all_attacks(data_dir: str = None) -> pd.DataFrame:
    """Load all files with all attack types for comprehensive evaluation."""
    return load_cic_dataset(data_dir=data_dir, brute_force_only=False)


def get_feature_names(df: pd.DataFrame) -> List[str]:
    """Get list of numeric feature column names (excluding Label and metadata)."""
    exclude = {"Label", "source_file", "Flow ID", "Source IP",
               "Destination IP", "Timestamp", "Source Port"}
    return [c for c in df.select_dtypes(include=[np.number]).columns
            if c not in exclude]


if __name__ == "__main__":
    # Load SSH-Patator subset
    df = load_ssh_patator()
    print(f"\nTotal records: {len(df)}")
    print(f"\nLabel distribution:\n{df['Label'].value_counts()}")
    print(f"\nFeature count: {len(get_feature_names(df))}")
    print(f"\nSample features: {get_feature_names(df)[:10]}")
