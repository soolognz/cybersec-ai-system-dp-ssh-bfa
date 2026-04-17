#!/usr/bin/env python3
"""
Step 2: Feature Engineering for SSH Brute-force Detection (V2).

V2 Changes: Added 5 CUMULATIVE features that track IP behavior ACROSS windows.
This fixes the core issue: in a single 2-min window, normal and attack look the same.
Cumulative features capture the PROGRESSION pattern that differentiates them.

Original 14 features: per-window behavior (Liu et al. 2008, Sperotto et al. 2009)
New 5 features: cross-window cumulative behavior

References:
- Liu et al. (2008), "Isolation Forest", IEEE ICDM
- Hofstede et al. (2014), "Flow-Based Web Application Brute-Force Detection"
- Sperotto et al. (2010), "An Overview of IP Flow-Based Intrusion Detection"
"""

import pandas as pd
import numpy as np
import os

BASE_DIR = "/opt/ssh-ai/pipeline"


def load_labeled_data():
    """Load labeled CSV files."""
    honeypot = pd.read_csv(os.path.join(BASE_DIR, 'data', 'honeypot_labeled.csv'),
                           parse_dates=['timestamp'])
    simulation = pd.read_csv(os.path.join(BASE_DIR, 'data', 'simulation_labeled.csv'),
                             parse_dates=['timestamp'])
    return honeypot, simulation


def compute_ip_session_features(df, time_window_minutes=2):
    """
    Compute features per IP per NON-OVERLAPPING time window.

    19 Features total:
    --- Original 14 (per-window) ---
    1.  fail_count, 2. unique_usernames, 3. fail_rate,
    4.  avg_time_between_events, 5. min_time_between_events,
    6.  invalid_user_count, 7. unique_ports, 8. max_retries_flag,
    9.  event_density, 10. username_entropy, 11. has_accepted,
    12. pam_fail_count, 13. disconnect_count, 14. total_events

    --- New 5 (cumulative, cross-window) ---
    15. cumulative_fails       - Total fails since first seen
    16. cumulative_fail_rate   - Total fails / total events (all-time)
    17. time_since_first_event - Seconds since IP first appeared
    18. fail_acceleration      - Fails per minute over entire history
    19. session_count          - Number of distinct SSH sessions (by port)
    """
    features_list = []

    if df.empty:
        return pd.DataFrame()

    ssh_events = df[df['event_type'].isin([
        'accepted', 'failed', 'invalid_user', 'disconnect',
        'pam_auth_failure', 'max_retries', 'connection'
    ])].copy()

    if ssh_events.empty:
        return pd.DataFrame()

    ssh_events = ssh_events.sort_values(['ip', 'timestamp']).reset_index(drop=True)

    # Per-IP cumulative tracking
    ip_cumulative = {}

    for ip, ip_group in ssh_events.groupby('ip'):
        ip_group = ip_group.sort_values('timestamp').reset_index(drop=True)

        if len(ip_group) == 0:
            continue

        # Initialize cumulative state for this IP
        ip_cumulative[ip] = {
            'total_fails': 0,
            'total_events': 0,
            'total_accepted': 0,
            'first_event_time': ip_group['timestamp'].iloc[0],
            'all_ports': set(),
        }

        window_start = ip_group['timestamp'].iloc[0]
        window_delta = pd.Timedelta(minutes=time_window_minutes)
        max_time = ip_group['timestamp'].iloc[-1]

        current_start = window_start

        while current_start <= max_time:
            current_end = current_start + window_delta
            window = ip_group[
                (ip_group['timestamp'] >= current_start) &
                (ip_group['timestamp'] < current_end)
            ]

            if len(window) == 0:
                remaining = ip_group[ip_group['timestamp'] >= current_end]
                if len(remaining) > 0:
                    current_start = remaining['timestamp'].iloc[0]
                else:
                    break
                continue

            # ---- Original 14 features ----
            total_events = len(window)
            fail_count = len(window[window['event_type'] == 'failed'])

            usernames = window[window['username'].notna()]['username']
            unique_usernames = usernames.nunique()

            fail_rate = fail_count / total_events if total_events > 0 else 0

            if total_events > 1:
                time_diffs = window['timestamp'].diff().dt.total_seconds().dropna()
                avg_time_between = time_diffs.mean()
                min_time_between = time_diffs.min()
            else:
                avg_time_between = float(time_window_minutes * 60)
                min_time_between = float(time_window_minutes * 60)

            invalid_from_failed = 0
            if 'invalid_user' in window.columns:
                invalid_from_failed = int(window['invalid_user'].fillna(False).astype(bool).sum())
            invalid_user_count = invalid_from_failed

            if 'port' in window.columns:
                unique_ports = window['port'].dropna().nunique()
            else:
                unique_ports = 0

            max_retries_flag = 1 if (window['event_type'] == 'max_retries').any() else 0

            window_duration = (window['timestamp'].max() - window['timestamp'].min()).total_seconds()
            if window_duration > 0:
                event_density = total_events / (window_duration / 60)
            else:
                event_density = float(total_events) * 60.0

            if unique_usernames > 1:
                username_counts = usernames.value_counts(normalize=True)
                username_entropy = -np.sum(username_counts * np.log2(username_counts + 1e-10))
            else:
                username_entropy = 0.0

            has_accepted = 1 if (window['event_type'] == 'accepted').any() else 0
            pam_fail_count = len(window[window['event_type'] == 'pam_auth_failure'])
            disconnect_count = len(window[window['event_type'] == 'disconnect'])

            # ---- Update cumulative state ----
            cum = ip_cumulative[ip]
            cum['total_fails'] += fail_count
            cum['total_events'] += total_events
            cum['total_accepted'] += has_accepted
            if 'port' in window.columns:
                cum['all_ports'].update(window['port'].dropna().unique())

            # ---- New 5 cumulative features ----
            # 15. cumulative_fails
            cumulative_fails = cum['total_fails']

            # 16. cumulative_fail_rate
            cumulative_fail_rate = cum['total_fails'] / cum['total_events'] if cum['total_events'] > 0 else 0

            # 17. time_since_first_event (seconds)
            time_since_first = (window['timestamp'].iloc[-1] - cum['first_event_time']).total_seconds()

            # 18. fail_acceleration (fails per minute over entire history)
            if time_since_first > 0:
                fail_acceleration = cum['total_fails'] / (time_since_first / 60)
            else:
                fail_acceleration = float(cum['total_fails']) * 60.0

            # 19. session_count (unique ports = unique SSH sessions)
            session_count = len(cum['all_ports'])

            # ---- Label ----
            labels = window['label'].value_counts()
            majority_label = labels.index[0]

            features_list.append({
                'ip': ip,
                'window_start': current_start,
                'window_end': current_end,
                # Original 14
                'fail_count': fail_count,
                'unique_usernames': unique_usernames,
                'fail_rate': fail_rate,
                'avg_time_between_events': avg_time_between,
                'min_time_between_events': min_time_between,
                'invalid_user_count': invalid_user_count,
                'unique_ports': unique_ports,
                'max_retries_flag': max_retries_flag,
                'event_density': event_density,
                'username_entropy': username_entropy,
                'has_accepted': has_accepted,
                'pam_fail_count': pam_fail_count,
                'disconnect_count': disconnect_count,
                'total_events': total_events,
                # New 5 cumulative
                'cumulative_fails': cumulative_fails,
                'cumulative_fail_rate': cumulative_fail_rate,
                'time_since_first_event': time_since_first,
                'fail_acceleration': fail_acceleration,
                'session_count': session_count,
                # Meta
                'label': majority_label,
                'source_file': window['source_file'].iloc[0],
            })

            current_start = current_end

    return pd.DataFrame(features_list)


def main():
    print("=" * 60)
    print("STEP 2: Feature Engineering V2 (+ 5 Cumulative Features)")
    print("=" * 60)

    honeypot, simulation = load_labeled_data()

    print("\n[1/3] Computing features for simulation data...")
    sim_features = compute_ip_session_features(simulation, time_window_minutes=2)
    print(f"  Generated {len(sim_features)} feature vectors from simulation")
    print(f"  Labels: {sim_features['label'].value_counts().to_dict()}")

    print("\n[2/3] Computing features for honeypot data...")
    honeypot_features = compute_ip_session_features(honeypot, time_window_minutes=2)
    print(f"  Generated {len(honeypot_features)} feature vectors from honeypot")
    print(f"  Labels: {honeypot_features['label'].value_counts().to_dict()}")

    print("\n[3/3] Saving feature data...")
    sim_features.to_csv(os.path.join(BASE_DIR, 'data', 'simulation_features.csv'), index=False)
    honeypot_features.to_csv(os.path.join(BASE_DIR, 'data', 'honeypot_features.csv'), index=False)

    feature_cols = [
        'fail_count', 'unique_usernames', 'fail_rate', 'avg_time_between_events',
        'min_time_between_events', 'invalid_user_count', 'unique_ports',
        'max_retries_flag', 'event_density', 'username_entropy',
        'has_accepted', 'pam_fail_count', 'disconnect_count', 'total_events',
        # V2: cumulative features
        'cumulative_fails', 'cumulative_fail_rate', 'time_since_first_event',
        'fail_acceleration', 'session_count',
    ]

    import json
    with open(os.path.join(BASE_DIR, 'data', 'feature_cols.json'), 'w') as f:
        json.dump(feature_cols, f, indent=2)

    print("\n" + "=" * 60)
    print("FEATURE STATISTICS - Simulation (Normal)")
    print("=" * 60)
    print(sim_features[feature_cols].describe().round(3).to_string())

    print("\n" + "=" * 60)
    print("FEATURE STATISTICS - Honeypot (Attack)")
    print("=" * 60)
    attack_features = honeypot_features[honeypot_features['label'] == 'attack']
    if len(attack_features) > 0:
        print(attack_features[feature_cols].describe().round(3).to_string())

    print(f"\nSelected {len(feature_cols)} features for model training:")
    for i, f in enumerate(feature_cols, 1):
        print(f"  {i:2d}. {f}")

    return sim_features, honeypot_features, feature_cols


if __name__ == '__main__':
    sim_features, honeypot_features, feature_cols = main()
