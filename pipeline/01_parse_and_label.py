#!/usr/bin/env python3
"""
Step 1: Parse SSH auth logs and label them.
- honeypot_auth.log: "Accepted password for root" -> normal, Failed/Invalid -> attack
- simulation_auth.log: all SSH events -> normal

References:
- RFC 4252: SSH Authentication Protocol
- sshd(8) man page for log message formats
"""

import re
import pandas as pd
import os

BASE_DIR = "/opt/ssh-ai/pipeline"

# =============================================================================
# Log line patterns (ISO 8601 timestamp format from rsyslog)
# =============================================================================
SSHD_PATTERN = re.compile(
    r'^(\S+)\s+'           # timestamp (ISO format: 2026-03-22T00:00:06.847961+00:00)
    r'(\S+)\s+'            # hostname
    r'sshd\[(\d+)\]:\s+'  # sshd[PID]
    r'(.+)$'               # message
)

# Event patterns - ORDER MATTERS (checked top to bottom)
ACCEPTED_PATTERN = re.compile(r'Accepted (\S+) for (\S+) from (\S+) port (\d+)')
# "message repeated" MUST be checked BEFORE FAILED_PATTERN because the line
# also contains "Failed password for" which would match FAILED_PATTERN first
REPEATED_PATTERN = re.compile(r'message repeated (\d+) times:.*Failed password for (?:invalid user )?(\S+) from (\S+) port (\d+)')
FAILED_PATTERN = re.compile(r'Failed password for (?:invalid user )?(\S+) from (\S+) port (\d+)')
INVALID_USER_PATTERN = re.compile(r'Invalid user (\S+) from (\S+) port (\d+)')
# Matches all disconnect variants:
#   Disconnected from/by [invalid user X] IP port P
#   Connection closed/reset by [invalid user X] IP port P
#   Received disconnect from IP port P
#   Disconnecting authenticating user X IP port P
#   Closing connection to IP port P
DISCONNECT_PATTERN = re.compile(
    r'(?:Disconnected|Connection closed|Connection reset) (?:from|by) '
    r'(?:(?:invalid user |authenticating user )(\S+) )?'
    r'(\d+\.\d+\.\d+\.\d+) port (\d+)'
)
RECEIVED_DISCONNECT_PATTERN = re.compile(
    r'Received disconnect from (\d+\.\d+\.\d+\.\d+) port (\d+)'
)
DISCONNECTING_PATTERN = re.compile(
    r'Disconnecting (?:authenticating user )?(\S+) (\d+\.\d+\.\d+\.\d+) port (\d+)'
)
CLOSING_PATTERN = re.compile(
    r'Closing connection to (\d+\.\d+\.\d+\.\d+) port (\d+)'
)
PAM_FAIL_PATTERN = re.compile(r'pam_unix\(sshd:auth\): authentication failure.*rhost=(\S+)')
MAX_RETRIES_PATTERN = re.compile(r'PAM service\(sshd\) ignoring max retries')
CONNECTION_FROM_PATTERN = re.compile(r'Connection from (\S+) port (\d+)')


def parse_sshd_log(filepath, source_label):
    """Parse an auth.log file and extract SSH-related events."""
    records = []

    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue

            m = SSHD_PATTERN.match(line)
            if not m:
                continue

            timestamp_str, hostname, pid, message = m.groups()

            try:
                timestamp = pd.to_datetime(timestamp_str)
            except Exception:
                continue

            record = {
                'timestamp': timestamp,
                'hostname': hostname,
                'pid': int(pid),
                'message': message,
                'source_file': source_label,
            }

            # Classify event type - ORDER MATTERS

            # 1. Accepted login
            am = ACCEPTED_PATTERN.search(message)
            if am:
                record['event_type'] = 'accepted'
                record['auth_method'] = am.group(1)
                record['username'] = am.group(2)
                record['ip'] = am.group(3)
                record['port'] = int(am.group(4))
                records.append(record)
                continue

            # 2. "message repeated N times" - MUST be before FAILED_PATTERN
            rm = REPEATED_PATTERN.search(message)
            if rm:
                repeat_count = int(rm.group(1))
                username = rm.group(2)
                ip = rm.group(3)
                port = int(rm.group(4))
                for _ in range(repeat_count):
                    rec = record.copy()
                    rec['event_type'] = 'failed'
                    rec['username'] = username
                    rec['ip'] = ip
                    rec['port'] = port
                    rec['invalid_user'] = 'invalid user' in message
                    records.append(rec)
                continue

            # 3. Failed password
            fm = FAILED_PATTERN.search(message)
            if fm:
                record['event_type'] = 'failed'
                record['username'] = fm.group(1)
                record['ip'] = fm.group(2)
                record['port'] = int(fm.group(3))
                record['invalid_user'] = 'invalid user' in message
                records.append(record)
                continue

            # 4. Invalid user (the "Invalid user X from Y" line, before "Failed password")
            iu = INVALID_USER_PATTERN.search(message)
            if iu:
                record['event_type'] = 'invalid_user'
                record['username'] = iu.group(1)
                record['ip'] = iu.group(2)
                record['port'] = int(iu.group(3))
                records.append(record)
                continue

            # 5. Disconnect/close/reset
            dm = DISCONNECT_PATTERN.search(message)
            if dm:
                record['event_type'] = 'disconnect'
                record['username'] = dm.group(1) if dm.group(1) else ''
                record['ip'] = dm.group(2)
                record['port'] = int(dm.group(3))
                records.append(record)
                continue

            # 5b. "Received disconnect from IP port P"
            rdm = RECEIVED_DISCONNECT_PATTERN.search(message)
            if rdm:
                record['event_type'] = 'disconnect'
                record['ip'] = rdm.group(1)
                record['port'] = int(rdm.group(2))
                records.append(record)
                continue

            # 5c. "Disconnecting authenticating user X IP port P"
            dcm = DISCONNECTING_PATTERN.search(message)
            if dcm:
                record['event_type'] = 'disconnect'
                record['username'] = dcm.group(1) if dcm.group(1) else ''
                record['ip'] = dcm.group(2)
                record['port'] = int(dcm.group(3))
                records.append(record)
                continue

            # 5d. "Closing connection to IP port P"
            clm = CLOSING_PATTERN.search(message)
            if clm:
                record['event_type'] = 'disconnect'
                record['ip'] = clm.group(1)
                record['port'] = int(clm.group(2))
                records.append(record)
                continue

            # 6. Connection from
            cm = CONNECTION_FROM_PATTERN.search(message)
            if cm:
                record['event_type'] = 'connection'
                record['ip'] = cm.group(1)
                record['port'] = int(cm.group(2))
                records.append(record)
                continue

            # 7. PAM auth failure
            pm = PAM_FAIL_PATTERN.search(message)
            if pm:
                record['event_type'] = 'pam_auth_failure'
                record['ip'] = pm.group(1)
                user_m = re.search(r'user=(\S+)', message)
                record['username'] = user_m.group(1) if user_m else ''
                records.append(record)
                continue

            # 8. Max retries
            if MAX_RETRIES_PATTERN.search(message):
                record['event_type'] = 'max_retries'
                records.append(record)
                continue

    return pd.DataFrame(records)


def label_honeypot(df):
    """
    Label honeypot data:
    - Accepted password for root from KNOWN admin IPs -> normal
    - Everything else -> attack

    Known admin IPs are identified from the data: these are IPs that
    successfully logged in as root (the VPS owner's IPs).
    """
    import os
    ADMIN_IPS = set(filter(None, os.environ.get('SSHAI_ADMIN_IPS', '').split(',')))
    mask_normal = (
        (df['event_type'] == 'accepted') &
        (df['username'] == 'root') &
        (df['ip'].isin(ADMIN_IPS))
    )
    df['label'] = 'attack'
    df.loc[mask_normal, 'label'] = 'normal'
    return df


def label_simulation(df):
    """All simulation logs are normal user behavior."""
    df['label'] = 'normal'
    return df


def main():
    print("=" * 60)
    print("STEP 1: Parsing and Labeling SSH Auth Logs")
    print("=" * 60)

    # Parse honeypot log
    print("\n[1/4] Parsing honeypot_auth.log...")
    honeypot_df = parse_sshd_log(os.path.join(BASE_DIR, 'honeypot_auth.log'), 'honeypot')
    print(f"  Parsed {len(honeypot_df)} SSH events from honeypot")
    print(f"  Event types: {honeypot_df['event_type'].value_counts().to_dict()}")

    # Parse simulation log
    print("\n[2/4] Parsing simulation_auth.log...")
    sim_df = parse_sshd_log(os.path.join(BASE_DIR, 'simulation_auth.log'), 'simulation')
    print(f"  Parsed {len(sim_df)} SSH events from simulation")
    print(f"  Event types: {sim_df['event_type'].value_counts().to_dict()}")

    # Verify simulation IPs are correct
    if 'ip' in sim_df.columns:
        sim_ips = sim_df['ip'].dropna().unique()
        bad_ips = [ip for ip in sim_ips if not ip.startswith('192.168.')]
        if bad_ips:
            print(f"  WARNING: Found unexpected IPs in simulation: {bad_ips[:5]}")
        else:
            print(f"  VERIFIED: All simulation IPs are in 192.168.x.x range")

    # Label data
    print("\n[3/4] Labeling data...")
    honeypot_df = label_honeypot(honeypot_df)
    sim_df = label_simulation(sim_df)

    print(f"  Honeypot labels: {honeypot_df['label'].value_counts().to_dict()}")
    print(f"  Simulation labels: {sim_df['label'].value_counts().to_dict()}")

    # Save labeled data
    print("\n[4/4] Saving labeled data...")
    honeypot_df.to_csv(os.path.join(BASE_DIR, 'data', 'honeypot_labeled.csv'), index=False)
    sim_df.to_csv(os.path.join(BASE_DIR, 'data', 'simulation_labeled.csv'), index=False)

    # Summary statistics
    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"\nHoneypot data:")
    print(f"  Total events: {len(honeypot_df)}")
    print(f"  Normal (root accepted from admin IPs): {(honeypot_df['label'] == 'normal').sum()}")
    print(f"  Attack: {(honeypot_df['label'] == 'attack').sum()}")
    print(f"  Unique IPs: {honeypot_df['ip'].nunique() if 'ip' in honeypot_df.columns else 'N/A'}")
    print(f"  Unique usernames: {honeypot_df[honeypot_df['username'].notna()]['username'].nunique() if 'username' in honeypot_df.columns else 'N/A'}")
    print(f"  Time range: {honeypot_df['timestamp'].min()} to {honeypot_df['timestamp'].max()}")

    print(f"\nSimulation data:")
    print(f"  Total events: {len(sim_df)}")
    print(f"  Normal: {(sim_df['label'] == 'normal').sum()}")
    print(f"  Unique IPs: {sim_df['ip'].nunique() if 'ip' in sim_df.columns else 'N/A'}")
    print(f"  Unique usernames: {sim_df[sim_df['username'].notna()]['username'].nunique() if 'username' in sim_df.columns else 'N/A'}")
    print(f"  Time range: {sim_df['timestamp'].min()} to {sim_df['timestamp'].max()}")

    if 'ip' in honeypot_df.columns:
        attack_ips = honeypot_df[honeypot_df['label'] == 'attack']
        if 'ip' in attack_ips.columns:
            print(f"\nTop 10 attacking IPs:")
            top_ips = attack_ips['ip'].value_counts().head(10)
            for ip, count in top_ips.items():
                print(f"  {ip}: {count} events")

    return honeypot_df, sim_df


if __name__ == '__main__':
    os.makedirs(os.path.join(BASE_DIR, 'data'), exist_ok=True)
    os.makedirs(os.path.join(BASE_DIR, 'models'), exist_ok=True)
    os.makedirs(os.path.join(BASE_DIR, 'charts'), exist_ok=True)
    honeypot_df, sim_df = main()
