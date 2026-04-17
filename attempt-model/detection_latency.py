#!/usr/bin/env python3
"""
Detection Latency & MTTD Measurement
=====================================
Simulates the production monitor (06_realtime_monitor.py) in batch mode
on honeypot_auth.log to measure:

  1. Detection Latency: time from first attack event to first WARNING/CRITICAL
  2. MTTD (Mean Time To Detect): average detection latency across all attack IPs
  3. Time to BLOCK: time from first event to CRITICAL (Fail2Ban trigger)
  4. Events before detection: how many attack events before model alerts

Method: Replay honeypot_auth.log through the SAME model + threshold logic,
tracking per-IP timestamps.

References:
  - Hellemons et al. (2012) SSHCure: measures detection phases and timing
  - Hofstede et al. (2014): flow-based detection latency analysis
"""

import os, json, re, time, warnings
import numpy as np
import pandas as pd
import joblib
from datetime import datetime, timedelta
from collections import defaultdict
warnings.filterwarnings("ignore")

BASE = "/opt/ssh-ai"
OUT  = "/opt/ssh-ai/attempt-model"

# Load production model + config
model = joblib.load(BASE + "/models/isolation_forest_model.pkl")
scaler = joblib.load(BASE + "/models/scaler.pkl")
with open(BASE + "/data/feature_cols.json") as f:
    FEAT = json.load(f)
with open(BASE + "/models/dynamic_threshold_config.json") as f:
    DT = json.load(f)

ADMIN_IPS = set(filter(None, os.environ.get('SSHAI_ADMIN_IPS', '').split(',')))

# Parse patterns (from 01_parse_and_label.py)
SSHD_PATTERN = re.compile(
    r'^(\S+)\s+(\S+)\s+sshd\[(\d+)\]:\s+(.+)$')
ACCEPTED_PATTERN = re.compile(r'Accepted (\S+) for (\S+) from (\S+) port (\d+)')
REPEATED_PATTERN = re.compile(r'message repeated (\d+) times:.*Failed password for (?:invalid user )?(\S+) from (\S+) port (\d+)')
FAILED_PATTERN = re.compile(r'Failed password for (?:invalid user )?(\S+) from (\S+) port (\d+)')
INVALID_USER_PATTERN = re.compile(r'Invalid user (\S+) from (\S+) port (\d+)')
DISCONNECT_PATTERN = re.compile(
    r'(?:Disconnected|Connection closed|Connection reset) (?:from|by) '
    r'(?:(?:invalid user |authenticating user )(\S+) )?'
    r'(\d+\.\d+\.\d+\.\d+) port (\d+)')
PAM_FAIL_PATTERN = re.compile(r'pam_unix\(sshd:auth\): authentication failure.*rhost=(\S+)')
CONNECTION_FROM_PATTERN = re.compile(r'Connection from (\S+) port (\d+)')


def parse_line(line):
    line = line.strip()
    if not line:
        return None
    m = SSHD_PATTERN.match(line)
    if not m:
        return None
    ts_str, hostname, pid, message = m.groups()
    try:
        ts = pd.to_datetime(ts_str)
    except:
        return None
    base = {'timestamp': ts, 'pid': int(pid)}

    am = ACCEPTED_PATTERN.search(message)
    if am:
        return {**base, 'event_type':'accepted', 'username':am.group(2),
                'ip':am.group(3), 'port':int(am.group(4)), 'invalid_user':False}

    rm = REPEATED_PATTERN.search(message)
    if rm:
        events = []
        for _ in range(int(rm.group(1))):
            events.append({**base, 'event_type':'failed', 'username':rm.group(2),
                          'ip':rm.group(3), 'port':int(rm.group(4)),
                          'invalid_user':'invalid user' in message})
        return events

    fm = FAILED_PATTERN.search(message)
    if fm:
        return {**base, 'event_type':'failed', 'username':fm.group(1),
                'ip':fm.group(2), 'port':int(fm.group(3)),
                'invalid_user':'invalid user' in message}

    iu = INVALID_USER_PATTERN.search(message)
    if iu:
        return {**base, 'event_type':'invalid_user', 'username':iu.group(1),
                'ip':iu.group(2), 'port':int(iu.group(3)), 'invalid_user':True}

    dm = DISCONNECT_PATTERN.search(message)
    if dm:
        return {**base, 'event_type':'disconnect', 'username':dm.group(1) or '',
                'ip':dm.group(2), 'port':int(dm.group(3)), 'invalid_user':False}

    pm = PAM_FAIL_PATTERN.search(message)
    if pm:
        um = re.search(r'user=(\S+)', message)
        return {**base, 'event_type':'pam_auth_failure', 'ip':pm.group(1),
                'username':um.group(1) if um else '', 'invalid_user':False}

    cm = CONNECTION_FROM_PATTERN.search(message)
    if cm:
        return {**base, 'event_type':'connection', 'ip':cm.group(1),
                'port':int(cm.group(2)), 'username':'', 'invalid_user':False}

    return None


def compute_features(events, ip, time_window_minutes=2,
                     ip_total_fails=None, ip_total_events=None,
                     ip_first_seen=None, ip_all_ports=None):
    """Compute 19 features matching production monitor exactly."""
    if not events:
        return None
    now = events[-1]['timestamp']
    window_start = now - timedelta(minutes=time_window_minutes)
    window = [e for e in events if e['timestamp'] >= window_start]
    if not window:
        return None

    total = len(window)
    fail_count = sum(1 for e in window if e.get('event_type') == 'failed')
    usernames = [e.get('username','') for e in window if e.get('username')]
    unique_usernames = len(set(usernames))
    fail_rate = fail_count / total if total > 0 else 0

    timestamps = [e['timestamp'] for e in window]
    if len(timestamps) > 1:
        diffs = [(timestamps[i+1]-timestamps[i]).total_seconds() for i in range(len(timestamps)-1)]
        avg_time = np.mean(diffs)
        min_time = min(diffs)
    else:
        avg_time = time_window_minutes * 60
        min_time = time_window_minutes * 60

    invalid_user_count = sum(1 for e in window if e.get('invalid_user', False))
    ports = [e.get('port') for e in window if e.get('port')]
    unique_ports = len(set(ports))
    max_retries_flag = 0
    duration = (timestamps[-1] - timestamps[0]).total_seconds()
    event_density = total / (duration/60) if duration > 0 else float(total) * 60.0

    if unique_usernames > 1:
        from collections import Counter
        counts = Counter(usernames)
        tot_n = sum(counts.values())
        entropy = -sum((c/tot_n)*np.log2(c/tot_n+1e-10) for c in counts.values())
    else:
        entropy = 0.0

    has_accepted = 1 if any(e.get('event_type')=='accepted' for e in window) else 0
    pam_fail_count = sum(1 for e in window if e.get('event_type')=='pam_auth_failure')
    disconnect_count = sum(1 for e in window if e.get('event_type')=='disconnect')

    # Cumulative
    cum_fails = ip_total_fails.get(ip, 0)
    tot_ev = ip_total_events.get(ip, 1)
    cum_fail_rate = cum_fails / tot_ev if tot_ev > 0 else 0
    first = ip_first_seen.get(ip, now)
    time_since = (now - first).total_seconds()
    fail_accel = cum_fails / (time_since/60) if time_since > 0 else float(cum_fails)*60
    session_count = len(ip_all_ports.get(ip, set()))

    return np.array([
        fail_count, unique_usernames, fail_rate, avg_time, min_time,
        invalid_user_count, unique_ports, max_retries_flag, event_density,
        entropy, has_accepted, pam_fail_count, disconnect_count, total,
        cum_fails, cum_fail_rate, time_since, fail_accel, session_count
    ])


def main():
    print("=" * 80)
    print("DETECTION LATENCY & MTTD MEASUREMENT")
    print("  Replay honeypot_auth.log through production model")
    print("  Measure per-IP: first_event -> first_alert timing")
    print("=" * 80)

    logfile = BASE + "/pipeline/honeypot_auth.log"

    # State tracking
    ip_events = defaultdict(list)
    ip_first_event = {}        # first event timestamp per IP
    ip_first_fail = {}         # first FAILED event timestamp per IP
    ip_first_warning = {}      # first WARNING timestamp
    ip_first_critical = {}     # first CRITICAL timestamp
    ip_event_count_at_warn = {}
    ip_event_count_at_crit = {}
    ip_fail_count_at_warn = {}
    ip_fail_count_at_crit = {}

    # Cumulative counters (like production monitor)
    ip_total_fails = defaultdict(int)
    ip_total_events = defaultdict(int)
    ip_first_seen = {}
    ip_all_ports = defaultdict(set)
    ip_ewma = {}

    alpha = DT['alpha']
    attack_threshold = DT['attack_threshold']
    warning_threshold = DT['warning_threshold']
    score_mean = DT.get('score_mean', 0.234)

    n_events = 0
    n_attack_ips = 0

    print("\nProcessing %s..." % logfile)
    t0 = time.perf_counter()

    with open(logfile, 'r') as f:
        for line in f:
            parsed = parse_line(line)
            if parsed is None:
                continue
            if isinstance(parsed, list):
                event_list = parsed
            else:
                event_list = [parsed]

            for event in event_list:
                ip = event.get('ip')
                if not ip or ip in ADMIN_IPS:
                    continue

                ts = event['timestamp']
                etype = event.get('event_type', '')

                # Track first events
                if ip not in ip_first_event:
                    ip_first_event[ip] = ts
                if etype == 'failed' and ip not in ip_first_fail:
                    ip_first_fail[ip] = ts

                # Update state
                ip_events[ip].append(event)
                ip_total_events[ip] += 1
                if etype == 'failed':
                    ip_total_fails[ip] += 1
                if ip not in ip_first_seen:
                    ip_first_seen[ip] = ts
                if event.get('port'):
                    ip_all_ports[ip].add(event['port'])
                n_events += 1

                # Prune old events
                cutoff = ts - timedelta(minutes=4)
                ip_events[ip] = [e for e in ip_events[ip] if e['timestamp'] >= cutoff]

                # Skip if already detected
                if ip in ip_first_critical:
                    continue

                # Compute features
                features = compute_features(
                    ip_events[ip], ip, 2,
                    ip_total_fails, ip_total_events,
                    ip_first_seen, ip_all_ports)
                if features is None:
                    continue

                # Score
                X = scaler.transform(features.reshape(1, -1))
                score = float(model.decision_function(X)[0])

                # EWMA
                if ip not in ip_ewma:
                    ip_ewma[ip] = score_mean
                ip_ewma[ip] = alpha * score + (1-alpha) * ip_ewma[ip]

                cum_fails = ip_total_fails[ip]

                # Simple threshold logic (matching production layers)
                if cum_fails < 2:
                    continue

                if score < attack_threshold and cum_fails >= 3:
                    # CRITICAL
                    if ip not in ip_first_critical:
                        ip_first_critical[ip] = ts
                        ip_event_count_at_crit[ip] = ip_total_events[ip]
                        ip_fail_count_at_crit[ip] = ip_total_fails[ip]
                    if ip not in ip_first_warning:
                        ip_first_warning[ip] = ts
                        ip_event_count_at_warn[ip] = ip_total_events[ip]
                        ip_fail_count_at_warn[ip] = ip_total_fails[ip]

                elif score < warning_threshold or ip_ewma[ip] < warning_threshold:
                    # WARNING
                    if ip not in ip_first_warning:
                        ip_first_warning[ip] = ts
                        ip_event_count_at_warn[ip] = ip_total_events[ip]
                        ip_fail_count_at_warn[ip] = ip_total_fails[ip]

    elapsed = time.perf_counter() - t0
    print("Processed %d events in %.1fs" % (n_events, elapsed))

    # ================================================================
    # COMPUTE METRICS
    # ================================================================
    # Only consider IPs that are actual attackers (have failed events, not admin)
    attack_ips = set(ip_first_fail.keys()) - ADMIN_IPS

    print("\n" + "=" * 80)
    print("RESULTS")
    print("=" * 80)
    print("\nTotal attack IPs (non-admin with fails): %d" % len(attack_ips))
    print("IPs with WARNING:  %d (%.1f%%)" % (
        len(ip_first_warning), len(ip_first_warning)/len(attack_ips)*100 if attack_ips else 0))
    print("IPs with CRITICAL: %d (%.1f%%)" % (
        len(ip_first_critical), len(ip_first_critical)/len(attack_ips)*100 if attack_ips else 0))

    # Detection latency: first_fail -> first_warning
    warn_latencies = []
    crit_latencies = []
    events_before_warn = []
    events_before_crit = []
    fails_before_warn = []
    fails_before_crit = []

    for ip in attack_ips:
        first_fail = ip_first_fail.get(ip)
        if not first_fail:
            continue

        if ip in ip_first_warning:
            dt = (ip_first_warning[ip] - first_fail).total_seconds()
            warn_latencies.append(dt)
            events_before_warn.append(ip_event_count_at_warn[ip])
            fails_before_warn.append(ip_fail_count_at_warn[ip])

        if ip in ip_first_critical:
            dt = (ip_first_critical[ip] - first_fail).total_seconds()
            crit_latencies.append(dt)
            events_before_crit.append(ip_event_count_at_crit[ip])
            fails_before_crit.append(ip_fail_count_at_crit[ip])

    # ================================================================
    # DETECTION LATENCY TABLE
    # ================================================================
    print("\n" + "=" * 80)
    print("DETECTION LATENCY (first_fail -> first_alert)")
    print("=" * 80)

    if warn_latencies:
        wl = np.array(warn_latencies)
        print("\n  WARNING (early alert):")
        print("    Mean (MTTD):   %.2f seconds" % np.mean(wl))
        print("    Median:        %.2f seconds" % np.median(wl))
        print("    Std:           %.2f seconds" % np.std(wl))
        print("    Min:           %.2f seconds" % np.min(wl))
        print("    Max:           %.2f seconds" % np.max(wl))
        print("    P25:           %.2f seconds" % np.percentile(wl, 25))
        print("    P75:           %.2f seconds" % np.percentile(wl, 75))
        print("    P95:           %.2f seconds" % np.percentile(wl, 95))
        print("    < 10s:         %d/%d (%.1f%%)" % (
            (wl<10).sum(), len(wl), (wl<10).sum()/len(wl)*100))
        print("    < 30s:         %d/%d (%.1f%%)" % (
            (wl<30).sum(), len(wl), (wl<30).sum()/len(wl)*100))
        print("    < 60s:         %d/%d (%.1f%%)" % (
            (wl<60).sum(), len(wl), (wl<60).sum()/len(wl)*100))

    if crit_latencies:
        cl = np.array(crit_latencies)
        print("\n  CRITICAL (block trigger):")
        print("    Mean (MTTB):   %.2f seconds" % np.mean(cl))
        print("    Median:        %.2f seconds" % np.median(cl))
        print("    Std:           %.2f seconds" % np.std(cl))
        print("    Min:           %.2f seconds" % np.min(cl))
        print("    Max:           %.2f seconds" % np.max(cl))
        print("    P25:           %.2f seconds" % np.percentile(cl, 25))
        print("    P75:           %.2f seconds" % np.percentile(cl, 75))
        print("    P95:           %.2f seconds" % np.percentile(cl, 95))
        print("    < 30s:         %d/%d (%.1f%%)" % (
            (cl<30).sum(), len(cl), (cl<30).sum()/len(cl)*100))
        print("    < 60s:         %d/%d (%.1f%%)" % (
            (cl<60).sum(), len(cl), (cl<60).sum()/len(cl)*100))
        print("    < 120s:        %d/%d (%.1f%%)" % (
            (cl<120).sum(), len(cl), (cl<120).sum()/len(cl)*100))

    # ================================================================
    # EVENTS BEFORE DETECTION
    # ================================================================
    print("\n" + "=" * 80)
    print("EVENTS BEFORE DETECTION")
    print("=" * 80)

    if events_before_warn:
        ew = np.array(events_before_warn)
        fw = np.array(fails_before_warn)
        print("\n  Before WARNING:")
        print("    Total events:  mean=%.1f  median=%.1f  min=%d  max=%d" %
              (np.mean(ew), np.median(ew), np.min(ew), np.max(ew)))
        print("    Failed events: mean=%.1f  median=%.1f  min=%d  max=%d" %
              (np.mean(fw), np.median(fw), np.min(fw), np.max(fw)))

    if events_before_crit:
        ec = np.array(events_before_crit)
        fc = np.array(fails_before_crit)
        print("\n  Before CRITICAL (block):")
        print("    Total events:  mean=%.1f  median=%.1f  min=%d  max=%d" %
              (np.mean(ec), np.median(ec), np.min(ec), np.max(ec)))
        print("    Failed events: mean=%.1f  median=%.1f  min=%d  max=%d" %
              (np.mean(fc), np.median(fc), np.min(fc), np.max(fc)))

    # ================================================================
    # UNDETECTED ATTACK IPS
    # ================================================================
    undetected = attack_ips - set(ip_first_warning.keys())
    print("\n" + "=" * 80)
    print("UNDETECTED ATTACK IPS: %d/%d (%.1f%%)" %
          (len(undetected), len(attack_ips),
           len(undetected)/len(attack_ips)*100 if attack_ips else 0))
    print("=" * 80)
    if undetected:
        # Analyze why
        low_fail = sum(1 for ip in undetected if ip_total_fails.get(ip, 0) <= 2)
        print("  Reason: fails <= 2 (below MIN_FAILS_TO_WARN): %d" % low_fail)
        print("  Reason: score above threshold: %d" % (len(undetected) - low_fail))
        # Distribution of fails for undetected
        uf = [ip_total_fails.get(ip, 0) for ip in undetected]
        print("  Undetected fails distribution:")
        print("    1 fail:  %d" % sum(1 for x in uf if x == 1))
        print("    2 fails: %d" % sum(1 for x in uf if x == 2))
        print("    3+ fails: %d" % sum(1 for x in uf if x >= 3))

    # ================================================================
    # SAVE
    # ================================================================
    results = {
        "total_attack_ips": len(attack_ips),
        "detected_warning": len(ip_first_warning),
        "detected_critical": len(ip_first_critical),
        "undetected": len(undetected),
        "detection_rate_warning": round(len(ip_first_warning)/len(attack_ips)*100, 2) if attack_ips else 0,
        "detection_rate_critical": round(len(ip_first_critical)/len(attack_ips)*100, 2) if attack_ips else 0,
        "MTTD_warning_seconds": round(np.mean(warn_latencies), 2) if warn_latencies else None,
        "MTTD_critical_seconds": round(np.mean(crit_latencies), 2) if crit_latencies else None,
        "median_latency_warning": round(np.median(warn_latencies), 2) if warn_latencies else None,
        "median_latency_critical": round(np.median(crit_latencies), 2) if crit_latencies else None,
        "p95_latency_warning": round(np.percentile(warn_latencies, 95), 2) if warn_latencies else None,
        "p95_latency_critical": round(np.percentile(crit_latencies, 95), 2) if crit_latencies else None,
        "events_before_warning_mean": round(np.mean(events_before_warn), 1) if events_before_warn else None,
        "fails_before_warning_mean": round(np.mean(fails_before_warn), 1) if fails_before_warn else None,
        "events_before_critical_mean": round(np.mean(events_before_crit), 1) if events_before_crit else None,
        "fails_before_critical_mean": round(np.mean(fails_before_crit), 1) if fails_before_crit else None,
    }

    out_file = OUT + "/detection_latency_results.json"
    with open(out_file, "w") as f:
        json.dump(results, f, indent=2)
    print("\nSAVED: %s" % out_file)

    return results

if __name__ == "__main__":
    main()
