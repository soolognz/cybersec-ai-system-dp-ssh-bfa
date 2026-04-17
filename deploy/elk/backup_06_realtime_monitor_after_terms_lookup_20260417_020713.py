#!/usr/bin/env python3
"""
Step 6: Real-time SSH Log Monitor with AI Detection.

Monitors SSH auth logs in real-time and uses Isolation Forest
with dynamic EWMA threshold for early brute-force detection.

Features:
- Real-time log file tailing (like tail -f)
- Supports both ISO 8601 and traditional syslog timestamp formats
- IP-based feature aggregation in sliding time windows
- EWMA-based dynamic threshold for early warning
- Alert generation (console + JSONL files)
- Fail2Ban integration
- Elasticsearch/Logstash-compatible output

Usage:
  # Real-time monitoring:
  sudo python3 06_realtime_monitor.py --mode realtime --logfile /var/log/auth.log

  # Batch processing (for testing):
  python3 06_realtime_monitor.py --mode batch --logfile honeypot_auth.log
"""

import re
import time
import os
import sys
import json
import signal
import logging
import subprocess
from datetime import datetime, timedelta
from collections import defaultdict
import numpy as np
import pandas as pd
import joblib
import urllib.request
import urllib.error

BASE_DIR = "/opt/ssh-ai"
# IP Whitelist - nhung IP nay se KHONG bi block
WHITELIST_IPS = set(filter(None, os.environ.get("SSHAI_WHITELIST_IPS", "127.0.0.1,::1").split(","))) or {"127.0.0.1", "::1"}  # admin IP moved to env var for public-repo publication

# =============================================================================
# Adaptive Trust Score Configuration
# =============================================================================
TRUST_GAIN_PER_LOGIN = 0.25       # Moi lan login thanh cong +0.25 trust
TRUST_MAX = 1.0                   # Trust toi da = 1.0
TRUST_DECAY_RATE = 0.05           # Giam 0.05 trust moi 10 phut khong hoat dong
TRUST_DECAY_INTERVAL = 600        # 10 phut (giay)
TRUST_THRESHOLD_MULTIPLIER = 2.5  # IP trusted: nguong block x2.5 (kho bi block hon)
TRUST_RESET_FAIL_COUNT = 10       # Fail 10 lan lien tiep -> reset trust ve 0
TRUST_LOSS_PER_FAIL = 0.5        # Moi lan fail -0.5 trust (giam manh, 2 fail = mat het trust)

# =============================================================================
# Anti False-Positive Configuration
# =============================================================================
MIN_FAILS_TO_BLOCK = 4            # Phai co it nhat 4 lan fail moi duoc BLOCK
MIN_FAILS_TO_WARN = 2             # Phai co it nhat 2 lan fail moi WARNING
MIN_EVENTS_FOR_EWMA_CRITICAL = 5  # EWMA critical can it nhat 5 events (khong phai 3)
HARD_BLOCK_FAILS = 4             # Fail >= 4 lan (trust=0) -> BLOCK bat buoc; tang them +2 cho trust max
# AI-led thresholds: AI co quyen canh bao/block som khi score rat am
AI_EARLY_WARN_MULT = 1.0  # fail>=1 + score < attack_thr*1.0 -> WARNING (AI early)
AI_STRONG_VETO_MULT = 1.5 # fail>=3 + score < attack_thr*1.5 -> BLOCK (AI-led)

# =============================================================================
# Graduated Dynamic Threshold (nguong dong thich nghi theo so lan fail)
# =============================================================================
# Nguong BLOCK se DONG dich chuyen tu khat khe -> noi long khi so fail tang.
# Cong thuc: effective_threshold = attack_threshold + cumulative_fails * THRESHOLD_STEP_PER_FAIL
# Vi du: attack_threshold = -0.0812
#   0 fails: threshold = -0.0812 (rat khat khe, chi attacker nang moi bi)
#   5 fails: threshold = -0.0812 + 5*0.01 = -0.0312 (vua phai)
#   7 fails: threshold = -0.0812 + 7*0.01 = -0.0112 (de bi block hon)
#  10 fails: threshold = -0.0812 + 10*0.01 = +0.0188 (gan nhu bat buoc block)
# => Cang fail nhieu, nguong cang noi long -> attacker KHONG the tron
# => Nguoi dung binh thuong (1-4 fails) van duoc bao ve vi nguong con rat khat khe
THRESHOLD_STEP_PER_FAIL = 0.01    # Moi lan fail, nguong tang 0.01 (noi long hon)

# === EWMA DYNAMIC THRESHOLD ===
# Weight cho EWMA adjustment: cao hon = EWMA anh huong nhieu hon den nguong
# Cong thuc: ewma_adjustment = max(0, (score_mean - ewma) * EWMA_DYNAMIC_WEIGHT)
# Khi IP co EWMA thap hon score_mean (nghi ngo) -> nguong noi long -> de block hon
EWMA_DYNAMIC_WEIGHT = 0.15

with open(os.path.join(BASE_DIR, 'data', 'feature_cols.json'), 'r') as f:
    FEATURE_COLS = json.load(f)

with open(os.path.join(BASE_DIR, 'models', 'dynamic_threshold_config.json'), 'r') as f:
    DT_CONFIG = json.load(f)

# Setup logging
os.makedirs(os.path.join(BASE_DIR, 'logs'), exist_ok=True)
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[
        logging.FileHandler(os.path.join(BASE_DIR, 'logs', 'realtime_monitor.log')),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger('ssh_monitor')

# =============================================================================
# Log parsing patterns
# =============================================================================
# ISO 8601 format: 2026-03-22T00:00:06.847961+00:00 hostname sshd[PID]: msg
SSHD_ISO_PATTERN = re.compile(
    r'^(\d{4}-\d{2}-\d{2}T\S+)\s+(\S+)\s+sshd\[(\d+)\]:\s+(.+)$'
)
# Traditional syslog: Mar 22 00:00:06 hostname sshd[PID]: msg
SSHD_SYSLOG_PATTERN = re.compile(
    r'^(\w{3}\s+\d+\s+\d+:\d+:\d+)\s+(\S+)\s+sshd\[(\d+)\]:\s+(.+)$'
)

# Event patterns (same as 01_parse_and_label.py for consistency)
ACCEPTED_PATTERN = re.compile(r'Accepted (\S+) for (\S+) from (\S+) port (\d+)')
REPEATED_PATTERN = re.compile(r'message repeated (\d+) times:.*Failed password for (?:invalid user )?(\S+) from (\S+) port (\d+)')
FAILED_PATTERN = re.compile(r'Failed password for (?:invalid user )?(\S+) from (\S+) port (\d+)')
INVALID_USER_PATTERN = re.compile(r'Invalid user (\S+) from (\S+) port (\d+)')
DISCONNECT_PATTERN = re.compile(
    r'(?:Disconnected|Connection closed|Connection reset) (?:from|by) '
    r'(?:(?:invalid user |authenticating user )(\S+) )?'
    r'(\d+\.\d+\.\d+\.\d+) port (\d+)'
)
PAM_FAIL_PATTERN = re.compile(r'pam_unix\(sshd:auth\): authentication failure.*rhost=(\S+)')
MAX_RETRIES_PATTERN = re.compile(r'PAM service\(sshd\) ignoring max retries')
CONNECTION_FROM_PATTERN = re.compile(r'Connection from (\S+) port (\d+)')


class RealTimeSSHMonitor:
    """Real-time SSH brute-force detection with EWMA early warning."""

    def __init__(self, log_file='/var/log/auth.log', time_window_minutes=2):
        self.log_file = log_file
        self.time_window = timedelta(minutes=time_window_minutes)
        self.time_window_minutes = time_window_minutes

        # Load model and scaler
        self.model = joblib.load(os.path.join(BASE_DIR, 'models', 'isolation_forest_model.pkl'))
        self.scaler = joblib.load(os.path.join(BASE_DIR, 'models', 'scaler.pkl'))

        # Dynamic threshold config
        self.alpha = DT_CONFIG['alpha']
        self.warning_threshold = DT_CONFIG['warning_threshold']
        self.attack_threshold = DT_CONFIG['attack_threshold']
        self.score_mean = DT_CONFIG.get('score_mean', 0.234)
        self.score_std = DT_CONFIG.get('score_std', 0.081)

        # Per-IP state
        self.ip_events = defaultdict(list)
        self.ip_ewma = {}
        self.ip_alert_cooldown = {}
        self.blocked_ips = set()

        # Adaptive Trust Score per IP
        self.ip_trust = {}             # ip -> trust score (0.0 ~ 1.0)
        self.ip_last_accepted = {}     # ip -> timestamp of last successful login
        self.ip_consecutive_fails = defaultdict(int)  # ip -> so lan fail lien tiep

        # Cumulative counters per IP (tong tu luc monitor bat dau)
        self.ip_total_fails = defaultdict(int)      # tong so lan failed password
        self.ip_total_events = defaultdict(int)      # tong so events SSH
        self.ip_total_accepted = defaultdict(int)    # tong so login thanh cong
        self.ip_first_seen = {}                      # ip -> timestamp first seen
        self.ip_all_ports = defaultdict(set)         # ip -> set of all ports ever used

        # Statistics
        self.stats = {
            'total_events': 0,
            'normal_count': 0,
            'warning_count': 0,
            'attack_count': 0,
            'start_time': datetime.now(),
        }

        # Output files
        self.alert_file = os.path.join(BASE_DIR, 'logs', 'alerts.jsonl')
        self.es_output_file = os.path.join(BASE_DIR, 'logs', 'es_events.jsonl')
        self.state_file = os.path.join(BASE_DIR, 'logs', 'monitor_state.json')

        # Load persistent state (survives restart)
        self._load_state()

        # Seed blocked_ips + banned-ips-list from ES at startup so the
        # Kibana "Suspicious IPs - Early Warning Watch" panel filter has
        # an accurate list even before the next ban fires.
        self._seed_blocked_ips_from_es()

        logger.info(f"SSH Monitor initialized. Watching: {self.log_file}")
        logger.info(f"Model: Isolation Forest | alpha={self.alpha}")
        logger.info(f"Warning threshold: {self.warning_threshold:.4f}")
        logger.info(f"Attack threshold:  {self.attack_threshold:.4f}")
        logger.info(f"Adaptive Trust: gain={TRUST_GAIN_PER_LOGIN}, decay={TRUST_DECAY_RATE}/{TRUST_DECAY_INTERVAL}s, multiplier={TRUST_THRESHOLD_MULTIPLIER}x")

    def _load_state(self):
        """Load persistent IP state from disk (survives restart)."""
        if not os.path.exists(self.state_file):
            logger.info("No previous state found, starting fresh.")
            return
        try:
            with open(self.state_file, 'r') as f:
                state = json.load(f)
            for ip, data in state.items():
                self.ip_total_fails[ip] = data.get('total_fails', 0)
                self.ip_total_events[ip] = data.get('total_events', 0)
                self.ip_total_accepted[ip] = data.get('total_accepted', 0)
                self.ip_trust[ip] = data.get('trust', 0.0)
                self.ip_consecutive_fails[ip] = data.get('consecutive_fails', 0)
                self.ip_ewma[ip] = data.get('ewma', 0.0)
                if data.get('first_seen'):
                    self.ip_first_seen[ip] = datetime.fromisoformat(data['first_seen'])
                if data.get('all_ports'):
                    self.ip_all_ports[ip] = set(data['all_ports'])
                if data.get('last_accepted'):
                    self.ip_last_accepted[ip] = datetime.fromisoformat(data['last_accepted'])
            logger.info(f"Loaded state for {len(state)} IPs from {self.state_file}")
        except Exception as e:
            logger.warning(f"Failed to load state: {e}, starting fresh.")

    def _save_state(self):
        """Save persistent IP state to disk."""
        all_ips = set()
        all_ips.update(self.ip_total_fails.keys())
        all_ips.update(self.ip_total_events.keys())
        all_ips.update(self.ip_trust.keys())
        all_ips.update(self.ip_ewma.keys())
        all_ips.update(self.ip_first_seen.keys())

        state = {}
        for ip in all_ips:
            state[ip] = {
                'total_fails': self.ip_total_fails.get(ip, 0),
                'total_events': self.ip_total_events.get(ip, 0),
                'total_accepted': self.ip_total_accepted.get(ip, 0),
                'trust': self.ip_trust.get(ip, 0.0),
                'consecutive_fails': self.ip_consecutive_fails.get(ip, 0),
                'ewma': self.ip_ewma.get(ip, 0.0),
                'first_seen': self.ip_first_seen[ip].isoformat() if ip in self.ip_first_seen else None,
                'all_ports': list(self.ip_all_ports.get(ip, set())),
                'last_accepted': self.ip_last_accepted[ip].isoformat() if ip in self.ip_last_accepted else None,
            }
        try:
            with open(self.state_file, 'w') as f:
                json.dump(state, f)
        except Exception as e:
            logger.warning(f"Failed to save state: {e}")

    def parse_log_line(self, line):
        """Parse a single log line. Returns event dict, list of dicts, or None."""
        line = line.strip()
        if not line:
            return None

        # Try ISO format first, then syslog
        m = SSHD_ISO_PATTERN.match(line)
        if not m:
            m = SSHD_SYSLOG_PATTERN.match(line)
        if not m:
            return None

        timestamp_str, hostname, pid, message = m.groups()
        try:
            timestamp = pd.to_datetime(timestamp_str)
        except Exception:
            return None

        base = {
            'timestamp': timestamp,
            'hostname': hostname,
            'pid': int(pid),
        }

        # 1. Accepted
        am = ACCEPTED_PATTERN.search(message)
        if am:
            return {**base, 'event_type': 'accepted', 'username': am.group(2),
                    'ip': am.group(3), 'port': int(am.group(4)),
                    'invalid_user': False}

        # 2. Repeated messages (BEFORE Failed)
        rm = REPEATED_PATTERN.search(message)
        if rm:
            events = []
            for _ in range(int(rm.group(1))):
                events.append({**base, 'event_type': 'failed',
                               'username': rm.group(2), 'ip': rm.group(3),
                               'port': int(rm.group(4)),
                               'invalid_user': 'invalid user' in message})
            return events

        # 3. Failed password
        fm = FAILED_PATTERN.search(message)
        if fm:
            return {**base, 'event_type': 'failed', 'username': fm.group(1),
                    'ip': fm.group(2), 'port': int(fm.group(3)),
                    'invalid_user': 'invalid user' in message}

        # 4. Invalid user
        iu = INVALID_USER_PATTERN.search(message)
        if iu:
            return {**base, 'event_type': 'invalid_user', 'username': iu.group(1),
                    'ip': iu.group(2), 'port': int(iu.group(3)),
                    'invalid_user': True}

        # 5. Disconnect
        dm = DISCONNECT_PATTERN.search(message)
        if dm:
            return {**base, 'event_type': 'disconnect',
                    'username': dm.group(1) or '', 'ip': dm.group(2),
                    'port': int(dm.group(3)), 'invalid_user': False}

        # 6. Connection from
        cm = CONNECTION_FROM_PATTERN.search(message)
        if cm:
            return {**base, 'event_type': 'connection', 'ip': cm.group(1),
                    'port': int(cm.group(2)), 'username': '', 'invalid_user': False}

        # 7. PAM auth failure
        pm = PAM_FAIL_PATTERN.search(message)
        if pm:
            user_m = re.search(r'user=(\S+)', message)
            return {**base, 'event_type': 'pam_auth_failure', 'ip': pm.group(1),
                    'username': user_m.group(1) if user_m else '',
                    'invalid_user': False}

        # 8. Max retries
        if MAX_RETRIES_PATTERN.search(message):
            return {**base, 'event_type': 'max_retries',
                    'ip': '', 'username': '', 'invalid_user': False}

        return None

    def compute_features_for_ip(self, ip):
        """
        Compute 19 features matching FEATURE_COLS exactly.
        Original 14 (per-window) + 5 cumulative (cross-window).
        """
        events = self.ip_events[ip]
        if not events:
            return None

        now = events[-1]['timestamp']
        window_start = now - self.time_window
        window_events = [e for e in events if e['timestamp'] >= window_start]

        if not window_events:
            return None

        total = len(window_events)

        # --- Original 14 per-window features ---
        # 1. fail_count
        fail_count = sum(1 for e in window_events if e.get('event_type') == 'failed')

        # 2. unique_usernames
        usernames = [e.get('username', '') for e in window_events if e.get('username')]
        unique_usernames = len(set(usernames))

        # 3. fail_rate
        fail_rate = fail_count / total if total > 0 else 0

        # 4,5. avg/min time between events
        timestamps = [e['timestamp'] for e in window_events]
        if len(timestamps) > 1:
            diffs = [(timestamps[i+1] - timestamps[i]).total_seconds()
                     for i in range(len(timestamps)-1)]
            avg_time = np.mean(diffs)
            min_time = min(diffs)
        else:
            avg_time = self.time_window_minutes * 60
            min_time = self.time_window_minutes * 60

        # 6. invalid_user_count
        invalid_user_count = sum(1 for e in window_events if e.get('invalid_user', False))

        # 7. unique_ports
        ports = [e.get('port') for e in window_events if e.get('port')]
        unique_ports = len(set(ports))

        # 8. max_retries_flag
        max_retries_flag = 1 if any(e.get('event_type') == 'max_retries'
                                     for e in window_events) else 0

        # 9. event_density (events per minute)
        duration = (timestamps[-1] - timestamps[0]).total_seconds()
        if duration > 0:
            event_density = total / (duration / 60)
        else:
            event_density = float(total) * 60.0

        # 10. username_entropy
        if unique_usernames > 1:
            from collections import Counter
            counts = Counter(usernames)
            total_names = sum(counts.values())
            entropy = -sum((c/total_names) * np.log2(c/total_names + 1e-10)
                           for c in counts.values())
        else:
            entropy = 0.0

        # 11. has_accepted
        has_accepted = 1 if any(e.get('event_type') == 'accepted'
                                for e in window_events) else 0

        # 12. pam_fail_count
        pam_fail_count = sum(1 for e in window_events
                             if e.get('event_type') == 'pam_auth_failure')

        # 13. disconnect_count
        disconnect_count = sum(1 for e in window_events
                               if e.get('event_type') == 'disconnect')

        # 14. total_events = total (already computed)

        # --- 5 cumulative features (cross-window) ---
        # 15. cumulative_fails
        cumulative_fails = self.ip_total_fails.get(ip, 0)

        # 16. cumulative_fail_rate
        total_events_ever = self.ip_total_events.get(ip, 1)
        cumulative_fail_rate = cumulative_fails / total_events_ever if total_events_ever > 0 else 0

        # 17. time_since_first_event (seconds)
        first_seen = self.ip_first_seen.get(ip, now)
        time_since_first = (now - first_seen).total_seconds()

        # 18. fail_acceleration (fails per minute over entire history)
        if time_since_first > 0:
            fail_acceleration = cumulative_fails / (time_since_first / 60)
        else:
            fail_acceleration = float(cumulative_fails) * 60.0

        # 19. session_count (unique ports ever seen = unique SSH sessions)
        session_count = len(self.ip_all_ports.get(ip, set()))

        # Return in EXACT order matching FEATURE_COLS
        return np.array([
            fail_count, unique_usernames, fail_rate, avg_time, min_time,
            invalid_user_count, unique_ports, max_retries_flag, event_density,
            entropy, has_accepted, pam_fail_count, disconnect_count, total,
            cumulative_fails, cumulative_fail_rate, time_since_first,
            fail_acceleration, session_count
        ])

    def update_trust(self, ip, event):
        """Adaptive Trust Score - cap nhat trust dua tren hanh vi dang nhap.

        - Login thanh cong: tang trust, reset consecutive fails
        - Login that bai: tang consecutive fails, reset trust neu fail >= N lan
        - Trust tu giam theo thoi gian (decay) neu khong co login thanh cong
        """
        now = event['timestamp']
        event_type = event.get('event_type', '')

        if event_type == 'accepted':
            # Login thanh cong -> tang trust
            old_trust = self.ip_trust.get(ip, 0.0)
            new_trust = round(min(old_trust + TRUST_GAIN_PER_LOGIN, TRUST_MAX), 2)
            self.ip_trust[ip] = new_trust
            self.ip_last_accepted[ip] = now
            self.ip_consecutive_fails[ip] = 0  # Reset fail streak
            # KHONG reset total_fails - giu lich su that bai

            # Reset EWMA ve trung tinh khi login thanh cong
            if ip in self.ip_ewma and self.ip_ewma[ip] < 0:
                self.ip_ewma[ip] = 0.0

            if new_trust != old_trust:
                logger.info(
                    f"[TRUST] IP {ip} login OK -> trust {old_trust:.2f} -> {new_trust:.2f}"
                )

        elif event_type == 'failed':
            # Login that bai -> tang fail streak
            self.ip_consecutive_fails[ip] += 1
            fails = self.ip_consecutive_fails[ip]

            # Giam trust DAN DAN moi lan fail (khong doi 5 lan moi reset)
            old_trust = self.ip_trust.get(ip, 0.0)
            if old_trust > 0:
                new_trust = round(max(0.0, old_trust - TRUST_LOSS_PER_FAIL), 2)
                self.ip_trust[ip] = new_trust
                logger.info(
                    f"[TRUST] IP {ip} failed ({fails}x) -> trust {old_trust:.2f} -> {new_trust:.2f}"
                )

            # Fail >= 5 lan lien tiep -> force reset trust ve 0
            if fails >= TRUST_RESET_FAIL_COUNT and self.ip_trust.get(ip, 0) > 0:
                old_trust = self.ip_trust[ip]
                self.ip_trust[ip] = 0.0
                logger.warning(
                    f"[TRUST] IP {ip} failed {fails}x lien tiep -> "
                    f"RESET trust {old_trust:.2f} -> 0.00 (nghi bi compromise)"
                )

        # Trust decay theo thoi gian
        if ip in self.ip_trust and ip in self.ip_last_accepted:
            elapsed = (now - self.ip_last_accepted[ip]).total_seconds()
            decay_steps = int(elapsed / TRUST_DECAY_INTERVAL)
            if decay_steps > 0:
                decayed = round(max(0.0, self.ip_trust[ip] - TRUST_DECAY_RATE * decay_steps), 2)
                if decayed != self.ip_trust[ip]:
                    self.ip_trust[ip] = decayed

    def get_trust_adjusted_thresholds(self, ip):
        """Tra ve nguong da dieu chinh theo trust score.

        IP co trust cao -> nguong kho hon (can score am hon moi bi block).
        IP khong co trust -> nguong goc (khong thay doi).
        """
        trust = self.ip_trust.get(ip, 0.0)
        if trust <= 0:
            return self.attack_threshold, self.warning_threshold

        # Noi suy: trust 0 -> nguong goc, trust 1.0 -> nguong x multiplier
        factor = 1.0 + trust * (TRUST_THRESHOLD_MULTIPLIER - 1.0)
        adj_attack = self.attack_threshold * factor
        adj_warning = self.warning_threshold * factor
        return adj_attack, adj_warning

    def get_graduated_threshold(self, ip):
        """EWMA Dynamic Threshold - nguong DONG thich nghi da chieu.

        Nguong block thay doi dua tren 4 yeu to dong:
        1. Cumulative fails: cang fail nhieu -> nguong cang noi long
        2. Trust score: IP trusted -> nguong khat khe hon
        3. EWMA Dynamic Adjustment: IP co EWMA thap (nghi ngo lau dai)
           -> nguong noi long THEM -> de block hon
           Cong thuc: ewma_adj = max(0, (score_mean - ewma) * weight)

        Tong: eff_threshold = (base + fails*STEP) * trust_factor + ewma_adjustment

        Day la "dynamic threshold" thuc su vi nguong THAY DOI theo:
        - Hanh vi tich luy (fails)
        - Lich su tin cay (trust)
        - XU HUONG anomaly score (EWMA) - nguong THICH UNG theo tung IP
        """
        cumulative_fails = self.ip_total_fails.get(ip, 0)
        trust = self.ip_trust.get(ip, 0.0)

        # 1. Graduated by fails: nguong dich chuyen tu khat khe -> noi long
        base_threshold = self.attack_threshold + cumulative_fails * THRESHOLD_STEP_PER_FAIL

        # 2. Trust factor: IP co trust cao -> nguong khat khe hon (nhan voi so am -> am hon)
        trust_factor = 1.0 + trust * (TRUST_THRESHOLD_MULTIPLIER - 1.0)
        if base_threshold < 0:
            graduated_threshold = base_threshold * trust_factor
        else:
            graduated_threshold = base_threshold

        # 3. EWMA Dynamic Adjustment (THE DYNAMIC PART)
        # EWMA theo doi xu huong anomaly score cua tung IP
        # Neu EWMA thap hon score_mean -> IP co xu huong bat thuong keo dai
        # -> Tang nguong (lam cho de trigger hon) = nguong THICH UNG theo IP
        ewma = self.ip_ewma.get(ip, self.score_mean)
        ewma_deviation = max(0, self.score_mean - ewma)
        ewma_adjustment = ewma_deviation * EWMA_DYNAMIC_WEIGHT

        eff_threshold = graduated_threshold + ewma_adjustment

        if ewma_adjustment > 0.001:
            logger.debug(
                f"[EWMA-DYNAMIC] IP {ip}: graduated={graduated_threshold:.4f}, "
                f"ewma={ewma:.4f}, ewma_adj=+{ewma_adjustment:.4f}, "
                f"eff_threshold={eff_threshold:.4f}"
            )

        return eff_threshold

    def predict(self, features, ip):
        """HUONG 3 - IF-driven prediction voi NGUONG DONG TOAN PHAN.

        Cau truc 4 LAYER (gop Layer 3+4 cu thanh 1 Layer dong duy nhat):
        1. LAYER 1: Chua du du lieu (fails < MIN_FAILS_TO_WARN) -> NORMAL
        2. LAYER 2: Hard block safety net (fails >= hard_block, dong theo trust)
        3. LAYER 3: NGUONG DONG TOAN PHAN
           - min_fails_dyn = round(3 + 4*trust - 1.5*ewma_pressure), clamp [2,8]
           - eff_threshold = get_graduated_threshold(ip) (da co san)
           - BLOCK khi: fails >= min_fails_dyn AND score < eff_threshold
        4. LAYER 4: WARNING khi score < eff_threshold (khong block)

        HUONG 3: loai bo hoan toan ngu cung 'fails >= 3' o Layer 3 cu.
        Moi quyet dinh deu DONG: min_fails_dyn va eff_threshold deu thay doi
        theo trust + EWMA pressure cua tung IP.
        """
        X = self.scaler.transform(features.reshape(1, -1))
        score = float(self.model.decision_function(X)[0])

        # Update EWMA (khoi tao tai score_mean de IP moi khong bi thien kien)
        if ip not in self.ip_ewma:
            self.ip_ewma[ip] = self.score_mean
        self.ip_ewma[ip] = self.alpha * score + (1 - self.alpha) * self.ip_ewma[ip]

        ewma = self.ip_ewma[ip]
        cumulative_fails = self.ip_total_fails.get(ip, 0)
        trust = self.ip_trust.get(ip, 0.0)

        # eff_threshold da bao gom EWMA adjustment + graduated + trust factor
        eff_threshold = self.get_graduated_threshold(ip)
        # Stepped bonus: stable tiers, no float imprecision
        if trust >= 0.75:   trust_bonus = 2
        elif trust >= 0.25: trust_bonus = 1
        else:               trust_bonus = 0
        hard_block = HARD_BLOCK_FAILS + trust_bonus  # 4 (low trust) / 5 (mid) / 6 (high)

        # AI-led thresholds
        ai_early_thr  = self.attack_threshold * AI_EARLY_WARN_MULT
        ai_veto_thr   = self.attack_threshold * AI_STRONG_VETO_MULT

        # --- LAYER 1 (AI-EARLY WARN): canh bao som o fail 1 khi AI rat tin ---
        if cumulative_fails == 1 and score < ai_early_thr:
            self._decided_by = 'L1_AI_EARLY'
            logger.warning(
                f"[L1_AI_EARLY] IP {ip}: fail=1, score={score:.4f} < ai_early={ai_early_thr:.4f} -> WARNING (AI som)"
            )
            return 'warning', score, 'WARNING'

        if cumulative_fails < MIN_FAILS_TO_WARN:
            self._decided_by = 'L0_NONE'
            return 'normal', score, 'OK'

        # --- LAYER 2-BURST (AI TURBO VETO): BLOCK @ fail=2 khi burst cuc manh ---
        # Chi fire khi: trust=0 + score << ai_veto + hanh vi cuc aggressive.
        # 3 gate hanh vi (OR): agg>=0.8, density>=30, unique_ports>=8 -> dam bao
        # nguoi dung typo 2 lan khong bi dinh.
        if cumulative_fails == 2 and trust == 0 and score < self.attack_threshold:
            _uu = float(features[1]); _avg_t = float(features[3])
            _iu = float(features[5]); _up = float(features[6])
            _dens = float(features[8]); _fa = float(features[17])
            _agg = 0.0
            if _uu >= 3: _agg += 0.40
            elif _uu >= 2: _agg += 0.20
            if _iu >= 2: _agg += 0.30
            elif _iu >= 1: _agg += 0.10
            if _avg_t < 2.0: _agg += 0.30
            elif _avg_t < 5.0: _agg += 0.15
            if _dens >= 30: _agg += 0.20
            elif _dens >= 15: _agg += 0.10
            if _fa >= 20: _agg += 0.15
            if _agg > 1.0: _agg = 1.0
            _gates = int(_agg >= 0.8) + int(_dens >= 30) + int(_up >= 8)
            if _gates >= 2:
                self._decided_by = 'L2_BURST'
                logger.warning(
                    f"[L2_BURST] IP {ip}: fails=2 TURBO-VETO, score={score:.4f}<attack_thr={self.attack_threshold:.4f}, "
                    f"agg={_agg:.2f}, dens={_dens:.1f}, ports={int(_up)}, gates={_gates}/3 -> CRITICAL (burst cuc manh)"
                )
                return 'attack', score, 'CRITICAL'

        # --- LAYER 2 (AI-LED BLOCK): AI don phuong BLOCK khi score cuc am ---
        # Trust-aware min_fails: user uy tin duoc bao ve khong bi block som boi L2.
        #   trust=0  -> min=3  (nguyen ban, bat attacker som)
        #   trust mid -> min=4 (+1 lan)
        #   trust hi  -> min=hb=6 (dong bo voi L5_STATIC)
        if trust >= 0.75:   _l2_min = hard_block
        elif trust >= 0.25: _l2_min = 4
        else:               _l2_min = 3
        if cumulative_fails >= _l2_min and score < ai_veto_thr:
            self._decided_by = 'L2_AI_LED'
            logger.info(
                f"[L2_AI_LED] IP {ip}: fails={cumulative_fails}, score={score:.4f} << ai_veto={ai_veto_thr:.4f} -> CRITICAL (AI quyet dinh)"
            )
            return 'attack', score, 'CRITICAL'

        # --- LAYER 3: NGUONG DONG TOAN PHAN ---
        # Day la tang chinh quyet dinh BLOCK, hoan toan dong:
        # - min_fails_dyn: thay doi theo trust + ewma_pressure
        # - eff_threshold: thay doi theo graduated + trust + EWMA adjustment

        # 3a. Tinh ewma_pressure (z-score cua EWMA so voi phan phoi binh thuong)
        if self.score_std > 0:
            ewma_pressure = max(0.0, (self.score_mean - ewma) / self.score_std)
        else:
            ewma_pressure = 0.0

        # 3b. BEHAVIORAL AGGRESSION SCORE (FINAL FIX - Apr 2026)
        # Doc tin hieu hanh vi tu feature vector (raw, chua scale):
        # [1]=unique_usernames, [3]=avg_time_between_events, [5]=invalid_user_count,
        # [8]=event_density, [17]=fail_acceleration
        uu    = float(features[1])
        avg_t = float(features[3])
        iu    = float(features[5])
        dens  = float(features[8])
        fa    = float(features[17])

        agg = 0.0
        # Multi-username / credential stuffing signal
        if uu >= 3:       agg += 0.40
        elif uu >= 2:     agg += 0.20
        # Invalid user enumeration signal
        if iu >= 2:       agg += 0.30
        elif iu >= 1:     agg += 0.10
        # Fast inter-arrival signal (bot/burst; humans slow down after fail)
        if avg_t < 2.0:   agg += 0.30
        elif avg_t < 5.0: agg += 0.15
        # High event density within window
        if dens >= 30:    agg += 0.20
        elif dens >= 15:  agg += 0.10
        # Cumulative fail acceleration
        if fa >= 20:      agg += 0.15
        if agg > 1.0:     agg = 1.0

        # Trust floor MATCHES hard_block (legit agg=0 gets exactly hb fails)
        #   low  tier: floor=4, hb=4
        #   mid  tier: floor=5, hb=5
        #   high tier: floor=6, hb=6
        if trust >= 0.75:   trust_floor = 6
        elif trust >= 0.25: trust_floor = 5
        else:               trust_floor = 4

        if trust >= 0.25:
            # A11 patch: trusted IP can still be reacted to if highly aggressive
            min_fails_dyn = max(3, trust_floor - round(2 * agg))
        else:
            # Untrusted: aggression reduces floor dynamically, ABS_FLOOR = 3
            min_fails_dyn = max(3, trust_floor - round(3 * agg))

        # Final clamp [3, 6] - tight realistic cap
        min_fails_dyn = max(3, min(min_fails_dyn, 6))

        # Expose aggression for logging
        self._last_agg = agg

        # 3c. L3 HYBRID BLOCK (AI score + counter dong thuan)
        if cumulative_fails >= min_fails_dyn and score < eff_threshold:
            self._decided_by = 'L3_HYBRID'
            logger.info(
                f"[L3_HYBRID] IP {ip}: fails={cumulative_fails}>=min_dyn={min_fails_dyn}, "
                f"score={score:.4f}<eff_thresh={eff_threshold:.4f}, "
                f"trust={trust:.2f}, agg={agg:.2f}, ewma={ewma:.4f}, pressure={ewma_pressure:.2f} -> CRITICAL"
            )
            return 'attack', score, 'CRITICAL'

        # --- LAYER 4 (AI WARN): AI canh bao mem, khong block ---
        if score < eff_threshold:
            self._decided_by = 'L4_AI_WARN'
            return 'warning', score, 'WARNING'

        # --- LAYER 5 (STATIC SAFETY NET): last resort neu AI miss ---
        if cumulative_fails >= hard_block:
            self._decided_by = 'L5_STATIC_NET'
            logger.warning(
                f"[L5_STATIC_NET] IP {ip}: {cumulative_fails} fails >= hb={hard_block}, AI miss -> CRITICAL (safety net)"
            )
            return 'attack', score, 'CRITICAL'

        self._decided_by = 'L0_NONE'
        return 'normal', score, 'OK'

    def update_ip_summary(self, ip, alert_level, score, action):
        """Update ssh-ai-ip-summary in ES immediately (realtime Tab 3)."""
        try:
            now_iso = datetime.now().isoformat()
            fails = self.ip_total_fails.get(ip, 0)
            events = self.ip_total_events.get(ip, 0)
            trust = self.ip_trust.get(ip, 0.0)
            script_body = json.dumps({
                "scripted_upsert": True,
                "script": {
                    "source": (
                        "ctx._source.ip = params.ip;"
                        "ctx._source.failed_logins = params.fails;"
                        "ctx._source.login_attempts = params.events;"
                        "ctx._source.trust_score = params.trust;"
                        "ctx._source.anomaly_score = params.score;"
                        "ctx._source.last_seen = params.now;"
                        "ctx._source.updated_at = params.now;"
                        "if (ctx._source.first_seen == null) { ctx._source.first_seen = params.now; }"
                        "if (ctx._source.alert_count == null) { ctx._source.alert_count = 0; }"
                        "ctx._source.alert_count += 1;"
                        "if (params.level.equals('CRITICAL')) {"
                        "  if (ctx._source.critical_count == null) { ctx._source.critical_count = 0; }"
                        "  ctx._source.critical_count += 1;"
                        "}"
                        "if (params.action.equals('BLOCK')) {"
                        "  if (ctx._source.block_count == null) { ctx._source.block_count = 0; }"
                        "  ctx._source.block_count += 1;"
                        "}"
                    ),
                    "params": {
                        "ip": ip, "fails": fails, "events": events,
                        "trust": round(trust, 4), "score": round(score, 4),
                        "now": now_iso, "level": alert_level, "action": action
                    }
                },
                "upsert": {
                    "ip": ip, "failed_logins": fails, "login_attempts": events,
                    "trust_score": round(trust, 4), "anomaly_score": round(score, 4),
                    "alert_count": 1,
                    "critical_count": 1 if alert_level == "CRITICAL" else 0,
                    "block_count": 1 if action == "BLOCK" else 0,
                    "first_seen": now_iso, "last_seen": now_iso, "updated_at": now_iso,
                    "country": "", "attempts_after_block": 0, "bytes_after_block": 0,
                    "usernames": "-", "username_count": 0, "classification": "SUSPICIOUS"
                }
            }).encode()
            req = urllib.request.Request(
                "http://localhost:9200/ssh-ai-ip-summary/_update/" + ip,
                data=script_body, method="POST",
                headers={"Content-Type": "application/json"}
            )
            urllib.request.urlopen(req, timeout=3)
        except Exception as e:
            logger.debug("update_ip_summary error for %s: %s" % (ip, e))

    def emit_observe(self, ip, score, features_dict):
        """L0_OBSERVE: write to alerts.jsonl (Logstash ships to ES) so every
        'failed' event is visible in Kibana realtime. Cooldown 10s per IP.
        """
        now = datetime.now()
        ck = ip + '_L0_OBSERVE'
        last = self.ip_alert_cooldown.get(ck)
        if last and (now - last).total_seconds() < 10:
            return False
        self.ip_alert_cooldown[ck] = now
        trust = self.ip_trust.get(ip, 0.0)
        adj_attack, _ = self.get_trust_adjusted_thresholds(ip)
        alert = {
            'timestamp': now.isoformat(),
            'ip': ip,
            'alert_level': 'OBSERVE',
            'label': 'observe',
            'anomaly_score': float(score),
            'ewma_score': self.ip_ewma.get(ip, score),
            'trust_score': trust,
            'adjusted_threshold': adj_attack,
            'total_fails': self.ip_total_fails.get(ip, 0),
            'total_events': self.ip_total_events.get(ip, 0),
            'total_accepted': self.ip_total_accepted.get(ip, 0),
            'features': features_dict,
            'action': 'MONITOR',
            'decided_by': 'L0_OBSERVE',
        }
        with open(self.alert_file, 'a') as f:
            f.write(json.dumps(alert) + chr(10))
        return True

    def emit_observe_min(self, ip):
        """Minimal OBSERVE for blocked IPs: only the counters the panel
        needs. Uses a separate 5s cooldown key to avoid spam."""
        now = datetime.now()
        ck = ip + '_L0_OBSERVE_MIN'
        last = self.ip_alert_cooldown.get(ck)
        if last and (now - last).total_seconds() < 5:
            return False
        self.ip_alert_cooldown[ck] = now
        trust = self.ip_trust.get(ip, 0.0)
        adj_attack, _ = self.get_trust_adjusted_thresholds(ip)
        alert = {
            'timestamp': now.isoformat(),
            'ip': ip,
            'alert_level': 'OBSERVE',
            'label': 'observe',
            'anomaly_score': 0.0,
            'ewma_score': self.ip_ewma.get(ip, 0.0),
            'trust_score': trust,
            'adjusted_threshold': adj_attack,
            'total_fails': self.ip_total_fails.get(ip, 0),
            'total_events': self.ip_total_events.get(ip, 0),
            'total_accepted': self.ip_total_accepted.get(ip, 0),
            'features': {},
            'action': 'BLOCKED',
            'decided_by': 'L0_OBSERVE_POST_BLOCK',
        }
        with open(self.alert_file, 'a') as f:
            f.write(json.dumps(alert) + chr(10))
        return True

    def generate_alert(self, ip, label, score, alert_level, features_dict):
        """Generate and log alert. Returns True if alert was generated."""
        now = datetime.now()

        # Cooldown: 30 seconds per IP per alert level
        cooldown_key = f"{ip}_{alert_level}"
        if cooldown_key in self.ip_alert_cooldown:
            elapsed = (now - self.ip_alert_cooldown[cooldown_key]).total_seconds()
            if elapsed < 30:
                return False

        self.ip_alert_cooldown[cooldown_key] = now

        trust = self.ip_trust.get(ip, 0.0)
        adj_attack, _ = self.get_trust_adjusted_thresholds(ip)

        alert = {
            'timestamp': now.isoformat(),
            'ip': ip,
            'alert_level': alert_level,
            'label': label,
            'anomaly_score': score,
            'ewma_score': self.ip_ewma.get(ip, score),
            'trust_score': trust,
            'adjusted_threshold': adj_attack,
            'total_fails': self.ip_total_fails.get(ip, 0),
            'total_events': self.ip_total_events.get(ip, 0),
            'total_accepted': self.ip_total_accepted.get(ip, 0),
            'features': features_dict,
            'action': 'BLOCK' if label == 'attack' else 'MONITOR',
            'decided_by': getattr(self, '_decided_by', 'unknown'),
        }

        detect_time = now.strftime('%H:%M:%S')
        ewma_val = self.ip_ewma.get(ip, score)

        trust_str = f" | trust={trust:.2f}" if trust > 0 else ""
        if label == 'warning':
            logger.warning(
                f"[{detect_time}] ** EARLY WARNING: IP {ip} | "
                f"score={score:.4f} | ewma={ewma_val:.4f}{trust_str} | action=MONITOR"
            )
        elif label == 'attack':
            logger.critical(
                f"[{detect_time}] !! ATTACK DETECTED: IP {ip} | "
                f"score={score:.4f} | ewma={ewma_val:.4f}{trust_str} | action=BLOCK"
            )

        # Append to JSONL files
        with open(self.alert_file, 'a') as f:
            f.write(json.dumps(alert) + '\n')

        es_event = {
            '@timestamp': now.isoformat(),
            'source_ip': ip,
            'ip': ip,
            'alert_level': alert_level,
            'detection_label': label,
            'anomaly_score': score,
            'ewma_score': self.ip_ewma.get(ip, score),
            'trust_score': trust,
            'total_fails': self.ip_total_fails.get(ip, 0),
            'total_events': self.ip_total_events.get(ip, 0),
            'total_accepted': self.ip_total_accepted.get(ip, 0),
            'cumulative_fails': features_dict.get('cumulative_fails', 0),
            'fail_count': features_dict.get('fail_count', 0),
            'unique_usernames': features_dict.get('unique_usernames', 0),
            'unique_ports': features_dict.get('unique_ports', 0),
            'invalid_user_count': features_dict.get('invalid_user_count', 0),
            'avg_time_between_events': features_dict.get('avg_time_between_events', 0),
            'event_density': features_dict.get('event_density', 0),
            'fail_acceleration': features_dict.get('fail_acceleration', 0),
            'decided_by': getattr(self, '_decided_by', 'unknown'),
            'action': alert.get('action', 'MONITOR'),
            'event_type': 'ssh_bruteforce_detection',
        }
        with open(self.es_output_file, 'a') as f:
            f.write(json.dumps(es_event) + '\n')

        # Realtime update Tab 3 summary
        self.update_ip_summary(ip, alert_level, score, alert.get("action", "MONITOR"))
        # Mark prior MONITOR alerts as SUPERSEDED when this IP is BLOCKed
        if alert.get('action') == 'BLOCK':
            self.mark_prior_alerts_blocked(ip)

        return True



    def mark_prior_alerts_blocked(self, ip):
        """When an IP is BLOCKed, mark its prior MONITOR/WARNING alerts
        in Elasticsearch as SUPERSEDED so they no longer appear in
        the Early Warning dashboard panel."""
        try:
            payload = json.dumps({
                "script": {
                    "source": "ctx._source.action = 'SUPERSEDED';",
                    "lang": "painless"
                },
                "query": {
                    "bool": {
                        "must": [
                            {"term": {"ip": ip}},
                            {"terms": {"action": ["MONITOR"]}}
                        ]
                    }
                }
            }).encode()
            req = urllib.request.Request(
                "http://localhost:9200/ssh-ai-alerts-*/_update_by_query?conflicts=proceed",
                data=payload, method="POST",
                headers={"Content-Type": "application/json"}
            )
            urllib.request.urlopen(req, timeout=5)
            logger.info(f"Marked prior MONITOR alerts for {ip} as SUPERSEDED")
        except Exception as e:
            logger.warning(f"Failed to mark prior alerts for {ip}: {e}")

    def generate_login_event(self, ip, score, features_dict):
        """Log accepted login (NORMAL) to alerts file for dashboard display."""
        now = datetime.now()
        cooldown_key = ip + '_NORMAL'
        if cooldown_key in self.ip_alert_cooldown:
            if (now - self.ip_alert_cooldown[cooldown_key]).total_seconds() < 60:
                return False
        self.ip_alert_cooldown[cooldown_key] = now
        trust = self.ip_trust.get(ip, 0.0)
        adj_attack, _ = self.get_trust_adjusted_thresholds(ip)
        event = {
            'timestamp': now.isoformat(),
            'ip': ip,
            'alert_level': 'NORMAL',
            'label': 'normal',
            'anomaly_score': score,
            'ewma_score': self.ip_ewma.get(ip, score),
            'trust_score': trust,
            'adjusted_threshold': adj_attack,
            'total_fails': self.ip_total_fails.get(ip, 0),
            'total_events': self.ip_total_events.get(ip, 0),
            'total_accepted': self.ip_total_accepted.get(ip, 0),
            'features': features_dict,
            'action': 'ACCEPT',
            'decided_by': 'NORMAL_LOGIN',
        }
        with open(self.alert_file, 'a') as fh:
            fh.write(json.dumps(event) + chr(10))
        logger.info(
            '[NORMAL] IP %s login OK | trust=%.2f | score=%.4f' % (ip, trust, score)
        )
        return True

    def _get_block_count(self, ip):
        """Get current block_count from Elasticsearch ip-summary."""
        try:
            url = f"http://localhost:9200/ssh-ai-ip-summary/_doc/{ip}"
            req = urllib.request.Request(url, method="GET")
            with urllib.request.urlopen(req, timeout=3) as r:
                doc = json.loads(r.read())
                return doc.get("_source", {}).get("block_count", 0)
        except Exception:
            return 0

    def _get_ban_duration(self, ip):
        """Escalating ban: 1h -> 4h -> permanent based on block history.
        block_count is incremented AFTER this call (in upsert_ip_summary),
        so current count = number of PREVIOUS blocks.
        """
        prev_blocks = self._get_block_count(ip)
        if prev_blocks == 0:
            return 3600, "1h (lan 1)"
        elif prev_blocks == 1:
            return 14400, "4h (tai pham lan 2)"
        else:
            return -1, f"VINH VIEN (tai pham lan {prev_blocks + 1})"

    def _clean_pre_block_records(self, ip):
        """Remove WARNING/OBSERVE records for this IP from alerts index.
        Keeps only the BLOCK record so the IP moves from Early Warning
        panel to Blocked IP panel cleanly.
        """
        try:
            body = json.dumps({
                "query": {
                    "bool": {
                        "must": [{"term": {"ip": ip}}],
                        "must_not": [
                            {"term": {"action": "BLOCK"}},
                            {"term": {"action": "ACCEPT"}}
                        ]
                    }
                }
            }).encode()
            req = urllib.request.Request(
                "http://localhost:9200/ssh-ai-alerts-*/_delete_by_query",
                data=body, method="POST",
                headers={"Content-Type": "application/json"}
            )
            resp = urllib.request.urlopen(req, timeout=5)
            result = json.loads(resp.read())
            deleted = result.get("deleted", 0)
            if deleted > 0:
                logger.info(f"Cleaned {deleted} pre-block records for IP {ip}")
        except Exception as e:
            logger.debug(f"Clean pre-block records for {ip}: {e}")

    def trigger_fail2ban(self, ip):
        """Trigger Fail2Ban to block an IP with escalating ban duration.
        - Lan 1: ban 1 gio
        - Lan 2: ban 4 gio
        - Lan 3+: ban vinh vien
        """
        if ip in WHITELIST_IPS:
            logger.info(f"IP {ip} nam trong whitelist - KHONG block")
            return

        if ip in self.blocked_ips:
            return

        ban_duration, duration_label = self._get_ban_duration(ip)

        logger.info(f"Requesting Fail2Ban to block IP: {ip} | duration: {duration_label}")
        try:
            subprocess.run(
                ['sudo', 'fail2ban-client', 'set', 'sshd-ai', 'bantime', str(ban_duration)],
                timeout=5, capture_output=True
            )
            subprocess.run(
                ['sudo', 'fail2ban-client', 'set', 'sshd-ai', 'banip', ip],
                timeout=5, capture_output=True
            )
            subprocess.run(
                ['sudo', 'fail2ban-client', 'set', 'sshd-ai', 'bantime', '7200'],
                timeout=5, capture_output=True
            )
            self.blocked_ips.add(ip)
            logger.info(f"IP {ip} banned via Fail2Ban | duration: {duration_label}")
            self._clean_pre_block_records(ip)
            self._update_banned_ips_list()
        except Exception as e:
            logger.error(f"Fail2Ban error for {ip}: {e}")
            with open(os.path.join(BASE_DIR, 'logs', 'ban_list.txt'), 'a') as f:
                f.write(f"{datetime.now().isoformat()} {ip} duration={duration_label}\n")
            self.blocked_ips.add(ip)
            self._update_banned_ips_list()




    def _seed_blocked_ips_from_es(self):
        """Populate self.blocked_ips from canonical ES sources on startup
        and push the list to sshai-banned-ips-list/_doc/current."""
        try:
            body = json.dumps({"query": {"range": {"block_count": {"gt": 0}}},
                               "size": 10000, "_source": ["ip"]}).encode()
            req = urllib.request.Request(
                "http://localhost:9200/ssh-ai-ip-summary/_search",
                data=body, headers={"Content-Type": "application/json"}
            )
            hits = json.loads(urllib.request.urlopen(req, timeout=5).read())
            for h in hits.get("hits", {}).get("hits", []):
                self.blocked_ips.add(h["_source"]["ip"])

            body = json.dumps({"query": {"terms": {"action": ["BLOCK", "BLOCKED"]}},
                               "aggs": {"ips": {"terms": {"field": "ip", "size": 10000}}},
                               "size": 0}).encode()
            req = urllib.request.Request(
                "http://localhost:9200/ssh-ai-alerts-*/_search",
                data=body, headers={"Content-Type": "application/json"}
            )
            aggs = json.loads(urllib.request.urlopen(req, timeout=5).read())
            for b in aggs.get("aggregations", {}).get("ips", {}).get("buckets", []):
                self.blocked_ips.add(b["key"])

            logger.info(f"Seeded blocked_ips from ES: {len(self.blocked_ips)} IPs")
            self._update_banned_ips_list()
        except Exception as e:
            logger.warning(f"Startup seed from ES failed: {e}")

    # === BEGIN banned-ips-list sync (Kibana terms lookup source) ===
    def _update_banned_ips_list(self):
        """Push current self.blocked_ips to singleton doc
        sshai-banned-ips-list/_doc/current so the Kibana 'Suspicious IPs -
        Early Warning Watch (24h)' panel can exclude banned IPs via a
        terms-lookup filter. Called after each successful ban."""
        try:
            # Upsert with scripted UNION so a restart (blocked_ips={} in RAM)
            # never wipes the list. Kibana terms lookup reads ips[].
            script_body = {
                'script': {
                    'lang': 'painless',
                    'source': (
                        'if (ctx._source.ips == null) { ctx._source.ips = []; } '
                        'for (ip in params.new_ips) { '
                        '  if (!ctx._source.ips.contains(ip)) { ctx._source.ips.add(ip); } '
                        '} '
                        'ctx._source.count = ctx._source.ips.size(); '
                        'ctx._source.updated_at = params.ts;'
                    ),
                    'params': {
                        'new_ips': sorted(self.blocked_ips),
                        'ts': datetime.now().isoformat(),
                    }
                },
                'upsert': {
                    'ips': sorted(self.blocked_ips),
                    'count': len(self.blocked_ips),
                    'updated_at': datetime.now().isoformat(),
                }
            }
            payload = json.dumps(script_body).encode()
            req = urllib.request.Request(
                'http://localhost:9200/sshai-banned-ips-list/_update/current?refresh=true',
                data=payload, method='POST',
                headers={'Content-Type': 'application/json'}
            )
            urllib.request.urlopen(req, timeout=5)
        except Exception as e:
            logger.debug(f'Failed to update banned-ips-list: {e}')
    # === END banned-ips-list sync ===

    def _check_external_ban(self, ip):
        """Check if IP was banned by traditional fail2ban sshd jail."""
        if ip in self.blocked_ips:
            return False
        if not hasattr(self, '_ext_ban_cache'):
            self._ext_ban_cache = {}
            self._ext_ban_ts = 0
        now = __import__('time').time()
        if now - self._ext_ban_ts > 5:
            try:
                r = subprocess.run(
                    ['fail2ban-client', 'status', 'sshd'],
                    capture_output=True, text=True, timeout=3
                )
                match = __import__('re').search(
                    r'Banned IP list:\s*(.*)', r.stdout
                )
                if match:
                    self._ext_ban_cache = set(match.group(1).split())
                else:
                    self._ext_ban_cache = set()
            except Exception:
                self._ext_ban_cache = set()
            self._ext_ban_ts = now
        return ip in self._ext_ban_cache

    def emit_external_block(self, ip):
        """Emit CRITICAL alert when IP is blocked by external sshd jail."""
        ck = ip + '_EXT_F2B'
        if ck in self.alert_cooldown:
            return
        self.alert_cooldown[ck] = __import__('datetime').datetime.now()
        self.blocked_ips.add(ip)
        doc = {
            'timestamp': __import__('datetime').datetime.now(
                __import__('datetime').timezone.utc).isoformat(),
            'ip': ip,
            'alert_level': 'CRITICAL',
            'label': 'attack',
            'anomaly_score': 0.0,
            'ewma_score': self.ip_ewma.get(ip, 0.0),
            'trust_score': self.ip_trust.get(ip, 0.0),
            'adjusted_threshold': self.attack_threshold,
            'total_fails': self.ip_total_fails.get(ip, 0),
            'total_events': self.ip_total_events.get(ip, 0),
            'total_accepted': self.ip_total_accepted.get(ip, 0),
            'features': {},
            'action': 'BLOCKED',
            'decided_by': 'L_EXT_F2B_SSHD',
        }
        try:
            with open('/opt/ssh-ai/logs/alerts.jsonl', 'a') as f:
                f.write(__import__('json').dumps(doc) + '\n')
        except Exception:
            pass
        logger.warning(
            f"[EXT_BAN] IP {ip} blocked by sshd jail (external) -> "
            f"marking BLOCKED in ssh-ai, fails={doc['total_fails']}"
        )

    def process_event(self, event):
        """Process parsed event(s)."""
        if isinstance(event, list):
            for e in event:
                self._process_single(e)
        else:
            self._process_single(event)

    def _process_single(self, event):
        """Process a single parsed event."""
        if not event or 'ip' not in event or not event['ip']:
            return

        ip = event['ip']

        # Skip whitelisted IPs entirely (no tracking, no alerts)
        if ip in WHITELIST_IPS:
            return
        # Already-blocked IPs: still bump counters + OBSERVE so panel stays accurate,
        # then skip feature computation / layer decisions.
        if ip in self.blocked_ips:
            etype_b = event.get('event_type', '')
            self.ip_total_events[ip] += 1
            if etype_b == 'failed':
                self.ip_total_fails[ip] += 1
                self.emit_observe_min(ip)
            return

        self.ip_events[ip].append(event)
        self.stats['total_events'] += 1

        # Cumulative counters
        self.ip_total_events[ip] += 1
        etype = event.get('event_type', '')
        if etype == 'failed':
            self.ip_total_fails[ip] += 1
        elif etype == 'accepted':
            self.ip_total_accepted[ip] += 1

        # Track first_seen and all_ports for cumulative features
        if ip not in self.ip_first_seen:
            self.ip_first_seen[ip] = event['timestamp']
        if event.get('port'):
            self.ip_all_ports[ip].add(event['port'])

        # Adaptive Trust Score: cap nhat trust truoc khi predict
        self.update_trust(ip, event)

        # Prune old events (memory management)
        cutoff = event['timestamp'] - self.time_window * 2
        self.ip_events[ip] = [e for e in self.ip_events[ip] if e['timestamp'] >= cutoff]

        # Periodically clean up stale IPs (every 1000 events)
        if self.stats['total_events'] % 1000 == 0:
            self._cleanup_stale_ips(event['timestamp'])

        # Compute features and predict
        features = self.compute_features_for_ip(ip)
        if features is None:
            return

        label, score, alert_level = self.predict(features, ip)

        if label == 'normal':
            self.stats['normal_count'] += 1
            # L0_OBSERVE: index failed events for realtime visibility
            if etype == 'failed':
                features_dict = dict(zip(FEATURE_COLS, features.tolist()))
                self.emit_observe(ip, score, features_dict)
            elif etype == 'accepted':
                features_dict = dict(zip(FEATURE_COLS, features.tolist()))
                self.generate_login_event(ip, score, features_dict)
                self._clean_pre_block_records(ip)
        elif label == 'warning':
            self.stats['warning_count'] += 1
            features_dict = dict(zip(FEATURE_COLS, features.tolist()))
            emitted = self.generate_alert(ip, label, score, alert_level, features_dict)
            if not emitted and etype == 'failed':
                self.emit_observe(ip, score, features_dict)
        elif label == 'attack':
            self.stats['attack_count'] += 1
            features_dict = dict(zip(FEATURE_COLS, features.tolist()))
            # Only generate 1 CRITICAL alert per IP, then block.
            # After BLOCK, no more CRITICAL alerts (IP already neutralized).
            if ip not in self.blocked_ips:
                emitted = self.generate_alert(ip, label, score, alert_level, features_dict)
                if not emitted and etype == 'failed':
                    self.emit_observe(ip, score, features_dict)
                self.trigger_fail2ban(ip)
            # IP da bi block -> khong tao them CRITICAL, chi log noi bo
            # nhung van ghi OBSERVE de dashboard thay duoc total_fails cap nhat
            else:
                if etype == 'failed':
                    self.emit_observe(ip, score, features_dict)
                logger.debug(f'[SKIP-ALERT] IP {ip} already blocked, OBSERVE only')


        # External ban sync: if ssh-ai didn't block but sshd jail did
        if ip not in self.blocked_ips and self.ip_total_fails.get(ip, 0) >= 4:
            if self._check_external_ban(ip):
                self.emit_external_block(ip)

        # Save state periodically (on every alert event)
        if label in ('warning', 'attack') or etype == 'accepted':
            self._save_state()

    def _cleanup_stale_ips(self, current_time):
        """Remove IPs with no recent activity from memory."""
        stale_cutoff = current_time - self.time_window * 5
        stale_ips = [ip for ip, events in self.ip_events.items()
                     if not events or events[-1]['timestamp'] < stale_cutoff]
        for ip in stale_ips:
            del self.ip_events[ip]
            self.ip_ewma.pop(ip, None)
            # Giu lai trust cho IP da login thanh cong (khong xoa)
            self.ip_consecutive_fails.pop(ip, None)

    def tail_file(self):
        """Tail the log file and process new lines."""
        logger.info(f"Starting real-time monitoring of {self.log_file}")
        logger.info("Press Ctrl+C to stop.")

        # Handle SIGTERM (systemctl stop) - save state before exit
        def _sigterm_handler(signum, frame):
            logger.info("Received SIGTERM, saving state...")
            self._save_state()
            self.print_stats()
            sys.exit(0)
        signal.signal(signal.SIGTERM, _sigterm_handler)

        try:
            with open(self.log_file, 'r') as f:
                f.seek(0, 2)  # Seek to end
                while True:
                    line = f.readline()
                    if line:
                        parsed = self.parse_log_line(line)
                        if parsed:
                            self.process_event(parsed)
                    else:
                        time.sleep(0.1)
        except KeyboardInterrupt:
            self._save_state()
            self.print_stats()
        except FileNotFoundError:
            logger.error(f"Log file not found: {self.log_file}")
            sys.exit(1)

    def process_file(self, filepath):
        """Process entire log file (batch mode for testing)."""
        logger.info(f"Batch processing: {filepath}")
        count = 0
        with open(filepath, 'r') as f:
            for line in f:
                parsed = self.parse_log_line(line)
                if parsed:
                    self.process_event(parsed)
                    count += 1
                    if count % 10000 == 0:
                        logger.info(f"  Processed {count} events...")
        self.print_stats()

    def print_stats(self):
        """Print monitoring statistics."""
        elapsed = (datetime.now() - self.stats['start_time']).total_seconds()
        logger.info("\n" + "=" * 50)
        logger.info("MONITORING STATISTICS")
        logger.info("=" * 50)
        logger.info(f"Runtime: {elapsed:.0f}s")
        logger.info(f"Events processed: {self.stats['total_events']}")
        logger.info(f"Normal: {self.stats['normal_count']}")
        logger.info(f"Early warnings: {self.stats['warning_count']}")
        logger.info(f"Attacks detected: {self.stats['attack_count']}")
        logger.info(f"IPs blocked: {len(self.blocked_ips)}")
        if self.blocked_ips:
            for ip in sorted(self.blocked_ips):
                logger.info(f"  BLOCKED: {ip}")


def main():
    import argparse
    parser = argparse.ArgumentParser(description='Real-time SSH Brute-force Detection')
    parser.add_argument('--mode', choices=['realtime', 'batch'], default='realtime')
    parser.add_argument('--logfile', default='/var/log/auth.log')
    parser.add_argument('--window', type=int, default=2)
    args = parser.parse_args()

    monitor = RealTimeSSHMonitor(
        log_file=args.logfile,
        time_window_minutes=args.window
    )

    if args.mode == 'realtime':
        monitor.tail_file()
    elif args.mode == 'batch':
        monitor.process_file(args.logfile)


if __name__ == '__main__':
    main()
