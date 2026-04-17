#!/usr/bin/env python3
"""
Test Adaptive Trust Score - Kiem tra day du cac kich ban.
Chay tren VPS: /opt/ssh-ai/venv/bin/python3 /opt/ssh-ai/deploy/test_adaptive_trust.py
"""
import sys, os
sys.path.insert(0, '/opt/ssh-ai')
os.chdir('/opt/ssh-ai')

# Redirect log to suppress noise during test
import logging
logging.disable(logging.WARNING)

from datetime import datetime, timedelta
from collections import defaultdict
# ============================================================
# Setup: tao monitor instance
# ============================================================
print("=" * 80)
print("TEST ADAPTIVE TRUST SCORE")
print("=" * 80)

# Import the monitor
import importlib.util
spec = importlib.util.spec_from_file_location("monitor", "/opt/ssh-ai/pipeline/06_realtime_monitor.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

monitor = mod.RealTimeSSHMonitor.__new__(mod.RealTimeSSHMonitor)
# Manual init without file tailing
monitor.log_file = '/var/log/auth.log'
monitor.time_window = timedelta(minutes=2)
monitor.time_window_minutes = 2
monitor.model = None  # Will mock predict
monitor.scaler = None
monitor.alpha = mod.DT_CONFIG['alpha']
monitor.warning_threshold = mod.DT_CONFIG['warning_threshold']
monitor.attack_threshold = mod.DT_CONFIG['attack_threshold']
monitor.ip_events = defaultdict(list)
monitor.ip_ewma = {}
monitor.ip_alert_cooldown = {}
monitor.blocked_ips = set()
monitor.ip_trust = {}
monitor.ip_last_accepted = {}
monitor.ip_consecutive_fails = defaultdict(int)
monitor.stats = {'total_events': 0, 'normal_count': 0, 'warning_count': 0, 'attack_count': 0, 'start_time': datetime.now()}
monitor.alert_file = '/dev/null'
monitor.es_output_file = '/dev/null'

passed = 0
failed = 0

def test(name, condition, detail=""):
    global passed, failed
    if condition:
        passed += 1
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name} -- {detail}")

def make_event(ip, event_type, ts=None):
    if ts is None:
        ts = datetime.now()
    return {'ip': ip, 'event_type': event_type, 'timestamp': ts,
            'username': 'root', 'port': 22, 'invalid_user': False}

# ============================================================
# TEST 1: Trust tang khi login thanh cong
# ============================================================
print("\n--- TEST 1: Trust tang khi login thanh cong ---")
ip1 = "10.0.0.1"
monitor.ip_trust = {}
monitor.ip_last_accepted = {}
monitor.ip_consecutive_fails = defaultdict(int)

test("IP moi chua co trust", monitor.ip_trust.get(ip1, 0.0) == 0.0)

monitor.update_trust(ip1, make_event(ip1, 'accepted'))
test("Login 1 lan -> trust = 0.25", abs(monitor.ip_trust.get(ip1, 0) - 0.25) < 0.001,
     f"got {monitor.ip_trust.get(ip1, 0)}")

monitor.update_trust(ip1, make_event(ip1, 'accepted'))
test("Login 2 lan -> trust = 0.50", abs(monitor.ip_trust.get(ip1, 0) - 0.50) < 0.001,
     f"got {monitor.ip_trust.get(ip1, 0)}")

monitor.update_trust(ip1, make_event(ip1, 'accepted'))
test("Login 3 lan -> trust = 0.75", abs(monitor.ip_trust.get(ip1, 0) - 0.75) < 0.001,
     f"got {monitor.ip_trust.get(ip1, 0)}")

monitor.update_trust(ip1, make_event(ip1, 'accepted'))
test("Login 4 lan -> trust = 1.00 (max)", abs(monitor.ip_trust.get(ip1, 0) - 1.00) < 0.001,
     f"got {monitor.ip_trust.get(ip1, 0)}")

monitor.update_trust(ip1, make_event(ip1, 'accepted'))
test("Login 5 lan -> trust van = 1.00 (khong vuot max)", abs(monitor.ip_trust.get(ip1, 0) - 1.00) < 0.001,
     f"got {monitor.ip_trust.get(ip1, 0)}")

# ============================================================
# TEST 2: Consecutive fails reset trust
# ============================================================
print("\n--- TEST 2: Fail lien tiep reset trust ---")
ip2 = "10.0.0.2"
monitor.ip_trust = {ip2: 0.75}
monitor.ip_last_accepted = {ip2: datetime.now()}
monitor.ip_consecutive_fails = defaultdict(int)

monitor.update_trust(ip2, make_event(ip2, 'failed'))
test("Fail 1 lan -> trust van 0.75", abs(monitor.ip_trust[ip2] - 0.75) < 0.001,
     f"got {monitor.ip_trust[ip2]}")
test("Consecutive fails = 1", monitor.ip_consecutive_fails[ip2] == 1)

monitor.update_trust(ip2, make_event(ip2, 'failed'))
test("Fail 2 lan -> trust van 0.75", abs(monitor.ip_trust[ip2] - 0.75) < 0.001,
     f"got {monitor.ip_trust[ip2]}")

monitor.update_trust(ip2, make_event(ip2, 'failed'))
test("Fail 3 lan lien tiep -> trust RESET ve 0.0", abs(monitor.ip_trust[ip2] - 0.0) < 0.001,
     f"got {monitor.ip_trust[ip2]}")

# ============================================================
# TEST 3: Login thanh cong reset consecutive fails
# ============================================================
print("\n--- TEST 3: Login OK reset consecutive fails ---")
ip3 = "10.0.0.3"
monitor.ip_trust = {}
monitor.ip_last_accepted = {}
monitor.ip_consecutive_fails = defaultdict(int)

monitor.update_trust(ip3, make_event(ip3, 'failed'))
monitor.update_trust(ip3, make_event(ip3, 'failed'))
test("2 fails lien tiep", monitor.ip_consecutive_fails[ip3] == 2)

monitor.update_trust(ip3, make_event(ip3, 'accepted'))
test("Login OK -> consecutive fails reset ve 0", monitor.ip_consecutive_fails[ip3] == 0)
test("Login OK -> trust tang len 0.25", abs(monitor.ip_trust.get(ip3, 0) - 0.25) < 0.001,
     f"got {monitor.ip_trust.get(ip3, 0)}")

# Fail lai tu dau - can 3 fails moi moi reset
monitor.update_trust(ip3, make_event(ip3, 'failed'))
monitor.update_trust(ip3, make_event(ip3, 'failed'))
test("2 fails sau login -> trust van 0.25 (chua du 3)", abs(monitor.ip_trust.get(ip3, 0) - 0.25) < 0.001,
     f"got {monitor.ip_trust.get(ip3, 0)}")

monitor.update_trust(ip3, make_event(ip3, 'failed'))
test("Fail thu 3 -> trust RESET ve 0.0", abs(monitor.ip_trust.get(ip3, 0) - 0.0) < 0.001,
     f"got {monitor.ip_trust.get(ip3, 0)}")

# ============================================================
# TEST 4: Trust Decay theo thoi gian
# ============================================================
print("\n--- TEST 4: Trust Decay theo thoi gian ---")
ip4 = "10.0.0.4"
now = datetime.now()
monitor.ip_trust = {ip4: 1.0}
monitor.ip_last_accepted = {ip4: now - timedelta(minutes=10)}  # 10 phut truoc
monitor.ip_consecutive_fails = defaultdict(int)

# Event tai thoi diem hien tai -> decay 1 step (10 phut = 1 interval)
monitor.update_trust(ip4, make_event(ip4, 'disconnect', now))
test("10 phut -> decay 1 step: trust = 0.95", abs(monitor.ip_trust[ip4] - 0.95) < 0.001,
     f"got {monitor.ip_trust[ip4]}")

# Reset va test 30 phut
monitor.ip_trust[ip4] = 1.0
monitor.ip_last_accepted[ip4] = now - timedelta(minutes=30)
monitor.update_trust(ip4, make_event(ip4, 'disconnect', now))
test("30 phut -> decay 3 steps: trust = 0.85", abs(monitor.ip_trust[ip4] - 0.85) < 0.001,
     f"got {monitor.ip_trust[ip4]}")

# Reset va test 200 phut (20 steps * 0.05 = 1.0 decay -> trust = 0)
monitor.ip_trust[ip4] = 1.0
monitor.ip_last_accepted[ip4] = now - timedelta(minutes=200)
monitor.update_trust(ip4, make_event(ip4, 'disconnect', now))
test("200 phut -> trust decay ve 0.0", abs(monitor.ip_trust[ip4] - 0.0) < 0.001,
     f"got {monitor.ip_trust[ip4]}")

# ============================================================
# TEST 5: Nguong dieu chinh theo trust
# ============================================================
print("\n--- TEST 5: Nguong block dieu chinh theo trust ---")
attack_th = monitor.attack_threshold   # -0.0975
warning_th = monitor.warning_threshold  # 0.0224

# Trust = 0 -> nguong goc
monitor.ip_trust = {}
adj_a, adj_w = monitor.get_trust_adjusted_thresholds("10.0.0.5")
test("Trust=0 -> nguong attack goc (%.4f)" % attack_th,
     abs(adj_a - attack_th) < 0.0001, f"got {adj_a:.4f}")

# Trust = 0.25
monitor.ip_trust["10.0.0.5"] = 0.25
adj_a, adj_w = monitor.get_trust_adjusted_thresholds("10.0.0.5")
expected_a = attack_th * (1.0 + 0.25 * 1.5)  # factor = 1 + 0.25*1.5 = 1.375
test("Trust=0.25 -> nguong attack = %.4f (kho block hon 37.5%%)" % expected_a,
     abs(adj_a - expected_a) < 0.0001, f"got {adj_a:.4f}")

# Trust = 1.0
monitor.ip_trust["10.0.0.5"] = 1.0
adj_a, adj_w = monitor.get_trust_adjusted_thresholds("10.0.0.5")
expected_a = attack_th * 2.5  # factor = 2.5
test("Trust=1.0 -> nguong attack = %.4f (kho block hon 150%%)" % expected_a,
     abs(adj_a - expected_a) < 0.0001, f"got {adj_a:.4f}")
test("Nguong trust=1.0 am hon nhieu nguong goc", adj_a < attack_th,
     f"adj={adj_a:.4f} vs goc={attack_th:.4f}")

# ============================================================
# TEST 6: EWMA reset khi login thanh cong
# ============================================================
print("\n--- TEST 6: EWMA reset khi login thanh cong ---")
ip6 = "10.0.0.6"
monitor.ip_ewma = {ip6: -0.05}  # EWMA am (dang nghi ngo)
monitor.ip_trust = {}
monitor.ip_last_accepted = {}
monitor.ip_consecutive_fails = defaultdict(int)

monitor.update_trust(ip6, make_event(ip6, 'accepted'))
test("Login OK -> EWMA reset tu -0.05 ve 0.0", abs(monitor.ip_ewma[ip6]) < 0.001,
     f"got {monitor.ip_ewma[ip6]}")

# EWMA duong khong bi reset
monitor.ip_ewma[ip6] = 0.03
monitor.update_trust(ip6, make_event(ip6, 'accepted'))
test("EWMA duong (0.03) khong bi reset", abs(monitor.ip_ewma[ip6] - 0.03) < 0.001,
     f"got {monitor.ip_ewma[ip6]}")

# ============================================================
# TEST 7: Kich ban thuc te - IP hop le (giong <YOUR_ADMIN_IP>)
# ============================================================
print("\n--- TEST 7: Kich ban thuc te - IP hop le connect/disconnect nhieu ---")
ip7 = "10.0.0.7"
monitor.ip_trust = {}
monitor.ip_last_accepted = {}
monitor.ip_consecutive_fails = defaultdict(int)
monitor.ip_ewma = {}

# Mo phong: 10 lan login thanh cong
for i in range(10):
    monitor.update_trust(ip7, make_event(ip7, 'accepted'))

test("10 lan login OK -> trust = 1.0 (max)", abs(monitor.ip_trust[ip7] - 1.0) < 0.001,
     f"got {monitor.ip_trust[ip7]}")

adj_a, _ = monitor.get_trust_adjusted_thresholds(ip7)
test("Nguong block = %.4f (rat kho bi block)" % adj_a, adj_a < -0.2,
     f"got {adj_a:.4f}")

# Bay gio fail 2 lan (nhu case thuc te)
monitor.update_trust(ip7, make_event(ip7, 'failed'))
monitor.update_trust(ip7, make_event(ip7, 'failed'))
test("Fail 2 lan -> trust van = 1.0 (chua du 3 fails)", abs(monitor.ip_trust[ip7] - 1.0) < 0.001,
     f"got {monitor.ip_trust[ip7]}")

# Login lai thanh cong -> reset fail streak
monitor.update_trust(ip7, make_event(ip7, 'accepted'))
test("Login OK -> consecutive fails reset", monitor.ip_consecutive_fails[ip7] == 0)
test("Trust van = 1.0", abs(monitor.ip_trust[ip7] - 1.0) < 0.001)

# ============================================================
# TEST 8: Kich ban thuc te - IP tan cong (khong co login thanh cong)
# ============================================================
print("\n--- TEST 8: Kich ban thuc te - IP tan cong ---")
ip8 = "10.0.0.8"
monitor.ip_trust = {}
monitor.ip_last_accepted = {}
monitor.ip_consecutive_fails = defaultdict(int)

for i in range(20):
    monitor.update_trust(ip8, make_event(ip8, 'failed'))

test("20 lan fail -> trust van = 0 (IP la)", monitor.ip_trust.get(ip8, 0.0) == 0.0)
adj_a, _ = monitor.get_trust_adjusted_thresholds(ip8)
test("Nguong attack = nguong goc (khong duoc bao ve)", abs(adj_a - attack_th) < 0.0001,
     f"got {adj_a:.4f}")

# ============================================================
# TEST 9: Kich ban - Tai khoan bi compromise
# ============================================================
print("\n--- TEST 9: Tai khoan trusted bi compromise ---")
ip9 = "10.0.0.9"
monitor.ip_trust = {}
monitor.ip_last_accepted = {}
monitor.ip_consecutive_fails = defaultdict(int)
monitor.ip_ewma = {}

# IP trusted - da login OK nhieu lan
for i in range(5):
    monitor.update_trust(ip9, make_event(ip9, 'accepted'))
test("IP trusted: trust = 1.0", abs(monitor.ip_trust[ip9] - 1.0) < 0.001)

# Attacker chiem tai khoan, fail lien tuc
monitor.update_trust(ip9, make_event(ip9, 'failed'))
monitor.update_trust(ip9, make_event(ip9, 'failed'))
monitor.update_trust(ip9, make_event(ip9, 'failed'))
test("3 fails lien tiep -> trust RESET ve 0.0 (compromise detected)",
     abs(monitor.ip_trust[ip9] - 0.0) < 0.001, f"got {monitor.ip_trust[ip9]}")

adj_a, _ = monitor.get_trust_adjusted_thresholds(ip9)
test("Sau reset -> nguong ve goc (de bi block)", abs(adj_a - attack_th) < 0.0001,
     f"got {adj_a:.4f}")

# ============================================================
# TEST 10: Disconnect/other events khong anh huong trust
# ============================================================
print("\n--- TEST 10: Event khac khong anh huong trust ---")
ip10 = "10.0.0.10"
monitor.ip_trust = {ip10: 0.50}
monitor.ip_last_accepted = {ip10: datetime.now()}
monitor.ip_consecutive_fails = defaultdict(int)

monitor.update_trust(ip10, make_event(ip10, 'disconnect'))
test("Disconnect -> trust khong doi (0.50)", abs(monitor.ip_trust[ip10] - 0.50) < 0.001,
     f"got {monitor.ip_trust[ip10]}")

monitor.update_trust(ip10, make_event(ip10, 'invalid_user'))
test("Invalid user -> trust khong doi", abs(monitor.ip_trust[ip10] - 0.50) < 0.001)
test("Invalid user -> consecutive fails khong tang", monitor.ip_consecutive_fails[ip10] == 0)

# ============================================================
# KET QUA
# ============================================================
print("\n" + "=" * 80)
total = passed + failed
print(f"KET QUA: {passed}/{total} PASSED, {failed}/{total} FAILED")
if failed == 0:
    print(">>> TAT CA TESTS PASSED - Adaptive Trust Score hoat dong CHINH XAC! <<<")
else:
    print(f">>> CO {failed} TEST THAT BAI - Can kiem tra lai! <<<")
print("=" * 80)

sys.exit(0 if failed == 0 else 1)
