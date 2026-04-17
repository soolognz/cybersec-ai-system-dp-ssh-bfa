#!/usr/bin/env python3
"""Thong ke so SSH events truoc khi bi AI block.
Dem TAT CA cac event SSH lien quan, chi tinh events CUNG NGAY voi monitor.
"""
import json
import re
from datetime import datetime, timezone
from collections import defaultdict

# Doc alerts - lay IP bi CRITICAL (block) va thoi gian
blocked = {}
monitor_start = None
with open("/opt/ssh-ai/logs/alerts.jsonl") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        d = json.loads(line)
        ts = d["timestamp"]
        if monitor_start is None:
            monitor_start = ts
        if d.get("alert_level") == "CRITICAL" and d["ip"] not in blocked:
            blocked[d["ip"]] = ts

if monitor_start:
    print("Monitor bat dau luc: %s" % monitor_start)
    print("Tong IP bi block:    %d" % len(blocked))
    # Lay ngay monitor bat dau
    monitor_date = monitor_start[:10]  # "2026-04-03"
    print("Ngay monitor:        %s" % monitor_date)
else:
    print("Khong co du lieu alerts!")
    exit()

# Cac pattern SSH event
SSH_PATTERNS = [
    ("Failed password", re.compile(r"Failed password.*from (\S+)")),
    ("pam_unix auth", re.compile(r"pam_unix\(sshd:auth\):.*rhost=(\S+)")),
    ("Invalid user", re.compile(r"Invalid user.*from (\S+)")),
    ("Connection closed", re.compile(r"Connection closed by.*?(\d+\.\d+\.\d+\.\d+)")),
    ("Disconnected", re.compile(r"Disconnected from.*?(\d+\.\d+\.\d+\.\d+)")),
]

# Doc auth.log - chi lay events CUNG NGAY voi monitor
ip_events = defaultdict(list)  # ip -> [(timestamp_str, event_type)]
ip_event_types = defaultdict(lambda: defaultdict(int))

with open("/var/log/auth.log") as f:
    for line in f:
        if "sshd" not in line:
            continue
        # Chi lay events cung ngay voi monitor
        if not line.startswith(monitor_date):
            continue
        for etype, pattern in SSH_PATTERNS:
            m = pattern.search(line)
            if m:
                ip = m.group(1)
                # Timestamp: 2026-04-03T06:08:34.123456+00:00
                ts_str = line.split()[0]
                # Remove timezone cho so sanh voi alerts (naive)
                ts_clean = ts_str.split("+")[0].split("Z")[0]
                ip_events[ip].append((ts_clean, etype))
                ip_event_types[ip][etype] += 1
                break

print()
print("=" * 115)
hdr = "%-22s | %6s | %12s | %12s | %8s | %-20s | %s" % (
    "IP", "Events", "1st Event", "Blocked", "Delta", "Loai su kien", "Ghi chu")
print(hdr)
print("-" * 115)

results = []
for ip in sorted(blocked.keys()):
    block_ts = blocked[ip]
    block_time = datetime.fromisoformat(block_ts)
    block_display = block_ts[11:19]

    all_events = ip_events.get(ip, [])

    # Chi dem events TRUOC hoac BANG thoi diem block
    events_before = []
    for (ets, etype) in all_events:
        try:
            et = datetime.fromisoformat(ets)
            if et <= block_time:
                events_before.append((et, etype))
        except:
            pass

    count = len(events_before)

    if events_before:
        first_ts = min(e[0] for e in events_before)
        first_str = first_ts.strftime("%H:%M:%S")
        delta = (block_time - first_ts).total_seconds()
        delta_str = "%.0fs" % delta
    else:
        first_str = "-"
        delta = 0
        delta_str = "-"

    # Tom tat loai event (chi cac event truoc block)
    etype_count = defaultdict(int)
    for (_, etype) in events_before:
        etype_count[etype] += 1
    etype_str = ", ".join("%s:%d" % (k[:8], v) for k, v in sorted(etype_count.items(), key=lambda x: -x[1])[:3])

    note = ""
    if count == 0:
        note = "EWMA only"
    elif count <= 3:
        note = "** RAT NHANH"
    elif count <= 5:
        note = "* NHANH"
    elif count <= 10:
        note = "NHANH"

    results.append({"ip": ip, "events": count, "delta": delta, "etypes": dict(etype_count)})
    print("%-22s | %6d | %12s | %12s | %8s | %-20s | %s" % (
        ip, count, first_str, block_display, delta_str, etype_str[:20], note))

print("=" * 115)
print()

if not results:
    print("Khong co IP nao bi block!")
    exit()

# Tong hop
events_list = [r["events"] for r in results]
events_nonzero = [e for e in events_list if e > 0]
deltas_list = [r["delta"] for r in results if r["delta"] > 0]

print("TONG HOP:")
print("  Tong IP bi block:                %d" % len(results))
print("  IP co event trong auth.log:      %d" % len(events_nonzero))
print("  IP khong co event (EWMA only):   %d" % (len(results) - len(events_nonzero)))
if events_nonzero:
    print("  So event trung binh truoc block:  %.1f" % (sum(events_nonzero) / len(events_nonzero)))
    print("  So event it nhat:                 %d" % min(events_nonzero))
    print("  So event nhieu nhat:              %d" % max(events_nonzero))
print()

# Phan nhom
labels = ["0 (EWMA)", "1-3", "4-5", "6-10", "11-20", "21-50", "51-100", ">100"]
counts = [0] * len(labels)
for r in results:
    f = r["events"]
    if f == 0: counts[0] += 1
    elif f <= 3: counts[1] += 1
    elif f <= 5: counts[2] += 1
    elif f <= 10: counts[3] += 1
    elif f <= 20: counts[4] += 1
    elif f <= 50: counts[5] += 1
    elif f <= 100: counts[6] += 1
    else: counts[7] += 1

print("PHAN NHOM THEO SO EVENT TRUOC KHI BI BLOCK:")
for label, cnt in zip(labels, counts):
    bar = "#" * cnt
    print("  %12s: %3d IP  %s" % (label, cnt, bar))

if deltas_list:
    print()
    print("THOI GIAN TU EVENT DAU TIEN -> BLOCK:")
    print("  Trung binh: %.1f giay (%.1f phut)" % (sum(deltas_list)/len(deltas_list), sum(deltas_list)/len(deltas_list)/60))
    print("  Nhanh nhat: %.0f giay" % min(deltas_list))
    print("  Cham nhat:  %.0f giay (%.1f phut)" % (max(deltas_list), max(deltas_list)/60))

# Tong event types chi cho blocked IPs
print()
print("TONG HOP LOAI SU KIEN (chi IP bi block, cung ngay):")
all_types = defaultdict(int)
for r in results:
    for t, c in r["etypes"].items():
        all_types[t] += c
for t, c in sorted(all_types.items(), key=lambda x: -x[1]):
    print("  %-25s: %d" % (t, c))
