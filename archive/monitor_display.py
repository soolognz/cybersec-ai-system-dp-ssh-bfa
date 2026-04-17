#!/usr/bin/env python3
"""
Real-time alert display for demo/presentation.
Shows alerts with timestamps, colors, and detection timing.
Run in a separate terminal while Real-time Monitor is running.

Usage: python3 monitor_display.py
"""

import json
import os
import sys
import time
from datetime import datetime

ALERTS_FILE = "/home/quocphuc/Duan/logs/alerts.jsonl"

# ANSI colors
RED = "\033[91m"
YELLOW = "\033[93m"
GREEN = "\033[92m"
CYAN = "\033[96m"
BOLD = "\033[1m"
DIM = "\033[2m"
RESET = "\033[0m"

# Track first seen time per IP
ip_first_seen = {}
alert_count = {"WARNING": 0, "CRITICAL": 0}
ip_set = set()


def format_alert(data):
    ts = data.get("timestamp", "")
    ip = data.get("ip", "?")
    level = data.get("alert_level", "?")
    score = data.get("anomaly_score", 0)
    ewma = data.get("ewma_score", None)
    action = data.get("action", "?")

    # Parse timestamp
    try:
        alert_time = datetime.fromisoformat(ts)
        time_str = alert_time.strftime("%H:%M:%S.%f")[:-3]
    except:
        time_str = ts[:19] if ts else "?"
        alert_time = None

    # Track timing
    now_str = datetime.now().strftime("%H:%M:%S")
    if ip not in ip_first_seen and alert_time:
        ip_first_seen[ip] = alert_time

    # Calculate time since first detection for this IP
    timing_info = ""
    if ip in ip_first_seen and alert_time:
        delta = (alert_time - ip_first_seen[ip]).total_seconds()
        if delta > 0:
            timing_info = f" | +{delta:.1f}s since first alert"

    # Count
    alert_count[level] = alert_count.get(level, 0) + 1
    ip_set.add(ip)

    # Color based on level
    if level == "CRITICAL":
        color = RED
        icon = "!!"
    elif level == "WARNING":
        color = YELLOW
        icon = "**"
    else:
        color = GREEN
        icon = "  "

    # EWMA info
    ewma_str = f"EWMA: {ewma:.4f}" if ewma is not None else ""

    # Format output
    line1 = (
        f"{color}{BOLD}[{icon} {level:8s}]{RESET} "
        f"{CYAN}{time_str}{RESET} | "
        f"IP: {BOLD}{ip:15s}{RESET} | "
        f"Score: {score:+.4f} | {ewma_str}"
        f"{DIM}{timing_info}{RESET}"
    )

    line2 = ""
    if level == "CRITICAL":
        line2 = f"   {RED}{BOLD}>>> HANH DONG: {action} - IP {ip} DA BI CHAN! <<<{RESET}"

    return line1, line2


def print_header():
    print(f"\n{BOLD}{'='*80}{RESET}")
    print(f"{BOLD}{CYAN}  SSH AI BRUTE-FORCE DETECTION - REAL-TIME ALERT MONITOR{RESET}")
    print(f"{BOLD}{'='*80}{RESET}")
    print(f"  {DIM}Dang theo doi: {ALERTS_FILE}{RESET}")
    print(f"  {DIM}Thoi gian bat dau: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{RESET}")
    print(f"{BOLD}{'='*80}{RESET}")
    print(f"  {YELLOW}** WARNING{RESET}  = Du doan som (IP dang co dau hieu bat thuong)")
    print(f"  {RED}!! CRITICAL{RESET} = Tan cong xac nhan (IP bi chan boi Fail2Ban)")
    print(f"{BOLD}{'='*80}{RESET}\n")


def print_summary():
    print(f"\n{BOLD}{'='*80}{RESET}")
    print(f"{BOLD}  TONG KET:{RESET}")
    print(f"    {YELLOW}WARNING:  {alert_count.get('WARNING', 0)}{RESET}")
    print(f"    {RED}CRITICAL: {alert_count.get('CRITICAL', 0)}{RESET}")
    print(f"    IP phat hien: {len(ip_set)}")
    print(f"{BOLD}{'='*80}{RESET}")


def tail_file(filepath):
    """Tail a file, yielding new lines."""
    # Wait for file to exist
    while not os.path.exists(filepath):
        time.sleep(0.5)

    with open(filepath, 'r') as f:
        # Go to end
        f.seek(0, 2)
        while True:
            line = f.readline()
            if line:
                yield line.strip()
            else:
                time.sleep(0.2)


def main():
    print_header()

    # Also read existing lines first
    if os.path.exists(ALERTS_FILE):
        with open(ALERTS_FILE, 'r') as f:
            existing = f.readlines()
        if existing:
            print(f"  {DIM}--- {len(existing)} canh bao truoc do ---{RESET}\n")
            for line in existing:
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    l1, l2 = format_alert(data)
                    print(l1)
                    if l2:
                        print(l2)
                except:
                    pass
            print(f"\n  {DIM}--- Theo doi canh bao moi ---{RESET}\n")

    try:
        for line in tail_file(ALERTS_FILE):
            if not line:
                continue
            try:
                data = json.loads(line)
                l1, l2 = format_alert(data)
                print(l1)
                if l2:
                    print(l2)
            except json.JSONDecodeError:
                pass
    except KeyboardInterrupt:
        print_summary()
        sys.exit(0)


if __name__ == '__main__':
    main()
