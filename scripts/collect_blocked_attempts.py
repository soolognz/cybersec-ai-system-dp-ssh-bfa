#!/usr/bin/env python3
"""
Thu thập số lần IP bị chặn cố gắng tấn công lại (post-block attempts)
bằng cách đọc counter từ nftables chain riêng.
Chạy mỗi 5 phút qua cron.
"""
import subprocess, json, re, requests
from datetime import datetime, timezone

ES = "http://localhost:9200"
IDX = "sshai-blocked-attempts"
NFT_TABLE  = "inet sshai-monitor"
NFT_CHAIN  = "blocked-count"

def ensure_chain():
    """Tạo table/chain nếu chưa có."""
    check = subprocess.run(["nft", "list", "chain", "inet", "sshai-monitor", NFT_CHAIN],
                           capture_output=True)
    if check.returncode != 0:
        subprocess.run(["nft", "add", "table", "inet", "sshai-monitor"], check=True)
        subprocess.run(["nft", "add", "chain", "inet", "sshai-monitor", NFT_CHAIN,
                        "{", "type", "filter", "hook", "input",
                        "priority", "filter", "-", "1", ";", "policy", "accept", ";", "}"],
                       check=False)
        # Dung syntax nft cho chain co hook
        subprocess.run(
            ["nft", "add", "chain", "inet", "sshai-monitor", NFT_CHAIN],
            capture_output=True
        )
        subprocess.run(
            ["nft", f"add chain inet sshai-monitor {NFT_CHAIN} "
             "{ type filter hook input priority filter - 1 ; policy accept ; }"],
            shell=True, capture_output=True
        )

def get_banned_ips():
    """Lay danh sach IP bi chan tu nftables va fail2ban."""
    ips = set()

    # Lay tu nftables set cua fail2ban
    for setname in ["addr-set-sshd", "addr-set-sshd-ai"]:
        r = subprocess.run(
            ["nft", "list", "set", "inet", "f2b-table", setname],
            capture_output=True, text=True
        )
        if r.returncode == 0:
            found = re.findall(r'(\d+\.\d+\.\d+\.\d+)', r.stdout)
            ips.update(found)

    # Lay tu fail2ban-client
    for jail in ["sshd", "sshd-ai"]:
        r = subprocess.run(
            ["fail2ban-client", "get", jail, "banned"],
            capture_output=True, text=True
        )
        if r.returncode == 0:
            found = re.findall(r'(\d+\.\d+\.\d+\.\d+)', r.stdout)
            ips.update(found)

    return ips

def get_existing_rules():
    """Lay cac rule hien co trong chain, tra ve dict ip -> handle."""
    r = subprocess.run(
        ["nft", "-j", "list", "chain", "inet", "sshai-monitor", NFT_CHAIN],
        capture_output=True, text=True
    )
    if r.returncode != 0:
        return {}
    try:
        data = json.loads(r.stdout)
    except Exception:
        return {}

    rules = {}
    for item in data.get("nftables", []):
        rule = item.get("rule")
        if not rule:
            continue
        handle = rule.get("handle")
        comment = rule.get("comment", "")
        if re.match(r'^\d+\.\d+\.\d+\.\d+$', comment):
            rules[comment] = handle
    return rules

def add_counter_rule(ip):
    """Them rule dem packet cho mot IP."""
    cmd = (
        f'nft add rule inet sshai-monitor {NFT_CHAIN} '
        f'ip saddr {ip} tcp dport 22 counter comment "{ip}"'
    )
    subprocess.run(cmd, shell=True, capture_output=True)

def read_counters():
    """Doc tat ca counter, tra ve dict ip -> (packets, bytes)."""
    r = subprocess.run(
        ["nft", "-j", "list", "chain", "inet", "sshai-monitor", NFT_CHAIN],
        capture_output=True, text=True
    )
    if r.returncode != 0:
        return {}
    try:
        data = json.loads(r.stdout)
    except Exception:
        return {}

    counters = {}
    for item in data.get("nftables", []):
        rule = item.get("rule")
        if not rule:
            continue
        comment = rule.get("comment", "")
        if not re.match(r'^\d+\.\d+\.\d+\.\d+$', comment):
            continue
        # Tim counter trong expr
        pkts = 0
        byts = 0
        for expr in rule.get("expr", []):
            cnt = expr.get("counter")
            if cnt:
                pkts = cnt.get("packets", 0)
                byts = cnt.get("bytes", 0)
        counters[comment] = (pkts, byts)
    return counters

def send_to_es(records):
    """Ghi vao Elasticsearch."""
    if not records:
        return
    bulk = ""
    for doc in records:
        bulk += json.dumps({"index": {"_index": IDX}}) + "\n"
        bulk += json.dumps(doc) + "\n"
    r = requests.post(f"{ES}/_bulk",
                      headers={"Content-Type": "application/x-ndjson"},
                      data=bulk)
    return r.status_code

def main():
    now = datetime.now(timezone.utc).isoformat()

    # 1. Dam bao chain ton tai
    ensure_chain()

    # 2. Lay danh sach IP bi chan
    banned = get_banned_ips()
    print(f"[{now}] Banned IPs: {len(banned)}")

    # 3. Dam bao moi IP co rule counter
    existing = get_existing_rules()
    for ip in banned:
        if ip not in existing:
            add_counter_rule(ip)
            print(f"  + Added counter rule for {ip}")

    # 4. Doc counter
    counters = read_counters()

    # 5. Ghi vao ES
    records = []
    for ip, (pkts, byts) in counters.items():
        records.append({
            "@timestamp": now,
            "ip": ip,
            "packets_after_block": pkts,
            "bytes_after_block": byts,
            "connection_attempts": -(-pkts // 3),  # ceil(pkts/3)
            "is_persistent": pkts > 10,
            "threat_level": (
                "HIGH"   if pkts > 100 else
                "MEDIUM" if pkts > 10  else
                "LOW"
            )
        })
        print(f"  {ip}: {pkts} packets, {byts} bytes -> {records[-1]['threat_level']}")

    status = send_to_es(records)
    print(f"ES bulk: {status}, {len(records)} docs sent")

if __name__ == "__main__":
    main()
