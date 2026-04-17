#!/usr/bin/env python3
import re, json, os
from datetime import datetime, timezone

ES = "http://localhost:9200"
IDX = "ssh-ai-username-attempts"
STATE_FILE = "/opt/ssh-ai/logs/.username_state.json"
LOG_FILES = ["/var/log/auth.log.1", "/var/log/auth.log"]

FAILED_RE = re.compile(
    r'^(\S+T\S+)\s+\S+\s+sshd\[\d+\]:\s+Failed password for (?:invalid user )?(\S+) from (\S+) port \d+'
)
INVALID_RE = re.compile(
    r'^(\S+T\S+)\s+\S+\s+sshd\[\d+\]:\s+Invalid user (\S+) from (\S+) port \d+'
)

def load_state():
    try:
        with open(STATE_FILE) as f:
            return json.load(f)
    except:
        return {}

def save_state(state):
    with open(STATE_FILE, "w") as f:
        json.dump(state, f)

def ensure_index():
    import urllib.request, urllib.error
    mapping = {"mappings":{"properties":{
        "@timestamp":{"type":"date"},
        "username":{"type":"keyword"},
        "ip":{"type":"keyword"},
        "is_invalid_user":{"type":"boolean"}
    }}}
    req = urllib.request.Request(f"{ES}/{IDX}",
        data=json.dumps(mapping).encode(), method="PUT",
        headers={"Content-Type":"application/json"})
    try:
        urllib.request.urlopen(req)
    except urllib.error.HTTPError:
        pass

def bulk_index(docs):
    import urllib.request
    if not docs:
        return 0
    lines = []
    for doc in docs:
        lines.append(json.dumps({"index":{"_index":IDX}}))
        lines.append(json.dumps(doc))
    body = "\n".join(lines) + "\n"
    req = urllib.request.Request(f"{ES}/_bulk",
        data=body.encode(), method="POST",
        headers={"Content-Type":"application/x-ndjson"})
    with urllib.request.urlopen(req) as r:
        result = json.loads(r.read())
        errors = [i for i in result.get("items",[]) if "error" in i.get("index",{})]
        return len(docs) - len(errors)

def parse_file(filepath, start_offset=0):
    docs = []
    seen = set()
    try:
        with open(filepath, "r", errors="replace") as f:
            f.seek(start_offset)
            for line in f:
                m = FAILED_RE.match(line) or INVALID_RE.match(line)
                if not m:
                    continue
                ts_str, username, ip = m.group(1), m.group(2), m.group(3)
                if username in ("", "not", "for"):
                    continue
                is_invalid = "Invalid user" in line or "invalid user" in line
                key = (ts_str, username, ip)
                if key in seen:
                    continue
                seen.add(key)
                try:
                    dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                    ts_iso = dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
                except:
                    ts_iso = ts_str
                docs.append({"@timestamp":ts_iso, "username":username, "ip":ip, "is_invalid_user":is_invalid})
            end_offset = f.tell()
        return docs, end_offset
    except FileNotFoundError:
        return [], start_offset

def main():
    ensure_index()
    state = load_state()
    total = 0
    for filepath in LOG_FILES:
        start = state.get(filepath, 0)
        try:
            fsize = os.path.getsize(filepath)
        except FileNotFoundError:
            continue
        if fsize < start:
            start = 0
        docs, new_offset = parse_file(filepath, start)
        if docs:
            indexed = bulk_index(docs)
            total += indexed
            print(f"{filepath}: +{indexed} docs")
        state[filepath] = new_offset
    save_state(state)
    print(f"Total: {total}")

if __name__ == "__main__":
    main()
