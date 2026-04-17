#!/usr/bin/env python3
import requests, json

KIBANA = "http://localhost:5601"
H = {"kbn-xsrf": "true", "Content-Type": "application/json"}

# 1. Delete ALL existing data views
print("=== Deleting old data views ===")
for dvid in ["sshai-alerts-dv", "sshai-detections-dv"]:
    requests.delete(f"{KIBANA}/api/saved_objects/index-pattern/{dvid}", headers=H)
    requests.delete(f"{KIBANA}/api/data_views/data_view/{dvid}", headers=H)

try:
    dvs = requests.get(f"{KIBANA}/api/data_views", headers=H).json().get("data_view", [])
    for d in dvs:
        if "ssh-ai" in d.get("title", ""):
            requests.delete(f"{KIBANA}/api/data_views/data_view/" + d["id"], headers=H)
            print("  Deleted:", d["title"])
except:
    pass

# 2. Create via data_views API
print("\n=== Creating new data views ===")

r1 = requests.post(KIBANA + "/api/data_views/data_view", headers=H, json={
    "data_view": {
        "id": "sshai-alerts-dv",
        "title": "ssh-ai-alerts-*",
        "name": "SSH AI Alerts",
        "timeFieldName": "@timestamp"
    },
    "override": True
})
dv1 = r1.json().get("data_view", {})
print("Alerts: status=%d id=%s timeField=%s" % (r1.status_code, dv1.get("id","?"), dv1.get("timeFieldName","?")))

r2 = requests.post(KIBANA + "/api/data_views/data_view", headers=H, json={
    "data_view": {
        "id": "sshai-detections-dv",
        "title": "ssh-ai-detections-*",
        "name": "SSH AI Detections",
        "timeFieldName": "@timestamp"
    },
    "override": True
})
dv2 = r2.json().get("data_view", {})
print("Detections: status=%d id=%s timeField=%s" % (r2.status_code, dv2.get("id","?"), dv2.get("timeFieldName","?")))

# 3. Verify via GET individual data view (this should show fields)
print("\n=== Verify fields discovered ===")
for dvid, name in [("sshai-alerts-dv", "Alerts"), ("sshai-detections-dv", "Detections")]:
    r = requests.get(KIBANA + "/api/data_views/data_view/" + dvid, headers=H)
    dv = r.json().get("data_view", {})
    tf = dv.get("timeFieldName", "NONE")
    fields = dv.get("fields", {})
    print("%s: timeField=%s fields=%d" % (name, tf, len(fields)))
    check_fields = ["@timestamp", "source_ip", "ip", "fail_count", "event_density", "anomaly_score", "alert_level", "ewma_score"]
    for fname in check_fields:
        if fname in fields:
            finfo = fields[fname]
            print("  %s: type=%s aggregatable=%s" % (fname, finfo.get("type","?"), finfo.get("aggregatable","?")))

# 4. Also verify via list endpoint
print("\n=== Verify via list endpoint ===")
r = requests.get(KIBANA + "/api/data_views", headers=H)
for d in r.json().get("data_view", []):
    print("  %s | %s | timeField=%s" % (d["id"], d["title"], d.get("timeFieldName", "NONE")))
