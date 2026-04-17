#!/usr/bin/env python3
"""Add Blocked IPs panel to existing Kibana dashboard."""

import json
import requests

KIBANA_URL = "http://localhost:5601"
HEADERS = {"kbn-xsrf": "true", "Content-Type": "application/json"}

# Get existing dashboard
resp = requests.get(f"{KIBANA_URL}/api/saved_objects/dashboard/sshai-realtime-dashboard", headers=HEADERS)
dashboard = resp.json()

# Get alerts data view ID
resp2 = requests.get(f"{KIBANA_URL}/api/data_views", headers=HEADERS)
ALERTS_DV = [d["id"] for d in resp2.json()["data_view"] if "alerts" in d["title"].lower()][0]

# Parse existing panels
panels = json.loads(dashboard["attributes"]["panelsJSON"])
refs = dashboard.get("references", [])

# New panel: Blocked IPs table
p11 = {
    "version": "8.12.0", "type": "lens",
    "gridData": {"x": 0, "y": 50, "w": 48, "h": 12, "i": "p11"},
    "panelIndex": "p11",
    "embeddableConfig": {
        "attributes": {
            "title": "DANH SACH IP DA BI CHAN (BLOCKED)",
            "visualizationType": "lnsDatatable",
            "state": {
                "datasourceStates": {"formBased": {"layers": {"l1": {
                    "columnOrder": ["ip", "action", "cnt", "score", "ewma", "firstseen", "lastseen"],
                    "columns": {
                        "ip": {"label": "IP Address", "dataType": "string", "operationType": "terms", "isBucketed": True, "sourceField": "ip", "params": {"size": 50, "orderBy": {"type": "column", "columnId": "lastseen"}, "orderDirection": "desc"}},
                        "action": {"label": "Action", "dataType": "string", "operationType": "last_value", "isBucketed": False, "sourceField": "action", "params": {"sortField": "@timestamp"}},
                        "cnt": {"label": "So canh bao", "dataType": "number", "operationType": "count", "isBucketed": False, "sourceField": "___records___"},
                        "score": {"label": "Diem thap nhat", "dataType": "number", "operationType": "min", "isBucketed": False, "sourceField": "anomaly_score"},
                        "ewma": {"label": "EWMA cuoi", "dataType": "number", "operationType": "last_value", "isBucketed": False, "sourceField": "ewma_score", "params": {"sortField": "@timestamp"}},
                        "firstseen": {"label": "Phat hien luc", "dataType": "date", "operationType": "min", "isBucketed": False, "sourceField": "@timestamp"},
                        "lastseen": {"label": "Lan cuoi", "dataType": "date", "operationType": "max", "isBucketed": False, "sourceField": "@timestamp"}
                    },
                    "incompleteColumns": {}
                }}}},
                "visualization": {
                    "layerId": "l1", "layerType": "data",
                    "columns": [
                        {"columnId": "ip"},
                        {"columnId": "action"},
                        {"columnId": "cnt"},
                        {"columnId": "score"},
                        {"columnId": "ewma"},
                        {"columnId": "firstseen"},
                        {"columnId": "lastseen"}
                    ]
                },
                "query": {"query": "alert_level: CRITICAL", "language": "kuery"},
                "filters": []
            },
            "references": [{"type": "index-pattern", "id": ALERTS_DV, "name": "indexpattern-datasource-layer-l1"}]
        },
        "enhancements": {}
    }
}

# New panel: Blocked IPs count (metric)
p12 = {
    "version": "8.12.0", "type": "lens",
    "gridData": {"x": 0, "y": 48, "w": 48, "h": 2, "i": "p12_title"},
    "panelIndex": "p12_title",
    "embeddableConfig": {
        "attributes": {
            "title": "",
            "visualizationType": "lnsMetric",
            "state": {
                "datasourceStates": {"formBased": {"layers": {"l1": {
                    "columnOrder": ["c1"],
                    "columns": {"c1": {"label": "SO IP DA BI CHAN (BLOCK)", "dataType": "number", "operationType": "unique_count", "isBucketed": False, "sourceField": "ip"}},
                    "incompleteColumns": {}
                }}}},
                "visualization": {"layerId": "l1", "layerType": "data", "metricAccessor": "c1", "color": "#8E44AD"},
                "query": {"query": "action: BLOCK", "language": "kuery"},
                "filters": []
            },
            "references": [{"type": "index-pattern", "id": ALERTS_DV, "name": "indexpattern-datasource-layer-l1"}]
        },
        "enhancements": {}
    }
}

panels.append(p12)
panels.append(p11)

# Add references
refs.append({"id": ALERTS_DV, "name": "p11:indexpattern-datasource-layer-l1", "type": "index-pattern"})
refs.append({"id": ALERTS_DV, "name": "p12_title:indexpattern-datasource-layer-l1", "type": "index-pattern"})

# Update dashboard
dashboard["attributes"]["panelsJSON"] = json.dumps(panels)

update_body = {
    "attributes": dashboard["attributes"],
    "references": refs
}

resp = requests.put(
    f"{KIBANA_URL}/api/saved_objects/dashboard/sshai-realtime-dashboard",
    headers=HEADERS,
    json=update_body
)

print(f"Status: {resp.status_code}")
if resp.status_code == 200:
    print("Dashboard updated! Added:")
    print("  - Panel: SO IP DA BI CHAN (BLOCK) - metric tim")
    print("  - Panel: DANH SACH IP DA BI CHAN - bang chi tiet")
else:
    print(resp.text[:500])
