#!/usr/bin/env python3
"""Fix p9 and p10 panels to use correct data view reference format."""

import json
import requests

KIBANA_URL = "http://localhost:5601"
HEADERS = {"kbn-xsrf": "true", "Content-Type": "application/json"}

# Get data view IDs
resp = requests.get(f"{KIBANA_URL}/api/data_views", headers=HEADERS)
data_views = resp.json()["data_view"]
ALERTS_DV = [d["id"] for d in data_views if "alerts" in d["title"].lower()][0]
DETECT_DV = [d["id"] for d in data_views if "detections" in d["title"].lower()][0]

# Get existing dashboard
resp = requests.get(f"{KIBANA_URL}/api/saved_objects/dashboard/sshai-realtime-dashboard", headers=HEADERS)
dashboard = resp.json()
panels = json.loads(dashboard["attributes"]["panelsJSON"])
refs = dashboard.get("references", [])

# Fix p9 and p10: change inner reference name to match outer reference
for p in panels:
    if p["panelIndex"] in ("p9", "p10"):
        # The inner ref name must match the outer ref name pattern
        inner_refs = p["embeddableConfig"]["attributes"]["references"]
        for r in inner_refs:
            r["id"] = DETECT_DV
            r["name"] = "indexpattern-datasource-layer-l1"

# Also recreate p9 and p10 from scratch with proper field names
# Check if source_ip field exists in detections index
import subprocess
result = subprocess.run(
    ["curl", "-s", f"http://localhost:9200/ssh-ai-detections-*/_search?size=1"],
    capture_output=True, text=True
)
sample = json.loads(result.stdout)
if sample["hits"]["hits"]:
    doc = sample["hits"]["hits"][0]["_source"]
    print(f"Sample detection doc fields: {list(doc.keys())}")
    print(f"  source_ip: {doc.get('source_ip', 'MISSING')}")
    print(f"  fail_count: {doc.get('fail_count', 'MISSING')}")
    print(f"  event_density: {doc.get('event_density', 'MISSING')}")

# Delete and recreate the dashboard
# First delete
requests.delete(f"{KIBANA_URL}/api/saved_objects/dashboard/sshai-realtime-dashboard", headers=HEADERS)

# Recreate with proper references
# The key fix: each panel's inner references use "name" that maps to outer references
# Outer ref format: "p9:indexpattern-datasource-layer-l1" -> DETECT_DV
# Inner ref format: name="indexpattern-datasource-layer-l1"

# Rebuild all panels fresh
def make_metric(pid, title, color, query="", field="___records___", op="count", x=0, y=0, w=12, h=7, dv=ALERTS_DV):
    return {
        "version": "8.12.0", "type": "lens",
        "gridData": {"x": x, "y": y, "w": w, "h": h, "i": pid},
        "panelIndex": pid,
        "embeddableConfig": {
            "attributes": {
                "title": title, "visualizationType": "lnsMetric",
                "state": {
                    "datasourceStates": {"formBased": {"layers": {"l1": {
                        "columnOrder": ["c1"],
                        "columns": {"c1": {"label": title, "dataType": "number", "operationType": op, "isBucketed": False, "sourceField": field}},
                        "incompleteColumns": {}
                    }}}},
                    "visualization": {"layerId": "l1", "layerType": "data", "metricAccessor": "c1", "color": color},
                    "query": {"query": query, "language": "kuery"}, "filters": []
                },
                "references": [{"type": "index-pattern", "id": dv, "name": "indexpattern-datasource-layer-l1"}]
            },
            "enhancements": {}
        }
    }

new_panels = [
    make_metric("p1", "TONG CANH BAO", "#E74C3C", x=0, y=0),
    make_metric("p2", "TAN CONG (CRITICAL)", "#C0392B", query="alert_level: CRITICAL", x=12, y=0),
    make_metric("p3", "CANH BAO SOM (WARNING)", "#F39C12", query="alert_level: WARNING", x=24, y=0),
    make_metric("p4", "SO IP TAN CONG", "#3498DB", field="ip", op="unique_count", x=36, y=0),
]

# P5: Attack Timeline
new_panels.append({
    "version": "8.12.0", "type": "lens",
    "gridData": {"x": 0, "y": 7, "w": 32, "h": 15, "i": "p5"},
    "panelIndex": "p5",
    "embeddableConfig": {"attributes": {
        "title": "DONG THOI GIAN TAN CONG (Real-time)", "visualizationType": "lnsXY",
        "state": {
            "datasourceStates": {"formBased": {"layers": {"l1": {
                "columnOrder": ["time", "level", "cnt"],
                "columns": {
                    "time": {"label": "Thoi gian", "dataType": "date", "operationType": "date_histogram", "isBucketed": True, "sourceField": "@timestamp", "params": {"interval": "auto"}},
                    "level": {"label": "Muc", "dataType": "string", "operationType": "terms", "isBucketed": True, "sourceField": "alert_level", "params": {"size": 5, "orderBy": {"type": "column", "columnId": "cnt"}, "orderDirection": "desc"}},
                    "cnt": {"label": "So luong", "dataType": "number", "operationType": "count", "isBucketed": False, "sourceField": "___records___"}
                }, "incompleteColumns": {}
            }}}},
            "visualization": {"legend": {"isVisible": True, "position": "right"}, "preferredSeriesType": "bar_stacked",
                "layers": [{"accessors": ["cnt"], "layerId": "l1", "layerType": "data", "seriesType": "bar_stacked", "xAccessor": "time", "splitAccessor": "level"}],
                "yTitle": "So canh bao", "xTitle": "Thoi gian"},
            "query": {"query": "", "language": "kuery"}, "filters": []
        },
        "references": [{"type": "index-pattern", "id": ALERTS_DV, "name": "indexpattern-datasource-layer-l1"}]
    }, "enhancements": {}}
})

# P6: Donut
new_panels.append({
    "version": "8.12.0", "type": "lens",
    "gridData": {"x": 32, "y": 7, "w": 16, "h": 15, "i": "p6"},
    "panelIndex": "p6",
    "embeddableConfig": {"attributes": {
        "title": "TY LE CANH BAO", "visualizationType": "lnsPie",
        "state": {
            "datasourceStates": {"formBased": {"layers": {"l1": {
                "columnOrder": ["lv", "cnt"],
                "columns": {
                    "lv": {"label": "Muc", "dataType": "string", "operationType": "terms", "isBucketed": True, "sourceField": "alert_level", "params": {"size": 5, "orderBy": {"type": "column", "columnId": "cnt"}, "orderDirection": "desc"}},
                    "cnt": {"label": "Count", "dataType": "number", "operationType": "count", "isBucketed": False, "sourceField": "___records___"}
                }, "incompleteColumns": {}
            }}}},
            "visualization": {"shape": "donut", "layers": [{"layerId": "l1", "layerType": "data", "primaryGroups": ["lv"], "metrics": ["cnt"], "numberDisplay": "percent", "categoryDisplay": "default", "legendDisplay": "default"}]},
            "query": {"query": "", "language": "kuery"}, "filters": []
        },
        "references": [{"type": "index-pattern", "id": ALERTS_DV, "name": "indexpattern-datasource-layer-l1"}]
    }, "enhancements": {}}
})

# P7: Anomaly Score line
new_panels.append({
    "version": "8.12.0", "type": "lens",
    "gridData": {"x": 0, "y": 22, "w": 24, "h": 14, "i": "p7"},
    "panelIndex": "p7",
    "embeddableConfig": {"attributes": {
        "title": "DIEM BAT THUONG THEO THOI GIAN", "visualizationType": "lnsXY",
        "state": {
            "datasourceStates": {"formBased": {"layers": {"l1": {
                "columnOrder": ["time", "score", "ewma"],
                "columns": {
                    "time": {"label": "Thoi gian", "dataType": "date", "operationType": "date_histogram", "isBucketed": True, "sourceField": "@timestamp", "params": {"interval": "auto"}},
                    "score": {"label": "Anomaly Score", "dataType": "number", "operationType": "average", "isBucketed": False, "sourceField": "anomaly_score"},
                    "ewma": {"label": "EWMA Score", "dataType": "number", "operationType": "average", "isBucketed": False, "sourceField": "ewma_score"}
                }, "incompleteColumns": {}
            }}}},
            "visualization": {"legend": {"isVisible": True, "position": "right"}, "preferredSeriesType": "line",
                "layers": [{"accessors": ["score", "ewma"], "layerId": "l1", "layerType": "data", "seriesType": "line", "xAccessor": "time"}],
                "yTitle": "Diem so", "xTitle": "Thoi gian"},
            "query": {"query": "", "language": "kuery"}, "filters": []
        },
        "references": [{"type": "index-pattern", "id": ALERTS_DV, "name": "indexpattern-datasource-layer-l1"}]
    }, "enhancements": {}}
})

# P8: Top IPs table
new_panels.append({
    "version": "8.12.0", "type": "lens",
    "gridData": {"x": 24, "y": 22, "w": 24, "h": 14, "i": "p8"},
    "panelIndex": "p8",
    "embeddableConfig": {"attributes": {
        "title": "TOP IP TAN CONG", "visualizationType": "lnsDatatable",
        "state": {
            "datasourceStates": {"formBased": {"layers": {"l1": {
                "columnOrder": ["ip", "cnt", "maxscore", "lastseen"],
                "columns": {
                    "ip": {"label": "IP Address", "dataType": "string", "operationType": "terms", "isBucketed": True, "sourceField": "ip", "params": {"size": 20, "orderBy": {"type": "column", "columnId": "cnt"}, "orderDirection": "desc"}},
                    "cnt": {"label": "So canh bao", "dataType": "number", "operationType": "count", "isBucketed": False, "sourceField": "___records___"},
                    "maxscore": {"label": "Score thap nhat", "dataType": "number", "operationType": "min", "isBucketed": False, "sourceField": "anomaly_score"},
                    "lastseen": {"label": "Lan cuoi", "dataType": "date", "operationType": "max", "isBucketed": False, "sourceField": "@timestamp"}
                }, "incompleteColumns": {}
            }}}},
            "visualization": {"layerId": "l1", "layerType": "data", "columns": [{"columnId": "ip"}, {"columnId": "cnt"}, {"columnId": "maxscore"}, {"columnId": "lastseen"}]},
            "query": {"query": "", "language": "kuery"}, "filters": []
        },
        "references": [{"type": "index-pattern", "id": ALERTS_DV, "name": "indexpattern-datasource-layer-l1"}]
    }, "enhancements": {}}
})

# P9: Fail Count (DETECTIONS data view)
new_panels.append({
    "version": "8.12.0", "type": "lens",
    "gridData": {"x": 0, "y": 36, "w": 24, "h": 14, "i": "p9"},
    "panelIndex": "p9",
    "embeddableConfig": {"attributes": {
        "title": "SO LAN DANG NHAP THAT BAI THEO IP", "visualizationType": "lnsXY",
        "state": {
            "datasourceStates": {"formBased": {"layers": {"l1": {
                "columnOrder": ["time", "ip", "fails"],
                "columns": {
                    "time": {"label": "Thoi gian", "dataType": "date", "operationType": "date_histogram", "isBucketed": True, "sourceField": "@timestamp", "params": {"interval": "auto"}},
                    "ip": {"label": "IP", "dataType": "string", "operationType": "terms", "isBucketed": True, "sourceField": "source_ip", "params": {"size": 10, "orderBy": {"type": "column", "columnId": "fails"}, "orderDirection": "desc"}},
                    "fails": {"label": "Fail Count", "dataType": "number", "operationType": "max", "isBucketed": False, "sourceField": "fail_count"}
                }, "incompleteColumns": {}
            }}}},
            "visualization": {"legend": {"isVisible": True, "position": "right"}, "preferredSeriesType": "area",
                "layers": [{"accessors": ["fails"], "layerId": "l1", "layerType": "data", "seriesType": "area", "xAccessor": "time", "splitAccessor": "ip"}],
                "yTitle": "So lan that bai", "xTitle": "Thoi gian"},
            "query": {"query": "", "language": "kuery"}, "filters": []
        },
        "references": [{"type": "index-pattern", "id": DETECT_DV, "name": "indexpattern-datasource-layer-l1"}]
    }, "enhancements": {}}
})

# P10: Event Density (DETECTIONS data view)
new_panels.append({
    "version": "8.12.0", "type": "lens",
    "gridData": {"x": 24, "y": 36, "w": 24, "h": 14, "i": "p10"},
    "panelIndex": "p10",
    "embeddableConfig": {"attributes": {
        "title": "MAT DO SU KIEN THEO IP (events/phut)", "visualizationType": "lnsXY",
        "state": {
            "datasourceStates": {"formBased": {"layers": {"l1": {
                "columnOrder": ["time", "ip", "density"],
                "columns": {
                    "time": {"label": "Thoi gian", "dataType": "date", "operationType": "date_histogram", "isBucketed": True, "sourceField": "@timestamp", "params": {"interval": "auto"}},
                    "ip": {"label": "IP", "dataType": "string", "operationType": "terms", "isBucketed": True, "sourceField": "source_ip", "params": {"size": 10, "orderBy": {"type": "column", "columnId": "density"}, "orderDirection": "desc"}},
                    "density": {"label": "Event Density", "dataType": "number", "operationType": "max", "isBucketed": False, "sourceField": "event_density"}
                }, "incompleteColumns": {}
            }}}},
            "visualization": {"legend": {"isVisible": True, "position": "right"}, "preferredSeriesType": "line",
                "layers": [{"accessors": ["density"], "layerId": "l1", "layerType": "data", "seriesType": "line", "xAccessor": "time", "splitAccessor": "ip"}],
                "yTitle": "Events/phut", "xTitle": "Thoi gian"},
            "query": {"query": "", "language": "kuery"}, "filters": []
        },
        "references": [{"type": "index-pattern", "id": DETECT_DV, "name": "indexpattern-datasource-layer-l1"}]
    }, "enhancements": {}}
})

# P11: Blocked IPs count
new_panels.append(make_metric("p11", "SO IP DA BI CHAN", "#8E44AD", query="action: BLOCK", field="ip", op="unique_count", x=0, y=50, w=48, h=6))

# P12: Blocked IPs table
new_panels.append({
    "version": "8.12.0", "type": "lens",
    "gridData": {"x": 0, "y": 56, "w": 48, "h": 12, "i": "p12"},
    "panelIndex": "p12",
    "embeddableConfig": {"attributes": {
        "title": "DANH SACH IP DA BI CHAN (BLOCKED)", "visualizationType": "lnsDatatable",
        "state": {
            "datasourceStates": {"formBased": {"layers": {"l1": {
                "columnOrder": ["ip", "cnt", "score", "ewma", "firstseen", "lastseen"],
                "columns": {
                    "ip": {"label": "IP Address", "dataType": "string", "operationType": "terms", "isBucketed": True, "sourceField": "ip", "params": {"size": 50, "orderBy": {"type": "column", "columnId": "lastseen"}, "orderDirection": "desc"}},
                    "cnt": {"label": "So canh bao", "dataType": "number", "operationType": "count", "isBucketed": False, "sourceField": "___records___"},
                    "score": {"label": "Score thap nhat", "dataType": "number", "operationType": "min", "isBucketed": False, "sourceField": "anomaly_score"},
                    "ewma": {"label": "EWMA cuoi", "dataType": "number", "operationType": "last_value", "isBucketed": False, "sourceField": "ewma_score", "params": {"sortField": "@timestamp"}},
                    "firstseen": {"label": "Phat hien luc", "dataType": "date", "operationType": "min", "isBucketed": False, "sourceField": "@timestamp"},
                    "lastseen": {"label": "Chan luc", "dataType": "date", "operationType": "max", "isBucketed": False, "sourceField": "@timestamp"}
                }, "incompleteColumns": {}
            }}}},
            "visualization": {"layerId": "l1", "layerType": "data", "columns": [{"columnId": "ip"}, {"columnId": "cnt"}, {"columnId": "score"}, {"columnId": "ewma"}, {"columnId": "firstseen"}, {"columnId": "lastseen"}]},
            "query": {"query": "alert_level: CRITICAL", "language": "kuery"}, "filters": []
        },
        "references": [{"type": "index-pattern", "id": ALERTS_DV, "name": "indexpattern-datasource-layer-l1"}]
    }, "enhancements": {}}
})

# Build references
new_refs = []
for p in new_panels:
    pid = p["panelIndex"]
    inner = p["embeddableConfig"]["attributes"].get("references", [])
    for r in inner:
        new_refs.append({"id": r["id"], "name": f"{pid}:{r['name']}", "type": r["type"]})

body = {
    "attributes": {
        "title": "SSH AI Brute-force Detection - Real-time",
        "description": "Dashboard giam sat tan cong SSH brute-force thoi gian thuc bang AI (Isolation Forest + EWMA)",
        "panelsJSON": json.dumps(new_panels),
        "optionsJSON": json.dumps({"useMargins": True, "syncColors": True, "syncCursor": True, "syncTooltips": True, "hidePanelTitles": False}),
        "timeRestore": True, "timeTo": "now", "timeFrom": "now-1h",
        "refreshInterval": {"pause": False, "value": 10000},
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})}
    },
    "references": new_refs
}

resp = requests.post(f"{KIBANA_URL}/api/saved_objects/dashboard/sshai-realtime-dashboard", headers=HEADERS, json=body)
if resp.status_code == 409:
    resp = requests.put(f"{KIBANA_URL}/api/saved_objects/dashboard/sshai-realtime-dashboard", headers=HEADERS, json=body)

print(f"\nDashboard status: {resp.status_code}")
if resp.status_code == 200:
    print("Dashboard recreated with 12 panels!")
else:
    print(resp.text[:300])
