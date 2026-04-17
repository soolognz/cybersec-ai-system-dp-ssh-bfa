#!/usr/bin/env python3
"""Create Kibana dashboard via API for SSH AI Detection System."""

import json
import requests
import sys

KIBANA_URL = "http://localhost:5601"
HEADERS = {"kbn-xsrf": "true", "Content-Type": "application/json"}

# Get data view IDs
resp = requests.get(f"{KIBANA_URL}/api/data_views", headers=HEADERS)
data_views = resp.json()["data_view"]
ALERTS_DV = [d["id"] for d in data_views if "alerts" in d["title"].lower()][0]
DETECT_DV = [d["id"] for d in data_views if "detections" in d["title"].lower()][0]
print(f"Alerts DV: {ALERTS_DV}")
print(f"Detections DV: {DETECT_DV}")


def make_metric_panel(panel_id, title, color, query="", field="___records___", op="count", grid_x=0, grid_y=0, w=12, h=8):
    col = {
        "label": title,
        "dataType": "number",
        "operationType": op,
        "isBucketed": False,
        "sourceField": field,
    }
    return {
        "version": "8.12.0",
        "type": "lens",
        "gridData": {"x": grid_x, "y": grid_y, "w": w, "h": h, "i": panel_id},
        "panelIndex": panel_id,
        "embeddableConfig": {
            "attributes": {
                "title": title,
                "visualizationType": "lnsMetric",
                "state": {
                    "datasourceStates": {"formBased": {"layers": {"l1": {
                        "columnOrder": ["c1"],
                        "columns": {"c1": col},
                        "incompleteColumns": {}
                    }}}},
                    "visualization": {
                        "layerId": "l1", "layerType": "data",
                        "metricAccessor": "c1", "color": color
                    },
                    "query": {"query": query, "language": "kuery"},
                    "filters": []
                },
                "references": [{"type": "index-pattern", "id": ALERTS_DV, "name": "indexpattern-datasource-layer-l1"}]
            },
            "enhancements": {}
        }
    }


# Panel 1: Total Alerts
p1 = make_metric_panel("p1", "TONG CANH BAO", "#E74C3C", grid_x=0, grid_y=0, w=12, h=7)

# Panel 2: Critical
p2 = make_metric_panel("p2", "TAN CONG (CRITICAL)", "#C0392B", query="alert_level: CRITICAL", grid_x=12, grid_y=0, w=12, h=7)

# Panel 3: Warning
p3 = make_metric_panel("p3", "CANH BAO SOM (WARNING)", "#F39C12", query="alert_level: WARNING", grid_x=24, grid_y=0, w=12, h=7)

# Panel 4: Unique IPs
p4 = make_metric_panel("p4", "SO IP TAN CONG", "#3498DB", field="ip", op="unique_count", grid_x=36, grid_y=0, w=12, h=7)

# Panel 5: Attack Timeline (bar chart)
p5 = {
    "version": "8.12.0", "type": "lens",
    "gridData": {"x": 0, "y": 7, "w": 32, "h": 15, "i": "p5"},
    "panelIndex": "p5",
    "embeddableConfig": {
        "attributes": {
            "title": "DONG THOI GIAN TAN CONG (Real-time)",
            "visualizationType": "lnsXY",
            "state": {
                "datasourceStates": {"formBased": {"layers": {"l1": {
                    "columnOrder": ["time", "level", "cnt"],
                    "columns": {
                        "time": {"label": "Thoi gian", "dataType": "date", "operationType": "date_histogram", "isBucketed": True, "sourceField": "@timestamp", "params": {"interval": "auto"}},
                        "level": {"label": "Muc canh bao", "dataType": "string", "operationType": "terms", "isBucketed": True, "sourceField": "alert_level", "params": {"size": 5, "orderBy": {"type": "column", "columnId": "cnt"}, "orderDirection": "desc"}},
                        "cnt": {"label": "So luong", "dataType": "number", "operationType": "count", "isBucketed": False, "sourceField": "___records___"}
                    },
                    "incompleteColumns": {}
                }}}},
                "visualization": {
                    "legend": {"isVisible": True, "position": "right"},
                    "preferredSeriesType": "bar_stacked",
                    "layers": [{"accessors": ["cnt"], "layerId": "l1", "layerType": "data", "seriesType": "bar_stacked", "xAccessor": "time", "splitAccessor": "level"}],
                    "yTitle": "So canh bao", "xTitle": "Thoi gian"
                },
                "query": {"query": "", "language": "kuery"}, "filters": []
            },
            "references": [{"type": "index-pattern", "id": ALERTS_DV, "name": "indexpattern-datasource-layer-l1"}]
        },
        "enhancements": {}
    }
}

# Panel 6: Donut chart - Alert Distribution
p6 = {
    "version": "8.12.0", "type": "lens",
    "gridData": {"x": 32, "y": 7, "w": 16, "h": 15, "i": "p6"},
    "panelIndex": "p6",
    "embeddableConfig": {
        "attributes": {
            "title": "TY LE CANH BAO",
            "visualizationType": "lnsPie",
            "state": {
                "datasourceStates": {"formBased": {"layers": {"l1": {
                    "columnOrder": ["lv", "cnt"],
                    "columns": {
                        "lv": {"label": "Muc", "dataType": "string", "operationType": "terms", "isBucketed": True, "sourceField": "alert_level", "params": {"size": 5, "orderBy": {"type": "column", "columnId": "cnt"}, "orderDirection": "desc"}},
                        "cnt": {"label": "So luong", "dataType": "number", "operationType": "count", "isBucketed": False, "sourceField": "___records___"}
                    },
                    "incompleteColumns": {}
                }}}},
                "visualization": {
                    "shape": "donut",
                    "layers": [{"layerId": "l1", "layerType": "data", "primaryGroups": ["lv"], "metrics": ["cnt"], "numberDisplay": "percent", "categoryDisplay": "default", "legendDisplay": "default"}]
                },
                "query": {"query": "", "language": "kuery"}, "filters": []
            },
            "references": [{"type": "index-pattern", "id": ALERTS_DV, "name": "indexpattern-datasource-layer-l1"}]
        },
        "enhancements": {}
    }
}

# Panel 7: Anomaly Score + EWMA Over Time (line chart)
p7 = {
    "version": "8.12.0", "type": "lens",
    "gridData": {"x": 0, "y": 22, "w": 24, "h": 14, "i": "p7"},
    "panelIndex": "p7",
    "embeddableConfig": {
        "attributes": {
            "title": "DIEM BAT THUONG THEO THOI GIAN",
            "visualizationType": "lnsXY",
            "state": {
                "datasourceStates": {"formBased": {"layers": {"l1": {
                    "columnOrder": ["time", "score", "ewma"],
                    "columns": {
                        "time": {"label": "Thoi gian", "dataType": "date", "operationType": "date_histogram", "isBucketed": True, "sourceField": "@timestamp", "params": {"interval": "auto"}},
                        "score": {"label": "Anomaly Score", "dataType": "number", "operationType": "average", "isBucketed": False, "sourceField": "anomaly_score"},
                        "ewma": {"label": "EWMA Score", "dataType": "number", "operationType": "average", "isBucketed": False, "sourceField": "ewma_score"}
                    },
                    "incompleteColumns": {}
                }}}},
                "visualization": {
                    "legend": {"isVisible": True, "position": "right"},
                    "preferredSeriesType": "line",
                    "layers": [{"accessors": ["score", "ewma"], "layerId": "l1", "layerType": "data", "seriesType": "line", "xAccessor": "time"}],
                    "yTitle": "Diem so", "xTitle": "Thoi gian"
                },
                "query": {"query": "", "language": "kuery"}, "filters": []
            },
            "references": [{"type": "index-pattern", "id": ALERTS_DV, "name": "indexpattern-datasource-layer-l1"}]
        },
        "enhancements": {}
    }
}

# Panel 8: Top Attacker IPs (table)
p8 = {
    "version": "8.12.0", "type": "lens",
    "gridData": {"x": 24, "y": 22, "w": 24, "h": 14, "i": "p8"},
    "panelIndex": "p8",
    "embeddableConfig": {
        "attributes": {
            "title": "TOP IP TAN CONG",
            "visualizationType": "lnsDatatable",
            "state": {
                "datasourceStates": {"formBased": {"layers": {"l1": {
                    "columnOrder": ["ip", "cnt", "maxscore", "lastseen"],
                    "columns": {
                        "ip": {"label": "Dia chi IP", "dataType": "string", "operationType": "terms", "isBucketed": True, "sourceField": "ip", "params": {"size": 20, "orderBy": {"type": "column", "columnId": "cnt"}, "orderDirection": "desc"}},
                        "cnt": {"label": "So canh bao", "dataType": "number", "operationType": "count", "isBucketed": False, "sourceField": "___records___"},
                        "maxscore": {"label": "Diem cao nhat", "dataType": "number", "operationType": "min", "isBucketed": False, "sourceField": "anomaly_score"},
                        "lastseen": {"label": "Lan cuoi", "dataType": "date", "operationType": "max", "isBucketed": False, "sourceField": "@timestamp"}
                    },
                    "incompleteColumns": {}
                }}}},
                "visualization": {
                    "layerId": "l1", "layerType": "data",
                    "columns": [{"columnId": "ip"}, {"columnId": "cnt"}, {"columnId": "maxscore"}, {"columnId": "lastseen"}]
                },
                "query": {"query": "", "language": "kuery"}, "filters": []
            },
            "references": [{"type": "index-pattern", "id": ALERTS_DV, "name": "indexpattern-datasource-layer-l1"}]
        },
        "enhancements": {}
    }
}

# Panel 9: Fail Count over time (area chart from detections)
p9 = {
    "version": "8.12.0", "type": "lens",
    "gridData": {"x": 0, "y": 36, "w": 24, "h": 14, "i": "p9"},
    "panelIndex": "p9",
    "embeddableConfig": {
        "attributes": {
            "title": "SO LAN DANG NHAP THAT BAI THEO IP",
            "visualizationType": "lnsXY",
            "state": {
                "datasourceStates": {"formBased": {"layers": {"l1": {
                    "columnOrder": ["time", "ip", "fails"],
                    "columns": {
                        "time": {"label": "Thoi gian", "dataType": "date", "operationType": "date_histogram", "isBucketed": True, "sourceField": "@timestamp", "params": {"interval": "auto"}},
                        "ip": {"label": "IP", "dataType": "string", "operationType": "terms", "isBucketed": True, "sourceField": "source_ip", "params": {"size": 10, "orderBy": {"type": "column", "columnId": "fails"}, "orderDirection": "desc"}},
                        "fails": {"label": "Fail Count", "dataType": "number", "operationType": "max", "isBucketed": False, "sourceField": "fail_count"}
                    },
                    "incompleteColumns": {}
                }}}},
                "visualization": {
                    "legend": {"isVisible": True, "position": "right"},
                    "preferredSeriesType": "area",
                    "layers": [{"accessors": ["fails"], "layerId": "l1", "layerType": "data", "seriesType": "area", "xAccessor": "time", "splitAccessor": "ip"}],
                    "yTitle": "So lan that bai", "xTitle": "Thoi gian"
                },
                "query": {"query": "", "language": "kuery"}, "filters": []
            },
            "references": [{"type": "index-pattern", "id": DETECT_DV, "name": "indexpattern-datasource-layer-l1"}]
        },
        "enhancements": {}
    }
}

# Panel 10: Event Density (line chart from detections)
p10 = {
    "version": "8.12.0", "type": "lens",
    "gridData": {"x": 24, "y": 36, "w": 24, "h": 14, "i": "p10"},
    "panelIndex": "p10",
    "embeddableConfig": {
        "attributes": {
            "title": "MAT DO SU KIEN THEO IP (events/phut)",
            "visualizationType": "lnsXY",
            "state": {
                "datasourceStates": {"formBased": {"layers": {"l1": {
                    "columnOrder": ["time", "ip", "density"],
                    "columns": {
                        "time": {"label": "Thoi gian", "dataType": "date", "operationType": "date_histogram", "isBucketed": True, "sourceField": "@timestamp", "params": {"interval": "auto"}},
                        "ip": {"label": "IP", "dataType": "string", "operationType": "terms", "isBucketed": True, "sourceField": "source_ip", "params": {"size": 10, "orderBy": {"type": "column", "columnId": "density"}, "orderDirection": "desc"}},
                        "density": {"label": "Event Density", "dataType": "number", "operationType": "max", "isBucketed": False, "sourceField": "event_density"}
                    },
                    "incompleteColumns": {}
                }}}},
                "visualization": {
                    "legend": {"isVisible": True, "position": "right"},
                    "preferredSeriesType": "line",
                    "layers": [{"accessors": ["density"], "layerId": "l1", "layerType": "data", "seriesType": "line", "xAccessor": "time", "splitAccessor": "ip"}],
                    "yTitle": "Events/phut", "xTitle": "Thoi gian"
                },
                "query": {"query": "", "language": "kuery"}, "filters": []
            },
            "references": [{"type": "index-pattern", "id": DETECT_DV, "name": "indexpattern-datasource-layer-l1"}]
        },
        "enhancements": {}
    }
}

# Build panels array
panels = [p1, p2, p3, p4, p5, p6, p7, p8, p9, p10]

# Build references
refs = []
for p in panels:
    ref_list = p["embeddableConfig"]["attributes"].get("references", [])
    for r in ref_list:
        refs.append({
            "id": r["id"],
            "name": f"{p['panelIndex']}:{r['name']}",
            "type": r["type"]
        })

dashboard_body = {
    "attributes": {
        "title": "SSH AI Brute-force Detection - Real-time",
        "description": "Dashboard giam sat tan cong SSH brute-force thoi gian thuc bang AI (Isolation Forest + EWMA)",
        "panelsJSON": json.dumps(panels),
        "optionsJSON": json.dumps({
            "useMargins": True,
            "syncColors": True,
            "syncCursor": True,
            "syncTooltips": True,
            "hidePanelTitles": False
        }),
        "timeRestore": True,
        "timeTo": "now",
        "timeFrom": "now-1h",
        "refreshInterval": {
            "pause": False,
            "value": 10000
        },
        "kibanaSavedObjectMeta": {
            "searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})
        }
    },
    "references": refs
}

# Create dashboard
resp = requests.post(
    f"{KIBANA_URL}/api/saved_objects/dashboard/sshai-realtime-dashboard",
    headers=HEADERS,
    json=dashboard_body
)

if resp.status_code == 409:
    # Already exists, update it
    resp = requests.put(
        f"{KIBANA_URL}/api/saved_objects/dashboard/sshai-realtime-dashboard",
        headers=HEADERS,
        json=dashboard_body
    )

print(f"Status: {resp.status_code}")
if resp.status_code in [200, 201]:
    print("Dashboard created successfully!")
    print(f"URL: {KIBANA_URL}/app/dashboards#/view/sshai-realtime-dashboard")
else:
    print(resp.text[:500])
