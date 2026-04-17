#!/usr/bin/env python3
"""Final fix: rebuild dashboard with p9/p10 using alerts data view + features.* fields."""
import json, requests

KIBANA = "http://localhost:5601"
H = {"kbn-xsrf": "true", "Content-Type": "application/json"}
A = "sshai-alerts-dv"  # Use alerts for ALL panels

# Delete old dashboard
requests.delete(KIBANA + "/api/saved_objects/dashboard/sshai-realtime-dashboard", headers=H)

def metric(pid, title, color, q="", field="___records___", op="count", x=0, y=0, w=12, h=7):
    return {"version":"8.12.0","type":"lens","gridData":{"x":x,"y":y,"w":w,"h":h,"i":pid},"panelIndex":pid,
        "embeddableConfig":{"attributes":{"title":title,"visualizationType":"lnsMetric",
            "state":{"datasourceStates":{"formBased":{"layers":{"l1":{"columnOrder":["c1"],"columns":{"c1":{"label":title,"dataType":"number","operationType":op,"isBucketed":False,"sourceField":field}},"incompleteColumns":{}}}}},
                "visualization":{"layerId":"l1","layerType":"data","metricAccessor":"c1","color":color},
                "query":{"query":q,"language":"kuery"},"filters":[]},
            "references":[{"type":"index-pattern","id":A,"name":"indexpattern-datasource-layer-l1"}]},"enhancements":{}}}

panels = [
    metric("p1","TONG CANH BAO","#E74C3C",x=0),
    metric("p2","TAN CONG (CRITICAL)","#C0392B",q="alert_level: CRITICAL",x=12),
    metric("p3","CANH BAO SOM (WARNING)","#F39C12",q="alert_level: WARNING",x=24),
    metric("p4","SO IP BAT THUONG","#3498DB",field="ip",op="unique_count",x=36),
]

# P5: Timeline
panels.append({"version":"8.12.0","type":"lens","gridData":{"x":0,"y":7,"w":32,"h":15,"i":"p5"},"panelIndex":"p5",
    "embeddableConfig":{"attributes":{"title":"DONG THOI GIAN TAN CONG","visualizationType":"lnsXY",
        "state":{"datasourceStates":{"formBased":{"layers":{"l1":{"columnOrder":["time","level","cnt"],"columns":{
            "time":{"label":"Time","dataType":"date","operationType":"date_histogram","isBucketed":True,"sourceField":"@timestamp","params":{"interval":"auto"}},
            "level":{"label":"Level","dataType":"string","operationType":"terms","isBucketed":True,"sourceField":"alert_level","params":{"size":5,"orderBy":{"type":"column","columnId":"cnt"},"orderDirection":"desc"}},
            "cnt":{"label":"Count","dataType":"number","operationType":"count","isBucketed":False,"sourceField":"___records___"}},"incompleteColumns":{}}}}},
            "visualization":{"legend":{"isVisible":True,"position":"right"},"preferredSeriesType":"bar_stacked",
                "layers":[{"accessors":["cnt"],"layerId":"l1","layerType":"data","seriesType":"bar_stacked","xAccessor":"time","splitAccessor":"level"}],
                "yTitle":"So canh bao","xTitle":"Thoi gian"},
            "query":{"query":"","language":"kuery"},"filters":[]},
        "references":[{"type":"index-pattern","id":A,"name":"indexpattern-datasource-layer-l1"}]},"enhancements":{}}}
)

# P6: Donut
panels.append({"version":"8.12.0","type":"lens","gridData":{"x":32,"y":7,"w":16,"h":15,"i":"p6"},"panelIndex":"p6",
    "embeddableConfig":{"attributes":{"title":"TY LE CANH BAO","visualizationType":"lnsPie",
        "state":{"datasourceStates":{"formBased":{"layers":{"l1":{"columnOrder":["lv","cnt"],"columns":{
            "lv":{"label":"Level","dataType":"string","operationType":"terms","isBucketed":True,"sourceField":"alert_level","params":{"size":5,"orderBy":{"type":"column","columnId":"cnt"},"orderDirection":"desc"}},
            "cnt":{"label":"Count","dataType":"number","operationType":"count","isBucketed":False,"sourceField":"___records___"}},"incompleteColumns":{}}}}},
            "visualization":{"shape":"donut","layers":[{"layerId":"l1","layerType":"data","primaryGroups":["lv"],"metrics":["cnt"],"numberDisplay":"percent","categoryDisplay":"default","legendDisplay":"default"}]},
            "query":{"query":"","language":"kuery"},"filters":[]},
        "references":[{"type":"index-pattern","id":A,"name":"indexpattern-datasource-layer-l1"}]},"enhancements":{}}}
)

# P7: Score + EWMA
panels.append({"version":"8.12.0","type":"lens","gridData":{"x":0,"y":22,"w":24,"h":14,"i":"p7"},"panelIndex":"p7",
    "embeddableConfig":{"attributes":{"title":"DIEM BAT THUONG THEO THOI GIAN","visualizationType":"lnsXY",
        "state":{"datasourceStates":{"formBased":{"layers":{"l1":{"columnOrder":["time","score","ewma"],"columns":{
            "time":{"label":"Time","dataType":"date","operationType":"date_histogram","isBucketed":True,"sourceField":"@timestamp","params":{"interval":"auto"}},
            "score":{"label":"Anomaly Score","dataType":"number","operationType":"average","isBucketed":False,"sourceField":"anomaly_score"},
            "ewma":{"label":"EWMA Score","dataType":"number","operationType":"average","isBucketed":False,"sourceField":"ewma_score"}},"incompleteColumns":{}}}}},
            "visualization":{"legend":{"isVisible":True,"position":"right"},"preferredSeriesType":"line",
                "layers":[{"accessors":["score","ewma"],"layerId":"l1","layerType":"data","seriesType":"line","xAccessor":"time"}],
                "yTitle":"Score","xTitle":"Thoi gian"},
            "query":{"query":"","language":"kuery"},"filters":[]},
        "references":[{"type":"index-pattern","id":A,"name":"indexpattern-datasource-layer-l1"}]},"enhancements":{}}}
)

# P8: Top IPs
panels.append({"version":"8.12.0","type":"lens","gridData":{"x":24,"y":22,"w":24,"h":14,"i":"p8"},"panelIndex":"p8",
    "embeddableConfig":{"attributes":{"title":"TOP IP TAN CONG","visualizationType":"lnsDatatable",
        "state":{"datasourceStates":{"formBased":{"layers":{"l1":{"columnOrder":["ip","cnt","sc","ts"],"columns":{
            "ip":{"label":"IP Address","dataType":"string","operationType":"terms","isBucketed":True,"sourceField":"ip","params":{"size":20,"orderBy":{"type":"column","columnId":"cnt"},"orderDirection":"desc"}},
            "cnt":{"label":"Canh bao","dataType":"number","operationType":"count","isBucketed":False,"sourceField":"___records___"},
            "sc":{"label":"Score","dataType":"number","operationType":"min","isBucketed":False,"sourceField":"anomaly_score"},
            "ts":{"label":"Lan cuoi","dataType":"date","operationType":"max","isBucketed":False,"sourceField":"@timestamp"}},"incompleteColumns":{}}}}},
            "visualization":{"layerId":"l1","layerType":"data","columns":[{"columnId":"ip"},{"columnId":"cnt"},{"columnId":"sc"},{"columnId":"ts"}]},
            "query":{"query":"","language":"kuery"},"filters":[]},
        "references":[{"type":"index-pattern","id":A,"name":"indexpattern-datasource-layer-l1"}]},"enhancements":{}}}
)

# P9: Total Fails - TONG so lan dang nhap that bai (cumulative, khong phai window)
panels.append({"version":"8.12.0","type":"lens","gridData":{"x":0,"y":36,"w":24,"h":14,"i":"p9"},"panelIndex":"p9",
    "embeddableConfig":{"attributes":{"title":"SO LAN DANG NHAP THAT BAI THEO IP","visualizationType":"lnsXY",
        "state":{"datasourceStates":{"formBased":{"layers":{"l1":{"columnOrder":["time","ip","fails"],"columns":{
            "time":{"label":"Time","dataType":"date","operationType":"date_histogram","isBucketed":True,"sourceField":"@timestamp","params":{"interval":"auto"}},
            "ip":{"label":"IP","dataType":"string","operationType":"terms","isBucketed":True,"sourceField":"ip","params":{"size":10,"orderBy":{"type":"column","columnId":"fails"},"orderDirection":"desc"}},
            "fails":{"label":"Tong lan that bai","dataType":"number","operationType":"max","isBucketed":False,"sourceField":"total_fails"}},"incompleteColumns":{}}}}},
            "visualization":{"legend":{"isVisible":True,"position":"right"},"preferredSeriesType":"area",
                "layers":[{"accessors":["fails"],"layerId":"l1","layerType":"data","seriesType":"area","xAccessor":"time","splitAccessor":"ip"}],
                "yTitle":"So lan that bai","xTitle":"Thoi gian"},
            "query":{"query":"","language":"kuery"},"filters":[]},
        "references":[{"type":"index-pattern","id":A,"name":"indexpattern-datasource-layer-l1"}]},"enhancements":{}}}
)

# P10: Total Events - TONG so su kien SSH theo IP (cumulative)
panels.append({"version":"8.12.0","type":"lens","gridData":{"x":24,"y":36,"w":24,"h":14,"i":"p10"},"panelIndex":"p10",
    "embeddableConfig":{"attributes":{"title":"TONG SU KIEN SSH THEO IP","visualizationType":"lnsXY",
        "state":{"datasourceStates":{"formBased":{"layers":{"l1":{"columnOrder":["time","ip","total"],"columns":{
            "time":{"label":"Time","dataType":"date","operationType":"date_histogram","isBucketed":True,"sourceField":"@timestamp","params":{"interval":"auto"}},
            "ip":{"label":"IP","dataType":"string","operationType":"terms","isBucketed":True,"sourceField":"ip","params":{"size":10,"orderBy":{"type":"column","columnId":"total"},"orderDirection":"desc"}},
            "total":{"label":"Tong events","dataType":"number","operationType":"max","isBucketed":False,"sourceField":"total_events"}},"incompleteColumns":{}}}}},
            "visualization":{"legend":{"isVisible":True,"position":"right"},"preferredSeriesType":"line",
                "layers":[{"accessors":["total"],"layerId":"l1","layerType":"data","seriesType":"line","xAccessor":"time","splitAccessor":"ip"}],
                "yTitle":"Tong su kien","xTitle":"Thoi gian"},
            "query":{"query":"","language":"kuery"},"filters":[]},
        "references":[{"type":"index-pattern","id":A,"name":"indexpattern-datasource-layer-l1"}]},"enhancements":{}}}
)

# P11: Blocked count
panels.append(metric("p11","SO IP DA BI CHAN","#8E44AD",q="action: BLOCK",field="ip",op="unique_count",x=0,y=50,w=48,h=6))

# P12: Blocked table
panels.append({"version":"8.12.0","type":"lens","gridData":{"x":0,"y":56,"w":48,"h":12,"i":"p12"},"panelIndex":"p12",
    "embeddableConfig":{"attributes":{"title":"DANH SACH IP DA BI CHAN (BLOCKED)","visualizationType":"lnsDatatable",
        "state":{"datasourceStates":{"formBased":{"layers":{"l1":{"columnOrder":["ip","cnt","sc","t1","t2"],"columns":{
            "ip":{"label":"IP","dataType":"string","operationType":"terms","isBucketed":True,"sourceField":"ip","params":{"size":50,"orderBy":{"type":"column","columnId":"t2"},"orderDirection":"desc"}},
            "cnt":{"label":"Canh bao","dataType":"number","operationType":"count","isBucketed":False,"sourceField":"___records___"},
            "sc":{"label":"Score","dataType":"number","operationType":"min","isBucketed":False,"sourceField":"anomaly_score"},
            "t1":{"label":"Phat hien","dataType":"date","operationType":"min","isBucketed":False,"sourceField":"@timestamp"},
            "t2":{"label":"Chan luc","dataType":"date","operationType":"max","isBucketed":False,"sourceField":"@timestamp"}},"incompleteColumns":{}}}}},
            "visualization":{"layerId":"l1","layerType":"data","columns":[{"columnId":"ip"},{"columnId":"cnt"},{"columnId":"sc"},{"columnId":"t1"},{"columnId":"t2"}]},
            "query":{"query":"alert_level: CRITICAL","language":"kuery"},"filters":[]},
        "references":[{"type":"index-pattern","id":A,"name":"indexpattern-datasource-layer-l1"}]},"enhancements":{}}}
)

# P13: Horizontal bar - Top IP theo so fails, mau theo action (BLOCK vs MONITOR)
panels.append({"version":"8.12.0","type":"lens","gridData":{"x":0,"y":68,"w":24,"h":16,"i":"p13"},"panelIndex":"p13",
    "embeddableConfig":{"attributes":{"title":"TOP IP THEO SO LAN THAT BAI (BLOCK vs MONITOR)","visualizationType":"lnsXY",
        "state":{"datasourceStates":{"formBased":{"layers":{"l1":{"columnOrder":["ip","action","fails"],"columns":{
            "ip":{"label":"IP","dataType":"string","operationType":"terms","isBucketed":True,"sourceField":"ip","params":{"size":20,"orderBy":{"type":"column","columnId":"fails"},"orderDirection":"desc"}},
            "action":{"label":"Action","dataType":"string","operationType":"terms","isBucketed":True,"sourceField":"action","params":{"size":5,"orderBy":{"type":"column","columnId":"fails"},"orderDirection":"desc"}},
            "fails":{"label":"So lan that bai","dataType":"number","operationType":"max","isBucketed":False,"sourceField":"total_fails"}},"incompleteColumns":{}}}}},
            "visualization":{"legend":{"isVisible":True,"position":"right"},"preferredSeriesType":"bar_horizontal",
                "layers":[{"accessors":["fails"],"layerId":"l1","layerType":"data","seriesType":"bar_horizontal","xAccessor":"ip","splitAccessor":"action"}],
                "yTitle":"IP","xTitle":"So lan that bai"},
            "query":{"query":"","language":"kuery"},"filters":[]},
        "references":[{"type":"index-pattern","id":A,"name":"indexpattern-datasource-layer-l1"}]},"enhancements":{}}}
)

# P14: Mat do su kien (event_density) theo thoi gian, split IP - the hien toc do tan cong
panels.append({"version":"8.12.0","type":"lens","gridData":{"x":24,"y":68,"w":24,"h":16,"i":"p14"},"panelIndex":"p14",
    "embeddableConfig":{"attributes":{"title":"TOC DO TAN CONG - MAT DO SU KIEN THEO IP","visualizationType":"lnsXY",
        "state":{"datasourceStates":{"formBased":{"layers":{"l1":{"columnOrder":["time","ip","density"],"columns":{
            "time":{"label":"Time","dataType":"date","operationType":"date_histogram","isBucketed":True,"sourceField":"@timestamp","params":{"interval":"auto"}},
            "ip":{"label":"IP","dataType":"string","operationType":"terms","isBucketed":True,"sourceField":"ip","params":{"size":10,"orderBy":{"type":"column","columnId":"density"},"orderDirection":"desc"}},
            "density":{"label":"Event Density","dataType":"number","operationType":"average","isBucketed":False,"sourceField":"features.event_density"}},"incompleteColumns":{}}}}},
            "visualization":{"legend":{"isVisible":True,"position":"right"},"preferredSeriesType":"bar_stacked",
                "layers":[{"accessors":["density"],"layerId":"l1","layerType":"data","seriesType":"bar_stacked","xAccessor":"time","splitAccessor":"ip"}],
                "yTitle":"Mat do su kien (events/phut)","xTitle":"Thoi gian"},
            "query":{"query":"","language":"kuery"},"filters":[]},
        "references":[{"type":"index-pattern","id":A,"name":"indexpattern-datasource-layer-l1"}]},"enhancements":{}}}
)

# P15: Thoi gian TB giua cac su kien - phan biet tan cong nhanh vs cham
panels.append({"version":"8.12.0","type":"lens","gridData":{"x":0,"y":84,"w":24,"h":16,"i":"p15"},"panelIndex":"p15",
    "embeddableConfig":{"attributes":{"title":"THOI GIAN TRUNG BINH GIUA CAC SU KIEN (NHANH vs CHAM)","visualizationType":"lnsXY",
        "state":{"datasourceStates":{"formBased":{"layers":{"l1":{"columnOrder":["time","ip","avgtime"],"columns":{
            "time":{"label":"Time","dataType":"date","operationType":"date_histogram","isBucketed":True,"sourceField":"@timestamp","params":{"interval":"auto"}},
            "ip":{"label":"IP","dataType":"string","operationType":"terms","isBucketed":True,"sourceField":"ip","params":{"size":10,"orderBy":{"type":"column","columnId":"avgtime"},"orderDirection":"asc"}},
            "avgtime":{"label":"Avg Time Between Events (s)","dataType":"number","operationType":"average","isBucketed":False,"sourceField":"features.avg_time_between_events"}},"incompleteColumns":{}}}}},
            "visualization":{"legend":{"isVisible":True,"position":"right"},"preferredSeriesType":"line",
                "layers":[{"accessors":["avgtime"],"layerId":"l1","layerType":"data","seriesType":"line","xAccessor":"time","splitAccessor":"ip"}],
                "yTitle":"Giay giua cac su kien","xTitle":"Thoi gian"},
            "query":{"query":"","language":"kuery"},"filters":[]},
        "references":[{"type":"index-pattern","id":A,"name":"indexpattern-datasource-layer-l1"}]},"enhancements":{}}}
)

# P16: Trust Score theo IP - the hien IP hop le vs attacker
panels.append({"version":"8.12.0","type":"lens","gridData":{"x":24,"y":84,"w":24,"h":16,"i":"p16"},"panelIndex":"p16",
    "embeddableConfig":{"attributes":{"title":"TRUST SCORE THEO IP (HOP LE vs TAN CONG)","visualizationType":"lnsXY",
        "state":{"datasourceStates":{"formBased":{"layers":{"l1":{"columnOrder":["time","ip","trust"],"columns":{
            "time":{"label":"Time","dataType":"date","operationType":"date_histogram","isBucketed":True,"sourceField":"@timestamp","params":{"interval":"auto"}},
            "ip":{"label":"IP","dataType":"string","operationType":"terms","isBucketed":True,"sourceField":"ip","params":{"size":10,"orderBy":{"type":"column","columnId":"trust"},"orderDirection":"desc"}},
            "trust":{"label":"Trust Score","dataType":"number","operationType":"max","isBucketed":False,"sourceField":"trust_score"}},"incompleteColumns":{}}}}},
            "visualization":{"legend":{"isVisible":True,"position":"right"},"preferredSeriesType":"area",
                "layers":[{"accessors":["trust"],"layerId":"l1","layerType":"data","seriesType":"area","xAccessor":"time","splitAccessor":"ip"}],
                "yTitle":"Trust Score (0-1)","xTitle":"Thoi gian"},
            "query":{"query":"","language":"kuery"},"filters":[]},
        "references":[{"type":"index-pattern","id":A,"name":"indexpattern-datasource-layer-l1"}]},"enhancements":{}}}
)

# Build refs - ALL use alerts data view
refs = []
for p in panels:
    pid = p["panelIndex"]
    for r in p["embeddableConfig"]["attributes"].get("references",[]):
        refs.append({"id":r["id"],"name":pid+":"+r["name"],"type":r["type"]})

body = {"attributes":{
    "title":"SSH AI Brute-force Detection - Real-time",
    "description":"Real-time SSH brute-force detection with AI (Isolation Forest + EWMA)",
    "panelsJSON":json.dumps(panels),
    "optionsJSON":json.dumps({"useMargins":True,"syncColors":True,"syncCursor":True,"syncTooltips":True,"hidePanelTitles":False}),
    "timeRestore":True,"timeTo":"now","timeFrom":"now/d",
    "refreshInterval":{"pause":False,"value":10000},
    "kibanaSavedObjectMeta":{"searchSourceJSON":json.dumps({"query":{"query":"","language":"kuery"},"filter":[]})}
},"references":refs}

r = requests.post(KIBANA + "/api/saved_objects/dashboard/sshai-realtime-dashboard", headers=H, json=body)
if r.status_code == 409:
    r = requests.put(KIBANA + "/api/saved_objects/dashboard/sshai-realtime-dashboard", headers=H, json=body)
print("Status:", r.status_code)
if r.status_code == 200:
    print("SUCCESS! All 16 panels deployed")
    print("p9: ip + total_fails (tong so lan dang nhap that bai)")
    print("p10: ip + total_events (tong su kien SSH)")
else:
    print(r.text[:300])
