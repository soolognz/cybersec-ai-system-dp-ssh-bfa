/* Sentinel · ECharts helpers — modern theme */

const SENTINEL_THEME = {
  color: ["#d94444", "#2f9a60", "#e5a84a", "#f5f5f5", "#b91c1c", "#14623a"],
  backgroundColor: "transparent",
  textStyle: {
    fontFamily: 'Manrope, "Inter", system-ui, sans-serif',
    color: "#a5a5a8",
    fontSize: 12,
  },
  title: {
    textStyle: { color: "#f5f5f5", fontWeight: 600, fontSize: 13, fontFamily: '"Chakra Petch", sans-serif' },
    subtextStyle: { color: "#6a6a6e" },
  },
  legend: {
    textStyle: {
      color: "#a5a5a8",
      fontFamily: 'Manrope, system-ui, sans-serif',
      fontSize: 11,
      fontWeight: 500,
    },
    inactiveColor: "#46464a",
    icon: "roundRect",
    itemWidth: 10,
    itemHeight: 6,
    itemGap: 16,
  },
  grid:  { left: 56, right: 24, top: 40, bottom: 40, containLabel: true },
  axisLine:  { lineStyle: { color: "rgba(255,255,255,0.09)" } },
  axisTick:  { show: false },
  axisLabel: {
    color: "#6a6a6e",
    fontFamily: '"JetBrains Mono", monospace',
    fontSize: 11,
  },
  splitLine: { lineStyle: { color: "rgba(255,255,255,0.04)", type: "dashed" } },
  tooltip: {
    backgroundColor: "#050506",
    borderColor: "rgba(255,255,255,0.16)",
    borderWidth: 1,
    padding: [10, 14],
    textStyle: {
      color: "#f5f5f5",
      fontFamily: 'Manrope, system-ui, sans-serif',
      fontSize: 12,
    },
    axisPointer: {
      lineStyle: { color: "rgba(217, 68, 68, 0.4)" },
      crossStyle: { color: "rgba(217, 68, 68, 0.4)" },
    },
    extraCssText: "border-radius: 5px; box-shadow: 0 6px 24px rgba(0,0,0,0.6);",
  },
};

/* Semantic palette — crimson / forest / amber / bone-white */
const PAL = {
  critical: "#d94444",   /* red-400 */
  criticalDeep: "#b91c1c",
  warning:  "#e5a84a",   /* amber-400 */
  normal:   "#2f9a60",   /* green-400 */
  normalDeep: "#1b7a47",
  info:     "#e86a6a",   /* red-300 — accent for novel contribution */
  muted:    "#6a6a6e",
  surface:  "#161619",
  white:    "#f5f5f5",
  gridLine: "rgba(255,255,255,0.04)",
};

function newChart(elOrId, opts) {
  const el = typeof elOrId === "string" ? document.getElementById(elOrId) : elOrId;
  if (!el) return null;
  const ch = echarts.init(el, null, { renderer: "canvas" });
  if (opts) ch.setOption(opts);
  ch.setOption(_themeMerge(opts || {}));
  window.addEventListener("resize", () => ch.resize());
  return ch;
}

function _themeMerge(opts) {
  return {
    backgroundColor: SENTINEL_THEME.backgroundColor,
    textStyle:       SENTINEL_THEME.textStyle,
    color:           opts.color || SENTINEL_THEME.color,
    legend:          { ...SENTINEL_THEME.legend, ...(opts.legend || {}) },
    tooltip:         { ...SENTINEL_THEME.tooltip, ...(opts.tooltip || {}) },
  };
}

/* ---------- Chart factories ---------- */

function alertTimelineChart(elId, timeline) {
  const labels = timeline.labels.map(t => {
    const d = new Date(t);
    return String(d.getUTCHours()).padStart(2, "0") + ":00";
  });
  const normal   = timeline.buckets.map(b => b.normal);
  const warning  = timeline.buckets.map(b => b.warning);
  const critical = timeline.buckets.map(b => b.critical);

  const ch = newChart(elId);
  ch.setOption({
    grid: SENTINEL_THEME.grid,
    legend: { ...SENTINEL_THEME.legend, top: 6, right: 12 },
    xAxis: {
      type: "category",
      data: labels,
      axisLine: SENTINEL_THEME.axisLine,
      axisLabel: SENTINEL_THEME.axisLabel,
      axisTick: { show: false },
    },
    yAxis: {
      type: "value",
      axisLine: { show: false },
      axisLabel: SENTINEL_THEME.axisLabel,
      splitLine: SENTINEL_THEME.splitLine,
    },
    tooltip: { ...SENTINEL_THEME.tooltip, trigger: "axis", axisPointer: { type: "shadow" } },
    series: [
      { name: "Normal",   type: "bar", stack: "a", data: normal,
        itemStyle: { color: PAL.normal, borderRadius: [0, 0, 2, 2] }, barMaxWidth: 18 },
      { name: "Warning",  type: "bar", stack: "a", data: warning,
        itemStyle: { color: PAL.warning } },
      { name: "Critical", type: "bar", stack: "a", data: critical,
        itemStyle: { color: PAL.critical, borderRadius: [2, 2, 0, 0] } },
    ],
  });
  return ch;
}

function thresholdExplorerChart(elId, curveData, ipDots) {
  const ch = newChart(elId);
  const palette = {
    "trust_0.00": PAL.critical,
    "trust_0.25": PAL.warning,
    "trust_0.50": PAL.normal,
    "trust_1.00": PAL.muted,
  };
  const labelMap = {
    "trust_0.00": "Untrusted",
    "trust_0.25": "Low trust",
    "trust_0.50": "Medium trust",
    "trust_1.00": "Trusted",
  };

  const lineSeries = Object.entries(curveData.curves).map(([key, rows]) => ({
    name: labelMap[key] || key,
    type: "line",
    smooth: true,
    showSymbol: false,
    lineStyle: { width: 2, color: palette[key] || PAL.muted },
    data: rows.map(r => [r.fails, r.eff_threshold]),
  }));

  const cfg = curveData.config;
  const markArea = {
    name: "zones",
    type: "line",
    data: [],
    markArea: {
      silent: true,
      itemStyle: { opacity: 0.05 },
      data: [
        [{ yAxis: -0.2, itemStyle: { color: PAL.critical } }, { yAxis: cfg.attack_threshold }],
        [{ yAxis: cfg.attack_threshold, itemStyle: { color: PAL.warning } }, { yAxis: cfg.warning_threshold }],
        [{ yAxis: cfg.warning_threshold, itemStyle: { color: PAL.normal } }, { yAxis: 0.5 }],
      ],
    },
    markLine: {
      silent: true,
      symbol: "none",
      lineStyle: { type: "dashed", color: "rgba(255,255,255,0.18)", width: 1 },
      label: {
        color: "#a0a6b2",
        fontFamily: '"Geist Mono", monospace',
        fontSize: 10,
      },
      data: [
        { yAxis: cfg.attack_threshold,  name: "alarm" },
        { yAxis: cfg.warning_threshold, name: "warning" },
      ],
    },
  };

  const dotSeries = {
    name: "Live IPs",
    type: "scatter",
    symbolSize: 12,
    z: 10,
    data: (ipDots || []).map(d => ({
      value: [d.fails, d.score],
      name: d.ip,
      itemStyle: {
        color:
          d.alert_level === "CRITICAL" ? PAL.critical
          : d.alert_level === "WARNING" ? PAL.warning
          : PAL.normal,
        borderColor: "#0e1117",
        borderWidth: 2,
        shadowBlur: 8,
        shadowColor: "rgba(0,0,0,0.4)",
      },
      label: {
        show: true,
        formatter: d.ip,
        color: "#e6e9ef",
        fontSize: 10,
        fontFamily: '"Geist Mono", monospace',
        position: "top",
      },
    })),
  };

  ch.setOption({
    grid: { ...SENTINEL_THEME.grid, top: 52 },
    legend: { ...SENTINEL_THEME.legend, top: 10, left: 12 },
    xAxis: {
      name: "Cumulative fails",
      nameLocation: "middle", nameGap: 30,
      nameTextStyle: { ...SENTINEL_THEME.axisLabel, color: "#a0a6b2" },
      type: "value", min: 0, max: 12,
      axisLine: SENTINEL_THEME.axisLine,
      axisLabel: SENTINEL_THEME.axisLabel,
      splitLine: SENTINEL_THEME.splitLine,
    },
    yAxis: {
      name: "Anomaly score",
      nameLocation: "middle", nameGap: 46,
      nameTextStyle: { ...SENTINEL_THEME.axisLabel, color: "#a0a6b2" },
      type: "value", min: -0.2, max: 0.4,
      axisLine: { show: false },
      axisLabel: SENTINEL_THEME.axisLabel,
      splitLine: SENTINEL_THEME.splitLine,
    },
    tooltip: {
      ...SENTINEL_THEME.tooltip,
      trigger: "item",
      formatter: (p) => {
        if (p.seriesName === "Live IPs") {
          return `<b>${p.name}</b><br>fails=${p.value[0]} · score=${p.value[1].toFixed(4)}`;
        }
        return `${p.seriesName}<br>fails=${p.value[0]} · threshold=${p.value[1].toFixed(4)}`;
      },
    },
    series: [...lineSeries, markArea, dotSeries],
  });
  return ch;
}

function ewmaHistoryChart(elId, history) {
  const ch = newChart(elId);
  const x = history.map(p => fmt.time(p.timestamp).substring(11, 19));
  ch.setOption({
    grid: SENTINEL_THEME.grid,
    legend: { ...SENTINEL_THEME.legend, top: 6 },
    xAxis: {
      type: "category", data: x,
      axisLine: SENTINEL_THEME.axisLine,
      axisLabel: SENTINEL_THEME.axisLabel,
    },
    yAxis: {
      type: "value",
      axisLine: { show: false },
      axisLabel: SENTINEL_THEME.axisLabel,
      splitLine: SENTINEL_THEME.splitLine,
    },
    tooltip: { ...SENTINEL_THEME.tooltip, trigger: "axis" },
    series: [
      { name: "Raw anomaly", type: "line",
        data: history.map(p => p.anomaly_score),
        showSymbol: true, symbolSize: 3,
        lineStyle: { width: 1, color: PAL.muted, opacity: 0.7 },
        itemStyle: { color: PAL.muted } },
      { name: "Smoothed", type: "line",
        data: history.map(p => p.ewma_score),
        smooth: true, showSymbol: false,
        lineStyle: { width: 2.5, color: PAL.critical },
        areaStyle: {
          color: {
            type: "linear", x: 0, y: 0, x2: 0, y2: 1,
            colorStops: [
              { offset: 0, color: "rgba(217, 68, 68, 0.25)" },
              { offset: 1, color: "rgba(217, 68, 68, 0)" },
            ],
          },
        },
      },
      { name: "Threshold", type: "line",
        data: history.map(p => p.ucl ?? p.eff_threshold),
        smooth: true, showSymbol: false,
        lineStyle: { width: 1.5, color: PAL.warning, type: "dashed" } },
    ],
  });
  return ch;
}

/* GeoIP world map */
let _worldMapLoaded = false;
async function _ensureWorldMap() {
  if (_worldMapLoaded) return;
  const r = await fetch("https://cdn.jsdelivr.net/npm/echarts@5.5.0/map/json/world.json");
  if (!r.ok) throw new Error("world map fetch failed");
  const data = await r.json();
  echarts.registerMap("world", data);
  _worldMapLoaded = true;
}

async function geoMapChart(elId, geoData) {
  await _ensureWorldMap();
  const ch = newChart(elId);
  const points = (geoData.points || []).map(p => ({
    name: p.ip,
    value: [p.lon, p.lat, 1],
    itemStyle: {
      color:
        p.level === "CRITICAL" ? PAL.critical :
        p.level === "WARNING" ? PAL.warning :
        PAL.normal,
    },
    country: p.country,
  }));

  ch.setOption({
    backgroundColor: "transparent",
    geo: {
      map: "world",
      roam: true,
      zoom: 1.1,
      itemStyle: {
        areaColor: "#161619",
        borderColor: "rgba(255,255,255,0.07)",
        borderWidth: 0.5,
      },
      emphasis: {
        itemStyle: { areaColor: "#1d1d22" },
        label: { show: false },
      },
      label: { show: false },
    },
    tooltip: {
      ...SENTINEL_THEME.tooltip,
      formatter: (p) => p.data && p.data.name
        ? `<b>${p.data.name}</b><br>${p.data.country || ""}`
        : "",
    },
    series: [{
      name: "Attackers",
      type: "effectScatter",
      coordinateSystem: "geo",
      symbolSize: 8,
      rippleEffect: { scale: 3, brushType: "stroke" },
      data: points,
      itemStyle: { borderColor: "#fff", borderWidth: 1 },
      emphasis: { scale: 1.6 },
    }],
  });
  return ch;
}

function distributionChart(elId, distribution) {
  const ch = newChart(elId);
  const colorMap = {
    NORMAL:   PAL.normal,
    WARNING:  PAL.warning,
    CRITICAL: PAL.critical,
    UNKNOWN:  PAL.muted,
  };
  const data = Object.entries(distribution || {}).map(([k, v]) => ({
    name: k.charAt(0) + k.slice(1).toLowerCase(),
    value: v,
    itemStyle: { color: colorMap[k] || PAL.muted },
  }));
  ch.setOption({
    tooltip: { ...SENTINEL_THEME.tooltip, trigger: "item" },
    legend: { ...SENTINEL_THEME.legend, bottom: 0 },
    series: [{
      name: "Alert level",
      type: "pie",
      radius: ["55%", "78%"],
      center: ["50%", "44%"],
      avoidLabelOverlap: true,
      itemStyle: {
        borderColor: PAL.surface,
        borderWidth: 3,
        borderRadius: 2,
      },
      label: {
        color: "#e6e9ef",
        fontFamily: 'Geist, system-ui, sans-serif',
        fontSize: 11,
        formatter: "{b}\n{d}%",
      },
      labelLine: { lineStyle: { color: "rgba(255,255,255,0.14)" } },
      data,
    }],
  });
  return ch;
}

function heatmapChart(elId, heatmapData) {
  const ch = newChart(elId);
  const days = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
  const hours = Array.from({ length: 24 }, (_, i) => String(i).padStart(2, "0"));

  ch.setOption({
    grid: { left: 60, right: 24, top: 16, bottom: 36 },
    tooltip: {
      ...SENTINEL_THEME.tooltip, position: "top",
      formatter: (p) => `${days[p.data[1]]} ${hours[p.data[0]]}:00 · ${p.data[2]} alerts`,
    },
    xAxis: {
      type: "category", data: hours,
      axisLine: SENTINEL_THEME.axisLine,
      axisLabel: { ...SENTINEL_THEME.axisLabel, fontSize: 10 },
      splitArea: { show: false },
    },
    yAxis: {
      type: "category", data: days,
      axisLine: SENTINEL_THEME.axisLine,
      axisLabel: SENTINEL_THEME.axisLabel,
      splitArea: { show: false },
    },
    visualMap: {
      min: 0, max: heatmapData.max || 1,
      calculable: false, show: false,
      inRange: { color: ["#161619", "#3a0707", "#7a0f0f", "#b91c1c", "#d94444"] },
    },
    series: [{
      name: "Alerts",
      type: "heatmap",
      data: heatmapData.data,
      label: { show: false },
      itemStyle: { borderColor: PAL.surface, borderWidth: 2, borderRadius: 2 },
      emphasis: {
        itemStyle: { borderColor: "#fff", borderWidth: 1 },
      },
    }],
  });
  return ch;
}

function trustGauge(elId, trust) {
  const ch = newChart(elId);
  const tone =
    trust >= 0.5 ? PAL.normal :
    trust >= 0.25 ? PAL.warning :
    PAL.critical;
  ch.setOption({
    series: [{
      type: "gauge",
      startAngle: 210, endAngle: -30,
      min: 0, max: 1, splitNumber: 4,
      radius: "94%",
      progress: {
        show: true,
        width: 10,
        itemStyle: { color: tone },
      },
      itemStyle: { color: tone },
      axisLine: {
        lineStyle: {
          width: 10,
          color: [[1, "rgba(255,255,255,0.06)"]],
        },
      },
      axisTick: { show: false },
      splitLine: { length: 10, lineStyle: { color: "rgba(255,255,255,0.14)", width: 1.5 } },
      axisLabel: {
        color: "#6a6a6e",
        fontSize: 10,
        fontFamily: '"JetBrains Mono", monospace',
        distance: -24,
      },
      pointer: { length: "70%", width: 3, itemStyle: { color: "#f5f5f5" } },
      detail: {
        valueAnimation: true,
        formatter: (v) => v.toFixed(2),
        color: "#f5f5f5",
        fontFamily: '"JetBrains Mono", monospace',
        fontSize: 26,
        fontWeight: 600,
        offsetCenter: [0, "50%"],
      },
      title: {
        offsetCenter: [0, "80%"],
        color: "#6a6a6e",
        fontSize: 10,
        fontFamily: '"JetBrains Mono", monospace',
      },
      data: [{ value: trust, name: "Trust" }],
    }],
  });
  return ch;
}
