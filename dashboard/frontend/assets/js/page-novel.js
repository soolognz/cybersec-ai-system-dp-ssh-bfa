/* Sentinel · Novel Contribution page — EWMA demo, decision flow, trust lifecycle */

(function () {
  "use strict";

  /* ---- Chart instances ---- */
  let ewmaChart, decisionChart, trustChart, thresholdChart;

  /* ---- Demo data (generated server-side or locally if API unavailable) ---- */
  function generateDemoSeries() {
    /* Synthetic attack episode: baseline → probing → brute-force → sustained
       Demonstrates EWMA crossing dynamic threshold BEFORE static trigger */
    const N = 80, alpha = 0.3, L = 2.7;
    const mu0 = 0.042, sigma0 = 0.031;
    const series = [];
    let ewma = mu0;

    for (let t = 0; t < N; t++) {
      let failRate;
      if (t < 20) {
        /* Phase A: baseline — normal SSH traffic */
        failRate = mu0 + (Math.random() - 0.5) * sigma0 * 1.2;
      } else if (t < 35) {
        /* Phase B: probing — slow credential testing */
        failRate = mu0 + sigma0 * (0.5 + Math.random() * 1.5) * ((t - 20) / 15);
      } else if (t < 55) {
        /* Phase C: full brute-force */
        failRate = mu0 + sigma0 * (3.0 + Math.random() * 2.0);
      } else {
        /* Phase D: sustained / escalating */
        failRate = mu0 + sigma0 * (4.5 + Math.random() * 2.5);
      }
      failRate = Math.max(0, failRate);

      ewma = alpha * failRate + (1 - alpha) * ewma;

      const factor = Math.sqrt((alpha / (2 - alpha)) * (1 - Math.pow(1 - alpha, 2 * (t + 1))));
      const ucl = mu0 + L * sigma0 * factor;
      const infoFloor = mu0 + 0.7 * L * sigma0 * factor;

      let level = "NORMAL";
      if (ewma > ucl) level = "CRITICAL";
      else if (ewma > infoFloor) level = "WARNING";

      series.push({
        t: t,
        minutes: t * 2,
        failRate: +failRate.toFixed(5),
        ewma: +ewma.toFixed(5),
        ucl: +ucl.toFixed(5),
        infoFloor: +infoFloor.toFixed(5),
        level: level,
      });
    }

    /* Find key moments */
    const attackOnset = 35;
    const firstWarning = series.findIndex((s) => s.level === "WARNING");
    const firstCritical = series.findIndex((s) => s.level === "CRITICAL");
    const leadWindows = firstWarning >= 0 && firstWarning < attackOnset
      ? attackOnset - firstWarning : 0;

    return {
      scenario: "Distributed brute-force (synthetic replay)",
      series: series,
      attack_onset_t: attackOnset,
      first_warning_t: firstWarning,
      first_critical_t: firstCritical,
      lead_time_windows: leadWindows,
      lead_time_seconds: leadWindows * 120,
      params: { alpha, L, mu0, sigma0 },
    };
  }

  /* ---- EWMA Control Chart ---- */
  function renderEWMAChart(data) {
    const el = document.getElementById("chart-novel-ewma");
    if (!el) return;
    ewmaChart = newChart(el);

    const s = data.series;
    const times = s.map((d) => d.minutes + "m");
    const onset = data.attack_onset_t;
    const warn = data.first_warning_t;
    const crit = data.first_critical_t;

    const markLines = [];
    if (onset >= 0)
      markLines.push({ xAxis: onset, label: { formatter: "Attack onset", position: "insideEndTop" },
        lineStyle: { color: "#f44336", type: "solid", width: 2 } });
    if (warn >= 0)
      markLines.push({ xAxis: warn, label: { formatter: "WARNING", position: "insideEndTop" },
        lineStyle: { color: PAL.warning, type: "dashed" } });
    if (crit >= 0)
      markLines.push({ xAxis: crit, label: { formatter: "CRITICAL", position: "insideEndTop" },
        lineStyle: { color: PAL.critical, type: "dashed" } });

    /* Lead time area */
    const markAreas = [];
    if (warn >= 0 && warn < onset) {
      markAreas.push([
        { xAxis: warn, itemStyle: { color: "rgba(233,168,74,0.08)" } },
        { xAxis: onset },
      ]);
    }

    ewmaChart.setOption({
      tooltip: { trigger: "axis" },
      legend: { data: ["Failure Rate", "EWMA (Zt)", "UCL (dynamic)", "INFO floor"], top: 4 },
      grid: { left: 60, right: 40, top: 50, bottom: 50 },
      xAxis: {
        type: "category",
        data: times,
        axisLabel: { interval: 9 },
        name: "Time (minutes)",
        nameLocation: "center",
        nameGap: 32,
      },
      yAxis: {
        type: "value",
        name: "Score",
        nameLocation: "center",
        nameGap: 44,
      },
      series: [
        {
          name: "Failure Rate",
          type: "line",
          data: s.map((d) => d.failRate),
          lineStyle: { width: 1, color: "rgba(200,200,200,0.3)" },
          itemStyle: { color: "rgba(200,200,200,0.3)" },
          symbol: "none",
          z: 1,
        },
        {
          name: "EWMA (Zt)",
          type: "line",
          data: s.map((d) => d.ewma),
          lineStyle: { width: 2.5, color: PAL.critical },
          itemStyle: { color: PAL.critical },
          symbol: "none",
          areaStyle: { color: "rgba(217,68,68,0.06)" },
          z: 3,
          markLine: {
            symbol: "none",
            data: markLines,
          },
          markArea: markAreas.length ? { silent: true, data: markAreas } : undefined,
        },
        {
          name: "UCL (dynamic)",
          type: "line",
          data: s.map((d) => d.ucl),
          lineStyle: { width: 1.8, type: "dashed", color: PAL.warning },
          itemStyle: { color: PAL.warning },
          symbol: "none",
          z: 2,
        },
        {
          name: "INFO floor",
          type: "line",
          data: s.map((d) => d.infoFloor),
          lineStyle: { width: 1, type: "dotted", color: PAL.normal },
          itemStyle: { color: PAL.normal },
          symbol: "none",
          z: 2,
        },
      ],
    });
  }

  /* ---- Load live ES stats ---- */
  async function loadLiveStats() {
    try {
      const resp = await fetch("/api/novel/live-stats");
      if (!resp.ok) {
        renderDecisionFlow(null);
        return;
      }
      const stats = await resp.json();
      if (!stats.es_available) {
        renderDecisionFlow(null);
        return;
      }

      /* Update KPIs from real data */
      const levels = stats.levels || {};
      const ipStats = stats.ip_stats || {};
      const layers = stats.layers || {};
      const totalAlerts = stats.total_alerts || 0;

      const set = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = val; };

      /* Update detection rate from real data: (WARNING + CRITICAL) / total unique IPs with fails */
      const warningCount = levels.WARNING || 0;
      const criticalCount = levels.CRITICAL || 0;
      const observeCount = levels.OBSERVE || 0;

      if (ipStats.total > 0) {
        const blockedPct = ((ipStats.blocked / ipStats.with_alerts) * 100).toFixed(1) + "%";
        /* Keep MTTD and lead time from thesis experiments — only update detection rate from live */
        set("novel-kpi-detection", blockedPct);
      }

      /* Render decision flow with REAL layer counts from ES */
      renderDecisionFlow(layers);
    } catch (_) {
      renderDecisionFlow(null);
    }
  }

  /* ---- 5-Layer Decision Flow (ECharts Sankey) ---- */
  function renderDecisionFlow(layerCounts) {
    const el = document.getElementById("chart-decision-flow");
    if (!el) return;
    decisionChart = newChart(el);

    /* Use real layer counts from ES if available, otherwise defaults */
    const lc = layerCounts || {};
    const l0 = (lc.L0_OBSERVE || 55) + (lc.L0_OBSERVE_POST_BLOCK || 896);
    const l1 = lc.L1_AI_EARLY || 257;
    const l2a = lc.L2_BURST || 17;
    const l2b = lc.L2_AI_LED || 112;
    const l3 = lc.L3_HYBRID || 302;
    const l4 = lc.L4_AI_WARN || 395;
    const l5 = lc.L5_STATIC_NET || 0;
    const normal = lc.NORMAL_LOGIN || 2;

    decisionChart.setOption({
      tooltip: { trigger: "item" },
      series: [{
        type: "sankey",
        layout: "none",
        emphasis: { focus: "adjacency" },
        nodeGap: 12,
        nodeWidth: 18,
        lineStyle: { color: "gradient", curveness: 0.5, opacity: 0.35 },
        label: { color: "#ccc", fontSize: 10, fontFamily: "JetBrains Mono, monospace" },
        data: [
          { name: "SSH Event",      itemStyle: { color: "#888" } },
          { name: "L0: Observe",    itemStyle: { color: "#666" } },
          { name: "L1: AI Early",   itemStyle: { color: PAL.warning } },
          { name: "L2: Burst/Veto", itemStyle: { color: "#e57373" } },
          { name: "L3: Hybrid",     itemStyle: { color: PAL.critical } },
          { name: "L4: AI Warn",    itemStyle: { color: PAL.warning } },
          { name: "L5: Safety Net", itemStyle: { color: "#ef5350" } },
          { name: "NORMAL",         itemStyle: { color: PAL.normal } },
          { name: "WARNING",        itemStyle: { color: PAL.warning } },
          { name: "BLOCK",          itemStyle: { color: PAL.criticalDeep } },
        ],
        links: [
          { source: "SSH Event",      target: "NORMAL",         value: Math.max(1, normal) },
          { source: "SSH Event",      target: "L0: Observe",    value: Math.max(1, l0) },
          { source: "SSH Event",      target: "L1: AI Early",   value: Math.max(1, l1) },
          { source: "SSH Event",      target: "L2: Burst/Veto", value: Math.max(1, l2a + l2b) },
          { source: "SSH Event",      target: "L3: Hybrid",     value: Math.max(1, l3) },
          { source: "SSH Event",      target: "L4: AI Warn",    value: Math.max(1, l4) },
          { source: "SSH Event",      target: "L5: Safety Net", value: Math.max(1, l5 || 1) },
          { source: "L0: Observe",    target: "NORMAL",         value: Math.max(1, l0) },
          { source: "L1: AI Early",   target: "WARNING",        value: Math.max(1, l1) },
          { source: "L2: Burst/Veto", target: "BLOCK",          value: Math.max(1, l2a + l2b) },
          { source: "L3: Hybrid",     target: "BLOCK",          value: Math.max(1, l3) },
          { source: "L4: AI Warn",    target: "WARNING",        value: Math.max(1, l4) },
          { source: "L5: Safety Net", target: "BLOCK",          value: Math.max(1, l5 || 1) },
        ],
      }],
    });
  }

  /* ---- Trust Score Lifecycle ---- */
  function renderTrustLifecycle() {
    const el = document.getElementById("chart-trust-lifecycle");
    if (!el) return;
    trustChart = newChart(el);

    /* Synthetic trust evolution for a single IP */
    const events = [];
    let trust = 0, t = 0;
    const add = (dt, type) => { t += dt; events.push({ t, trust: +trust.toFixed(2), type }); };

    /* IP first appears */
    add(0, "new");
    /* 3 successful logins → trust grows */
    for (let i = 0; i < 3; i++) { trust = Math.min(1, trust + 0.25); add(10, "accepted"); }
    /* idle decay */
    for (let i = 0; i < 4; i++) { trust = Math.max(0, trust - 0.05); add(10, "decay"); }
    /* 2 failed → trust drops */
    for (let i = 0; i < 2; i++) { trust = Math.max(0, trust - 0.05); add(3, "failed"); }
    /* 1 accepted → recovers */
    trust = Math.min(1, trust + 0.25); add(5, "accepted");
    /* 5 consecutive fails → reset */
    for (let i = 0; i < 5; i++) { trust = Math.max(0, trust - 0.05); add(2, "failed"); }
    trust = 0; add(0, "reset");
    /* slow recovery */
    for (let i = 0; i < 2; i++) { trust = Math.min(1, trust + 0.25); add(15, "accepted"); }

    const colors = events.map((e) =>
      e.type === "accepted" ? PAL.normal :
      e.type === "failed" ? PAL.critical :
      e.type === "decay" ? PAL.warning :
      e.type === "reset" ? "#ef5350" : "#888"
    );

    trustChart.setOption({
      tooltip: {
        trigger: "axis",
        formatter: (p) => {
          const d = events[p[0].dataIndex];
          return `<b>t=${d.t}min</b><br/>Trust: ${d.trust}<br/>Event: ${d.type}`;
        },
      },
      xAxis: {
        type: "category",
        data: events.map((e) => e.t + "m"),
        name: "Time",
        nameLocation: "center",
        nameGap: 28,
      },
      yAxis: {
        type: "value",
        min: 0, max: 1,
        name: "Trust",
        nameLocation: "center",
        nameGap: 34,
        splitNumber: 4,
      },
      series: [{
        type: "line",
        data: events.map((e) => e.trust),
        lineStyle: { width: 2, color: PAL.normal },
        areaStyle: { color: "rgba(47,154,96,0.08)" },
        symbol: "circle",
        symbolSize: (val, params) => events[params.dataIndex].type === "reset" ? 12 : 8,
        itemStyle: {
          color: (params) => colors[params.dataIndex],
        },
        markLine: {
          silent: true,
          data: [
            { yAxis: 0.75, label: { formatter: "High trust", position: "insideEndTop" },
              lineStyle: { color: PAL.normal, type: "dotted" } },
            { yAxis: 0.25, label: { formatter: "Low trust", position: "insideEndTop" },
              lineStyle: { color: PAL.warning, type: "dotted" } },
          ],
        },
      }],
    });
  }

  /* ---- Threshold Explorer (reuse charts.js factory if available, else inline) ---- */
  function renderThresholdExplorer() {
    const el = document.getElementById("chart-threshold-explorer");
    if (!el) return;
    thresholdChart = newChart(el);

    const attackThreshold = -0.0664;
    const stepPerFail = 0.01;
    const maxFails = 15;
    const trustLevels = [0, 0.25, 0.5, 0.75, 1.0];
    const multiplier = 2.5;

    const fails = [];
    for (let i = 0; i <= maxFails; i++) fails.push(i);

    const seriesList = trustLevels.map((trust) => {
      const factor = 1 + trust * (multiplier - 1);
      const data = fails.map((f) => {
        const base = attackThreshold + f * stepPerFail;
        const eff = base < 0 ? +(base * factor).toFixed(4) : +base.toFixed(4);
        return eff;
      });
      const tColor = trust === 0 ? PAL.critical :
                     trust <= 0.25 ? PAL.warning :
                     trust <= 0.5 ? "#e5a84a" :
                     trust <= 0.75 ? PAL.normal : "#2f9a60";
      return {
        name: "trust=" + trust.toFixed(2),
        type: "line",
        data: data,
        lineStyle: { width: trust === 0 ? 2.5 : 1.5, type: trust === 0 ? "solid" : "dashed" },
        itemStyle: { color: tColor },
        symbol: "none",
      };
    });

    /* Add zero line and zones */
    thresholdChart.setOption({
      tooltip: { trigger: "axis" },
      legend: { top: 4 },
      grid: { left: 70, right: 30, top: 50, bottom: 50 },
      xAxis: {
        type: "category",
        data: fails,
        name: "Cumulative Fails",
        nameLocation: "center",
        nameGap: 32,
      },
      yAxis: {
        type: "value",
        name: "Effective Threshold",
        nameLocation: "center",
        nameGap: 56,
      },
      visualMap: {
        show: false,
        pieces: [
          { lt: 0, color: "rgba(217,68,68,0.06)" },
          { gte: 0, color: "rgba(47,154,96,0.04)" },
        ],
        seriesIndex: 0,
      },
      series: [
        ...seriesList,
        {
          name: "Zero line",
          type: "line",
          data: fails.map(() => 0),
          lineStyle: { width: 1, color: "rgba(255,255,255,0.15)", type: "dotted" },
          symbol: "none",
          silent: true,
        },
      ],
    });
  }

  /* ---- Populate latency tables ---- */
  function populateLatency() {
    /* Data from detection_latency.py results */
    const warn = { mean: "20.5 min", median: "4.6 min", p25: "2.8 min", p75: "6.4 min", p95: "30.4 min" };
    const crit = { mean: "58.4 min", median: "7.9 min", p25: "5.0 min", p75: "12.0 min", p95: "102.9 min" };

    const set = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = val; };
    set("lat-warn-mean", warn.mean);
    set("lat-warn-median", warn.median);
    set("lat-warn-p25", warn.p25);
    set("lat-warn-p75", warn.p75);
    set("lat-warn-p95", warn.p95);
    set("lat-crit-mean", crit.mean);
    set("lat-crit-median", crit.median);
    set("lat-crit-p25", crit.p25);
    set("lat-crit-p75", crit.p75);
    set("lat-crit-p95", crit.p95);
  }

  /* ---- Try to load from API, fallback to local generation ---- */
  async function loadData() {
    let data;
    try {
      const resp = await fetch("/api/novel/series");
      if (resp.ok) {
        data = await resp.json();
      }
    } catch (_) { /* API unavailable — use local */ }

    if (!data || !data.series) {
      data = generateDemoSeries();
    }
    return data;
  }

  /* ---- Populate latency from API if available ---- */
  async function populateLatencyFromAPI() {
    try {
      const resp = await fetch("/api/novel/latency");
      if (!resp.ok) return;
      const d = await resp.json();
      const fmtS = (s) => {
        if (s >= 60) return (s / 60).toFixed(1) + " min";
        return s.toFixed(1) + " s";
      };
      const set = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = val; };
      if (d.warning) {
        set("lat-warn-mean", fmtS(d.warning.mean_s));
        set("lat-warn-median", fmtS(d.warning.median_s));
        set("lat-warn-p25", fmtS(d.warning.p25_s));
        set("lat-warn-p75", fmtS(d.warning.p75_s));
        set("lat-warn-p95", fmtS(d.warning.p95_s));
      }
      if (d.critical) {
        set("lat-crit-mean", fmtS(d.critical.mean_s));
        set("lat-crit-median", fmtS(d.critical.median_s));
        set("lat-crit-p25", fmtS(d.critical.p25_s));
        set("lat-crit-p75", fmtS(d.critical.p75_s));
        set("lat-crit-p95", fmtS(d.critical.p95_s));
      }
    } catch (_) { /* use defaults from populateLatency() */ }
  }

  /* ---- Defense mode: auto-replay, hide sidebar, maximize screen ---- */
  function applyDefenseMode() {
    const params = new URLSearchParams(window.location.search);
    if (params.get("defense") !== "1") return;

    document.body.classList.add("defense-mode");

    const style = document.createElement("style");
    style.textContent = `
      .defense-mode .rail { display: none !important; }
      .defense-mode .topbar { grid-column: 1 / -1; }
      .defense-mode .shell { grid-template-columns: 0 1fr; }
      .defense-mode .main { grid-column: 1 / -1; }
    `;
    document.head.appendChild(style);
  }

  /* ---- Init ---- */
  async function init() {
    applyDefenseMode();
    const data = await loadData();

    renderEWMAChart(data);
    renderTrustLifecycle();
    renderThresholdExplorer();
    populateLatency();
    populateLatencyFromAPI();

    /* Load live ES stats — updates decision flow with REAL layer counts */
    loadLiveStats();

    /* Replay button */
    const btn = document.getElementById("btn-replay-demo");
    if (btn) {
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        btn.textContent = "Replaying...";
        try {
          const resp = await fetch("/api/novel/replay", { method: "POST" });
          const fresh = resp.ok ? await resp.json() : null;
          const newData = fresh && fresh.series ? fresh : generateDemoSeries();
          renderEWMAChart(newData);
        } catch (_) {
          renderEWMAChart(generateDemoSeries());
        }
        btn.disabled = false;
        btn.textContent = "Replay Demo";
      });
    }

    /* Resize handler */
    window.addEventListener("resize", () => {
      [ewmaChart, decisionChart, trustChart, thresholdChart].forEach((c) => {
        if (c) c.resize();
      });
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
