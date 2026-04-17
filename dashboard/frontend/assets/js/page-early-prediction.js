/* Sentinel · Prediction lab page logic */
(function () {
  let uclChart     = null;
  let ewmaChart    = null;
  let trustChartObj = null;
  let uclData      = null;
  let ipDirectory  = [];
  let currentIp    = null;

  async function loadAll() {
    try {
      const [curve, ips] = await Promise.all([API.thresholdCurve(), API.ips()]);
      uclData      = curve;
      ipDirectory  = ips.items || [];
      renderConfigMeta(curve);
      renderUclExplorer();
      populateIpPicker();

      // Auto-select: query-param IP > first WARNING/CRITICAL > first in list
      const params   = new URLSearchParams(location.search);
      const wantedIp = params.get("ip");
      let ip = wantedIp
        || (ipDirectory.find(r => r.alert_level === "CRITICAL")
          || ipDirectory.find(r => r.alert_level === "WARNING")
          || ipDirectory[0])?.ip;

      if (ip) {
        const sel = document.getElementById("ip-picker");
        if (sel) sel.value = ip;
        await selectIp(ip);
      }
    } catch (e) {
      console.error(e);
      toast("Failed to load prediction lab: " + e.message, "hot");
    }
  }

  /* ---------- Config metadata panel ---------- */
  function renderConfigMeta(data) {
    const cfg = data.config || data;
    const set = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = val; };
    set("cfg-alpha",      (cfg.alpha      ?? 0.3).toFixed(2));
    set("cfg-L",          (cfg.L          ?? 2.7).toFixed(2));
    set("cfg-arl0",       (cfg.arl0       ?? 370).toFixed(0));
    set("cfg-mu0",        (cfg.mu0        ?? 0).toFixed(4));
    set("cfg-sigma0",     (cfg.sigma0     ?? 0).toFixed(4));
    set("cfg-steady-ucl", (cfg.steady_ucl ?? 0).toFixed(4));
  }

  function renderUclExplorer() {
    const t_arr     = uclData.t   || [];
    const ucl_arr   = uclData.ucl || [];
    const steadyUcl = uclData.steady_ucl ?? ucl_arr[ucl_arr.length - 1];

    const dots = ipDirectory
      .filter(r => r.ewma != null)
      .map(r => ({
        ip:          r.ip,
        event_count: r.total_events || 0,
        ewma_score:  r.ewma,
        alert_level: r.alert_level,
      }));

    if (uclChart) uclChart.dispose();
    uclChart = newChart("chart-ucl");
    if (!uclChart) return;

    uclChart.setOption({
      grid: { ...SENTINEL_THEME.grid, top: 52 },
      legend: { ...SENTINEL_THEME.legend, top: 10 },
      xAxis: {
        name: "Event count",
        nameLocation: "middle", nameGap: 30,
        nameTextStyle: { ...SENTINEL_THEME.axisLabel, color: "#a0a6b2" },
        type: "value",
        axisLine:  SENTINEL_THEME.axisLine,
        axisLabel: SENTINEL_THEME.axisLabel,
        splitLine: SENTINEL_THEME.splitLine,
      },
      yAxis: {
        name: "Smoothed score",
        nameLocation: "middle", nameGap: 52,
        nameTextStyle: { ...SENTINEL_THEME.axisLabel, color: "#a0a6b2" },
        type: "value",
        axisLine:  { show: false },
        axisLabel: SENTINEL_THEME.axisLabel,
        splitLine: SENTINEL_THEME.splitLine,
      },
      tooltip: {
        ...SENTINEL_THEME.tooltip,
        trigger: "item",
        formatter: (p) => {
          if (p.seriesName === "Live IPs") {
            return `<b>${p.name}</b><br>events=${p.value[0]} · score=${p.value[1].toFixed(4)}`;
          }
          return `${p.seriesName}<br>t=${p.value[0]} · threshold=${p.value[1].toFixed(4)}`;
        },
      },
      series: [
        {
          name: "Threshold curve",
          type: "line",
          smooth: true,
          showSymbol: false,
          data: t_arr.map((t, i) => [t, ucl_arr[i]]),
          lineStyle: { width: 2, color: PAL.warning },
          areaStyle: {
            color: {
              type: "linear", x: 0, y: 0, x2: 0, y2: 1,
              colorStops: [
                { offset: 0, color: "rgba(251, 191, 36, 0.18)" },
                { offset: 1, color: "rgba(251, 191, 36, 0)" },
              ],
            },
          },
        },
        {
          name: "Steady threshold",
          type: "line",
          showSymbol: false,
          data: t_arr.map(t => [t, steadyUcl]),
          lineStyle: { width: 1.5, color: PAL.muted, type: "dashed" },
        },
        {
          name: "Live IPs",
          type: "scatter",
          symbolSize: 12,
          z: 10,
          data: dots.map(d => ({
            value: [d.event_count, d.ewma_score],
            name:  d.ip,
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
              show: true, formatter: d.ip,
              color: "#e6e9ef", fontSize: 10,
              fontFamily: '"Geist Mono", monospace',
              position: "top",
            },
          })),
        },
      ],
    });

    uclChart.on("click", (p) => {
      if (p.seriesName === "Live IPs" && p.name) {
        const sel = document.getElementById("ip-picker");
        if (sel) sel.value = p.name;
        selectIp(p.name);
      }
    });
  }

  /* ---------- IP picker ---------- */
  function populateIpPicker() {
    const sel = document.getElementById("ip-picker");
    if (!sel) return;
    while (sel.children.length > 1) sel.removeChild(sel.lastChild);
    ipDirectory.forEach(r => {
      const o = document.createElement("option");
      o.value = r.ip;
      o.textContent = `${r.ip}   [${r.alert_level || "—"}]   Z=${(r.ewma ?? 0).toFixed(4)}`;
      sel.appendChild(o);
    });
    sel.addEventListener("change", () => {
      if (sel.value) selectIp(sel.value);
    });
  }

  /* ---------- IP drill-down ---------- */
  async function selectIp(ip) {
    currentIp = ip;
    try {
      const [detail, explain] = await Promise.all([
        API.ipDetail(ip),
        API.thresholdExplain(ip),
      ]);
      renderEwmaHistory(detail.history);
      renderTrustGauge(detail.ip.trust);
      renderStats(detail.ip);
      renderFormula(explain);
      renderLayerLadder(detail.ip.decision);
      const nameEl = document.getElementById("ip-name");
      if (nameEl) nameEl.textContent = ip;
    } catch (e) {
      console.error(e);
      toast("Failed to load IP details: " + e.message, "hot");
    }
  }

  function renderStats(ipRow) {
    const set = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
    set("ip-fails",  String(ipRow.total_fails  || 0));
    set("ip-events", String(ipRow.total_events || 0));
    const lvl = document.getElementById("ip-level");
    if (lvl) {
      while (lvl.firstChild) lvl.removeChild(lvl.firstChild);
      lvl.appendChild(badge(ipRow.alert_level));
    }
  }

  function renderEwmaHistory(history) {
    if (!history || !history.length) {
      const el = document.getElementById("chart-ewma");
      if (el) {
        while (el.firstChild) el.removeChild(el.firstChild);
        el.appendChild(h("div", { class: "empty" },
          h("div", { class: "icon" }, "\u2205"),
          "No EWMA event history for this IP yet",
        ));
      }
      return;
    }
    if (ewmaChart) ewmaChart.dispose();
    ewmaChart = ewmaHistoryChart("chart-ewma", history);
  }

  function renderTrustGauge(trust) {
    if (trustChartObj) trustChartObj.dispose();
    trustChartObj = trustGauge("chart-trust", trust || 0);
  }

  function renderFormula(explain) {
    const root = document.getElementById("formula-block");
    if (!root) return;
    while (root.firstChild) root.removeChild(root.firstChild);

    const d = explain.ewma_detail || {};
    const isAlarm = (d.ewma_z ?? 0) >= (d.ucl ?? Infinity);

    const lines = [
      ["Events observed",  String(d.t ?? "—")],
      ["Latest raw score", (d.last_score ?? 0).toFixed(4)],
      ["Previous smoothed", (d.prev_ewma ?? 0).toFixed(4)],
      ["Smoothed score now", (d.ewma_z ?? 0).toFixed(4)],
      ["Threshold", (d.ucl ?? 0).toFixed(4)],
      ["Margin", ((d.ucl ?? 0) - (d.ewma_z ?? 0)).toFixed(4)],
    ];

    lines.forEach(([lbl, val]) => {
      root.appendChild(h("div", { class: "line" },
        h("span", { class: "lbl" }, lbl),
        h("span", { class: "val" }, val),
      ));
    });

    const resultClass = isAlarm ? "result" : "result cold";
    root.appendChild(h("div", { class: "line " + resultClass },
      h("span", { class: "lbl" }, "Decision"),
      h("span", { class: "val" }, isAlarm ? "Alarm" : "Safe"),
    ));
  }

  /* ---------- 4-Layer decision ladder ---------- */
  function renderLayerLadder(decision) {
    const ladder = document.getElementById("layer-ladder");
    if (!ladder || !decision) return;
    ladder.querySelectorAll(".layer-step").forEach(s => s.classList.remove("is-fired"));
    const layer  = decision.layer || 1;
    const target = ladder.querySelector(`.layer-${layer}`);
    if (target) {
      target.classList.add("is-fired");
      const desc = target.querySelector(".step-desc");
      if (desc && decision.rationale) desc.textContent = decision.rationale;
    }
  }

  /* ---------- SSE: refresh UCL explorer on new alerts ---------- */
  function startStream() {
    sseStream("/api/alerts/stream", {
      delta: async (d) => {
        if (d.new && d.new.length) {
          const ips  = await API.ips();
          ipDirectory = ips.items || [];
          renderUclExplorer();
          if (currentIp) {
            const hit = d.new.find(n => n.ip === currentIp);
            if (hit) selectIp(currentIp);
          }
        }
      },
      snapshot: () => {},
      ping:     () => {},
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    loadAll();
    startStream();
    setInterval(loadAll, 30000);
  });
})();
