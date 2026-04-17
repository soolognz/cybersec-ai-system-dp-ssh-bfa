/* Sentinel · Overview page — KPIs + charts + top IPs + recent alerts */
(function () {
  "use strict";

  let timelineChart, distChart, layerChart;

  async function loadOverview() {
    try {
      const data = await API._fetch("/api/overview?window=86400");
      renderKPIs(data.kpi);
      renderThreat(data.kpi);
      renderTopIPs(data.top_ips);
    } catch (e) {
      console.error("overview load:", e);
    }
  }

  async function loadCharts() {
    try {
      const stats = await API._fetch("/api/novel/live-stats");
      if (!stats || !stats.es_available) return;

      // Timeline chart
      if (stats.hourly_timeline && stats.hourly_timeline.length) {
        renderTimeline(stats.hourly_timeline);
      }

      // Distribution (levels)
      if (stats.levels) {
        renderDistribution(stats.levels);
      }

      // Layer activity
      if (stats.layers) {
        renderLayers(stats.layers);
      }

      // Recent alerts
      if (stats.recent_critical) {
        renderRecentAlerts(stats.recent_critical);
      }
    } catch (e) {
      console.warn("charts load:", e);
    }
  }

  /* ---- KPIs ---- */
  function renderKPIs(kpi) {
    const set = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
    set("kpi-events-24h", String(kpi.total_events_24h));
    set("kpi-events-1h", String(kpi.total_events_1h));
    set("kpi-warnings", String(kpi.active_warnings));
    set("kpi-blocked", String(kpi.blocked));
    set("kpi-tracked", String(kpi.tracked_ips));
    set("kpi-trust", (kpi.avg_trust || 0).toFixed(2));
  }

  function renderThreat(kpi) {
    const banner = document.getElementById("threat-banner");
    const lvl = document.getElementById("threat-level");
    const desc = document.getElementById("threat-desc");
    if (!banner) return;
    const map = { LOW: "lvl-low", MEDIUM: "lvl-med", HIGH: "lvl-high", CRITICAL: "lvl-crit" };
    banner.classList.remove(...Object.values(map));
    banner.classList.add(map[kpi.threat_level] || "lvl-low");
    const nice = { LOW: "Low", MEDIUM: "Medium", HIGH: "High", CRITICAL: "Critical" };
    if (lvl) lvl.textContent = nice[kpi.threat_level] || "Low";
    const texts = {
      LOW: kpi.tracked_ips + " IPs tracked. System healthy.",
      MEDIUM: kpi.active_warnings + " warnings active. Monitoring.",
      HIGH: kpi.blocked + " blocks, " + kpi.active_warnings + " warnings. Active attack suspected.",
      CRITICAL: kpi.blocked + " IPs blocked. Multi-source attack in progress.",
    };
    if (desc) desc.textContent = texts[kpi.threat_level] || texts.LOW;
  }

  /* ---- Timeline chart ---- */
  function renderTimeline(hourly) {
    const el = document.getElementById("chart-timeline");
    if (!el) return;
    if (!timelineChart) timelineChart = newChart(el);

    const labels = hourly.map(h => {
      const d = new Date(h.ts);
      return String(d.getUTCHours()).padStart(2, "0") + ":00";
    });

    timelineChart.setOption({
      tooltip: { trigger: "axis" },
      legend: { data: ["CRITICAL", "WARNING", "OBSERVE", "NORMAL"], top: 4 },
      grid: { left: 40, right: 16, top: 36, bottom: 24 },
      xAxis: { type: "category", data: labels },
      yAxis: { type: "value" },
      series: [
        { name: "CRITICAL", type: "bar", stack: "a", data: hourly.map(h => h.CRITICAL || 0),
          itemStyle: { color: PAL.critical } },
        { name: "WARNING", type: "bar", stack: "a", data: hourly.map(h => h.WARNING || 0),
          itemStyle: { color: PAL.warning } },
        { name: "OBSERVE", type: "bar", stack: "a", data: hourly.map(h => h.OBSERVE || 0),
          itemStyle: { color: PAL.muted } },
        { name: "NORMAL", type: "bar", stack: "a", data: hourly.map(h => h.NORMAL || 0),
          itemStyle: { color: PAL.normal } },
      ],
    });
  }

  /* ---- Distribution pie ---- */
  function renderDistribution(levels) {
    const el = document.getElementById("chart-distribution");
    if (!el) return;
    if (!distChart) distChart = newChart(el);

    const data = Object.entries(levels).map(([k, v]) => ({
      name: k, value: v,
      itemStyle: {
        color: k === "CRITICAL" ? PAL.critical : k === "WARNING" ? PAL.warning :
               k === "OBSERVE" ? PAL.muted : PAL.normal
      }
    }));

    distChart.setOption({
      tooltip: { trigger: "item", formatter: "{b}: {c} ({d}%)" },
      series: [{
        type: "pie", radius: ["40%", "70%"],
        label: { color: "inherit", fontSize: 11, fontFamily: "JetBrains Mono, monospace" },
        data: data,
      }],
    });
  }

  /* ---- Layer activity bar chart ---- */
  function renderLayers(layers) {
    const el = document.getElementById("chart-layers");
    if (!el) return;
    if (!layerChart) layerChart = newChart(el);

    // Sort by count desc, exclude L0_OBSERVE_POST_BLOCK (noise)
    const filtered = Object.entries(layers)
      .filter(([k]) => k !== "L0_OBSERVE_POST_BLOCK" && k !== "NORMAL_LOGIN")
      .sort((a, b) => b[1] - a[1]);

    const names = filtered.map(([k]) => k);
    const values = filtered.map(([, v]) => v);
    const colors = names.map(n =>
      n.includes("L1") ? PAL.warning :
      n.includes("L2") ? "#e57373" :
      n.includes("L3") ? PAL.critical :
      n.includes("L4") ? PAL.warning :
      n.includes("L5") ? "#ef5350" :
      PAL.muted
    );

    layerChart.setOption({
      tooltip: { trigger: "axis" },
      grid: { left: 140, right: 30, top: 10, bottom: 20 },
      xAxis: { type: "value" },
      yAxis: { type: "category", data: names.reverse(), axisLabel: { fontSize: 10 } },
      series: [{
        type: "bar",
        data: values.reverse().map((v, i) => ({
          value: v,
          itemStyle: { color: colors.reverse ? colors[i] : PAL.critical }
        })),
        barWidth: 18,
        itemStyle: { borderRadius: [0, 3, 3, 0] },
        label: { show: true, position: "right", fontSize: 11,
                 fontFamily: "JetBrains Mono, monospace", color: "#ccc" },
      }],
    });
  }

  /* ---- Top IPs table ---- */
  function renderTopIPs(ips) {
    const tbody = document.querySelector("#top-ips-table tbody");
    if (!tbody) return;
    while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
    if (!ips || !ips.length) {
      tbody.appendChild(h("tr", null,
        h("td", { colspan: 9, class: "dim", style: { padding: "32px", textAlign: "center" } },
          "Awaiting events from detection engine.")));
      return;
    }
    ips.slice(0, 20).forEach((r, i) => {
      tbody.appendChild(h("tr", null,
        h("td", { class: "dim" }, String(i + 1).padStart(2, "0")),
        h("td", null, h("span", { class: "ip" }, r.ip)),
        h("td", null, badge(r.alert_level || "UNKNOWN")),
        h("td", { class: "num" + (r.total_fails > 0 ? " hot" : "") }, fmt.num(r.total_fails)),
        h("td", { class: "num" }, fmt.num(r.total_events)),
        h("td", { class: "num" }, (r.trust ?? 0).toFixed(2)),
        h("td", { class: "num" + ((r.anomaly_score || 0) < 0 ? " hot" : " cold") }, fmt.score(r.anomaly_score)),
        h("td", { class: "num" }, fmt.score(r.ewma)),
        h("td", { class: "dim" }, fmt.rel(r.last_seen)),
      ));
    });
  }

  /* ---- Recent alerts table ---- */
  function renderRecentAlerts(alerts) {
    const tbody = document.querySelector("#recent-alerts-table tbody");
    if (!tbody) return;
    while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
    if (!alerts.length) {
      tbody.appendChild(h("tr", null,
        h("td", { colspan: 7, class: "dim", style: { padding: "20px", textAlign: "center" } },
          "No recent alerts.")));
      return;
    }
    alerts.forEach(a => {
      const lvl = (a.alert_level || a.action || "").toUpperCase();
      tbody.appendChild(h("tr", { class: lvl === "CRITICAL" ? "hot" : (lvl === "WARNING" ? "warn" : "") },
        h("td", { class: "dim mono" }, (a.timestamp || "").substring(11, 19)),
        h("td", null, h("span", { class: "ip" }, a.ip || "—")),
        h("td", null, badge(lvl)),
        h("td", { class: "dim mono" }, a.decided_by || "—"),
        h("td", { class: "num" }, fmt.score(a.anomaly_score)),
        h("td", null, h("span", { class: "badge " + (a.action === "BLOCK" ? "critical" : "muted") },
          h("span", { class: "dot" }), a.action || "—")),
        h("td", { class: "num" }, String(a.total_fails || 0)),
      ));
    });
  }

  /* ---- SSE stream for live updates ---- */
  function startStream() {
    sseStream("/api/alerts/stream", {
      snapshot: (d) => { renderKPIs(d.kpi); renderThreat(d.kpi); },
      delta: (d) => {
        renderKPIs(d.kpi);
        renderThreat(d.kpi);
        if (d.new && d.new.length) {
          d.new.forEach(a => {
            if (a.alert_level === "CRITICAL")
              toast("Critical · " + a.ip + " blocked", "hot");
            else if (a.alert_level === "WARNING")
              toast("Warning · " + a.ip + " early prediction", "warn");
          });
        }
      },
      ping: () => {},
    });
  }

  /* ---- Big clock ---- */
  function startBigClock() {
    const el = document.getElementById("big-clock");
    if (!el) return;
    const tick = () => {
      el.textContent = new Date().toLocaleString("en-GB", {
        timeZone: "Asia/Ho_Chi_Minh",
        hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false,
      });
    };
    tick();
    setInterval(tick, 1000);
  }

  /* ---- Init ---- */
  document.addEventListener("DOMContentLoaded", () => {
    startBigClock();
    loadOverview();
    loadCharts();
    startStream();
    setInterval(loadOverview, 8000);
    setInterval(loadCharts, 15000);
  });

  window.addEventListener("resize", () => {
    [timelineChart, distChart, layerChart].forEach(c => { if (c) c.resize(); });
  });
})();
