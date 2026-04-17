/* Sentinel · Model performance page logic */
(function () {

  async function load() {
    try {
      const data = await API._fetch("/api/model");
      renderKPIs(data);
      renderComparison(data.comparison);
      renderConfusion(data.confusion_matrix);
      renderFeatures(data.feature_importance);
      renderTable(data.comparison, data.selected);
      renderAblation(data.ablation || []);
      renderStatTest(data.statistical_test || {});
      const sel = document.getElementById("selected-model");
      if (sel) sel.textContent = data.selected || "—";
    } catch (e) {
      console.error(e);
      toast("Failed to load model metrics: " + e.message, "hot");
    }
  }

  function renderKPIs(data) {
    const sel = data.comparison.find(r => r.model === data.selected) || data.comparison[0];
    if (!sel) return;
    const set = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
    set("kpi-auc",  (sel.auc_roc * 100).toFixed(2) + "%");
    set("kpi-f1",   sel.f1.toFixed(4));
    set("kpi-pr",   sel.precision.toFixed(3) + " / " + sel.recall.toFixed(3));
    set("kpi-fpr",  (sel.fpr * 100).toFixed(2) + "%");
  }

  /* Bar chart: AUC-ROC + F1 for each candidate model */
  function renderComparison(rows) {
    const ch = newChart("chart-comparison");
    if (!ch) return;
    const labels = rows.map(r => r.model);
    ch.setOption({
      grid:   { left: 120, right: 24, top: 36, bottom: 36 },
      legend: { ...SENTINEL_THEME.legend, top: 4 },
      xAxis: {
        type: "value", min: 0.88, max: 1.0,
        axisLine:  SENTINEL_THEME.axisLine,
        axisLabel: { ...SENTINEL_THEME.axisLabel, formatter: (v) => (v * 100).toFixed(0) + "%" },
        splitLine: SENTINEL_THEME.splitLine,
      },
      yAxis: {
        type: "category", data: labels,
        axisLine:  SENTINEL_THEME.axisLine,
        axisLabel: SENTINEL_THEME.axisLabel,
      },
      tooltip: { ...SENTINEL_THEME.tooltip, trigger: "axis" },
      series: [
        { name: "AUC-ROC", type: "bar", data: rows.map(r => r.auc_roc),
          itemStyle: { color: PAL.info, borderRadius: [0, 2, 2, 0] }, barMaxWidth: 14,
          label: { show: true, position: "right", color: "#e6e9ef",
                   fontFamily: '"Geist Mono", monospace', fontSize: 10,
                   formatter: (p) => p.value.toFixed(4) } },
        { name: "F1", type: "bar", data: rows.map(r => r.f1),
          itemStyle: { color: PAL.normal, borderRadius: [0, 2, 2, 0] }, barMaxWidth: 14,
          label: { show: true, position: "right", color: "#e6e9ef",
                   fontFamily: '"Geist Mono", monospace', fontSize: 10,
                   formatter: (p) => p.value.toFixed(4) } },
      ],
    });
  }

  /* 2×2 confusion matrix heatmap for the production model */
  function renderConfusion(cm) {
    if (!cm) {
      const el = document.getElementById("chart-confusion");
      if (el) {
        while (el.firstChild) el.removeChild(el.firstChild);
        el.appendChild(h("div", { class: "empty" },
          h("div", { class: "icon" }, "\u2205"),
          "No confusion matrix available",
        ));
      }
      return;
    }
    const meta = document.getElementById("cm-meta");
    if (meta) meta.textContent = `${cm.model} · ${cm.phase}`;
    const ch = newChart("chart-confusion");
    if (!ch) return;

    const data = [
      [0, 1, cm.tn], [1, 1, cm.fp],
      [0, 0, cm.fn], [1, 0, cm.tp],
    ];
    const max = Math.max(cm.tn, cm.fp, cm.fn, cm.tp, 1);

    ch.setOption({
      grid: { left: 80, right: 60, top: 50, bottom: 60 },
      tooltip: { ...SENTINEL_THEME.tooltip, position: "top",
        formatter: (p) => `${p.data[2]} samples` },
      xAxis: {
        type: "category",
        data: ["Pred: Normal", "Pred: Attack"],
        splitArea: { show: true },
        axisLine:  SENTINEL_THEME.axisLine,
        axisLabel: SENTINEL_THEME.axisLabel,
        position: "top",
      },
      yAxis: {
        type: "category",
        data: ["Actual: Attack", "Actual: Normal"],
        splitArea: { show: true },
        axisLine:  SENTINEL_THEME.axisLine,
        axisLabel: SENTINEL_THEME.axisLabel,
      },
      visualMap: {
        min: 0, max: max,
        calculable: false, show: false,
        inRange: { color: ["#13161c", "#0e7490", "#22d3ee"] },
      },
      series: [{
        name: "Confusion matrix",
        type: "heatmap",
        data: data,
        label: {
          show: true, color: "#fff",
          fontFamily: '"Geist Mono", monospace',
          fontSize: 18, fontWeight: 600,
          formatter: (p) => p.data[2],
        },
        itemStyle: { borderColor: PAL.surface, borderWidth: 2, borderRadius: 2 },
      }],
    });
  }

  /* Feature importance horizontal bar (Isolation Forest tree-path depth weighting) */
  function renderFeatures(features) {
    const ch = newChart("chart-features");
    if (!ch) return;
    const used = (features || []).filter(f => f.importance > 0).reverse();
    ch.setOption({
      grid: { left: 200, right: 60, top: 16, bottom: 24 },
      xAxis: {
        type: "value",
        axisLine:  SENTINEL_THEME.axisLine,
        axisLabel: SENTINEL_THEME.axisLabel,
        splitLine: SENTINEL_THEME.splitLine,
      },
      yAxis: {
        type: "category",
        data: used.map(f => f.feature),
        axisLine:  SENTINEL_THEME.axisLine,
        axisLabel: { ...SENTINEL_THEME.axisLabel, fontSize: 10 },
      },
      tooltip: { ...SENTINEL_THEME.tooltip, trigger: "axis" },
      series: [{
        type: "bar",
        data: used.map(f => f.importance),
        itemStyle: {
          color: (p) => {
            const v = p.value;
            if (v > 0.15) return PAL.critical;
            if (v > 0.05) return PAL.warning;
            return PAL.info;
          },
          borderRadius: [0, 2, 2, 0],
        },
        barMaxWidth: 12,
        label: {
          show: true, position: "right",
          color: "#e6e9ef",
          fontFamily: '"Geist Mono", monospace',
          fontSize: 10,
          formatter: (p) => p.value.toFixed(4),
        },
      }],
    });
  }

  /* Full metrics comparison table (with Friedman rank column) */
  function renderTable(rows, selected) {
    const tbody = document.querySelector("#metrics-table tbody");
    if (!tbody) return;
    while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
    rows.forEach(r => {
      const isSel = r.model === selected;
      tbody.appendChild(h("tr", null,
        h("td", null, h("strong", { class: isSel ? "hot" : "" }, r.model)),
        h("td", { class: "num" + (isSel ? " hot" : "") }, r.auc_roc.toFixed(4)),
        h("td", { class: "num" },  (r.auc_pr || 0).toFixed(4)),
        h("td", { class: "num" },  r.f1.toFixed(4)),
        h("td", { class: "num" },  r.precision.toFixed(4)),
        h("td", { class: "num" },  r.recall.toFixed(4)),
        h("td", { class: "num" },  (r.fpr * 100).toFixed(2) + "%"),
        h("td", { class: "num" },  (r.accuracy * 100).toFixed(2) + "%"),
        h("td", { class: "num" },  (r.friedman_rank || 0).toFixed(1)),
        h("td", null, isSel
          ? h("span", { class: "badge info" }, h("span", { class: "dot" }), "Selected")
          : h("span", { class: "badge muted" }, h("span", { class: "dot" }), "Rejected")),
      ));
    });
  }

  /* Ablation study table: shows contribution of each system layer to final metrics */
  function renderAblation(rows) {
    const tbody = document.querySelector("#ablation-table tbody");
    if (!tbody) return;
    while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
    if (!rows.length) {
      tbody.appendChild(h("tr", null,
        h("td", { colspan: 4, class: "dim", style: { padding: "24px", textAlign: "center" } },
          "Ablation data unavailable."),
      ));
      return;
    }
    const maxAuc = Math.max(...rows.map(r => r.auc_roc));
    rows.forEach(r => {
      const isBest = r.auc_roc === maxAuc;
      tbody.appendChild(h("tr", null,
        h("td", null, h("strong", { class: isBest ? "hot" : "" }, r.config)),
        h("td", { class: "num" + (isBest ? " hot" : "") }, r.auc_roc.toFixed(4)),
        h("td", { class: "num" }, r.f1.toFixed(4)),
        h("td", { class: "dim" }, r.notes || "—"),
      ));
    });
  }

  /* Friedman + Nemenyi statistical test results */
  function renderStatTest(test) {
    const el = document.getElementById("stat-test-block");
    if (!el) return;
    while (el.firstChild) el.removeChild(el.firstChild);
    if (!test.method) return;

    const sig   = test.significant;
    const pFmt  = test.p_value != null ? test.p_value.toFixed(4) : "—";
    const cdFmt = test.critical_difference != null ? test.critical_difference.toFixed(2) : "—";

    el.appendChild(h("div", { class: "stat-row" },
      h("span", { class: "lbl" }, "Method"),
      h("span", { class: "val" }, test.method),
    ));
    el.appendChild(h("div", { class: "stat-row" },
      h("span", { class: "lbl" }, "p-value"),
      h("span", { class: "val " + (sig ? "hot" : "cold") }, pFmt),
    ));
    el.appendChild(h("div", { class: "stat-row" },
      h("span", { class: "lbl" }, "Significant"),
      h("span", { class: "val " + (sig ? "hot" : "cold") }, sig ? "Yes (p < 0.05)" : "No"),
    ));
    el.appendChild(h("div", { class: "stat-row" },
      h("span", { class: "lbl" }, "Critical difference"),
      h("span", { class: "val" }, cdFmt),
    ));
    el.appendChild(h("div", { class: "stat-row" },
      h("span", { class: "lbl" }, "Seeds"),
      h("span", { class: "val" }, String(test.n_seeds || 10)),
    ));
  }

  document.addEventListener("DOMContentLoaded", load);
})();
