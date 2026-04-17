/* Sentinel · Blocklist page logic */
(function () {
  let lastItems   = [];
  let searchQuery = "";

  async function load() {
    try {
      const [bl, log] = await Promise.all([API.blocklist(), API.actionsLog()]);
      lastItems = bl.items || [];
      renderKpis(lastItems);
      renderTable(filterRows(lastItems));
      renderActions(log.items || []);
    } catch (e) {
      console.error(e);
      toast("Failed to load blocklist: " + e.message, "hot");
    }
  }

  function filterRows(items) {
    if (!searchQuery) return items;
    const q = searchQuery.toLowerCase();
    return items.filter(r =>
      (r.ip || "").toLowerCase().includes(q) ||
      ((r.geo && r.geo.country) || "").toLowerCase().includes(q)
    );
  }

  function renderKpis(items) {
    const set = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
    set("kpi-total",  String(items.length));
    set("kpi-auto",   String(items.filter(i => i.source === "auto"   || i.source === "both").length));
    set("kpi-manual", String(items.filter(i => i.source === "manual" || i.source === "both").length));
    set("kpi-mail",   String(items.filter(i => i.mail && i.mail.sent).length));
  }

  function sourceBadge(src) {
    const color = {
      auto:   { c: "info",     t: "Auto" },
      manual: { c: "muted",    t: "Manual" },
      both:   { c: "critical", t: "Auto + manual" },
    }[src] || { c: "muted", t: src || "—" };
    return h("span", { class: `badge ${color.c}` },
      h("span", { class: "dot" }), color.t);
  }

  function renderTable(items) {
    const tbody = document.querySelector("#bl-table tbody");
    if (!tbody) return;
    while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
    if (!items.length) {
      tbody.appendChild(h("tr", null,
        h("td", { colspan: 11, class: "dim", style: { padding: "32px", textAlign: "center" } },
          "No blocked IPs."),
      ));
      return;
    }
    items.forEach((it, i) => {
      const sent    = it.mail && it.mail.sent;
      const country = it.geo && it.geo.country_code && it.geo.country_code !== "ZZ"
        ? `${it.geo.country_code}` : "—";

      const lastBan    = (it.actions || []).filter(a => a.action === "ban").pop();
      const enforced   = lastBan ? lastBan.enforced : null;
      const enforceLabel = enforced === true  ? "Enforced"
                         : enforced === false ? (lastBan && lastBan.mocked ? "Mock" : "Failed")
                         : "Auto";
      const enforceClass = enforced === true ? "ok"
                         : (enforced === false && lastBan && !lastBan.mocked) ? "critical" : "muted";

      tbody.appendChild(h("tr", null,
        h("td", { class: "dim" }, String(i + 1).padStart(2, "0")),
        h("td", null, h("span", { class: "ip" }, it.ip)),
        h("td", null, sourceBadge(it.source)),
        h("td", null, badge(it.alert_level || "BLOCKED")),
        h("td", { class: "dim" }, country),
        h("td", { class: "num hot" }, fmt.num(it.total_fails)),
        h("td", { class: "num hot" }, fmt.score(it.anomaly_score)),
        h("td", { class: "num" }, fmt.score(it.ewma)),
        h("td", null, h("span", { class: `badge ${enforceClass}` },
          h("span", { class: "dot" }), enforceLabel)),
        h("td", null, h("span", { class: "mail-pill " + (sent ? "sent" : "unsent") },
          h("span", { class: "dot" }),
          sent ? "Sent" : "Not sent")),
        h("td", null,
          h("button", { class: "btn btn-sm btn-safe", onclick: () => unbanIp(it.ip) }, "Unban"),
          h("a", {
            class: "btn btn-sm btn-ghost",
            href: `/early-prediction?ip=${encodeURIComponent(it.ip)}`,
            style: { marginLeft: "4px" },
          }, "Inspect"),
        ),
      ));
    });
  }

  function renderActions(items) {
    const tbody = document.querySelector("#actions-table tbody");
    if (!tbody) return;
    while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
    if (!items.length) {
      tbody.appendChild(h("tr", null,
        h("td", { colspan: 6, class: "dim", style: { padding: "24px", textAlign: "center" } },
          "No actions in ledger yet."),
      ));
      return;
    }
    items.slice(0, 30).forEach(a => {
      const cls = a.action === "ban"   ? "critical"
                : a.action === "unban" ? "normal"
                : "muted";
      tbody.appendChild(h("tr", null,
        h("td", { class: "dim" }, fmt.time(a.ts)),
        h("td", null, h("span", { class: "ip" }, a.ip)),
        h("td", null, h("span", { class: `badge ${cls}` },
          h("span", { class: "dot" }),
          (a.action || "—"))),
        h("td", { class: "dim" }, a.source || "—"),
        h("td", null, a.by || "—"),
        h("td", { class: "dim" }, a.reason || "—"),
      ));
    });
  }

  async function unbanIp(ip) {
    if (!confirm(`Unban ${ip}?`)) return;
    try {
      await API.unban(ip, "manual unban from dashboard");
      toast(`${ip} unbanned`, "cold");
      load();
    } catch (e) { toast("Unban failed: " + e.message, "hot"); }
  }

  document.addEventListener("DOMContentLoaded", () => {
    load();
    document.getElementById("btn-refresh")?.addEventListener("click", load);
    document.getElementById("search")?.addEventListener("input", (e) => {
      searchQuery = e.target.value;
      renderTable(filterRows(lastItems));
    });
    setInterval(load, 12000);
  });
})();
