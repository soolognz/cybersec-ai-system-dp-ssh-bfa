/* Sentinel · Watchlist page — Active Observation cards with real-time event stream */
(function () {
  let lastData = [];
  let searchQuery = "";
  /* Per-IP event stream, mapped ip -> array of {t, m, level} events */
  const streams = new Map();
  const MAX_STREAM = 20;

  async function load() {
    try {
      const data = await API.watchlist();
      lastData = data.items || [];
      updateKPIs(lastData);
      render(filterRows(lastData));
    } catch (e) {
      console.error(e);
      toast("Failed to load watchlist: " + e.message, "hot");
    }
  }

  function filterRows(rows) {
    if (!searchQuery) return rows;
    const q = searchQuery.toLowerCase();
    return rows.filter(r =>
      (r.ip || "").toLowerCase().includes(q) ||
      ((r.geo && r.geo.country) || "").toLowerCase().includes(q)
    );
  }

  function updateKPIs(items) {
    const set = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
    set("kpi-active",  String(items.length));
    set("kpi-mail",    String(items.filter(i => i.mail && i.mail.sent).length));
    set("kpi-pending", String(items.filter(i => (i.eta_fails_to_block || 0) <= 2).length));
    set("kpi-safe",    String(items.filter(i => i.status === "trusted" || i.status === "unbanned").length));
  }

  function segmentMeter(totalNeeded, eta) {
    const filled = Math.max(0, totalNeeded - eta);
    const wrap = h("div", { class: "segmeter" });
    for (let i = 0; i < totalNeeded; i++) {
      const on = i < filled;
      const crit = on && (i >= totalNeeded - 1);
      wrap.appendChild(h("span", { class: "seg" + (on ? (crit ? " crit" : " on") : "") }));
    }
    return wrap;
  }

  function mailPill(sent, sentAt) {
    return h("span", { class: "mail-pill " + (sent ? "sent" : "unsent") },
      h("span", { class: "dot" }),
      sent ? (sentAt ? "Sent · " + fmt.rel(sentAt) : "Sent") : "Not sent",
    );
  }

  function renderCard(it) {
    const eta  = it.eta_fails_to_block || 0;
    const sent = it.mail && it.mail.sent;
    const total = Math.max(6, it.decision?.min_fails_dyn || 5);
    const isEscalating = eta <= 2;

    const country = it.geo && it.geo.country_code && it.geo.country_code !== "ZZ"
      ? `${it.geo.country_code} · ${it.geo.country}` : "Unknown origin";

    const card = h("div", {
      class: "watch-card" + (isEscalating ? " is-escalating" : ""),
      "data-ip": it.ip,
    });

    // head
    card.appendChild(h("div", { class: "wc-head" },
      h("div", { class: "wc-ip-block" },
        h("div", { class: "wc-ip" }, it.ip),
        h("div", { class: "wc-meta" },
          h("span", { class: "flag" }, it.geo?.country_code || "?"),
          h("span", null, country),
          h("span", { class: "dim" }, "·"),
          h("span", null, fmt.rel(it.last_seen)),
        ),
      ),
      h("div", { class: "wc-status " + (isEscalating ? "escalating" : "warning") },
        h("span", { class: "dot" }),
        isEscalating ? "Escalating" : "Warning",
      ),
    ));

    // metrics
    card.appendChild(h("div", { class: "wc-metrics" },
      h("div", { class: "m" },
        h("div", { class: "lbl" }, "Fails · events"),
        h("div", { class: "val " + (it.total_fails > 3 ? "hot" : "") },
          `${it.total_fails} / ${it.total_events}`),
      ),
      h("div", { class: "m" },
        h("div", { class: "lbl" }, "Smoothed / threshold"),
        h("div", { class: "val " + (isEscalating ? "hot" : "warn") },
          `${fmt.score(it.ewma)} / ${fmt.score(it.ucl ?? it.eff_threshold)}`),
      ),
      h("div", { class: "m" },
        h("div", { class: "lbl" }, "Trust"),
        h("div", { class: "val " + ((it.trust ?? 0) >= 0.5 ? "cold" : "warn") },
          (it.trust ?? 0).toFixed(2)),
      ),
    ));

    // escalation meter
    card.appendChild(h("div", { class: "wc-escalation" },
      h("div", { class: "head" },
        h("span", { class: "lbl" }, "Escalation to block"),
        h("span", { class: "eta" }, eta <= 0 ? "Imminent" : `~${eta} fails to block`),
      ),
      segmentMeter(total, eta),
    ));

    // event stream
    const stream = streams.get(it.ip) || [];
    const streamEl = h("div", { class: "wc-stream" });
    if (!stream.length) {
      streamEl.appendChild(h("div", { class: "empty-stream" }, "Observing · no new events yet"));
    } else {
      stream.slice(0, 8).forEach(ev => {
        streamEl.appendChild(h("div", { class: "ev " + (ev.level || "") },
          h("span", { class: "t" }, ev.t),
          h("span", { class: "m" }, ev.m),
        ));
      });
    }
    card.appendChild(streamEl);

    // mail row
    card.appendChild(h("div", { class: "wc-mail" },
      h("span", { class: "lbl" },
        h("svg", null), // placeholder spacing; replaced below via SVG namespace
      ),
    ));
    // Replace the last mail row with a proper one (avoid h-based SVG issues)
    const mailRow = card.lastChild;
    while (mailRow.firstChild) mailRow.removeChild(mailRow.firstChild);
    mailRow.appendChild(h("span", { class: "lbl" }, "Admin mail"));
    mailRow.appendChild(mailPill(sent, it.mail && it.mail.sent_at));

    // actions
    card.appendChild(h("div", { class: "wc-actions" },
      h("button", {
        class: "btn btn-sm btn-ghost",
        onclick: () => sendMail(it.ip),
      }, sent ? "Re-send" : "Mail admin"),
      h("button", {
        class: "btn btn-sm btn-safe",
        onclick: () => markSafe(it.ip),
      }, "Mark safe"),
      h("a", {
        class: "btn btn-sm btn-ghost",
        href: `/early-prediction?ip=${encodeURIComponent(it.ip)}`,
      }, "Inspect"),
      h("button", {
        class: "btn btn-sm btn-danger",
        onclick: () => banIp(it.ip),
      }, "Ban now"),
    ));

    return card;
  }

  function render(items) {
    const root = document.getElementById("wl-list");
    if (!root) return;
    while (root.firstChild) root.removeChild(root.firstChild);

    if (!items.length) {
      root.appendChild(h("div", { class: "empty" },
        h("div", { class: "icon" }, "∅"),
        "No active warnings. The detector has not flagged any IPs.",
      ));
      return;
    }

    const grid = h("div", { class: "watch-grid" });
    items.forEach(it => grid.appendChild(renderCard(it)));
    root.appendChild(grid);
  }

  /* ---------- Real-time stream via SSE ----------
   * Append an event to the per-IP stream so each card ticks live.
   */
  function pushEvent(alert) {
    if (!alert || !alert.ip) return;
    if (!streams.has(alert.ip)) streams.set(alert.ip, []);
    const list = streams.get(alert.ip);
    const ts = (alert.timestamp ? fmt.time(alert.timestamp).substring(11, 19) : "--:--:--");
    const level = (alert.alert_level || "").toLowerCase();
    const summary =
      alert.alert_level === "CRITICAL"
        ? `CRITICAL · score ${fmt.score(alert.ewma_score)} · ${alert.total_fails} fails`
        : alert.alert_level === "WARNING"
          ? `warning · score ${fmt.score(alert.ewma_score)} · ${alert.total_fails} fails`
          : `event · score ${fmt.score(alert.ewma_score)}`;
    list.unshift({ t: ts, m: summary, level });
    while (list.length > MAX_STREAM) list.pop();
  }

  async function sendMail(ip) {
    try {
      await API.sendMail(ip, "WARNING");
      toast(`Mail dispatched to admin for ${ip}`, "cold");
      load();
    } catch (e) { toast("Mail failed: " + e.message, "hot"); }
  }

  async function banIp(ip) {
    if (!confirm(`Ban ${ip}?\n\nThis writes to the action ledger and calls fail2ban-client in production.`)) return;
    try {
      await API.ban(ip, "manual escalation from watchlist");
      toast(`${ip} has been banned`, "hot");
      load();
    } catch (e) { toast("Ban failed: " + e.message, "hot"); }
  }

  async function markSafe(ip) {
    if (!confirm(`Mark ${ip} as safe? The detector still tracks this IP independently.`)) return;
    try {
      await API.markSafe(ip, "admin override");
      toast(`${ip} marked safe`, "cold");
      load();
    } catch (e) { toast("Mark-safe failed: " + e.message, "hot"); }
  }

  document.addEventListener("DOMContentLoaded", () => {
    load();
    document.getElementById("btn-refresh")?.addEventListener("click", load);
    document.getElementById("search")?.addEventListener("input", (e) => {
      searchQuery = e.target.value;
      render(filterRows(lastData));
    });

    sseStream("/api/alerts/stream", {
      snapshot: (d) => {
        (d.latest || []).forEach(pushEvent);
      },
      delta: (d) => {
        (d.new || []).forEach(pushEvent);
        // Refresh to pull latest metrics; keeps streams in sync with server state
        load();
      },
      ping: () => {},
    });

    setInterval(load, 5000);     // tighter refresh for live demo
  });
})();
