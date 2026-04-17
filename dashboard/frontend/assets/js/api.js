/* CYBERSEC SENTINEL — API client + safe DOM helpers */

/* ---------- HTML escape ---------- */
function esc(s) {
  if (s == null) return "";
  return String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/* ---------- Tiny DOM builder (h(tag, attrs, ...children)) ---------- */
function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v == null || v === false) continue;
      if (k === "class")        el.className = v;
      else if (k === "html")    el.textContent = ""; // will set below
      else if (k === "text")    el.textContent = v;
      else if (k === "data")    Object.entries(v).forEach(([dk, dv]) => el.dataset[dk] = dv);
      else if (k === "style" && typeof v === "object") Object.assign(el.style, v);
      else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v);
    }
  }
  for (const c of children.flat()) {
    if (c == null || c === false) continue;
    if (typeof c === "string" || typeof c === "number") el.appendChild(document.createTextNode(String(c)));
    else el.appendChild(c);
  }
  return el;
}

/* ---------- API ---------- */
const API = {
  base: "",

  async _fetch(path, opts) {
    const r = await fetch(this.base + path, {
      headers: { "Content-Type": "application/json" },
      credentials: "same-origin",
      ...opts,
    });
    if (r.status === 401 && !path.endsWith("/login") && !path.endsWith("/me")) {
      const next = encodeURIComponent(location.pathname + location.search);
      location.href = `/login?next=${next}`;
      throw new Error("redirecting to login");
    }
    if (!r.ok) {
      const text = await r.text().catch(() => "");
      throw new Error(`API ${r.status}: ${text || r.statusText}`);
    }
    if (r.headers.get("content-type")?.includes("application/json")) {
      return r.json();
    }
    return r.text();
  },

  health()        { return this._fetch("/api/health"); },
  runtime()       { return this._fetch("/api/runtime-config"); },
  overview()      { return this._fetch("/api/overview"); },
  alerts(limit = 100, level = null) {
    const q = new URLSearchParams({ limit });
    if (level) q.set("level", level);
    return this._fetch(`/api/alerts?${q}`);
  },
  ips(level = null) {
    const q = level ? `?level=${encodeURIComponent(level)}` : "";
    return this._fetch(`/api/ips${q}`);
  },
  ipDetail(ip)    { return this._fetch(`/api/ips/${encodeURIComponent(ip)}`); },

  thresholdConfig() { return this._fetch("/api/threshold/config"); },
  thresholdCurve(ewma = null) {
    const q = ewma != null ? `?ewma=${ewma}` : "";
    return this._fetch(`/api/threshold/curve${q}`);
  },
  thresholdExplain(ip) { return this._fetch(`/api/threshold/explain/${encodeURIComponent(ip)}`); },

  watchlist()     { return this._fetch("/api/watchlist"); },
  blocklist()     { return this._fetch("/api/blocklist"); },

  ban(ip, reason = "")     { return this._fetch("/api/actions/ban",   { method: "POST", body: JSON.stringify({ ip, reason }) }); },
  unban(ip, reason = "")   { return this._fetch("/api/actions/unban", { method: "POST", body: JSON.stringify({ ip, reason }) }); },
  markSafe(ip, reason = "") { return this._fetch("/api/actions/mark-safe", { method: "POST", body: JSON.stringify({ ip, reason }) }); },
  sendMail(ip, alert_level = "WARNING", recipient = "admin@local") {
    return this._fetch("/api/mail/send", { method: "POST", body: JSON.stringify({ ip, alert_level, recipient }) });
  },
  mailLog()       { return this._fetch("/api/mail/log"); },
  actionsLog()    { return this._fetch("/api/actions/log"); },

  reports()       { return this._fetch("/api/reports"); },
  reportGenerate(payload) {
    return this._fetch("/api/reports/generate", { method: "POST", body: JSON.stringify(payload) });
  },
};

/* ---------- Server-Sent Events ---------- */
function sseStream(path, handlers) {
  const src = new EventSource(path);
  let lastHeartbeat = Date.now();

  // Heartbeat indicator — pulses live-status if present
  function pingLiveStatus() {
    lastHeartbeat = Date.now();
    const el = document.getElementById("live-status");
    if (el) {
      el.classList.remove("blink-off");
      void el.offsetWidth;     // reflow
      el.classList.add("blink-off");
    }
  }

  for (const [evt, fn] of Object.entries(handlers)) {
    src.addEventListener(evt, (e) => {
      pingLiveStatus();
      try { fn(JSON.parse(e.data)); }
      catch (err) { console.error("SSE parse error", err); }
    });
  }
  src.addEventListener("error", () => {
    setStatus("Reconnecting…", "warn");
    const el = document.getElementById("live-status");
    if (el) el.textContent = "Reconnecting…";
  });
  src.addEventListener("open", () => {
    setStatus("Online", "ok");
    const el = document.getElementById("live-status");
    if (el) el.textContent = "Live";
  });

  // Watchdog: warn if no event in 10s (sse should ping every 2s)
  setInterval(() => {
    if (Date.now() - lastHeartbeat > 10000) {
      const el = document.getElementById("live-status");
      if (el) el.textContent = "Stalled?";
    }
  }, 5000);

  return src;
}

/* ---------- System status (header) ---------- */
function setStatus(text, kind = "ok") {
  const el = document.getElementById("system-status");
  if (!el) return;
  while (el.firstChild) el.removeChild(el.firstChild);
  const dot = document.createElement("span");
  dot.className = "pulse" + (kind === "ok" ? "" : " pulse-" + kind);
  el.appendChild(dot);
  el.appendChild(document.createTextNode(text));
  el.dataset.kind = kind;
}

/* ---------- Toast ---------- */
function toast(msg, kind = "ok", dur = 3500) {
  let root = document.getElementById("toast-root");
  if (!root) {
    root = document.createElement("div");
    root.id = "toast-root";
    document.body.appendChild(root);
  }
  const t = h("div", { class: `toast toast-${kind}` },
    h("span", { class: "pulse" + (kind === "ok" ? "" : " pulse-" + kind) }),
    String(msg),
  );
  root.appendChild(t);
  setTimeout(() => {
    t.style.opacity = "0";
    t.style.transform = "translateY(-4px)";
    t.style.transition = "all 0.25s";
    setTimeout(() => t.remove(), 300);
  }, dur);
}

/* ---------- Format helpers ---------- */
const fmt = {
  num: (n, d = 0) => (n == null || isNaN(n)) ? "—"
    : Number(n).toLocaleString(undefined, { minimumFractionDigits: d, maximumFractionDigits: d }),
  score: (n) => (n == null || isNaN(n)) ? "—" : Number(n).toFixed(4),
  pct: (n) => (n == null || isNaN(n)) ? "—" : (n * 100).toFixed(0) + "%",
  time: (ts) => {
    if (!ts) return "—";
    try { return new Date(ts).toISOString().replace("T", " ").substring(0, 19); }
    catch { return ts; }
  },
  rel: (ts) => {
    if (!ts) return "—";
    const d = new Date(ts);
    const s = (Date.now() - d.getTime()) / 1000;
    if (s < 60)    return Math.floor(s) + "s ago";
    if (s < 3600)  return Math.floor(s / 60) + "m ago";
    if (s < 86400) return Math.floor(s / 3600) + "h ago";
    return Math.floor(s / 86400) + "d ago";
  },
};

/* ---------- Badge element factory (returns DOM, not HTML) ---------- */
function badge(level) {
  const l = (level || "").toLowerCase();
  return h("span", { class: `badge ${l}` },
    h("span", { class: "dot" }),
    String(level || "—"),
  );
}
