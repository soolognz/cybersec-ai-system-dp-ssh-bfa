/* Sentinel · App shell — sidebar + topbar + footer */

/* ---------- Theme toggle (light default, persist to localStorage) ---------- */
(function applyThemeEarly() {
  // Run immediately to avoid FOUC. Default is "light".
  const stored = localStorage.getItem("sentinel-theme");
  const theme = stored === "dark" ? "dark" : "light";
  document.documentElement.setAttribute("data-theme", theme);
})();

function toggleTheme() {
  const cur  = document.documentElement.getAttribute("data-theme") || "light";
  const next = cur === "light" ? "dark" : "light";
  document.documentElement.setAttribute("data-theme", next);
  localStorage.setItem("sentinel-theme", next);
  // Redraw any open ECharts so they pick up new tooltip/text colors
  if (typeof echarts !== "undefined" && echarts.getInstanceByDom) {
    document.querySelectorAll("[_echarts_instance_]").forEach((el) => {
      const inst = echarts.getInstanceByDom(el);
      if (inst) inst.dispatchAction({ type: "restore" });
    });
  }
  // Update toggle icon
  const btn = document.getElementById("theme-toggle");
  if (btn) btn.firstChild && btn.replaceChild(themeIcon(next), btn.firstChild);
}

function themeIcon(theme) {
  const el = document.createElementNS(SVG_NS, "svg");
  el.setAttribute("viewBox", "0 0 24 24");
  el.setAttribute("width", "16");
  el.setAttribute("height", "16");
  el.setAttribute("fill", "none");
  el.setAttribute("stroke", "currentColor");
  el.setAttribute("stroke-width", "1.7");
  el.setAttribute("stroke-linecap", "round");
  el.setAttribute("stroke-linejoin", "round");
  if (theme === "dark") {
    // Sun (in dark mode → click to switch to light)
    const c = document.createElementNS(SVG_NS, "circle");
    c.setAttribute("cx", "12"); c.setAttribute("cy", "12"); c.setAttribute("r", "4");
    el.appendChild(c);
    const lines = document.createElementNS(SVG_NS, "path");
    lines.setAttribute("d", "M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41");
    el.appendChild(lines);
  } else {
    // Moon (in light mode → click to switch to dark)
    const p = document.createElementNS(SVG_NS, "path");
    p.setAttribute("d", "M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z");
    el.appendChild(p);
  }
  return el;
}

const NAV = [
  { route: "/",           label: "Overview",   icon: "overview" },
  { route: "/watchlist",  label: "Watchlist",  icon: "eye" },
  { route: "/blocklist",  label: "Blocklist",  icon: "shield" },
  { route: "/reports",    label: "Reports",    icon: "doc" },
];

const CRUMB = {
  "/":           ["Operations", "Overview"],
  "/watchlist":  ["Incidents",  "Watchlist"],
  "/blocklist":  ["Incidents",  "Blocklist"],
  "/reports":    ["Compliance", "Reports"],
};

/* Icon paths — safely built as DOM (no innerHTML) */
const ICON_PATHS = {
  overview: [
    ["path", { d: "M3 3h7v7H3zM14 3h7v5h-7zM14 11h7v10h-7zM3 14h7v7H3z" }],
  ],
  trend: [
    ["path", { d: "M3 17l6-6 4 4 8-8" }],
    ["path", { d: "M14 7h7v7" }],
  ],
  eye: [
    ["path", { d: "M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z" }],
    ["circle", { cx: "12", cy: "12", r: "3" }],
  ],
  shield: [
    ["path", { d: "M12 2l8 4v6c0 5-3.5 9-8 10-4.5-1-8-5-8-10V6l8-4z" }],
  ],
  chip: [
    ["rect", { x: "6", y: "6", width: "12", height: "12", rx: "1" }],
    ["path", { d: "M9 2v3M15 2v3M9 19v3M15 19v3M2 9h3M2 15h3M19 9h3M19 15h3" }],
  ],
  cube: [
    ["path", { d: "M12 2l9 5v10l-9 5-9-5V7z" }],
    ["path", { d: "M3 7l9 5 9-5M12 22V12" }],
  ],
  doc: [
    ["path", { d: "M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z" }],
    ["path", { d: "M14 2v6h6M8 13h8M8 17h8M8 9h4" }],
  ],
};

const SVG_NS = "http://www.w3.org/2000/svg";

function svg(name, cls) {
  const el = document.createElementNS(SVG_NS, "svg");
  el.setAttribute("viewBox", "0 0 24 24");
  el.setAttribute("fill", "none");
  el.setAttribute("stroke", "currentColor");
  el.setAttribute("stroke-width", "1.6");
  el.setAttribute("stroke-linecap", "round");
  el.setAttribute("stroke-linejoin", "round");
  if (cls) el.setAttribute("class", cls);
  for (const [tag, attrs] of (ICON_PATHS[name] || [])) {
    const child = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) child.setAttribute(k, v);
    el.appendChild(child);
  }
  return el;
}

function logoMark() {
  const el = document.createElementNS(SVG_NS, "svg");
  el.setAttribute("viewBox", "0 0 24 24");
  el.setAttribute("class", "icon-svg");
  el.setAttribute("width", "16");
  el.setAttribute("height", "16");
  const body = document.createElementNS(SVG_NS, "path");
  body.setAttribute("d", "M12 2l9 4v6c0 5-3.8 9-9 10-5.2-1-9-5-9-10V6l9-4z");
  body.setAttribute("fill", "currentColor");
  el.appendChild(body);
  const check = document.createElementNS(SVG_NS, "path");
  check.setAttribute("d", "M8.5 12.5l2.5 2.5 4.5-5");
  check.setAttribute("stroke", "#04161c");
  check.setAttribute("stroke-width", "2");
  check.setAttribute("fill", "none");
  check.setAttribute("stroke-linecap", "round");
  check.setAttribute("stroke-linejoin", "round");
  el.appendChild(check);
  return el;
}

function mountShell() {
  const route = document.body.dataset.route || "/";
  const app   = document.getElementById("app");
  if (!app) {
    console.error("[shell] #app element required");
    return;
  }

  const brandMark = h("div", { class: "mark" });
  brandMark.appendChild(logoMark());

  const rail = h("aside", { class: "rail" },
    h("div", { class: "rail-brand" },
      brandMark,
      h("div", null,
        h("div", { class: "name" }, "Sentinel"),
        h("div", { class: "sub" }, "SSH Defense"),
      ),
    ),
    h("nav", { class: "rail-nav" },
      h("div", { class: "rail-section" }, "Navigation"),
      ...NAV.map(n => {
        const a = h("a", {
          href: n.route,
          class: "rail-item" + (route === n.route ? " active" : ""),
        });
        a.appendChild(svg(n.icon, "ri-icon"));
        a.appendChild(h("span", { class: "ri-label" }, n.label));
        return a;
      }),
    ),
    h("div", { class: "rail-footer" },
      h("div", { class: "rail-threat lvl-low", id: "threat-rail" },
        h("span", { class: "t-dot" }),
        h("div", { class: "t-body" },
          h("div", { class: "t-label" }, "Threat level"),
          h("div", { class: "t-value", id: "threat-rail-value" }, "Low"),
        ),
      ),
    ),
  );

  const currentCrumb = CRUMB[route] || ["", ""];
  const topbar = h("header", { class: "topbar" },
    h("div", { class: "topbar-breadcrumb" },
      h("span", null, currentCrumb[0]),
      h("span", { class: "sep" }, "/"),
      h("span", { class: "current" }, currentCrumb[1]),
    ),
    h("div", { class: "topbar-meta" },
      h("div", { class: "chip" },
        h("span", { class: "lbl" }, "UTC+7"),
        h("span", { class: "val", id: "utc-clock" }, "--:--:--"),
      ),
      h("div", { class: "chip" },
        h("span", { class: "system-status", id: "system-status" },
          h("span", { class: "pulse" }),
          h("span", null, "Online"),
        ),
      ),
      (() => {
        const btn = h("button", {
          id: "theme-toggle",
          class: "topbar-icon-btn",
          title: "Toggle light/dark theme",
          onclick: toggleTheme,
        });
        btn.appendChild(themeIcon(document.documentElement.getAttribute("data-theme") || "light"));
        return btn;
      })(),
      h("div", {
        class: "topbar-user",
        id: "topbar-user",
        onclick: doLogout,
        title: "Click to sign out",
      },
        h("span", { class: "u-avatar", id: "u-avatar" }, "?"),
        h("span", { class: "u-name", id: "session-user" }, "—"),
      ),
    ),
  );

  const footbar = h("footer", { class: "footbar" },
    h("span", null, "Sentinel ", h("strong", null, "v2.0")),
    h("span", { class: "sep" }),
    h("span", null, h("strong", { id: "fb-host" }, "localhost")),
    h("div", { class: "footbar-spacer" }),
    h("span", { class: "fb-stat" }, "Events ", h("strong", { id: "fb-events" }, "—")),
    h("span", { class: "sep" }),
    h("span", { class: "fb-stat" }, "Warnings ", h("strong", { id: "fb-warn", class: "warn" }, "—")),
    h("span", { class: "sep" }),
    h("span", { class: "fb-stat" }, "Blocked ", h("strong", { id: "fb-block", class: "hot" }, "—")),
    h("span", { class: "sep" }),
    h("span", { class: "fb-stat", id: "fb-model" }, "Model —"),
  );

  const main = h("main", { class: "main", id: "main-region" });
  const board = h("div", { class: "main-board" });
  main.appendChild(board);
  const shell = h("div", { class: "shell" }, rail, topbar, main, footbar);

  document.body.insertBefore(shell, document.body.firstChild);
  board.appendChild(app);

  startClock();
  loadRuntime();
  pollFooterStats();
  setInterval(pollFooterStats, 8000);
}

function startClock() {
  const el = document.getElementById("utc-clock");
  if (!el) return;
  const tick = () => {
    el.textContent = new Date().toLocaleString("en-GB", {
      timeZone: "Asia/Ho_Chi_Minh",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    });
  };
  tick();
  setInterval(tick, 1000);
}

async function loadRuntime() {
  try {
    const cfg = await API.runtime();
    const model = cfg.model || "Iso. Forest";
    const modelEl = document.getElementById("model-name");
    if (modelEl) modelEl.textContent = model;
    const fbModel = document.getElementById("fb-model");
    if (fbModel) fbModel.textContent = "Model " + model;

    const ewmaEl = document.getElementById("ewma-status");
    if (ewmaEl && cfg.ewma_alpha) ewmaEl.textContent = `α=${cfg.ewma_alpha}`;

    const host = document.getElementById("fb-host");
    if (host) host.textContent = location.host;

    const me = await API._fetch("/api/me").catch(() => ({}));
    const u  = document.getElementById("session-user");
    const av = document.getElementById("u-avatar");
    if (me.user) {
      if (u)  u.textContent  = me.user;
      if (av) av.textContent = (me.user[0] || "?").toUpperCase();
    }
    setStatus("Online", "ok");
  } catch (e) {
    console.error(e);
    setStatus("Offline", "hot");
  }
}

async function doLogout() {
  try { await fetch("/api/logout", { method: "POST" }); } catch (e) { /* ignore */ }
  location.href = "/login";
}

async function pollFooterStats() {
  try {
    const o = await API.overview();
    const ev = document.getElementById("fb-events");
    const wn = document.getElementById("fb-warn");
    const bl = document.getElementById("fb-block");
    if (ev) ev.textContent = String(o.kpi?.total_events_24h ?? "—");
    if (wn) wn.textContent = String(o.kpi?.active_warnings ?? "—");
    if (bl) bl.textContent = String(o.kpi?.blocked ?? "—");

    const t = document.getElementById("threat-rail");
    if (t) {
      t.classList.remove("lvl-low", "lvl-med", "lvl-high", "lvl-crit");
      const lvl = (o.kpi?.threat_level || "LOW").toUpperCase();
      const map = { LOW: "lvl-low", MEDIUM: "lvl-med", HIGH: "lvl-high", CRITICAL: "lvl-crit" };
      const niceMap = { LOW: "Low", MEDIUM: "Medium", HIGH: "High", CRITICAL: "Critical" };
      t.classList.add(map[lvl] || "lvl-low");
      const lvlEl = document.getElementById("threat-rail-value");
      if (lvlEl) lvlEl.textContent = niceMap[lvl] || "Low";
    }
    setStatus("Online", "ok");
  } catch (e) {
    setStatus("Reconnecting…", "warn");
  }
}

document.addEventListener("DOMContentLoaded", mountShell);
