(function () {
  var PARAM = "?_g=(filters:!(),refreshInterval:(pause:!f,value:10000),time:(from:now-24h%2Fh,to:now))";
  var tabs = [
    { icon: "📊", label: "Tong quan",        id: "sshai-overview" },
    { icon: "🔍", label: "Phan tich hanh vi", id: "sshai-analysis" },
    { icon: "📋", label: "Danh sach IP",      id: "sshai-iplist"   }
  ];

  var CSS_ID  = "sshai-nav-style";
  var NAV_ID  = "sshai-nav";

  var CSS = [
    "#sshai-nav{",
      "position:fixed;top:0;left:0;right:0;",
      "height:42px;",
      "background:#0f172a;",
      "border-bottom:2px solid #1e3a5f;",
      "display:flex;align-items:center;justify-content:center;gap:8px;",
      "z-index:999999;",
      "font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;",
      "box-shadow:0 2px 12px rgba(0,0,0,.6);",
    "}",
    "#sshai-nav-label{",
      "color:#64748b;font-size:12px;font-weight:600;",
      "letter-spacing:.8px;text-transform:uppercase;margin-right:4px;",
    "}",
    ".sshai-tab-btn{",
      "display:inline-flex;align-items:center;gap:6px;",
      "padding:6px 16px;border-radius:6px;",
      "color:#94a3b8;text-decoration:none;font-size:13px;font-weight:500;",
      "border:1px solid transparent;",
      "transition:all .15s;white-space:nowrap;",
      "cursor:pointer;",
    "}",
    ".sshai-tab-btn:hover{",
      "background:#1e3a5f;color:#38bdf8;border-color:#38bdf8;",
    "}",
    ".sshai-tab-btn.active{",
      "background:#1e3a5f;color:#38bdf8;border-color:#38bdf8;",
    "}",
    /* Push Kibana content down so it's not hidden under the nav bar */
    "body{padding-top:42px!important;}",
    ".kbnAppWrapper,#kibana-body,[data-test-subj='kbnAppContainer']{padding-top:42px!important;box-sizing:border-box!important;}",
    ".dshDashboardViewport,[data-test-subj='dashboardViewport']{margin-top:8px!important;}",
    ".euiHeader.euiHeader--fixed{top:42px!important;}",
  ].join("");

  function getCurrentDashId() {
    var h = window.location.hash || "";
    var m = h.match(/\/view\/([^?#]+)/);
    return m ? m[1] : null;
  }

  function injectStyle() {
    if (document.getElementById(CSS_ID)) return;
    var s = document.createElement("style");
    s.id = CSS_ID;
    s.textContent = CSS;
    (document.head || document.documentElement).appendChild(s);
  }

  function buildNav() {
    var curId = getCurrentDashId();
    var nav = document.createElement("div");
    nav.id = NAV_ID;

    var label = document.createElement("span");
    label.id = "sshai-nav-label";
    label.textContent = "🛡 SSH AI:";
    nav.appendChild(label);

    tabs.forEach(function (t) {
      var a = document.createElement("a");
      a.className = "sshai-tab-btn" + (curId === t.id ? " active" : "");
      a.href = "/app/dashboards#/view/" + t.id + PARAM;
      a.innerHTML = t.icon + " " + t.label;
      nav.appendChild(a);
    });

    return nav;
  }

  function inject() {
    if (document.getElementById(NAV_ID)) return;
    injectStyle();
    var nav = buildNav();
    (document.body || document.documentElement).appendChild(nav);
  }

  /* Re-inject whenever Kibana's React removes our element */
  function startWatcher() {
    var observer = new MutationObserver(function () {
      inject();
    });
    observer.observe(document.documentElement, {
      childList: true,
      subtree: true
    });
  }

  /* Also update active tab when hash changes (SPA navigation) */
  window.addEventListener("hashchange", function () {
    var nav = document.getElementById(NAV_ID);
    if (!nav) return;
    var curId = getCurrentDashId();
    nav.querySelectorAll(".sshai-tab-btn").forEach(function (a, i) {
      if (tabs[i].id === curId) {
        a.classList.add("active");
      } else {
        a.classList.remove("active");
      }
    });
  });

  function init() {
    inject();
    startWatcher();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
