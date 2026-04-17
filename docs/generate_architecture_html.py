#!/usr/bin/env python3
"""
SSH-AI System Architecture Diagram - Professional single-page HTML.
White background. Pipelines run VERTICAL. Overall hybrid layout.
"""
import os

OUTPUT_DIR = "/opt/ssh-ai"

HTML = r'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SSH-AI System Architecture</title>
<style>
:root {
  --bg: #ffffff;
  --bg2: #f6f8fa;
  --border: #d0d7de;
  --border-light: #e8ecf0;
  --text: #1f2328;
  --text-dim: #656d76;
  --text-bright: #0d1117;

  --blue: #0969da;    --blue-bg: #ddf4ff;   --blue-bd: #54aeff;
  --orange: #bf5700;  --orange-bg: #fff1e5; --orange-bd: #d4a072;
  --purple: #6e40c9;  --purple-bg: #fbefff; --purple-bd: #c297ff;
  --green: #1a7f37;   --green-bg: #dafbe1;  --green-bd: #4ac26b;
  --red: #cf222e;     --red-bg: #ffebe9;    --red-bd: #ff8182;
  --cyan: #0c7d9d;    --cyan-bg: #ddf4ff;   --cyan-bd: #56d4dd;
  --pink: #bf3989;    --pink-bg: #ffeff7;   --pink-bd: #f778ba;
  --indigo: #0550ae;  --indigo-bg: #ddf4ff; --indigo-bd: #6cb6ff;
}

* { margin:0; padding:0; box-sizing:border-box; }
html, body {
  width:100vw; height:100vh; overflow:hidden;
  font-family: 'Segoe UI', -apple-system, 'Helvetica Neue', Arial, sans-serif;
  background: var(--bg);
  color: var(--text);
}

.page {
  width:100vw; height:100vh;
  display:flex; flex-direction:column;
  overflow:hidden;
}

/* ═══════ HEADER ═══════ */
header {
  flex-shrink:0;
  display:flex; align-items:center; justify-content:space-between;
  padding: 7px 24px;
  background: var(--bg2);
  border-bottom: 1px solid var(--border);
}
.h-left { display:flex; align-items:center; gap:11px; }
.logo {
  width:36px; height:36px; border-radius:9px;
  background: linear-gradient(135deg, #0969da, #6e40c9);
  display:flex; align-items:center; justify-content:center;
  font-size:12px; color:#fff; font-weight:800;
  box-shadow: 0 1px 4px rgba(9,105,218,0.25);
}
.h-title { font-size:15px; font-weight:700; color:var(--text-bright); }
.h-sub { font-size:10px; color:var(--text-dim); }
.tags { display:flex; gap:5px; }
.tag {
  padding:2px 8px; border-radius:10px;
  font-size:9px; font-weight:600; letter-spacing:0.3px;
  text-transform:uppercase; border:1px solid; background:#fff;
}

/* ═══════ BODY ═══════ */
.body {
  flex:1; min-height:0;
  padding: 8px 14px 6px 14px;
}

.sys {
  width:100%; height:100%;
  border: 2px solid var(--blue-bd);
  border-radius: 14px;
  background: var(--bg);
  display: flex; flex-direction: column;
  padding: 8px 10px 8px 10px;
  gap: 5px;
  position: relative;
}
.sys-label {
  position:absolute; top:-10px; left:20px;
  background: var(--bg); padding: 0 10px;
  font-size:10px; font-weight:700; color:var(--blue);
  letter-spacing: 0.6px; text-transform: uppercase;
}

/* ═══════ ROWS ═══════ */
.row {
  display:flex; gap:6px; align-items:stretch;
  min-height:0;
}
.row-grow { flex:1; }

/* ═══════ VERTICAL ARROW DIVIDER ═══════ */
.vdiv {
  display:flex; align-items:center; justify-content:center;
  height:14px; flex-shrink:0;
  gap:20px;
}
.va { display:flex; flex-direction:column; align-items:center; }
.va-line { width:2px; height:5px; border-radius:1px; }
.va-tri { width:0;height:0; border-left:4px solid transparent; border-right:4px solid transparent; }
.va-lbl { font-size:8px; font-weight:600; white-space:nowrap; margin-top:0; }

/* ═══════ CLUSTER ═══════ */
.cl {
  border-radius:10px; border:1.5px solid;
  padding: 6px 9px 8px 9px;
  display:flex; flex-direction:column;
  gap:4px; min-width:0; position:relative;
}
.ct {
  font-size:10px; font-weight:700;
  letter-spacing:0.5px; text-transform:uppercase;
  line-height:1.1;
}
.cs { font-size:8.5px; font-weight:400; color:var(--text-dim); margin-top:-2px; }

/* ═══════ NODE ═══════ */
.n {
  border-radius:8px; border:1.2px solid;
  padding:5px 9px; display:flex; align-items:center; gap:8px;
  background:#fff;
}
.ni { font-size:18px; line-height:1; flex-shrink:0; }
.nn { font-size:12px; font-weight:700; line-height:1.2; white-space:nowrap; }
.nd { font-size:9.5px; color:var(--text-dim); line-height:1.2; white-space:nowrap; }

/* Node small */
.ns { padding:4px 8px; }
.ns .ni { font-size:15px; }
.ns .nn { font-size:11px; }
.ns .nd { font-size:8.5px; }

/* Person node */
.np { border-radius:18px; padding:6px 10px; }

/* Step badge */
.sb {
  display:inline-flex; align-items:center; justify-content:center;
  width:20px; height:20px; border-radius:5px;
  font-size:9.5px; font-weight:800; flex-shrink:0; color:#fff;
}

/* ═══════ VERTICAL FLOW (pipeline) ═══════ */
.vflow {
  display:flex; flex-direction:column;
  gap:3px; flex:1;
}
.vflow .n, .vflow .ns { width:100%; }

/* Small vertical arrow inside vflow */
.varr {
  display:flex; align-items:center; justify-content:center;
  height:10px; flex-shrink:0;
}
.varr svg { width:10px; height:10px; }

/* ═══════ HORIZONTAL ARROW ═══════ */
.harr {
  display:flex; align-items:center; justify-content:center;
  flex-shrink:0; width:24px;
}
.harr svg { width:18px; height:10px; }
.harr-lbl { font-size:7.5px; font-weight:600; text-align:center; line-height:1; }

/* ═══════ COLOR THEMES ═══════ */
.cl-input { background:var(--blue-bg); border-color:var(--blue-bd); }
.cl-input .ct { color:var(--blue); }
.n-atk { background:var(--red-bg); border-color:var(--red-bd); }
.n-atk .nn { color:var(--red); }
.n-usr { background:var(--green-bg); border-color:var(--green-bd); }
.n-usr .nn { color:var(--green); }

.cl-ssh { background:var(--orange-bg); border-color:var(--orange-bd); }
.cl-ssh .ct { color:var(--orange); }
.n-ssh { background:#fff; border-color:var(--orange-bd); }
.n-ssh .nn { color:var(--orange); }
.n-log { background:#fff; border-color:#d4a072; }
.n-log .nn { color:#9a6700; }

.cl-ml { background:var(--purple-bg); border-color:var(--purple-bd); }
.cl-ml .ct { color:var(--purple); }
.n-step { background:#fff; border-color:var(--purple-bd); }
.n-step .nn { color:var(--purple); }

.cl-mod { background:var(--indigo-bg); border-color:var(--indigo-bd); }
.cl-mod .ct { color:var(--indigo); }
.n-mod { background:#fff; border-color:var(--indigo-bd); }
.n-mod .nn { color:var(--indigo); }

.cl-eng { background:var(--green-bg); border-color:var(--green-bd); }
.cl-eng .ct { color:var(--green); }
.n-eng { background:#fff; border-color:var(--green-bd); }
.n-eng .nn { color:var(--green); }
.n-eng-hl { background:#ecfdf0; border-color:#4ac26b; }
.n-eng-hl .nn { color:#116329; }

.cl-rsp { background:var(--red-bg); border-color:var(--red-bd); }
.cl-rsp .ct { color:var(--red); }
.n-rsp { background:#fff; border-color:var(--red-bd); }
.n-rsp .nn { color:var(--red); }

.cl-elk { background:var(--cyan-bg); border-color:var(--cyan-bd); }
.cl-elk .ct { color:var(--cyan); }
.n-elk { background:#fff; border-color:var(--cyan-bd); }
.n-elk .nn { color:var(--cyan); }

.cl-acc { background:var(--pink-bg); border-color:var(--pink-bd); }
.cl-acc .ct { color:var(--pink); }
.n-acc { background:#fff; border-color:var(--pink-bd); }
.n-acc .nn { color:var(--pink); }

/* ═══════ FOOTER ═══════ */
footer {
  flex-shrink:0;
  display:flex; align-items:center; justify-content:space-between;
  padding: 5px 24px;
  background: var(--bg2);
  border-top: 1px solid var(--border);
  font-size:9px; color:var(--text-dim);
}
.fl { display:flex; gap:14px; }
.fg { display:flex; align-items:center; gap:4px; }
.fd { width:8px; height:8px; border-radius:50%; }
.fr { font-size:8.5px; color:#8c959f; max-width:520px; text-align:right; }
</style>
</head>
<body>
<div class="page">

<!-- ═══════ HEADER ═══════ -->
<header>
  <div class="h-left">
    <div class="logo">SSH</div>
    <div>
      <div class="h-title">SSH-AI: Intelligent Brute-Force Detection System</div>
      <div class="h-sub">System Architecture Diagram &mdash; Capstone Project &mdash; Real-time Anomaly Detection with Machine Learning</div>
    </div>
  </div>
  <div class="tags">
    <span class="tag" style="color:var(--blue);border-color:var(--blue-bd)">Python 3.12</span>
    <span class="tag" style="color:var(--purple);border-color:var(--purple-bd)">scikit-learn</span>
    <span class="tag" style="color:var(--cyan);border-color:var(--cyan-bd)">ELK 8.12</span>
    <span class="tag" style="color:var(--indigo);border-color:var(--indigo-bd)">Docker</span>
    <span class="tag" style="color:var(--orange);border-color:var(--orange-bd)">Ubuntu 24.04</span>
  </div>
</header>

<!-- ═══════ BODY ═══════ -->
<div class="body">
<div class="sys">
  <div class="sys-label">VPS &bull; Ubuntu 24.04 &bull; Kernel 6.8.0 &bull; <YOUR_VPS_PUBLIC_IP></div>

  <!-- ═══════ ROW 1: INPUT ═══════ -->
  <div class="row" style="flex:0 0 auto;">
    <!-- Data Sources -->
    <div class="cl cl-input" style="flex:0.55;">
      <div class="ct">Data Sources</div>
      <div class="n np n-atk">
        <span class="ni">&#9760;&#65039;</span>
        <div><div class="nn">Attacker</div><div class="nd">SSH Brute-force attack</div></div>
      </div>
      <div class="n np n-usr">
        <span class="ni">&#128100;</span>
        <div><div class="nn">Legitimate User</div><div class="nd">Normal SSH login</div></div>
      </div>
    </div>

    <!-- Arrow -->
    <div class="harr" style="flex-direction:column;gap:2px;">
      <svg viewBox="0 0 18 10"><line x1="0" y1="5" x2="13" y2="5" stroke="var(--text-dim)" stroke-width="1.5"/><polygon points="12,2 18,5 12,8" fill="var(--text-dim)"/></svg>
      <div class="harr-lbl" style="color:var(--text-dim)">SSH conn</div>
    </div>

    <!-- SSH Server -->
    <div class="cl cl-ssh" style="flex:0.55;">
      <div class="ct">SSH Server</div>
      <div class="n n-ssh">
        <span class="ni">&#128274;</span>
        <div><div class="nn">OpenSSH Server</div><div class="nd">Port 22 &bull; sshd &bull; RFC 4252</div></div>
      </div>
      <div class="varr"><svg viewBox="0 0 10 10"><line x1="5" y1="0" x2="5" y2="7" stroke="var(--orange)" stroke-width="1.5"/><polygon points="2.5,6 5,10 7.5,6" fill="var(--orange)"/></svg></div>
      <div class="n n-log">
        <span class="ni">&#128196;</span>
        <div><div class="nn">/var/log/auth.log</div><div class="nd">SSH authentication events (syslog)</div></div>
      </div>
    </div>

    <!-- Spacer to balance -->
    <div style="flex:2.4;"></div>
  </div>

  <!-- ═══════ ARROW ROW 1→2 ═══════ -->
  <div class="vdiv">
    <div style="flex:0.55;"></div>
    <div style="flex:0.55;"></div>
    <div class="va">
      <div class="va-line" style="background:var(--purple);"></div>
      <div class="va-tri" style="border-top:5px solid var(--purple);"></div>
      <div class="va-lbl" style="color:var(--purple);">train data (offline)</div>
    </div>
    <div style="flex:0.2;"></div>
    <div class="va">
      <div class="va-line" style="background:var(--green);height:5px;"></div>
      <div class="va-tri" style="border-top:5px solid var(--green);"></div>
      <div class="va-lbl" style="color:var(--green);">tail -f (real-time)</div>
    </div>
    <div style="flex:1.5;"></div>
  </div>

  <!-- ═══════ ROW 2: PROCESSING (3 vertical pipelines side by side) ═══════ -->
  <div class="row row-grow">

    <!-- ML Training Pipeline (VERTICAL) -->
    <div class="cl cl-ml" style="flex:1;">
      <div class="ct">ML Training Pipeline</div>
      <div class="cs">Offline &bull; Python 3.12 &bull; scikit-learn</div>
      <div class="vflow">
        <div class="n ns n-step">
          <span class="sb" style="background:var(--purple);">01</span>
          <div><div class="nn">Parse &amp; Label</div><div class="nd">Regex parser &bull; honeypot + simulation logs</div></div>
        </div>
        <div class="varr"><svg viewBox="0 0 10 10"><polygon points="2.5,1 5,9 7.5,1" fill="var(--purple)" opacity="0.4"/></svg></div>
        <div class="n ns n-step">
          <span class="sb" style="background:var(--purple);">02</span>
          <div><div class="nn">Feature Engineering</div><div class="nd">19 features &bull; 2-min window &bull; cumulative</div></div>
        </div>
        <div class="varr"><svg viewBox="0 0 10 10"><polygon points="2.5,1 5,9 7.5,1" fill="var(--purple)" opacity="0.4"/></svg></div>
        <div class="n ns n-step">
          <span class="sb" style="background:var(--purple);">03</span>
          <div><div class="nn">Train &amp; Evaluate</div><div class="nd">Isolation Forest &bull; OC-SVM &bull; LOF &bull; 5-phase</div></div>
        </div>
        <div class="varr"><svg viewBox="0 0 10 10"><polygon points="2.5,1 5,9 7.5,1" fill="var(--purple)" opacity="0.4"/></svg></div>
        <div style="display:flex;gap:4px;">
          <div class="n ns n-step" style="flex:1;">
            <span class="sb" style="background:var(--purple);">04</span>
            <div><div class="nn">Charts</div><div class="nd">ROC &bull; PR &bull; CM</div></div>
          </div>
          <div class="n ns n-step" style="flex:1.2;">
            <span class="sb" style="background:var(--purple);">05</span>
            <div><div class="nn">Dynamic Threshold</div><div class="nd">EWMA &bull; Adaptive &bull; 3-tier</div></div>
          </div>
        </div>
      </div>
    </div>

    <!-- Arrow Pipeline → Models -->
    <div class="harr" style="flex-direction:column;gap:2px;">
      <svg viewBox="0 0 18 10"><line x1="0" y1="5" x2="13" y2="5" stroke="var(--indigo)" stroke-width="1.5" stroke-dasharray="3,2"/><polygon points="12,2 18,5 12,8" fill="var(--indigo)"/></svg>
      <div class="harr-lbl" style="color:var(--indigo)">.pkl</div>
    </div>

    <!-- Trained Models -->
    <div class="cl cl-mod" style="flex:0.7;">
      <div class="ct">Trained Models</div>
      <div class="cs">Serialized artifacts (.pkl + .json)</div>
      <div class="vflow">
        <div class="n ns n-mod">
          <span class="ni">&#129504;</span>
          <div><div class="nn">Isolation Forest</div><div class="nd">Best model &bull; Liu et al. 2008</div></div>
        </div>
        <div class="n ns n-mod">
          <span class="ni">&#128200;</span>
          <div><div class="nn">StandardScaler</div><div class="nd">Feature normalization</div></div>
        </div>
        <div class="n ns n-mod">
          <span class="ni">&#9881;&#65039;</span>
          <div><div class="nn">Threshold Config</div><div class="nd">EWMA params &bull; quantiles &bull; alpha</div></div>
        </div>
      </div>
    </div>

    <!-- Arrow Models → Engine -->
    <div class="harr" style="flex-direction:column;gap:2px;">
      <svg viewBox="0 0 18 10"><line x1="0" y1="5" x2="13" y2="5" stroke="var(--green)" stroke-width="1.5"/><polygon points="12,2 18,5 12,8" fill="var(--green)"/></svg>
      <div class="harr-lbl" style="color:var(--green)">predict</div>
    </div>

    <!-- Real-Time Detection Engine (VERTICAL) -->
    <div class="cl cl-eng" style="flex:1;">
      <div class="ct">Real-Time Detection Engine</div>
      <div class="cs">06_realtime_monitor.py &bull; tail -f auth.log</div>
      <div class="vflow">
        <div class="n ns n-eng">
          <span class="ni">&#128269;</span>
          <div><div class="nn">Log Parser</div><div class="nd">ISO 8601 + Syslog regex &bull; event extraction</div></div>
        </div>
        <div class="varr"><svg viewBox="0 0 10 10"><polygon points="2.5,1 5,9 7.5,1" fill="var(--green)" opacity="0.4"/></svg></div>
        <div class="n ns n-eng">
          <span class="ni">&#9881;&#65039;</span>
          <div><div class="nn">Feature Extractor</div><div class="nd">19 features &bull; 2-min sliding window</div></div>
        </div>
        <div class="varr"><svg viewBox="0 0 10 10"><polygon points="2.5,1 5,9 7.5,1" fill="var(--green)" opacity="0.4"/></svg></div>
        <div class="n ns n-eng-hl">
          <span class="ni">&#9888;&#65039;</span>
          <div><div class="nn">EWMA Detector</div><div class="nd">Dynamic threshold &bull; anomaly scoring</div></div>
        </div>
        <div class="varr"><svg viewBox="0 0 10 10"><polygon points="2.5,1 5,9 7.5,1" fill="var(--green)" opacity="0.4"/></svg></div>
        <div class="n ns n-eng">
          <span class="ni">&#128272;</span>
          <div><div class="nn">Adaptive Trust</div><div class="nd">Per-IP trust scoring &bull; decay &bull; gain</div></div>
        </div>
        <div class="varr"><svg viewBox="0 0 10 10"><polygon points="2.5,1 5,9 7.5,1" fill="var(--green)" opacity="0.4"/></svg></div>
        <div class="n ns n-eng-hl">
          <span class="ni">&#127919;</span>
          <div><div class="nn">Classifier</div><div class="nd">NORMAL &bull; WARNING &bull; ATTACK</div></div>
        </div>
      </div>
    </div>

    <!-- Arrow Engine → Outputs -->
    <div class="harr" style="flex-direction:column;gap:6px;">
      <div style="display:flex;flex-direction:column;align-items:center;gap:1px;">
        <svg width="18" height="10" viewBox="0 0 18 10"><line x1="0" y1="5" x2="13" y2="5" stroke="var(--red)" stroke-width="2"/><polygon points="12,2 18,5 12,8" fill="var(--red)"/></svg>
        <div class="harr-lbl" style="color:var(--red)">alert</div>
      </div>
      <div style="height:12px;"></div>
      <div style="display:flex;flex-direction:column;align-items:center;gap:1px;">
        <svg width="18" height="10" viewBox="0 0 18 10"><line x1="0" y1="5" x2="13" y2="5" stroke="var(--cyan)" stroke-width="1.5"/><polygon points="12,2 18,5 12,8" fill="var(--cyan)"/></svg>
        <div class="harr-lbl" style="color:var(--cyan)">events</div>
      </div>
    </div>

    <!-- OUTPUT COLUMN: Response + ELK + Access stacked vertically -->
    <div style="flex:1; display:flex; flex-direction:column; gap:5px; min-height:0;">

      <!-- Automated Response -->
      <div class="cl cl-rsp" style="flex:0.6;">
        <div class="ct">Automated Response</div>
        <div class="vflow">
          <div class="n ns n-rsp">
            <span class="ni">&#128721;</span>
            <div><div class="nn">Fail2Ban</div><div class="nd">sshd-ai jail &bull; CRITICAL filter</div></div>
          </div>
          <div class="varr"><svg viewBox="0 0 10 10"><polygon points="2.5,1 5,9 7.5,1" fill="var(--red)" opacity="0.4"/></svg></div>
          <div class="n ns n-rsp">
            <span class="ni">&#128737;&#65039;</span>
            <div><div class="nn">nftables Firewall</div><div class="nd">IP ban &bull; counter &bull; feedback &#8594; SSH</div></div>
          </div>
        </div>
      </div>

      <!-- ELK Stack (VERTICAL) -->
      <div class="cl cl-elk" style="flex:1;">
        <div class="ct">ELK Stack <span class="cs">&mdash; Docker Compose</span></div>
        <div class="vflow">
          <div class="n ns n-elk">
            <span class="ni">&#128196;</span>
            <div><div class="nn">JSONL Logs</div><div class="nd">es_events.jsonl &bull; alerts.jsonl</div></div>
          </div>
          <div class="varr"><svg viewBox="0 0 10 10"><polygon points="2.5,1 5,9 7.5,1" fill="var(--cyan)" opacity="0.4"/></svg></div>
          <div class="n ns n-elk">
            <span class="ni">&#9881;</span>
            <div><div class="nn">Logstash</div><div class="nd">Parse &bull; GeoIP enrichment &bull; Transform</div></div>
          </div>
          <div class="varr"><svg viewBox="0 0 10 10"><polygon points="2.5,1 5,9 7.5,1" fill="var(--cyan)" opacity="0.4"/></svg></div>
          <div class="n ns n-elk">
            <span class="ni">&#128269;</span>
            <div><div class="nn">Elasticsearch</div><div class="nd">v8.12 &bull; Index &bull; Search &bull; Aggregation</div></div>
          </div>
          <div class="varr"><svg viewBox="0 0 10 10"><polygon points="2.5,1 5,9 7.5,1" fill="var(--cyan)" opacity="0.4"/></svg></div>
          <div class="n ns n-elk">
            <span class="ni">&#128202;</span>
            <div><div class="nn">Kibana Dashboard</div><div class="nd">v8.12 &bull; Real-time visualization</div></div>
          </div>
        </div>
      </div>

      <!-- Web Access -->
      <div class="cl cl-acc" style="flex:0.45;">
        <div class="ct">Web Access</div>
        <div style="display:flex;gap:4px;">
          <div class="n ns n-acc" style="flex:1;">
            <span class="ni">&#127760;</span>
            <div><div class="nn">Nginx Reverse Proxy</div><div class="nd">:8443 &bull; HTTP Basic Auth</div></div>
          </div>
          <div class="harr" style="width:16px;">
            <svg viewBox="0 0 14 10"><polygon points="3,2 11,5 3,8" fill="var(--pink)" opacity="0.5"/></svg>
          </div>
          <div class="n ns np n-acc" style="flex:0.7;">
            <span class="ni">&#128187;</span>
            <div><div class="nn">Admin</div><div class="nd">Dashboard viewer</div></div>
          </div>
        </div>
      </div>

    </div>

  </div>

</div>
</div>

<!-- ═══════ FOOTER ═══════ -->
<footer>
  <div class="fl">
    <div class="fg"><div class="fd" style="background:var(--purple)"></div>ML Pipeline (offline)</div>
    <div class="fg"><div class="fd" style="background:var(--green)"></div>Detection Engine (real-time)</div>
    <div class="fg"><div class="fd" style="background:var(--red)"></div>Automated Response</div>
    <div class="fg"><div class="fd" style="background:var(--cyan)"></div>ELK Monitoring</div>
    <div class="fg"><div class="fd" style="background:var(--orange)"></div>SSH Server</div>
    <div class="fg"><div class="fd" style="background:var(--indigo)"></div>Trained Models</div>
  </div>
  <div class="fr">
    Refs: Liu et al. (2008) Isolation Forest &bull; Sch&ouml;lkopf et al. (2001) OC-SVM &bull;
    Breunig et al. (2000) LOF &bull; Sperotto et al. (2010) Flow-based IDS &bull;
    Roberts (1959) EWMA &bull; RFC 4252 SSH Auth
  </div>
</footer>

</div>
</body>
</html>'''


if __name__ == '__main__':
    output_path = os.path.join(OUTPUT_DIR, "architecture_diagram.html")
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(HTML)
    print(f"Done! Output: {output_path}")
    print(f"File size: {os.path.getsize(output_path) / 1024:.1f} KB")
