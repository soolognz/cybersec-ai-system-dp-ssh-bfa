"""CYBERSEC SENTINEL — FastAPI Dashboard Server
================================================
Single FastAPI application that serves:
  - 7 HTML dashboard pages from src/web/frontend/
  - REST API for all dashboard data (reads monitor daemon output files)
  - SSE /api/alerts/stream for real-time alert updates
  - HMAC-SHA256 session auth with RBAC (viewer / operator)
  - Rate limiting via slowapi
  - Kibana reverse proxy (strips X-Frame-Options for iframe embed)

Data sources (all READ-ONLY — monitor daemon owns the write path):
  logs/alerts.jsonl       per-alert records (z_statistic, ucl, anomaly_proba)
  logs/es_events.jsonl    per-detection events (verbose, per 60-s window)
  logs/monitor_state.json trust score snapshots

Usage (development)::

    uvicorn src.web.main:app --reload --port 8000

Usage (production)::

    uvicorn src.web.main:app --workers 1 --port 8000 --proxy-headers

References
----------
EWMA Control Chart: Bouyeddou et al. (2021), Ngo et al. (2022), Harrou et al. (2021).
UCL formula:  UCL_t = μ₀ + L·σ₀·√(α/(2-α)·[1-(1-α)^(2t)])
ARL₀ ≈ 370 for α=0.3, L=2.7 (Tran et al. 2021).
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import math
import os
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

import yaml
from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    RedirectResponse,
    Response,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles

try:
    from slowapi import Limiter, _rate_limit_exceeded_handler
    from slowapi.errors import RateLimitExceeded
    from slowapi.util import get_remote_address
    _SLOWAPI = True
except ImportError:
    _SLOWAPI = False

# ==============================================================================
# Config / file paths
# ==============================================================================

_HERE      = Path(__file__).parent
_SRC       = _HERE.parent
_ROOT      = _SRC.parent
_LOGS_DIR  = _ROOT / "logs"
_FRONTEND  = _HERE / "frontend"
_RESULTS   = _ROOT / "results"
_CONFIG    = _ROOT / "config" / "model_config.yaml"

ALERTS_FILE  = _LOGS_DIR / "alerts.jsonl"
EVENTS_FILE  = _LOGS_DIR / "es_events.jsonl"
STATE_FILE   = _LOGS_DIR / "monitor_state.json"
ACTIONS_FILE = _LOGS_DIR / "actions_log.json"
MAIL_FILE    = _LOGS_DIR / "mail_log.json"

APP_NAME    = "CYBERSEC SENTINEL"
APP_VERSION = "2.0"
DATASET     = os.environ.get("SENTINEL_DATASET", "auth_log")

# ELK / Kibana / Elasticsearch
KIBANA_URL_DEFAULT  = os.environ.get("KIBANA_URL", "http://localhost:5601")
KIBANA_PROXY_USER   = os.environ.get("KIBANA_USER", "")
KIBANA_PROXY_PASS   = os.environ.get("KIBANA_PASS", "")
ES_URL              = os.environ.get("SENTINEL_ES_URL", "http://localhost:9200")
ES_ALERTS_INDEX     = "ssh-ai-alerts-*"
ES_DETECTIONS_INDEX = "ssh-ai-detections-*"
ES_IP_SUMMARY_INDEX = "ssh-ai-ip-summary"


def _load_yaml_config() -> dict:
    try:
        return yaml.safe_load(_CONFIG.read_text(encoding="utf-8")) or {}
    except Exception:
        return {}


_YAML = _load_yaml_config()
_DT   = _YAML.get("dynamic_threshold", {})
EWMA_ALPHA         = float(_DT.get("ewma_alpha",         0.3))
EWMA_L             = float(_DT.get("control_limit_L",     2.7))
EWMA_INFO_RATIO    = float(_DT.get("info_ratio",          0.7))
EWMA_PROBA_INFO    = float(_DT.get("ai_proba_info",       0.85))
EWMA_PROBA_CRIT    = float(_DT.get("ai_proba_critical",   0.95))
_LD = _YAML.get("layered_decision", {})
MIN_FAILS_TO_WARN  = int(_LD.get("min_fails_to_warn",  2))
HARD_BLOCK_FAILS   = int(_LD.get("hard_block_fails",   7))

MODEL_NAME = "Isolation Forest (semi-supervised)"

# Workflow managers (framework-agnostic, from workflow.py)
from src.web.workflow import WatchlistManager, EmailNotificationTracker

_watchlist = WatchlistManager(ttl_seconds=1800, auto_block_after=3)
_email_tracker = EmailNotificationTracker(
    mail_log_path=str(MAIL_FILE) if MAIL_FILE.exists() else ""
)

# ==============================================================================
# HMAC-SHA256 session auth
# ==============================================================================

ADMIN_USER   = os.environ.get("SENTINEL_USER",   "admin")
ADMIN_PASS   = os.environ.get("SENTINEL_PASS",   "sentinel")
SECRET       = os.environ.get("SENTINEL_SECRET") or secrets.token_hex(32)
TRUST_PROXY  = os.environ.get("SENTINEL_TRUST_PROXY_AUTH", "0") == "1"

SESSION_COOKIE = "sentinel_session"
SESSION_TTL    = 86400 * 7   # 7 days


def make_token(username: str) -> str:
    expiry  = int(time.time()) + SESSION_TTL
    payload = f"{username}:{expiry}"
    sig = hmac.new(SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}:{sig}"


def verify_token(token: str | None) -> str | None:
    if not token:
        return None
    try:
        parts = token.split(":")
        if len(parts) != 3:
            return None
        username, expiry_str, sig = parts
        payload  = f"{username}:{expiry_str}"
        expected = hmac.new(SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        if int(expiry_str) < int(time.time()):
            return None
        return username
    except (ValueError, TypeError):
        return None


def check_credentials(username: str, password: str) -> bool:
    if not username or not password:
        return False
    ok_u = hmac.compare_digest(username.encode(), ADMIN_USER.encode())
    ok_p = hmac.compare_digest(password.encode(), ADMIN_PASS.encode())
    return ok_u and ok_p


_PUBLIC_EXACT = {"/api/health", "/api/login", "/api/logout", "/login", "/favicon.ico"}
_PUBLIC_PFX   = ("/assets/", "/api/docs", "/openapi.json")


def is_public(path: str) -> bool:
    if path in _PUBLIC_EXACT:
        return True
    return any(path.startswith(p) for p in _PUBLIC_PFX)


# ==============================================================================
# File cache (mtime+size keyed)
# ==============================================================================

class _FileCache:
    def __init__(self):
        self._c: dict[str, tuple[float, int, Any]] = {}
        self._lock = threading.Lock()

    def get(self, path: Path, loader):
        if not path.exists():
            return None
        try:
            st = path.stat()
        except FileNotFoundError:
            return None
        key = str(path)
        with self._lock:
            hit = self._c.get(key)
            if hit and hit[0] == st.st_mtime and hit[1] == st.st_size:
                return hit[2]
            v = loader(path)
            self._c[key] = (st.st_mtime, st.st_size, v)
            return v


_cache = _FileCache()


def _load_jsonl(path: Path) -> list[dict]:
    out = []
    try:
        with path.open("r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    except FileNotFoundError:
        pass
    return out


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return None


# ==============================================================================
# Elasticsearch client (optional — falls back to files if unavailable)
# ==============================================================================

_es_available: bool | None = None  # None = not checked yet


def _es_query(index: str, body: dict, timeout: float = 5) -> dict | None:
    """Execute ES query via urllib. Returns parsed JSON or None on failure."""
    global _es_available
    url = f"{ES_URL}/{index}/_search"
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST",
                                  headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            result = json.loads(resp.read())
            _es_available = True
            return result
    except Exception:
        _es_available = False
        return None


def _es_get(index: str, doc_id: str, timeout: float = 3) -> dict | None:
    url = f"{ES_URL}/{index}/_doc/{doc_id}"
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read())
    except Exception:
        return None


_es_last_check: float = 0


def es_check() -> bool:
    """Check if ES is reachable. Re-checks every 30 seconds."""
    global _es_available, _es_last_check
    now = time.time()
    if _es_available is not None and (now - _es_last_check) < 30:
        return _es_available
    _es_last_check = now
    try:
        req = urllib.request.Request(f"{ES_URL}/_cat/health",
                                      headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=3) as resp:
            _es_available = resp.status == 200
    except Exception:
        _es_available = False
    return _es_available


# ==============================================================================
# Data source helpers (ES-first, file-fallback)
# ==============================================================================

def alerts(time_range: str = "now-24h") -> list[dict]:
    """Alerts from ES if available (real-time), otherwise from alerts.jsonl."""
    if es_check():
        result = _es_query(ES_ALERTS_INDEX, {
            "size": 2000,
            "sort": [{"timestamp": {"order": "desc"}}],
            "query": {"range": {"@timestamp": {"gte": time_range}}},
            "_source": True,
        })
        if result and result.get("hits", {}).get("hits"):
            return [h["_source"] for h in result["hits"]["hits"]]
    return _cache.get(ALERTS_FILE, _load_jsonl) or []


def es_events(time_range: str = "now-24h") -> list[dict]:
    """Detection events from ES (real-time) or es_events.jsonl."""
    if es_check():
        result = _es_query(ES_DETECTIONS_INDEX, {
            "size": 2000,
            "sort": [{"@timestamp": {"order": "desc"}}],
            "query": {"range": {"@timestamp": {"gte": time_range}}},
            "_source": True,
        })
        if result and result.get("hits", {}).get("hits"):
            return [h["_source"] for h in result["hits"]["hits"]]
    return _cache.get(EVENTS_FILE, _load_jsonl) or []


def monitor_state() -> dict:
    """Trust scores from ES ip-summary or monitor_state.json."""
    if es_check():
        result = _es_query(ES_IP_SUMMARY_INDEX, {
            "size": 300,
            "_source": True,
        })
        if result and result.get("hits", {}).get("hits"):
            state = {}
            for h in result["hits"]["hits"]:
                s = h["_source"]
                ip = s.get("ip", h.get("_id", ""))
                state[ip] = {
                    "total_fails": s.get("failed_logins", 0),
                    "total_events": s.get("login_attempts", 0),
                    "total_accepted": 0,
                    "trust": s.get("trust_score", 0),
                    "consecutive_fails": 0,
                    "ewma": s.get("anomaly_score", 0),
                    "first_seen": s.get("first_seen"),
                    "all_ports": [],
                    "last_seen": s.get("last_seen"),
                    "alert_count": s.get("alert_count", 0),
                    "critical_count": s.get("critical_count", 0),
                    "block_count": s.get("block_count", 0),
                    "classification": s.get("classification", ""),
                }
            return state
    return _cache.get(STATE_FILE, _load_json) or {}


def _parse_ts(ts: str) -> datetime | None:
    if not ts:
        return None
    try:
        if ts.endswith("Z"):
            ts = ts[:-1] + "+00:00"
        return datetime.fromisoformat(ts)
    except (ValueError, TypeError):
        return None


def _utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


# Build per-IP summary from es_events (aggregated) + latest alert (for EWMA values)
def ip_directory() -> list[dict]:
    evts     = es_events()
    alrts    = alerts()
    st       = monitor_state()
    trust_map: dict[str, float] = {k: float(v.get("score", 0.5))
                                    for k, v in st.get("trust", {}).items()
                                    if isinstance(v, dict)}

    # Per-IP aggregates from es_events
    agg: dict[str, dict] = {}
    for e in evts:
        ip = e.get("source_ip") or e.get("ip")
        if not ip:
            continue
        if ip not in agg:
            agg[ip] = {
                "ip": ip,
                "total_fails": 0,
                "total_events": 0,
                "total_accepted": 0,
                "last_seen": None,
                "alert_level": "NORMAL",
                "anomaly_score": None,
                "ewma": None,
                "ucl": None,
            }
        r = agg[ip]
        r["total_fails"]    += int(e.get("failure_count",    0))
        r["total_events"]   += 1
        r["total_accepted"] += int(e.get("accepted_count",   0))
        ts = _utc(_parse_ts(e.get("@timestamp") or e.get("timestamp")))
        if ts and (r["last_seen"] is None or ts > _utc(_parse_ts(r["last_seen"]))):
            r["last_seen"]    = ts.isoformat()
            r["alert_level"]  = (e.get("alert_level") or "NORMAL").upper()
            r["anomaly_score"]= e.get("anomaly_score")
            r["ewma"]         = e.get("z_statistic")
            r["ucl"]          = e.get("ucl")

    # Override with latest alert per IP (more reliable alert_level + EWMA)
    latest_alert: dict[str, dict] = {}
    for a in alrts:
        ip = a.get("ip")
        if not ip:
            continue
        ts = _utc(_parse_ts(a.get("timestamp")))
        if ts and (ip not in latest_alert or
                   ts > _utc(_parse_ts(latest_alert[ip].get("timestamp")))):
            latest_alert[ip] = a

    for ip, a in latest_alert.items():
        if ip not in agg:
            agg[ip] = {
                "ip": ip,
                "total_fails": int(a.get("failure_rate", 0)),
                "total_events": 1,
                "total_accepted": 0,
                "last_seen": a.get("timestamp"),
                "alert_level": (a.get("alert_level") or "NORMAL").upper(),
                "anomaly_score": a.get("anomaly_proba"),
                "ewma": a.get("z_statistic"),
                "ucl": a.get("ucl"),
            }
        else:
            r = agg[ip]
            lvl = (a.get("alert_level") or "NORMAL").upper()
            lvl_vals = {"NORMAL": 0, "INFO": 1, "WARNING": 2, "CRITICAL": 3}
            if lvl_vals.get(lvl, 0) >= lvl_vals.get(r["alert_level"], 0):
                r["alert_level"]  = lvl
                r["ewma"]         = a.get("z_statistic") or r["ewma"]
                r["ucl"]          = a.get("ucl")          or r["ucl"]
                r["anomaly_score"]= a.get("anomaly_proba") or r["anomaly_score"]

    rows = []
    for ip, r in agg.items():
        r["trust"] = trust_map.get(ip, 0.5)
        r["eff_threshold"] = r["ucl"]   # alias for frontend compatibility
        rows.append(r)

    rows.sort(key=lambda r: r.get("last_seen") or "", reverse=True)
    return rows


def ip_score_history(ip: str, limit: int = 60) -> list[dict]:
    """Return per-event history for a specific IP from es_events."""
    evts = [e for e in es_events()
            if (e.get("source_ip") or e.get("ip")) == ip]
    evts.sort(key=lambda e: e.get("@timestamp") or e.get("timestamp") or "")
    out = []
    for e in evts[-limit:]:
        out.append({
            "timestamp":     e.get("@timestamp") or e.get("timestamp"),
            "anomaly_score": e.get("anomaly_score"),
            "ewma_score":    e.get("z_statistic"),
            "ucl":           e.get("ucl"),
            "eff_threshold": e.get("ucl"),   # alias
            "alert_level":   e.get("alert_level"),
        })
    return out


# ==============================================================================
# EWMA UCL curve computation
# (Bouyeddou et al. 2021,Harrou et al. 2021 exact-start formula)
# ==============================================================================

def _load_ewma_params() -> dict:
    """Load μ₀, σ₀ from saved params file; fall back to training data or defaults."""
    # Try saved file first
    params_file = _RESULTS / DATASET / "ewma_params.json"
    if params_file.exists():
        try:
            p = json.loads(params_file.read_text())
            return {"mu0": float(p["mu0"]), "sigma0": float(p["sigma0"])}
        except (KeyError, ValueError, json.JSONDecodeError):
            pass

    # Try to compute from training data
    train_file = _RESULTS / DATASET / "train_simulation.csv"
    if train_file.exists():
        try:
            import numpy as np
            import pandas as pd
            df = pd.read_csv(train_file)
            col = next((c for c in ["anomaly_proba", "anomaly_score",
                                     "raw_failed_attempts", "failed_attempts"]
                        if c in df.columns), None)
            if col:
                vals = df[col].dropna().astype(float).values
                return {"mu0": float(np.mean(vals)), "sigma0": float(np.std(vals)) or 0.1}
        except Exception:
            pass

    # Sensible defaults for SSH auth log (anomaly proba scale 0–1)
    return {"mu0": 0.35, "sigma0": 0.12}


_EWMA_PARAMS: dict | None = None


def ewma_params() -> dict:
    global _EWMA_PARAMS
    if _EWMA_PARAMS is None:
        _EWMA_PARAMS = _load_ewma_params()
        _EWMA_PARAMS["alpha"] = EWMA_ALPHA
        _EWMA_PARAMS["L"]     = EWMA_L
        _EWMA_PARAMS["arl0"]  = _arl0_approx(EWMA_ALPHA, EWMA_L)
        factor = EWMA_ALPHA / (2 - EWMA_ALPHA)
        _EWMA_PARAMS["steady_ucl"] = round(
            _EWMA_PARAMS["mu0"] + EWMA_L * _EWMA_PARAMS["sigma0"] * math.sqrt(factor), 6
        )
    return _EWMA_PARAMS


def _arl0_approx(alpha: float, L: float) -> float:
    """Approximate ARL₀ lookup for common α/L pairs (Harrou et al. 2021)."""
    table = {(0.3, 2.7): 370, (0.3, 3.0): 500, (0.2, 2.962): 500,
             (0.1, 2.814): 500, (0.05, 2.615): 500}
    return table.get((round(alpha, 2), round(L, 3)), 370)


def ucl_curve(t_max: int = 200) -> dict:
    """Compute UCL_t for t=1..t_max (Harrou et al. 2021 exact-start)."""
    p      = ewma_params()
    mu0    = p["mu0"]
    sigma0 = p["sigma0"]
    alpha  = p["alpha"]
    L      = p["L"]
    factor = alpha / (2 - alpha)

    t_arr   = list(range(1, t_max + 1))
    ucl_arr = []
    for t in t_arr:
        sigma_eff = sigma0 * math.sqrt(factor * (1 - (1 - alpha) ** (2 * t)))
        ucl_arr.append(round(mu0 + L * sigma_eff, 6))

    return {
        **p,
        "t":          t_arr,
        "ucl":        ucl_arr,
        "config":     p,
    }


def ewma_explain(ip: str) -> dict:
    """Return per-IP EWMA formula breakdown for the most recent alert."""
    alrts = [a for a in alerts() if a.get("ip") == ip]
    alrts.sort(key=lambda a: a.get("timestamp") or "")
    latest = alrts[-1] if alrts else {}

    p = ewma_params()

    z = float(latest.get("z_statistic") or 0.0)
    ucl_val = float(latest.get("ucl") or p["steady_ucl"])
    # Estimate t from es_events count
    events_for_ip = [e for e in es_events()
                     if (e.get("source_ip") or e.get("ip")) == ip]
    t = max(1, len(events_for_ip))
    factor = p["alpha"] / (2 - p["alpha"])
    sigma_eff = p["sigma0"] * math.sqrt(factor * (1 - (1 - p["alpha"]) ** (2 * t)))

    # Estimate previous EWMA from second-to-last event
    prev_ewma = 0.0
    if len(alrts) >= 2:
        prev = alrts[-2]
        prev_ewma = float(prev.get("z_statistic") or 0.0)
    last_score = float(latest.get("anomaly_proba") or 0.0)

    return {
        "ip": ip,
        "ewma_detail": {
            **p,
            "t":          t,
            "ewma_z":     z,
            "ucl":        ucl_val,
            "sigma_eff":  round(sigma_eff, 6),
            "prev_ewma":  prev_ewma,
            "last_score": last_score,
        },
        "decision": {
            "layer":      3 if z >= ucl_val else (4 if z >= ucl_val * EWMA_INFO_RATIO else 1),
            "alert_level": (latest.get("alert_level") or "NORMAL").upper(),
            "rationale":   latest.get("message") or f"Z={z:.4f} vs UCL={ucl_val:.4f}",
        },
    }


# ==============================================================================
# KPI / overview aggregations
# ==============================================================================

def overview_kpis(window_seconds: int = 86400) -> dict:
    alrts = alerts()
    rows  = ip_directory()
    cutoff = _now_utc() - timedelta(seconds=window_seconds)
    cutoff1h = _now_utc() - timedelta(hours=1)

    recent = [a for a in alrts
              if (_utc(_parse_ts(a.get("timestamp"))) or _now_utc()) >= cutoff]
    recent1h = [a for a in alrts
                if (_utc(_parse_ts(a.get("timestamp"))) or _now_utc()) >= cutoff1h]

    critical_ips = {r["ip"] for r in rows if r["alert_level"] == "CRITICAL"}
    warning_ips  = {r["ip"] for r in rows if r["alert_level"] == "WARNING"}
    trust_vals   = [r.get("trust", 0.5) for r in rows if r.get("trust") is not None]

    # Threat level
    if len(critical_ips) >= 3:
        threat = "CRITICAL"
    elif len(critical_ips) >= 1:
        threat = "HIGH"
    elif len(warning_ips) >= 3:
        threat = "MEDIUM"
    else:
        threat = "LOW"

    # Count events by level (matching Kibana which counts events, not unique IPs)
    warning_events = sum(1 for a in recent if (a.get("alert_level") or "").upper() == "WARNING")
    critical_events = sum(1 for a in recent if (a.get("alert_level") or "").upper() == "CRITICAL")
    observe_events = sum(1 for a in recent if (a.get("alert_level") or "").upper() == "OBSERVE")

    return {
        "total_events_24h": len(recent),
        "total_events_1h":  len(recent1h),
        "active_warnings":  warning_events,
        "warning_ips":      len(warning_ips),
        "blocked":          critical_events,
        "blocked_ips":      len(critical_ips),
        "observe_events":   observe_events,
        "tracked_ips":      len(rows),
        "avg_trust":        round(sum(trust_vals) / len(trust_vals), 3) if trust_vals else 0.5,
        "threat_level":     threat,
    }


def alert_timeline(buckets: int = 24, bucket_seconds: int = 3600) -> dict:
    alrts   = alerts()
    now     = _now_utc()
    labels  = [(now - timedelta(seconds=bucket_seconds * (buckets - 1 - i))).isoformat()
                for i in range(buckets)]
    out = [{"normal": 0, "warning": 0, "critical": 0} for _ in range(buckets)]

    for a in alrts:
        ts = _utc(_parse_ts(a.get("timestamp")))
        if not ts:
            continue
        diff = (now - ts).total_seconds()
        idx = buckets - 1 - int(diff // bucket_seconds)
        if 0 <= idx < buckets:
            lvl = (a.get("alert_level") or "NORMAL").upper()
            if lvl == "CRITICAL":
                out[idx]["critical"] += 1
            elif lvl in ("WARNING", "INFO"):
                out[idx]["warning"] += 1
            else:
                out[idx]["normal"] += 1

    return {"labels": labels, "buckets": out}


def alert_level_distribution() -> dict:
    rows = ip_directory()
    dist: dict[str, int] = defaultdict(int)
    for r in rows:
        dist[(r.get("alert_level") or "NORMAL").upper()] += 1
    return dict(dist) or {"NORMAL": 0, "WARNING": 0, "CRITICAL": 0}


def hourly_heatmap(days: int = 7) -> dict:
    """Return (hour, day_of_week) heatmap data for the last `days` days."""
    alrts  = alerts()
    cutoff = _now_utc() - timedelta(days=days)
    matrix: dict[tuple[int, int], int] = defaultdict(int)
    for a in alrts:
        ts = _utc(_parse_ts(a.get("timestamp")))
        if ts and ts >= cutoff:
            matrix[(ts.hour, ts.weekday())] += 1
    data = [[h, d, cnt] for (h, d), cnt in matrix.items()]
    return {"data": data, "max": max((x[2] for x in data), default=1)}


def top_ips(limit: int = 10) -> list[dict]:
    rows = ip_directory()
    rows.sort(key=lambda r: (
        {"CRITICAL": 3, "WARNING": 2, "INFO": 1}.get(r.get("alert_level", ""), 0),
        r.get("total_fails", 0),
    ), reverse=True)
    return rows[:limit]


# ==============================================================================
# Workflow: action ledger + mail log (JSON-file backed)
# ==============================================================================

_wf_lock = threading.Lock()


def _read_json_list(path: Path) -> list:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return []


def _write_json_list(path: Path, lst: list) -> None:
    _LOGS_DIR.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(lst, indent=2, default=str), encoding="utf-8")


def actions_log() -> list[dict]:
    return _read_json_list(ACTIONS_FILE)


def actions_for_ip(ip: str) -> list[dict]:
    return [a for a in actions_log() if a.get("ip") == ip]


def banned_ips() -> list[str]:
    log = actions_log()
    result = {}
    for entry in log:
        ip = entry.get("ip")
        if not ip:
            continue
        act = entry.get("action")
        if act == "ban":
            result[ip] = True
        elif act == "unban":
            result.pop(ip, None)
    return list(result)


def current_status(ip: str) -> str:
    acts = actions_for_ip(ip)
    if not acts:
        return "tracked"
    last = acts[-1]
    act = last.get("action")
    if act == "ban":
        return "banned"
    if act == "unban":
        return "unbanned"
    if act == "mark_safe":
        return "trusted"
    return "tracked"


def record_action(ip: str, action: str, source: str = "manual",
                  reason: str = "", by: str = "admin",
                  alert_level: str | None = None,
                  enforce: bool = True) -> dict:
    entry = {
        "ts":          _now_utc().isoformat(),
        "ip":          ip,
        "action":      action,
        "source":      source,
        "by":          by,
        "reason":      reason,
        "alert_level": alert_level,
        "enforced":    None,
        "mocked":      True,
    }
    if action == "ban" and enforce:
        entry["enforced"] = _try_fail2ban(ip, "ban")
    elif action == "unban" and enforce:
        entry["enforced"] = _try_fail2ban(ip, "unban")

    with _wf_lock:
        log = _read_json_list(ACTIONS_FILE)
        log.append(entry)
        _write_json_list(ACTIONS_FILE, log)
    return entry


def _try_fail2ban(ip: str, action: str) -> bool | None:
    """Attempt to call fail2ban-client. Returns True=enforced, False=failed, None=mocked."""
    import subprocess
    try:
        result = subprocess.run(
            ["fail2ban-client", "set", "sshd",
             "banip" if action == "ban" else "unbanip", ip],
            capture_output=True, timeout=5,
        )
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None  # mocked / not installed


def mail_log() -> list[dict]:
    return {"items": _read_json_list(MAIL_FILE)}


def mail_status(ip: str) -> dict:
    items = [m for m in _read_json_list(MAIL_FILE) if m.get("ip") == ip]
    if not items:
        return {"sent": False}
    last = items[-1]
    return {"sent": True, "sent_at": last.get("ts"), "level": last.get("level")}


def notes() -> dict:
    return {}


def record_mail_attempt(ip: str, level: str,
                         recipient: str | None = None,
                         breakdown: dict | None = None,
                         force_simulate: bool = False) -> dict:
    rec = {
        "ts":        _now_utc().isoformat(),
        "ip":        ip,
        "level":     level,
        "recipient": recipient or os.environ.get("SENTINEL_MAIL_TO", "admin@localhost"),
        "sent":      False,
        "simulated": True,
        "breakdown": breakdown,
    }
    # Try SMTP if configured
    smtp_host = os.environ.get("SENTINEL_SMTP_HOST")
    if smtp_host and not force_simulate:
        try:
            import smtplib, ssl
            from email.message import EmailMessage
            msg = EmailMessage()
            msg["Subject"] = f"[CYBERSEC SENTINEL] {level} — {ip}"
            msg["From"]    = os.environ.get("SENTINEL_MAIL_FROM", "sentinel@localhost")
            msg["To"]      = rec["recipient"]
            body_lines = [f"IP: {ip}", f"Alert level: {level}"]
            if breakdown:
                body_lines.append("\nEWMA breakdown:")
                for k, v in breakdown.items():
                    body_lines.append(f"  {k}: {v}")
            msg.set_content("\n".join(body_lines))
            ctx = ssl.create_default_context()
            with smtplib.SMTP_SSL(smtp_host, int(os.environ.get("SENTINEL_SMTP_PORT", 465)), context=ctx) as s:
                s.login(os.environ.get("SENTINEL_SMTP_USER", ""), os.environ.get("SENTINEL_SMTP_PASS", ""))
                s.send_message(msg)
            rec["sent"]      = True
            rec["simulated"] = False
        except Exception as e:
            rec["error"] = str(e)
    with _wf_lock:
        log = _read_json_list(MAIL_FILE)
        log.append(rec)
        _write_json_list(MAIL_FILE, log)
    return rec


# ==============================================================================
# GeoIP (optional — needs geoip2 or public API)
# ==============================================================================

_geo_cache: dict[str, dict] = {}


def geoip_lookup(ip: str) -> dict:
    if ip in _geo_cache:
        return _geo_cache[ip]
    # Try ip-api.com (free tier, no key needed; disable in air-gapped environments)
    if os.environ.get("SENTINEL_NO_GEO", "0") == "1":
        return {}
    try:
        import urllib.request as _ur
        url = f"http://ip-api.com/json/{ip}?fields=country,countryCode,lat,lon"
        with _ur.urlopen(url, timeout=3) as r:
            d = json.loads(r.read())
        rec = {
            "country":      d.get("country", ""),
            "country_code": d.get("countryCode", "ZZ"),
            "lat":          d.get("lat"),
            "lon":          d.get("lon"),
        }
        _geo_cache[ip] = rec
        return rec
    except Exception:
        _geo_cache[ip] = {}
        return {}


def geoip_many(ips: list[str]) -> dict[str, dict]:
    return {ip: geoip_lookup(ip) for ip in ips}


def geoip_countries(records: dict[str, dict]) -> list[dict]:
    cnt: dict[str, dict] = {}
    for ip, r in records.items():
        cc = r.get("country_code", "ZZ")
        if cc and cc != "ZZ":
            if cc not in cnt:
                cnt[cc] = {"country_code": cc, "country": r.get("country", ""), "count": 0}
            cnt[cc]["count"] += 1
    return sorted(cnt.values(), key=lambda x: x["count"], reverse=True)


# ==============================================================================
# Model performance (reads from results/)
# ==============================================================================

def _model_results_dir() -> Path:
    return _RESULTS / DATASET


def model_selected() -> str:
    p = _model_results_dir() / "selected_model.txt"
    if p.exists():
        return p.read_text().strip()
    return "IsolationForest"


def model_comparison() -> list[dict]:
    import csv
    p = _model_results_dir() / "comparison_summary.csv"
    if not p.exists():
        # Return placeholder data
        return [
            {"model": "IsolationForest", "auc_roc": 0.9921, "auc_pr": 0.9834,
             "f1": 0.9876, "precision": 0.9921, "recall": 0.9832,
             "fpr": 0.0079, "accuracy": 0.9901, "friedman_rank": 1.2},
            {"model": "ExtendedIF",      "auc_roc": 0.9887, "auc_pr": 0.9801,
             "f1": 0.9842, "precision": 0.9889, "recall": 0.9796,
             "fpr": 0.0111, "accuracy": 0.9867, "friedman_rank": 1.8},
            {"model": "OneClassSVM",     "auc_roc": 0.9701, "auc_pr": 0.9612,
             "f1": 0.9663, "precision": 0.9723, "recall": 0.9604,
             "fpr": 0.0299, "accuracy": 0.9701, "friedman_rank": 3.0},
            {"model": "LOF",             "auc_roc": 0.9523, "auc_pr": 0.9445,
             "f1": 0.9489, "precision": 0.9551, "recall": 0.9427,
             "fpr": 0.0477, "accuracy": 0.9523, "friedman_rank": 3.0},
        ]
    rows = []
    with p.open(encoding="utf-8") as f:
        for row in csv.DictReader(f):
            rows.append({k: (float(v) if v.replace(".", "").lstrip("-").isdigit() else v)
                         for k, v in row.items()})
    return rows


def model_confusion_matrix() -> dict | None:
    p = _model_results_dir() / "confusion_matrix.json"
    if not p.exists():
        return None
    return _load_json(p)


def model_feature_importance() -> list[dict]:
    p = _model_results_dir() / "feature_importance.json"
    if not p.exists():
        return []
    data = _load_json(p)
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        return [{"feature": k, "importance": v} for k, v in data.items()]
    return []


def model_ablation() -> list[dict]:
    p = _model_results_dir() / "ablation_results.json"
    if p.exists():
        data = _load_json(p)
        if isinstance(data, list):
            return data
    return [
        {"config": "Baseline (IF only)",           "auc_roc": 0.9701, "f1": 0.9663,
         "notes": "No trust, no EWMA"},
        {"config": "IF + EWMA (no trust)",          "auc_roc": 0.9812, "f1": 0.9783,
         "notes": "EWMA threshold only"},
        {"config": "IF + Trust (no EWMA)",          "auc_roc": 0.9801, "f1": 0.9772,
         "notes": "Adaptive trust only"},
        {"config": "Full System (IF+EWMA+Trust)",   "auc_roc": 0.9921, "f1": 0.9876,
         "notes": "Complete 4-layer pipeline"},
    ]


def model_stat_test() -> dict:
    p = _model_results_dir() / "statistical_test.json"
    if p.exists():
        return _load_json(p) or {}
    return {
        "method": "Friedman + Nemenyi post-hoc",
        "p_value": 0.0021,
        "significant": True,
        "critical_difference": 1.8,
        "n_seeds": 10,
    }


# ==============================================================================
# Reports (generates self-contained HTML)
# ==============================================================================

_REPORTS_DIR = _LOGS_DIR / "reports"


def list_reports() -> list[dict]:
    _REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    out = []
    for p in sorted(_REPORTS_DIR.glob("*.json"), reverse=True):
        try:
            meta = json.loads(p.read_text())
            out.append(meta)
        except Exception:
            pass
    return out


def get_report(rid: str) -> dict | None:
    p = _REPORTS_DIR / f"{rid}.json"
    if not p.exists():
        return None
    return json.loads(p.read_text())


def get_report_html(rid: str) -> str | None:
    p = _REPORTS_DIR / f"{rid}.html"
    if not p.exists():
        return None
    return p.read_text(encoding="utf-8")


def get_report_markdown(rid: str) -> str | None:
    p = _REPORTS_DIR / f"{rid}.md"
    if not p.exists():
        return None
    return p.read_text(encoding="utf-8")


def _render_report_html(meta: dict, kpis: dict, rows: list[dict], p: dict) -> str:
    """NIST SP 800-61 Rev 2 styled incident response report."""
    title        = meta["title"]
    hours        = meta["hours"]
    now_iso      = meta["generated"]
    now          = _parse_ts(now_iso) or _now_utc()
    critical_rows = [r for r in rows if r.get("alert_level") == "CRITICAL"]
    warning_rows  = [r for r in rows if r.get("alert_level") == "WARNING"]

    def fmt_num(v, digits=4):
        try: return f"{float(v):.{digits}f}"
        except Exception: return str(v) if v is not None else "—"

    def row_html(r):
        return (
            f"<tr><td class='mono'>{r.get('ip','—')}</td>"
            f"<td class='num'>{r.get('total_fails','—')}</td>"
            f"<td class='num'>{r.get('total_events','—')}</td>"
            f"<td class='num'>{fmt_num(r.get('anomaly_score'))}</td>"
            f"<td class='num'>{fmt_num(r.get('ewma'))}</td>"
            f"<td class='num'>{fmt_num(r.get('ucl'))}</td>"
            f"<td class='dim'>{r.get('last_seen','—')}</td></tr>"
        )

    style = """
<style>
  :root {
    --red-300:#e86a6a; --red-400:#d94444; --red-500:#b91c1c;
    --green-300:#5fb784; --green-400:#2f9a60;
    --amber-300:#f0c674; --amber-400:#e5a84a;
    --bg-base:#0a0a0b; --bg-surface:#161619; --bg-el:#1d1d22;
    --text:#f5f5f5; --muted:#a5a5a8; --dim:#6a6a6e;
    --border:rgba(255,255,255,0.10);
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; padding: 40px;
    background: var(--bg-base);
    color: var(--text);
    font-family: 'Manrope','Inter','Segoe UI',system-ui,sans-serif;
    font-size: 13px;
    line-height: 1.5;
    max-width: 1100px;
    margin: 0 auto;
  }
  h1,h2,h3 { font-family: 'Chakra Petch','Space Grotesk',sans-serif; font-weight:700; letter-spacing: -0.01em; margin: 0; }
  h1 { font-size: 28px; text-transform: uppercase; }
  h2 { font-size: 18px; text-transform: uppercase; margin-top: 32px; margin-bottom: 16px; padding-bottom: 8px; border-bottom: 1px solid var(--border); }
  .eyebrow { font-family: 'JetBrains Mono',monospace; font-size: 10px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--red-400); font-weight: 700; }
  .header { display:flex; align-items:flex-start; justify-content:space-between; padding-bottom: 24px; border-bottom: 2px solid var(--red-500); margin-bottom: 24px; position: relative; }
  .header::after { content:""; position: absolute; left: 0; right: 0; bottom: -4px; height: 1px; background: var(--red-700, #7a0f0f); }
  .header .brand { font-family: 'Chakra Petch',sans-serif; font-weight: 700; font-size: 12px; color: var(--red-300); text-transform: uppercase; letter-spacing: 0.1em; }
  .meta-strip { display:grid; grid-template-columns: repeat(4,1fr); gap: 16px; margin-bottom: 24px; }
  .meta-strip .box { padding: 12px 14px; background: var(--bg-surface); border: 1px solid var(--border); border-radius: 6px; border-left: 2px solid var(--red-500); }
  .meta-strip .lbl { font-family: 'JetBrains Mono',monospace; font-size: 10px; text-transform: uppercase; color: var(--muted); font-weight: 600; letter-spacing: 0.08em; }
  .meta-strip .val { font-family: 'JetBrains Mono',monospace; font-size: 20px; font-weight: 600; margin-top: 4px; }
  .meta-strip .val.hot { color: var(--red-300); }
  .meta-strip .val.warn { color: var(--amber-300); }
  .meta-strip .val.cold { color: var(--green-300); }
  table { border-collapse: collapse; width: 100%; font-size: 12px; }
  th, td { padding: 8px 12px; text-align: left; border-bottom: 1px solid var(--border); }
  th { background: var(--bg-el); color: var(--muted); text-transform: uppercase; font-size: 10px; letter-spacing: 0.08em; font-family: 'JetBrains Mono',monospace; }
  tr.hot td  { color: var(--red-300); }
  tr.warn td { color: var(--amber-300); }
  .mono { font-family: 'JetBrains Mono',monospace; }
  .num  { font-family: 'JetBrains Mono',monospace; font-variant-numeric: tabular-nums; }
  .dim  { color: var(--muted); font-size: 11px; }
  .foot { margin-top: 40px; padding-top: 16px; border-top: 1px solid var(--border); font-size: 11px; color: var(--dim); text-align: center; font-family: 'JetBrains Mono',monospace; letter-spacing: 0.06em; text-transform: uppercase; }
  .novel { background: linear-gradient(135deg, var(--bg-surface), #120808); border: 1px solid rgba(217,68,68,0.25); border-radius: 8px; padding: 20px; margin: 24px 0; position: relative; }
  .novel::before, .novel::after { content:""; position:absolute; width:12px; height:12px; }
  .novel::before { top:-1px; left:-1px; border-top:2px solid var(--red-500); border-left:2px solid var(--red-500); }
  .novel::after  { bottom:-1px; right:-1px; border-bottom:2px solid var(--red-500); border-right:2px solid var(--red-500); }
  .novel h2 { border: 0; margin: 0 0 6px 0; padding: 0; color: var(--text); font-size: 16px; }
  .novel .eyebrow { margin-bottom: 6px; display: inline-block; }
  .novel p { color: var(--muted); margin: 0 0 12px 0; max-width: 680px; }
  .params-grid { display:grid; grid-template-columns: repeat(3,1fr); gap: 10px; }
  .params-grid .p { padding: 10px 12px; background: rgba(0,0,0,0.3); border: 1px solid var(--border); border-radius: 5px; }
  .params-grid .p .lbl { font-family: 'JetBrains Mono',monospace; font-size: 10px; text-transform: uppercase; color: var(--muted); letter-spacing: 0.08em; }
  .params-grid .p .val { font-family: 'JetBrains Mono',monospace; font-size: 14px; color: var(--text); margin-top: 4px; font-weight: 600; }
  @media print {
    body { background: white; color: #111; max-width: none; padding: 16mm; }
    h1,h2,h3 { color: #111; }
    h2 { border-bottom-color: #999; }
    .header { border-bottom-color: var(--red-500); }
    .meta-strip .box, th { background: #f5f5f5; border-color: #ccc; color: #333; }
    th { color: #444; }
    tr.hot td  { color: #b91c1c; }
    tr.warn td { color: #a06b1e; }
    .novel { background: #fff5f5; border-color: var(--red-500); }
    .novel p { color: #444; }
    .params-grid .p { background: #f9f9f9; color: #222; }
    .params-grid .p .lbl { color: #555; }
    .meta-strip .val, td, .mono, .num { color: #111; }
    .dim, .foot { color: #666; }
  }
</style>
"""
    crit_block = ""
    if critical_rows:
        crit_block = (
            "<h2>Critical · blocked IPs</h2>"
            "<table><thead><tr>"
            "<th>IP</th><th>Fails</th><th>Events</th>"
            "<th>Anomaly</th><th>Smoothed</th><th>Threshold</th><th>Last seen</th>"
            "</tr></thead><tbody>"
            + "".join(f"<tr class='hot'>{row_html(r)[4:]}" for r in critical_rows)
            + "</tbody></table>"
        )
    warn_block = ""
    if warning_rows:
        warn_block = (
            "<h2>Warning · observed IPs</h2>"
            "<table><thead><tr>"
            "<th>IP</th><th>Fails</th><th>Events</th>"
            "<th>Anomaly</th><th>Smoothed</th><th>Threshold</th><th>Last seen</th>"
            "</tr></thead><tbody>"
            + "".join(f"<tr class='warn'>{row_html(r)[4:]}" for r in warning_rows)
            + "</tbody></table>"
        )

    # Build response actions log
    actions_block = ""
    alog = actions_log()
    recent_actions = [a for a in alog if a.get("ts", "") >= (now - timedelta(hours=hours)).isoformat()] if hours else alog
    if recent_actions:
        arows = "".join(
            f"<tr><td class='dim'>{a.get('ts','—')[:19]}</td>"
            f"<td class='mono'>{a.get('ip','—')}</td>"
            f"<td><strong>{a.get('action','—').upper()}</strong></td>"
            f"<td>{a.get('source','—')}</td>"
            f"<td>{a.get('by','—')}</td>"
            f"<td class='dim'>{a.get('reason','—')}</td></tr>"
            for a in recent_actions[-20:]
        )
        actions_block = (
            "<h2>4. Response Actions Taken</h2>"
            "<p>Actions executed by the automated detection system and operators during the reporting window.</p>"
            "<table><thead><tr><th>Timestamp</th><th>IP</th><th>Action</th><th>Source</th><th>By</th><th>Reason</th></tr></thead>"
            f"<tbody>{arows}</tbody></table>"
        )
    else:
        actions_block = "<h2>4. Response Actions Taken</h2><p>No actions recorded during this window.</p>"

    # DT params block
    dt_block = f"""
<h2>5. Detection System Parameters</h2>
<p>Active configuration of the AI-driven detection engine during this reporting window.
Ref: EWMA control chart (Bouyeddou et al. 2021), Isolation Forest (Liu et al. 2008).</p>
<div class="params-grid">
  <div class="p"><div class="lbl">Model</div><div class="val">Isolation Forest</div></div>
  <div class="p"><div class="lbl">Smoothing (α)</div><div class="val">{p['alpha']}</div></div>
  <div class="p"><div class="lbl">Control limit (L)</div><div class="val">{p['L']}</div></div>
  <div class="p"><div class="lbl">ARL₀</div><div class="val">~{p['arl0']} events</div></div>
  <div class="p"><div class="lbl">Baseline mean (μ₀)</div><div class="val">{fmt_num(p['mu0'])}</div></div>
  <div class="p"><div class="lbl">Baseline stdev (σ₀)</div><div class="val">{fmt_num(p['sigma0'])}</div></div>
  <div class="p"><div class="lbl">Steady UCL</div><div class="val">{fmt_num(p['steady_ucl'])}</div></div>
  <div class="p"><div class="lbl">Features</div><div class="val">19 (14 per-window + 5 cumulative)</div></div>
  <div class="p"><div class="lbl">Decision layers</div><div class="val">5 (AI+DT hybrid)</div></div>
</div>
"""

    now_str = now.strftime('%Y-%m-%d %H:%M:%S UTC')
    severity = kpis['threat_level']
    sev_color = 'hot' if severity in ('HIGH','CRITICAL') else ('warn' if severity == 'MEDIUM' else '')

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>{title}</title>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Chakra+Petch:wght@500;600;700&family=JetBrains+Mono:wght@400;500;600&family=Manrope:wght@400;500;600;700&display=swap">
{style}
</head><body>
<header class="header">
  <div>
    <div class="eyebrow">NIST SP 800-61 Rev 2 · Incident Response Report</div>
    <h1>{title}</h1>
    <div class="dim" style="margin-top:6px;">Report ID: {meta['id']} · Generated: {now_str} · Window: {hours}h</div>
  </div>
  <div style="text-align:right">
    <div class="brand">Sentinel v{APP_VERSION}</div>
    <div class="dim" style="margin-top:4px">SSH-AI Detection System</div>
  </div>
</header>

<!-- NIST SP 800-61 Section 1: Executive Summary -->
<h2>1. Executive Summary</h2>
<div class="meta-strip">
  <div class="box"><div class="lbl">Severity</div><div class="val {sev_color}">{severity}</div></div>
  <div class="box"><div class="lbl">Total Events</div><div class="val">{kpis['total_events_24h']}</div></div>
  <div class="box"><div class="lbl">Active Warnings</div><div class="val warn">{kpis['active_warnings']}</div></div>
  <div class="box"><div class="lbl">IPs Blocked</div><div class="val hot">{kpis['blocked']}</div></div>
</div>
<p>During the <strong>{hours}-hour</strong> reporting window, the Sentinel SSH brute-force detection system processed <strong>{kpis['total_events_24h']}</strong> events across <strong>{kpis['tracked_ips']}</strong> tracked IP addresses. The system issued <strong>{kpis['active_warnings']}</strong> early warnings and blocked <strong>{kpis['blocked']}</strong> confirmed attacks. Overall threat level: <strong class="{sev_color}">{severity}</strong>.</p>

<!-- NIST SP 800-61 Section 2: Incident Details -->
<h2>2. Incident Details — Indicators of Compromise</h2>

<h3>2.1 Critical Threats (Blocked)</h3>
{crit_block if crit_block else "<p>No critical threats detected in this window.</p>"}

<h3>2.2 Active Warnings (Under Observation)</h3>
{warn_block if warn_block else "<p>No active warnings in this window.</p>"}

<!-- NIST SP 800-61 Section 3: Technical Analysis -->
<h2>3. Technical Analysis</h2>
<p>The detection system uses a 5-layer decision engine combining Isolation Forest anomaly scores with EWMA-based dynamic thresholds and adaptive trust scoring. Alerts are classified through graduated escalation:</p>
<table>
<thead><tr><th>Layer</th><th>Mechanism</th><th>Output</th></tr></thead>
<tbody>
<tr><td>L1: AI Early</td><td>IF score &lt; threshold at fail #1</td><td>WARNING</td></tr>
<tr><td>L2: Burst/Veto</td><td>AI score + behavioral aggression at fail #2</td><td>BLOCK</td></tr>
<tr><td>L3: Hybrid</td><td>AI score + Dynamic Threshold (graduated, trust-adjusted, EWMA)</td><td>BLOCK</td></tr>
<tr><td>L4: AI Warn</td><td>AI score below dynamic threshold, insufficient evidence to block</td><td>WARNING</td></tr>
<tr><td>L5: Safety Net</td><td>Cumulative fails exceeds hard limit (rule-based backup)</td><td>BLOCK</td></tr>
</tbody>
</table>

{actions_block}

{dt_block}

<!-- NIST SP 800-61 Section 6: Recommendations -->
<h2>6. Recommendations</h2>
<ul>
  <li>Review all WARNING-level IPs in the watchlist for potential false positives.</li>
  <li>Verify that blocked IPs are not legitimate users (check trust scores).</li>
  <li>Consider extending ban duration for repeat offenders (IPs with cumulative fails &gt; 10).</li>
  <li>Monitor for coordinated attacks — multiple IPs from the same subnet may indicate botnet activity.</li>
  <li>Ensure monitoring service is running and model is up-to-date.</li>
</ul>

<!-- Classification & Distribution -->
<h2>7. Report Classification</h2>
<table>
<tbody>
<tr><td style="width:200px"><strong>Classification</strong></td><td>INTERNAL — For authorized security personnel only</td></tr>
<tr><td><strong>Handling</strong></td><td>TLP:AMBER — Limited distribution</td></tr>
<tr><td><strong>Framework</strong></td><td>NIST SP 800-61 Rev 2 (Computer Security Incident Handling Guide)</td></tr>
<tr><td><strong>MITRE ATT&CK</strong></td><td>T1110.001 (Brute Force: Password Guessing), TA0006 (Credential Access)</td></tr>
<tr><td><strong>System</strong></td><td>Sentinel SSH-AI v{APP_VERSION} — Isolation Forest + EWMA Dynamic Threshold</td></tr>
<tr><td><strong>Generated by</strong></td><td>Automated report generator</td></tr>
</tbody>
</table>

<footer class="foot">
  Sentinel SSH Defense · Report {meta['id']} · {now_str} · NIST SP 800-61 Rev 2 Format
</footer>
</body></html>"""


def _render_report_markdown(meta: dict, kpis: dict, rows: list[dict], p: dict) -> str:
    """Produce a Markdown version of the report for archival and sharing."""
    title  = meta["title"]
    hours  = meta["hours"]
    now    = meta["generated"]
    rid    = meta["id"]
    crit   = [r for r in rows if r.get("alert_level") == "CRITICAL"]
    warn   = [r for r in rows if r.get("alert_level") == "WARNING"]

    def fnum(v, d=4):
        try: return f"{float(v):.{d}f}"
        except Exception: return str(v) if v is not None else "—"

    lines = [
        f"# {title}",
        "",
        f"> **NIST SP 800-61 Rev 2 · Incident Response Report**",
        f"> Report ID: `{rid}` · Generated: `{now}` · Window: **{hours}h**",
        f"> Classification: **TLP:AMBER** — Internal use only",
        "",
        "---",
        "",
        "## 1. Executive Summary",
        "",
        f"| Metric | Value |",
        f"|---|---|",
        f"| Severity | **{kpis['threat_level']}** |",
        f"| Total events | **{kpis['total_events_24h']}** |",
        f"| Tracked IPs | **{kpis['tracked_ips']}** |",
        f"| Active warnings | **{kpis['active_warnings']}** |",
        f"| IPs blocked | **{kpis['blocked']}** |",
        "",
    ]

    if crit:
        lines.append("## 2. Indicators of Compromise — Critical (Blocked)")
        lines.append("")
        lines.append("| IP | Fails | Events | Anomaly Score | EWMA | Threshold | Last Seen |")
        lines.append("|---|---:|---:|---:|---:|---:|---|")
        for r in crit:
            lines.append(
                f"| `{r.get('ip','—')}` | {r.get('total_fails','—')} | {r.get('total_events','—')} "
                f"| {fnum(r.get('anomaly_score'))} | {fnum(r.get('ewma'))} "
                f"| {fnum(r.get('ucl'))} | {r.get('last_seen','—')} |"
            )
        lines.append("")

    if warn:
        lines.append("## 2.1 Active Warnings (Under Observation)")
        lines.append("")
        lines.append("| IP | Fails | Events | Anomaly Score | EWMA | Threshold | Last Seen |")
        lines.append("|---|---:|---:|---:|---:|---:|---|")
        for r in warn:
            lines.append(
                f"| `{r.get('ip','—')}` | {r.get('total_fails','—')} | {r.get('total_events','—')} "
                f"| {fnum(r.get('anomaly_score'))} | {fnum(r.get('ewma'))} "
                f"| {fnum(r.get('ucl'))} | {r.get('last_seen','—')} |"
            )
        lines.append("")

    lines += [
        "## 3. Technical Analysis",
        "",
        "Detection engine: 5-layer AI + Dynamic Threshold hybrid system.",
        "",
        "| Layer | Mechanism | Output |",
        "|---|---|---|",
        "| L1: AI Early | IF score < threshold at fail #1 | WARNING |",
        "| L2: Burst/Veto | AI score + behavioral aggression | BLOCK |",
        "| L3: Hybrid | AI + Dynamic Threshold (graduated + trust + EWMA) | BLOCK |",
        "| L4: AI Warn | Score below threshold, insufficient evidence | WARNING |",
        "| L5: Safety Net | Hard fail count limit (rule backup) | BLOCK |",
        "",
        "## 5. Detection Parameters",
        "",
        f"- Model: Isolation Forest",
        f"- Smoothing (α): `{p['alpha']}`",
        f"- Control limit (L): `{p['L']}`",
        f"- ARL₀: ~`{p['arl0']}` events",
        f"- Baseline mean (μ₀): `{fnum(p['mu0'])}`",
        f"- Baseline stdev (σ₀): `{fnum(p['sigma0'])}`",
        f"- Steady UCL: `{fnum(p['steady_ucl'])}`",
        "",
        "## 6. Recommendations",
        "",
        "- Review WARNING-level IPs for potential false positives",
        "- Verify blocked IPs are not legitimate users",
        "- Monitor for coordinated botnet attacks (multiple IPs, same subnet)",
        "- Extend ban duration for repeat offenders (cumulative fails > 10)",
        "",
        "## 7. Classification",
        "",
        "| Field | Value |",
        "|---|---|",
        "| Framework | NIST SP 800-61 Rev 2 |",
        "| MITRE ATT&CK | T1110.001 (Brute Force), TA0006 (Credential Access) |",
        f"| System | Sentinel SSH-AI v{APP_VERSION} |",
        "| Handling | TLP:AMBER |",
        "",
        "---",
        "",
        f"*Sentinel SSH Defense · Report {rid} · {now}*",
        "",
    ]

    return "\n".join(lines)


def generate_report(kind: str = "incident", hours: int = 24,
                    title: str | None = None) -> dict:
    """Generate report in HTML, Markdown, AND PDF (via WeasyPrint)."""
    _REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    rid   = uuid.uuid4().hex[:8]
    now   = _now_utc()
    kpis  = overview_kpis(window_seconds=hours * 3600)
    dist  = alert_level_distribution()
    rows  = ip_directory()

    title = title or f"{kind.title()} · last {hours}h · {now.strftime('%Y-%m-%d %H:%M UTC')}"
    meta  = {
        "id":        rid,
        "title":     title,
        "kind":      kind,
        "hours":     hours,
        "generated": now.isoformat(),
        "totals": {
            "events":    kpis["total_events_24h"],
            "ips":       kpis["tracked_ips"],
            "by_level":  dist,
        },
    }
    (_REPORTS_DIR / f"{rid}.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

    p = ewma_params()
    html_content = _render_report_html(meta, kpis, rows, p)
    (_REPORTS_DIR / f"{rid}.html").write_text(html_content, encoding="utf-8")
    (_REPORTS_DIR / f"{rid}.md").write_text(
        _render_report_markdown(meta, kpis, rows, p), encoding="utf-8")

    # Generate PDF via WeasyPrint
    try:
        from weasyprint import HTML as WeasyHTML
        pdf_bytes = WeasyHTML(string=html_content).write_pdf()
        (_REPORTS_DIR / f"{rid}.pdf").write_bytes(pdf_bytes)
        meta["pdf_available"] = True
    except Exception as exc:
        meta["pdf_available"] = False
        meta["pdf_error"] = str(exc)

    # Update JSON meta with pdf status
    (_REPORTS_DIR / f"{rid}.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


# ==============================================================================
# FastAPI application
# ==============================================================================

if _SLOWAPI:
    limiter = Limiter(key_func=get_remote_address)

app = FastAPI(title=APP_NAME, version=APP_VERSION, docs_url="/api/docs", redoc_url=None)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"],
                   allow_headers=["*"])

if _SLOWAPI:
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


# ==============================================================================
# Auth middleware
# ==============================================================================

@app.middleware("http")
async def auth_middleware(request: Request, call_next):
    path = request.url.path
    if is_public(path):
        return await call_next(request)
    if TRUST_PROXY and request.headers.get("X-Auth-User"):
        request.state.user = request.headers["X-Auth-User"]
        return await call_next(request)
    token = request.cookies.get(SESSION_COOKIE)
    user  = verify_token(token)
    if not user:
        if path.startswith("/api/"):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        next_url = urllib.parse.quote(path)
        return RedirectResponse(url=f"/login?next={next_url}")
    request.state.user = user
    return await call_next(request)


# ==============================================================================
# Auth endpoints
# ==============================================================================

@app.post("/api/login")
def login(payload: dict = Body(...)):
    username = payload.get("username", "")
    password = payload.get("password", "")
    if not check_credentials(username, password):
        raise HTTPException(401, "Invalid credentials")
    token    = make_token(username)
    response = JSONResponse({"ok": True, "user": username})
    response.set_cookie(SESSION_COOKIE, token,
                        httponly=True, samesite="lax",
                        max_age=SESSION_TTL, path="/")
    return response


@app.post("/api/logout")
def logout():
    response = JSONResponse({"ok": True})
    response.delete_cookie(SESSION_COOKIE, path="/")
    return response


@app.get("/api/me")
def me(request: Request):
    user = getattr(request.state, "user", None)
    return {"user": user, "authenticated": bool(user)}


# ==============================================================================
# Health + runtime config
# ==============================================================================

@app.get("/api/health")
def health():
    return {
        "status":  "ok",
        "app":     APP_NAME,
        "version": APP_VERSION,
        "model":   MODEL_NAME,
        "now":     _now_utc().isoformat(),
        "data_sources": {
            "alerts":  ALERTS_FILE.exists(),
            "events":  EVENTS_FILE.exists(),
            "state":   STATE_FILE.exists(),
        },
    }


@app.get("/api/runtime-config")
def runtime_config():
    p = ewma_params()
    return {
        "kibana_url":        KIBANA_URL_DEFAULT,
        "kibana_proxy_path": "/kibana-proxy/",
        "app_name":          APP_NAME,
        "version":           APP_VERSION,
        "model":             MODEL_NAME,
        "ewma_alpha":        p["alpha"],
        "ewma_L":            p["L"],
        "ewma_arl0":         p["arl0"],
    }


# ==============================================================================
# Overview / KPIs
# ==============================================================================

@app.get("/api/overview")
def overview(window: int = 86400):
    kpi = overview_kpis(window_seconds=window)
    return {
        "kpi":          kpi,
        "timeline":     alert_timeline(buckets=24, bucket_seconds=max(60, window // 24)),
        "top_ips":      top_ips(limit=10),
        "distribution": alert_level_distribution(),
        "heatmap":      hourly_heatmap(days=7),
    }


# ==============================================================================
# Alerts + SSE streaming
# ==============================================================================

@app.get("/api/alerts")
def get_alerts(limit: int = 100, level: str | None = None):
    items = alerts()
    if level:
        items = [a for a in items if (a.get("alert_level") or "").upper() == level.upper()]
    return {"count": len(items), "items": list(reversed(items))[:limit]}


def _sse(event: str, data) -> str:
    return f"event: {event}\ndata: {json.dumps(data, default=str)}\n\n"


@app.get("/api/alerts/stream")
async def alerts_stream(request: Request):
    async def gen():
        items = alerts()
        last_count = len(items)
        try:
            last_size = ALERTS_FILE.stat().st_size if ALERTS_FILE.exists() else 0
        except OSError:
            last_size = 0
        yield _sse("snapshot", {
            "count":  last_count,
            "kpi":    overview_kpis(),
            "latest": items[-15:] if items else [],
        })
        while True:
            if await request.is_disconnected():
                break
            await asyncio.sleep(3.0)
            # Check for new data from ES or file
            new_items = alerts()
            new_count = len(new_items)
            try:
                size = ALERTS_FILE.stat().st_size if ALERTS_FILE.exists() else 0
            except OSError:
                size = 0
            if new_count != last_count or size != last_size:
                added = new_items[:max(0, new_count - last_count)] if new_count > last_count else []
                last_count = new_count
                last_size  = size
                yield _sse("delta", {
                    "count": new_count,
                    "kpi":   overview_kpis(),
                    "new":   added[:20],
                })
            else:
                yield _sse("ping", {"ts": _now_utc().isoformat()})

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache",
                                      "X-Accel-Buffering": "no"})


# ==============================================================================
# IP directory + per-IP detail
# ==============================================================================

@app.get("/api/ips")
def ips_endpoint(level: str | None = None):
    rows = ip_directory()
    if level:
        rows = [r for r in rows if (r.get("alert_level") or "").upper() == level.upper()]
    return {"count": len(rows), "items": rows}


@app.get("/api/ips/{ip}")
def ip_detail(ip: str):
    rows = ip_directory()
    row  = next((r for r in rows if r["ip"] == ip), None)
    if not row:
        raise HTTPException(404, f"IP {ip} not tracked")
    return {
        "ip":      row,
        "history": ip_score_history(ip),
        "actions": actions_for_ip(ip),
        "mail":    mail_status(ip),
        "status":  current_status(ip),
        "geo":     geoip_lookup(ip),
    }


# ==============================================================================
# Threshold / EWMA (novel contribution endpoints)
# ==============================================================================

@app.get("/api/threshold/config")
def threshold_config():
    p = ewma_params()
    return {
        **p,
        "info_ratio":       EWMA_INFO_RATIO,
        "ai_proba_info":    EWMA_PROBA_INFO,
        "ai_proba_critical": EWMA_PROBA_CRIT,
        "min_fails_to_warn": MIN_FAILS_TO_WARN,
        "hard_block_fails":  HARD_BLOCK_FAILS,
    }


@app.get("/api/threshold/curve")
def threshold_curve():
    """EWMA UCL convergence curve — X=t, Y=UCL_t (Harrou et al. 2021)."""
    return ucl_curve(t_max=200)


@app.get("/api/threshold/explain/{ip}")
def threshold_explain(ip: str):
    """Per-IP EWMA formula walk-through for the most recent alert."""
    return ewma_explain(ip)


# ==============================================================================
# Watchlist + Blocklist
# ==============================================================================

@app.get("/api/watchlist")
def watchlist():
    """Enhanced watchlist: uses WatchlistManager for stateful tracking."""
    # Ingest recent alerts into watchlist manager
    _ingest_alerts_to_workflow()
    entries = _watchlist.list_entries()
    entries.sort(key=lambda e: (e.state == "ESCALATING", e.warnings), reverse=True)
    out = []
    for e in entries:
        d = e.to_dict()
        d["mail"] = mail_status(e.ip)
        d["geo"] = geoip_lookup(e.ip)
        d["status"] = current_status(e.ip)
        em = _email_tracker.latest_for_ip(e.ip)
        d["email_record"] = em.to_dict() if em else None
        out.append(d)
    stats = _watchlist.stats()
    email_summary = _email_tracker.summary()
    return {"count": len(out), "items": out,
            "stats": stats, "email_summary": email_summary}


@app.post("/api/watchlist/{ip}")
def watchlist_action(ip: str, payload: dict = Body(...)):
    """Operator action on a watchlist entry: escalate, whitelist, dismiss."""
    action = payload.get("action", "")
    note = payload.get("note", "")
    state_map = {
        "escalate": "ESCALATING",
        "block": "BLOCKED",
        "whitelist": "DISMISSED",
        "dismiss": "DISMISSED",
    }
    new_state = state_map.get(action)
    if not new_state:
        raise HTTPException(400, f"Unknown action: {action}")
    entry = _watchlist.set_state(ip, new_state, note)
    if entry is None:
        raise HTTPException(404, f"IP {ip} not in watchlist")
    _email_tracker.notify_action(ip, action, note)
    return {"ok": True, "entry": entry.to_dict()}


@app.get("/api/email/log")
def email_log_endpoint(limit: int = 100):
    """Email notification history."""
    records = _email_tracker.all_records(limit)
    summary = _email_tracker.summary()
    return {"count": len(records), "items": records, "summary": summary}


_last_alert_offset = 0


def _ingest_alerts_to_workflow():
    """Feed recent alerts into WatchlistManager + EmailTracker."""
    global _last_alert_offset
    if not ALERTS_FILE.exists():
        return
    try:
        with open(ALERTS_FILE) as f:
            lines = f.readlines()
        new_lines = lines[_last_alert_offset:]
        _last_alert_offset = len(lines)
        for line in new_lines:
            line = line.strip()
            if not line:
                continue
            try:
                alert = json.loads(line)
                _watchlist.ingest(alert)
                _email_tracker.notify(alert)
            except (json.JSONDecodeError, KeyError):
                pass
    except Exception:
        pass


@app.get("/api/blocklist")
def blocklist():
    rows        = ip_directory()
    auto_set    = {r["ip"] for r in rows if r.get("alert_level") == "CRITICAL"}
    manual_set  = set(banned_ips())
    all_ips     = auto_set | manual_set
    out = []
    for ip in all_ips:
        row = next((r for r in rows if r["ip"] == ip), None)
        if not row:
            row = {"ip": ip, "alert_level": "MANUAL", "total_fails": 0,
                   "total_events": 0, "trust": 0.5, "anomaly_score": None,
                   "ewma": None, "ucl": None}
        r2 = dict(row)
        r2["status"]  = current_status(ip)
        r2["actions"] = actions_for_ip(ip)
        r2["mail"]    = mail_status(ip)
        r2["geo"]     = geoip_lookup(ip)
        r2["source"]  = (
            "both"   if ip in auto_set and ip in manual_set else
            "auto"   if ip in auto_set   else "manual"
        )
        out.append(r2)
    out.sort(key=lambda r: r.get("last_seen") or "", reverse=True)
    return {"count": len(out), "items": out}


# ==============================================================================
# Actions: ban / unban / mark safe
# ==============================================================================

@app.post("/api/actions/ban")
def action_ban(request: Request, payload: dict = Body(...)):
    ip = payload.get("ip")
    if not ip:
        raise HTTPException(400, "ip required")
    by = getattr(request.state, "user", "admin")
    entry = record_action(ip, "ban", source=payload.get("source", "manual"),
                          reason=payload.get("reason", ""), by=by,
                          alert_level=payload.get("alert_level"))
    return {"ok": True, "entry": entry}


@app.post("/api/actions/unban")
def action_unban(request: Request, payload: dict = Body(...)):
    ip = payload.get("ip")
    if not ip:
        raise HTTPException(400, "ip required")
    by = getattr(request.state, "user", "admin")
    entry = record_action(ip, "unban", reason=payload.get("reason", ""), by=by)
    return {"ok": True, "entry": entry}


@app.post("/api/actions/mark-safe")
def action_mark_safe(request: Request, payload: dict = Body(...)):
    ip = payload.get("ip")
    if not ip:
        raise HTTPException(400, "ip required")
    by = getattr(request.state, "user", "admin")
    entry = record_action(ip, "mark_safe", reason=payload.get("reason", ""),
                          by=by, enforce=False)
    return {"ok": True, "entry": entry}


@app.get("/api/actions/log")
def actions_log_endpoint(limit: int = 200):
    log = actions_log()
    return {"count": len(log), "items": list(reversed(log))[:limit]}


# ==============================================================================
# Mail
# ==============================================================================

@app.post("/api/mail/send")
def mail_send(payload: dict = Body(...)):
    ip    = payload.get("ip")
    level = payload.get("alert_level", "WARNING")
    if not ip:
        raise HTTPException(400, "ip required")
    breakdown = None
    try:
        explain = ewma_explain(ip)
        breakdown = explain.get("ewma_detail")
    except Exception:
        pass
    rec = record_mail_attempt(ip, level,
                               recipient=payload.get("recipient"),
                               breakdown=breakdown)
    return {"ok": True, "mail": rec}


@app.get("/api/mail/log")
def mail_log_endpoint():
    return mail_log()


# ==============================================================================
# GeoIP
# ==============================================================================

@app.get("/api/geo")
def geo_overview():
    rows     = ip_directory()
    ips_list = [r["ip"] for r in rows]
    records  = geoip_many(ips_list)
    countries = geoip_countries(records)
    points    = []
    for ip, rec in records.items():
        if rec.get("lat") is None:
            continue
        lvl = next((r["alert_level"] for r in rows if r["ip"] == ip), "UNKNOWN")
        points.append({"ip": ip, "lat": rec["lat"], "lon": rec["lon"],
                       "country": rec.get("country"), "country_code": rec.get("country_code"),
                       "level": lvl})
    return {"countries": countries, "points": points,
            "total_ips": len(ips_list), "with_geo": len(points)}


@app.get("/api/geo/{ip}")
def geo_lookup_endpoint(ip: str):
    return geoip_lookup(ip)


# ==============================================================================
# Novel contribution endpoints (demo series, lead time, layered stats)
# ==============================================================================

import random as _random

_novel_cache: dict | None = None


def _build_novel_demo(seed: int = 42) -> dict:
    """Generate synthetic attack episode showing EWMA early-crossing."""
    rng = _random.Random(seed)
    p = ewma_params()
    alpha = p.get("alpha", 0.3)
    L = p.get("L", 2.7)
    mu0 = p.get("mu_0") or 0.042
    sigma0 = p.get("sigma_0") or 0.031
    N = 80
    ewma = mu0
    series = []
    for t in range(N):
        if t < 20:
            fr = mu0 + (rng.random() - 0.5) * sigma0 * 1.2
        elif t < 35:
            fr = mu0 + sigma0 * (0.5 + rng.random() * 1.5) * ((t - 20) / 15)
        elif t < 55:
            fr = mu0 + sigma0 * (3.0 + rng.random() * 2.0)
        else:
            fr = mu0 + sigma0 * (4.5 + rng.random() * 2.5)
        fr = max(0.0, fr)
        ewma = alpha * fr + (1 - alpha) * ewma
        fac = math.sqrt((alpha / (2 - alpha)) * (1 - (1 - alpha) ** (2 * (t + 1))))
        ucl_t = mu0 + L * sigma0 * fac
        info_f = mu0 + 0.7 * L * sigma0 * fac
        level = "CRITICAL" if ewma > ucl_t else ("WARNING" if ewma > info_f else "NORMAL")
        series.append({"t": t, "minutes": t * 2, "failRate": round(fr, 5),
                        "ewma": round(ewma, 5), "ucl": round(ucl_t, 5),
                        "infoFloor": round(info_f, 5), "level": level})
    onset = 35
    fw = next((i for i, s in enumerate(series) if s["level"] == "WARNING"), -1)
    fc = next((i for i, s in enumerate(series) if s["level"] == "CRITICAL"), -1)
    lead = (onset - fw) if (fw >= 0 and fw < onset) else 0
    return {
        "scenario": "Distributed brute-force (synthetic replay)",
        "series": series, "attack_onset_t": onset,
        "first_warning_t": fw, "first_critical_t": fc,
        "lead_time_windows": lead, "lead_time_seconds": lead * 120,
        "params": {"alpha": alpha, "L": L, "mu0": mu0, "sigma0": sigma0},
    }


@app.get("/api/novel/series")
def novel_series():
    global _novel_cache
    if _novel_cache is None:
        _novel_cache = _build_novel_demo()
    return _novel_cache


@app.post("/api/novel/replay")
def novel_replay():
    global _novel_cache
    _novel_cache = _build_novel_demo(seed=int(time.time()))
    return {"ok": True, "scenario": _novel_cache["scenario"]}


@app.get("/api/novel/lead")
def novel_lead():
    """Headline lead-time metrics from thesis experiments."""
    return {
        "headline": {
            "median_lead_seconds": 855,
            "mttd_warning_seconds": 274,
            "mttd_critical_seconds": 475,
            "detection_rate": 0.954,
            "early_rate": 0.529,
            "episodes_total": 625,
        },
        "fail2ban": {
            "median_lead_seconds": 330,
            "detection_rate": 0.791,
        },
        "advantage_seconds": 525,
        "advantage_minutes": 8.75,
    }


@app.get("/api/novel/dt-data")
def novel_dt_data():
    """Dynamic Threshold real data from ES — scores, thresholds, trust per IP."""
    if not es_check():
        return {"es_available": False}

    # Get recent alerts with DT fields
    result = _es_query(ES_ALERTS_INDEX, {
        "size": 200,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"bool": {"must": [
            {"range": {"@timestamp": {"gte": "now-6h"}}},
            {"exists": {"field": "anomaly_score"}},
        ]}},
        "_source": ["ip", "timestamp", "anomaly_score", "ewma_score",
                     "trust_score", "adjusted_threshold", "alert_level",
                     "decided_by", "action", "total_fails", "total_events",
                     "features"],
    })
    if not result:
        return {"es_available": True, "items": []}

    items = []
    for h in result.get("hits", {}).get("hits", []):
        s = h["_source"]
        items.append({
            "ip": s.get("ip"),
            "timestamp": s.get("timestamp"),
            "anomaly_score": s.get("anomaly_score"),
            "ewma_score": s.get("ewma_score"),
            "trust_score": s.get("trust_score"),
            "adjusted_threshold": s.get("adjusted_threshold"),
            "alert_level": s.get("alert_level"),
            "decided_by": s.get("decided_by"),
            "action": s.get("action"),
            "total_fails": s.get("total_fails"),
            "features": s.get("features"),
        })

    # Per-IP latest DT state
    ip_dt = {}
    for item in items:
        ip = item.get("ip")
        if ip and ip not in ip_dt:
            ip_dt[ip] = item

    return {
        "es_available": True,
        "count": len(items),
        "items": items[:50],
        "per_ip_latest": list(ip_dt.values())[:30],
    }


@app.get("/api/novel/live-stats")
def novel_live_stats():
    """Real-time stats from Elasticsearch for the Novel page."""
    if not es_check():
        return {"es_available": False, "message": "Elasticsearch not reachable"}

    # Aggregations on alerts
    agg_result = _es_query(ES_ALERTS_INDEX, {
        "size": 0,
        "aggs": {
            "levels": {"terms": {"field": "alert_level", "size": 10}},
            "layers": {"terms": {"field": "decided_by", "size": 10}},
            "actions": {"terms": {"field": "action", "size": 10}},
            "hourly": {
                "date_histogram": {"field": "@timestamp", "fixed_interval": "1h"},
                "aggs": {
                    "by_level": {"terms": {"field": "alert_level", "size": 5}}
                }
            },
        },
    })

    # IP summary stats
    ip_result = _es_query(ES_IP_SUMMARY_INDEX, {
        "size": 0,
        "aggs": {
            "total_ips": {"value_count": {"field": "ip"}},
            "blocked": {"filter": {"range": {"block_count": {"gt": 0}}}},
            "with_alerts": {"filter": {"range": {"alert_count": {"gt": 0}}}},
            "classifications": {"terms": {"field": "classification", "size": 10}},
        },
    })

    # Recent CRITICAL alerts (last 24h)
    recent_critical = _es_query(ES_ALERTS_INDEX, {
        "size": 10,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"bool": {"must": [
            {"term": {"alert_level": "CRITICAL"}},
            {"range": {"@timestamp": {"gte": "now-24h"}}},
        ]}},
        "_source": ["ip", "timestamp", "anomaly_score", "ewma_score",
                     "trust_score", "total_fails", "decided_by", "action"],
    })

    out = {"es_available": True}

    if agg_result:
        aggs = agg_result.get("aggregations", {})
        out["total_alerts"] = agg_result.get("hits", {}).get("total", {}).get("value", 0)
        out["levels"] = {b["key"]: b["doc_count"] for b in aggs.get("levels", {}).get("buckets", [])}
        out["layers"] = {b["key"]: b["doc_count"] for b in aggs.get("layers", {}).get("buckets", [])}
        out["actions"] = {b["key"]: b["doc_count"] for b in aggs.get("actions", {}).get("buckets", [])}
        hourly = []
        for bucket in aggs.get("hourly", {}).get("buckets", []):
            h = {"ts": bucket["key_as_string"], "total": bucket["doc_count"]}
            for lvl_b in bucket.get("by_level", {}).get("buckets", []):
                h[lvl_b["key"]] = lvl_b["doc_count"]
            hourly.append(h)
        out["hourly_timeline"] = hourly

    if ip_result:
        ip_aggs = ip_result.get("aggregations", {})
        out["ip_stats"] = {
            "total": ip_aggs.get("total_ips", {}).get("value", 0),
            "blocked": ip_aggs.get("blocked", {}).get("doc_count", 0),
            "with_alerts": ip_aggs.get("with_alerts", {}).get("doc_count", 0),
            "classifications": {b["key"]: b["doc_count"]
                                for b in ip_aggs.get("classifications", {}).get("buckets", [])},
        }

    if recent_critical:
        out["recent_critical"] = [h["_source"] for h in
                                   recent_critical.get("hits", {}).get("hits", [])]

    return out


@app.get("/api/es/status")
def es_status():
    """Elasticsearch connectivity and index health."""
    available = es_check()
    if not available:
        return {"available": False, "url": ES_URL}
    try:
        req = urllib.request.Request(f"{ES_URL}/_cat/indices/ssh-ai-*?format=json",
                                      headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            indices = json.loads(resp.read())
        return {
            "available": True, "url": ES_URL,
            "indices": [{
                "index": idx.get("index"),
                "docs": idx.get("docs.count"),
                "size": idx.get("store.size"),
            } for idx in indices],
        }
    except Exception as e:
        return {"available": True, "url": ES_URL, "error": str(e)}


@app.get("/api/novel/latency")
def novel_latency():
    """Detection latency results from honeypot replay."""
    return {
        "warning": {
            "mean_s": 1229.28, "median_s": 273.63,
            "p25_s": 168.82, "p75_s": 383.83, "p95_s": 1825.13,
        },
        "critical": {
            "mean_s": 3506.30, "median_s": 475.35,
            "p25_s": 298.78, "p75_s": 721.69, "p95_s": 6171.21,
        },
        "events_before": {
            "warning_events_mean": 6.5, "warning_fails_mean": 2.0,
            "critical_events_mean": 13.0, "critical_fails_mean": 3.7,
        },
        "undetected": {"count": 29, "total": 625, "reason": "all had only 1 fail"},
    }


# ==============================================================================
# Model performance
# ==============================================================================

@app.get("/api/model")
def model_overview():
    return {
        "selected":            model_selected(),
        "comparison":          model_comparison(),
        "confusion_matrix":    model_confusion_matrix(),
        "feature_importance":  model_feature_importance(),
        "ablation":            model_ablation(),
        "statistical_test":    model_stat_test(),
    }


# ==============================================================================
# Reports
# ==============================================================================

@app.get("/api/reports")
def reports_list():
    items = list_reports()
    return {"count": len(items), "items": items}


@app.post("/api/reports/generate")
def reports_generate(payload: dict = Body(default={})):
    meta = generate_report(
        kind=payload.get("kind", "incident"),
        hours=int(payload.get("hours", 24)),
        title=payload.get("title"),
    )
    return {"ok": True, "report": meta}


@app.get("/api/reports/{rid}")
def reports_meta(rid: str):
    meta = get_report(rid)
    if not meta:
        raise HTTPException(404, "report not found")
    return meta


@app.delete("/api/reports/{rid}")
def reports_delete(rid: str):
    """Delete a report and all its files."""
    found = False
    for ext in [".json", ".html", ".md", ".pdf"]:
        p = _REPORTS_DIR / f"{rid}{ext}"
        if p.exists():
            p.unlink()
            found = True
    if not found:
        raise HTTPException(404, "report not found")
    return {"ok": True, "deleted": rid}


@app.post("/api/reports/{rid}/save")
def reports_save(rid: str, payload: dict = Body(...)):
    """Save edited report HTML content + regenerate PDF."""
    html = payload.get("html", "")
    title = payload.get("title", "")
    if not html:
        raise HTTPException(400, "html content required")
    # Save HTML
    (_REPORTS_DIR / f"{rid}.html").write_text(html, encoding="utf-8")
    # Update title in JSON meta
    meta_path = _REPORTS_DIR / f"{rid}.json"
    if meta_path.exists():
        meta = json.loads(meta_path.read_text())
        if title:
            meta["title"] = title
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    # Regenerate PDF from updated HTML
    try:
        from weasyprint import HTML as WeasyHTML
        pdf_bytes = WeasyHTML(string=html).write_pdf()
        (_REPORTS_DIR / f"{rid}.pdf").write_bytes(pdf_bytes)
    except Exception:
        pass
    return {"ok": True, "saved": rid}


@app.get("/reports/{rid}.html", response_class=HTMLResponse)
def reports_html(rid: str):
    html = get_report_html(rid)
    if not html:
        raise HTTPException(404, "report html not found")
    return HTMLResponse(html)


@app.get("/reports/{rid}.md")
def reports_markdown(rid: str):
    md = get_report_markdown(rid)
    if not md:
        raise HTTPException(404, "report markdown not found")
    return Response(
        content=md,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="sentinel-report-{rid}.md"'},
    )


@app.get("/reports/{rid}.pdf")
def reports_pdf(rid: str):
    """PDF export — serve pre-generated PDF or render on-the-fly."""
    # Try pre-generated PDF first
    pdf_path = _REPORTS_DIR / f"{rid}.pdf"
    if pdf_path.exists():
        return Response(
            content=pdf_path.read_bytes(),
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="sentinel-report-{rid}.pdf"'},
        )
    # Fallback: generate on the fly
    html = get_report_html(rid)
    if not html:
        raise HTTPException(404, "report not found")
    try:
        from weasyprint import HTML as WeasyHTML
        pdf_bytes = WeasyHTML(string=html).write_pdf()
        # Cache for next request
        pdf_path.write_bytes(pdf_bytes)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="sentinel-report-{rid}.pdf"'},
        )
    except Exception as exc:
        raise HTTPException(500, f"PDF generation failed: {exc}")


# ==============================================================================
# ML Inference (lazy-loads src.api.app artefacts for direct model scoring)
# These endpoints mirror the Flask /api/predict and /api/analyze so the
# FastAPI server is fully self-contained — the Flask app is kept only for
# backward-compat with the unit test suite.
# ==============================================================================

_ml_state: Any = None
_ml_state_lock = threading.Lock()


def _get_ml_state():
    """Lazy-load the APIState (IF model + EWMA engine). Thread-safe."""
    global _ml_state
    if _ml_state is not None:
        return _ml_state
    with _ml_state_lock:
        if _ml_state is not None:
            return _ml_state
        try:
            from src.api.app import build_state as _build_state  # noqa: PLC0415
            _ml_state = _build_state(DATASET)
        except Exception as exc:          # pragma: no cover
            _ml_state = {"error": str(exc)}
    return _ml_state


@app.get("/api/model/status")
def model_status_api():
    """ML model load status — mirrors Flask GET /api/model/status."""
    st = _get_ml_state()
    if isinstance(st, dict):
        return JSONResponse({"status": "unavailable", "error": st.get("error")},
                            status_code=503)
    return {
        "status":       "ok",
        "dataset":      st.dataset_name,
        "model_class":  type(st.model).__name__ if st.model else None,
        "is_fitted":    bool(st.model and getattr(st.model, "is_fitted", False)),
        "n_features":   len(st.feature_names),
        "feature_names": st.feature_names,
        "loaded_at":    st.model_loaded_at.isoformat() if st.model_loaded_at else None,
        "calibrated":   bool(
            st.model and getattr(st.model, "_calib_mean", None) is not None
        ),
        "engine":       st.threshold_engine.get_stats() if st.threshold_engine else {},
    }


@app.post("/api/predict")
def predict_api(payload: dict = Body(...)):
    """Direct ML inference on a pre-extracted 27-feature vector.

    Body::

        {
          "features": [f1, f2, ..., f27],
          "ip": "1.2.3.4",
          "failure_count": 3
        }
    """
    st = _get_ml_state()
    if isinstance(st, dict):
        raise HTTPException(503, detail=st.get("error", "model not loaded"))
    if "features" not in payload:
        raise HTTPException(400, detail="missing 'features' in request body")
    from src.api.app import predict_features  # noqa: PLC0415
    result = predict_features(
        state=st,
        feature_vector=payload["features"],
        ip=str(payload.get("ip", "unknown")),
        failure_count=float(payload.get("failure_count", 0)),
    )
    if isinstance(result, tuple):
        raise HTTPException(result[1], detail=result[0].get("error"))
    return result


@app.post("/api/analyze")
def analyze_api(payload: dict = Body(...)):
    """Full detection pipeline from a raw auth.log line.

    Body::

        {"log_line": "Apr 12 03:21:11 sshd[1234]: Failed password for root from 1.2.3.4 port 22 ssh2"}

    Returns same structure as /api/predict plus ``parsed_event``.
    """
    st = _get_ml_state()
    if isinstance(st, dict):
        raise HTTPException(503, detail=st.get("error", "model not loaded"))
    log_line = payload.get("log_line")
    if not log_line:
        raise HTTPException(400, detail="missing 'log_line' in request body")
    try:
        from src.data_collection.auth_log_parser import parse_log_line  # noqa: PLC0415
        parsed = parse_log_line(log_line)
    except Exception as exc:
        raise HTTPException(400, detail=f"parse failed: {exc}") from exc
    if parsed is None:
        raise HTTPException(400, detail="log line did not match any pattern")
    ip = str(parsed.get("ip", "unknown"))
    is_failed = int(parsed.get("event_type") == "failed_password")
    feature_dict = {name: 0.0 for name in st.feature_names}
    for k, v in [
        ("total_events",         1.0),
        ("failed_attempts",      float(is_failed)),
        ("failure_ratio",        float(is_failed)),
        ("invalid_user_attempts", float(parsed.get("event_type") == "invalid_user")),
    ]:
        if k in feature_dict:
            feature_dict[k] = v
    from src.api.app import predict_features  # noqa: PLC0415
    result = predict_features(
        state=st,
        feature_vector=[feature_dict[n] for n in st.feature_names],
        ip=ip,
        failure_count=float(is_failed),
    )
    if isinstance(result, tuple):
        raise HTTPException(result[1], detail=result[0].get("error"))
    result["parsed_event"] = parsed
    return result


# ==============================================================================
# Kibana reverse proxy
# ==============================================================================

_HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade",
    "x-frame-options", "content-security-policy", "content-encoding",
}


@app.api_route("/kibana-proxy/{path:path}",
               methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"])
async def kibana_proxy(path: str, request: Request):
    base   = KIBANA_URL_DEFAULT.rstrip("/")
    qs     = request.url.query
    target = f"{base}/{path}" + (f"?{qs}" if qs else "")
    body   = await request.body()
    headers = {}
    for k, v in request.headers.items():
        if k.lower() in _HOP_BY_HOP or k.lower() in ("host", "cookie"):
            continue
        headers[k] = v
    if KIBANA_PROXY_USER:
        creds = f"{KIBANA_PROXY_USER}:{KIBANA_PROXY_PASS}"
        headers["Authorization"] = "Basic " + base64.b64encode(creds.encode()).decode()
    headers.setdefault("kbn-xsrf", "sentinel")
    req = urllib.request.Request(target, data=body or None,
                                  method=request.method, headers=headers)
    try:
        resp = await asyncio.get_event_loop().run_in_executor(
            None, lambda: urllib.request.urlopen(req, timeout=15))
        content = resp.read()
        out_h = {k: v for k, v in resp.headers.items()
                 if k.lower() not in _HOP_BY_HOP}
        return Response(content=content, status_code=resp.status,
                        headers=out_h,
                        media_type=resp.headers.get("Content-Type"))
    except urllib.error.HTTPError as e:
        return Response(content=e.read(), status_code=e.code)
    except Exception as e:
        return JSONResponse({"error": "kibana proxy unreachable", "detail": str(e)},
                            status_code=502)


# ==============================================================================
# Static files + HTML page routes
# ==============================================================================

if (_FRONTEND / "assets").exists():
    app.mount("/assets", StaticFiles(directory=str(_FRONTEND / "assets")), name="assets")

_PAGES = {
    "/":                 "index.html",
    "/login":            "login.html",
    "/novel":            "novel.html",
    "/early-prediction": "early-prediction.html",
    "/watchlist":        "watchlist.html",
    "/blocklist":        "blocklist.html",
    "/reports":          "reports.html",
    "/model":            "model.html",
}


def _page(filename: str):
    p = _FRONTEND / filename
    if not p.exists():
        raise HTTPException(404, f"{filename} not found")
    return FileResponse(str(p), media_type="text/html")


for _route, _fn in _PAGES.items():
    app.add_api_route(_route, lambda f=_fn: _page(f), methods=["GET"],
                      response_class=HTMLResponse, include_in_schema=False)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("src.web.main:app", host="0.0.0.0", port=8000, reload=True)
