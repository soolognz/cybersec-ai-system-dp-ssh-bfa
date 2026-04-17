"""VPS launcher for Sentinel Dashboard."""
import os, sys, types
from pathlib import Path

os.environ["SENTINEL_ES_URL"] = "http://localhost:9200"
os.environ["SENTINEL_USER"] = "admin"
os.environ["SENTINEL_PASS"] = "sentinel2026"
os.environ["SENTINEL_NO_GEO"] = "0"
os.environ["KIBANA_URL"] = "http://localhost:5601"

sys.path.insert(0, "/opt/ssh-ai/dashboard")

# Fake src.web package
src = types.ModuleType("src")
src.web = types.ModuleType("src.web")
sys.modules["src"] = src
sys.modules["src.web"] = src.web
import workflow
sys.modules["src.web.workflow"] = workflow

# Patch paths BEFORE main.py module-level code runs
import main as _m

# Override path constants
_m._HERE     = Path("/opt/ssh-ai/dashboard")
_m._SRC      = Path("/opt/ssh-ai/dashboard")
_m._ROOT     = Path("/opt/ssh-ai")
_m._LOGS_DIR = Path("/opt/ssh-ai/logs")
_m._FRONTEND = Path("/opt/ssh-ai/dashboard/frontend")
_m._RESULTS  = Path("/opt/ssh-ai/results")
_m._CONFIG   = Path("/opt/ssh-ai/dashboard/model_config.yaml")

_m.ALERTS_FILE  = _m._LOGS_DIR / "alerts.jsonl"
_m.EVENTS_FILE  = _m._LOGS_DIR / "es_events.jsonl"
_m.STATE_FILE   = _m._LOGS_DIR / "monitor_state.json"
_m.ACTIONS_FILE = _m._LOGS_DIR / "actions_log.json"
_m.MAIL_FILE    = _m._LOGS_DIR / "mail_log.json"
_m._REPORTS_DIR = _m._LOGS_DIR / "reports"
_m._REPORTS_DIR.mkdir(parents=True, exist_ok=True)

# Reload config
_m._YAML = _m._load_yaml_config()

app = _m.app

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("run:app", host="127.0.0.1", port=8000, workers=1)
