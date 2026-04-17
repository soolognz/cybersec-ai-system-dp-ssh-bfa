"""
Workflow Managers — framework-agnostic state for watchlist, email, reports.
Extracted from dashboard.py (Flask) for use in FastAPI main.py.

These classes operate on dicts (from alerts.jsonl) instead of domain objects
so they can be used by any backend reading the same JSONL files.
"""

from __future__ import annotations

import json
import os
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional


# ======================================================================
# Watchlist — tracks WARNING IPs through WATCH → ESCALATING → BLOCKED
# ======================================================================

@dataclass
class WatchlistEntry:
    ip: str
    entered_at: str
    last_seen: str
    warnings: int = 1
    info_hits: int = 0
    critical_hits: int = 0
    failure_attempts: int = 0
    anomaly_score: float = 0.0
    ewma_score: float = 0.0
    trust_score: float = 0.0
    state: str = "WATCH"            # WATCH | ESCALATING | BLOCKED | DISMISSED
    auto_block_after: int = 3
    notes: str = ""
    mail_status: str = ""           # "" | QUEUED | SENT | FAILED
    decided_by: str = ""

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "entered_at": self.entered_at,
            "last_seen": self.last_seen,
            "warnings": self.warnings,
            "info_hits": self.info_hits,
            "critical_hits": self.critical_hits,
            "failure_attempts": self.failure_attempts,
            "anomaly_score": round(self.anomaly_score, 4),
            "ewma_score": round(self.ewma_score, 4),
            "trust_score": round(self.trust_score, 2),
            "state": self.state,
            "auto_block_after": self.auto_block_after,
            "remaining_to_block": max(0, self.auto_block_after - self.warnings),
            "notes": self.notes,
            "mail_status": self.mail_status,
            "decided_by": self.decided_by,
        }


class WatchlistManager:
    """Tracks IPs from WARNING through to BLOCK/DISMISS."""

    def __init__(self, ttl_seconds: int = 1800, auto_block_after: int = 3):
        self._lock = threading.RLock()
        self._entries: Dict[str, WatchlistEntry] = {}
        self.ttl = ttl_seconds
        self.auto_block_after = auto_block_after

    def ingest(self, alert: dict) -> Optional[WatchlistEntry]:
        """Ingest a raw alert dict (from alerts.jsonl)."""
        level = (alert.get("alert_level") or "").upper()
        if level not in ("WARNING", "CRITICAL", "OBSERVE"):
            return None

        ip = alert.get("ip", "")
        if not ip:
            return None

        now = alert.get("timestamp", datetime.now(timezone.utc).isoformat())

        with self._lock:
            entry = self._entries.get(ip)

            if entry is None:
                if level in ("WARNING", "CRITICAL"):
                    entry = WatchlistEntry(
                        ip=ip, entered_at=now, last_seen=now,
                        auto_block_after=self.auto_block_after,
                    )
                    self._entries[ip] = entry
                else:
                    return None

            entry.last_seen = now
            entry.anomaly_score = float(alert.get("anomaly_score", 0))
            entry.ewma_score = float(alert.get("ewma_score", 0))
            entry.trust_score = float(alert.get("trust_score", 0))
            entry.failure_attempts = int(alert.get("total_fails", 0))
            entry.decided_by = alert.get("decided_by", "")

            if level == "WARNING":
                entry.warnings += 1
            elif level == "CRITICAL":
                entry.critical_hits += 1
                entry.state = "ESCALATING"
            elif level == "OBSERVE":
                entry.info_hits += 1

            if entry.warnings >= entry.auto_block_after and entry.state == "WATCH":
                entry.state = "ESCALATING"

            return entry

    def set_state(self, ip: str, state: str, note: str = "") -> Optional[WatchlistEntry]:
        with self._lock:
            entry = self._entries.get(ip)
            if entry is None:
                return None
            entry.state = state
            if note:
                entry.notes = note
            return entry

    def list_entries(self) -> List[WatchlistEntry]:
        cutoff = (datetime.now(timezone.utc) - timedelta(seconds=self.ttl)).isoformat()
        with self._lock:
            stale = [ip for ip, e in self._entries.items()
                     if e.state == "WATCH" and e.last_seen < cutoff]
            for ip in stale:
                self._entries.pop(ip, None)
            return list(self._entries.values())

    def get(self, ip: str) -> Optional[WatchlistEntry]:
        with self._lock:
            return self._entries.get(ip)

    def stats(self) -> dict:
        entries = self.list_entries()
        return {
            "total": len(entries),
            "watching": sum(1 for e in entries if e.state == "WATCH"),
            "escalating": sum(1 for e in entries if e.state == "ESCALATING"),
            "blocked": sum(1 for e in entries if e.state == "BLOCKED"),
            "dismissed": sum(1 for e in entries if e.state == "DISMISSED"),
        }


# ======================================================================
# Email Notification Tracker
# ======================================================================

@dataclass
class EmailRecord:
    id: str
    target_ip: str
    subject: str
    sent_at: str
    status: str        # SENT | QUEUED | FAILED
    channel: str       # email | webhook
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.id, "target_ip": self.target_ip,
            "subject": self.subject, "sent_at": self.sent_at,
            "status": self.status, "channel": self.channel,
            "detail": self.detail,
        }


class EmailNotificationTracker:
    """Tracks email notifications for WARNING/CRITICAL alerts."""

    def __init__(self, mail_log_path: str = "", max_history: int = 500):
        self._lock = threading.RLock()
        self._records: List[EmailRecord] = []
        self._latest: Dict[str, EmailRecord] = {}
        self.max_history = max_history
        self._path = Path(mail_log_path) if mail_log_path else None
        if self._path and self._path.exists():
            self._load_from_file()

    def _load_from_file(self):
        try:
            with open(self._path) as f:
                data = json.load(f)
            for r in data:
                rec = EmailRecord(
                    id=r.get("id", str(uuid.uuid4())[:8]),
                    target_ip=r.get("ip", ""),
                    subject=r.get("subject", ""),
                    sent_at=r.get("ts", ""),
                    status="SENT" if r.get("sent") else "QUEUED",
                    channel="email",
                    detail=str(r.get("breakdown", "")),
                )
                self._records.append(rec)
                self._latest[rec.target_ip] = rec
        except Exception:
            pass

    def notify(self, alert: dict) -> Optional[EmailRecord]:
        level = (alert.get("alert_level") or "").upper()
        if level == "CRITICAL":
            status = "SENT"
        elif level == "WARNING":
            status = "QUEUED"
        else:
            return None

        ip = alert.get("ip", "")
        rec = EmailRecord(
            id=str(uuid.uuid4())[:8],
            target_ip=ip,
            subject=f"[{level}] SSH alert on {ip}",
            sent_at=alert.get("timestamp", datetime.now(timezone.utc).isoformat()),
            status=status,
            channel="email",
            detail=alert.get("decided_by", ""),
        )

        with self._lock:
            self._records.append(rec)
            self._latest[ip] = rec
            if len(self._records) > self.max_history:
                self._records = self._records[-self.max_history:]

        return rec

    def notify_action(self, ip: str, action: str, reason: str = "") -> EmailRecord:
        rec = EmailRecord(
            id=str(uuid.uuid4())[:8],
            target_ip=ip,
            subject=f"[{action.upper()}] {ip}",
            sent_at=datetime.now(timezone.utc).isoformat(),
            status="SENT",
            channel="email",
            detail=reason,
        )
        with self._lock:
            self._records.append(rec)
            self._latest[ip] = rec
        return rec

    def latest_for_ip(self, ip: str) -> Optional[EmailRecord]:
        with self._lock:
            return self._latest.get(ip)

    def all_records(self, limit: int = 100) -> List[dict]:
        with self._lock:
            return [r.to_dict() for r in self._records[-limit:]]

    def summary(self) -> dict:
        with self._lock:
            recs = list(self._records)
        return {
            "total": len(recs),
            "sent": sum(1 for r in recs if r.status == "SENT"),
            "queued": sum(1 for r in recs if r.status == "QUEUED"),
            "failed": sum(1 for r in recs if r.status == "FAILED"),
        }
