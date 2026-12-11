"""Local Windows snapshot location and dashboard queries."""

import json
import os
import sqlite3
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

from core.events import SecurityEvent
from detection.engine import ThreatDetectionEngine
from storage.sqlite import SQLiteStore

WINDOWS_SOURCE = "windows-security"
METADATA_TABLE = "windows_event_metadata"
COLLECTIONS_TABLE = "windows_collections"
HEARTBEAT_TIMEOUT = timedelta(seconds=90)


def windows_database_path() -> Path | None:
    root = os.environ.get("LOCALAPPDATA")
    return Path(root) / "MiniSIEM" / "windows_security.sqlite" if root else None


def _has_table(connection: sqlite3.Connection, name: str) -> bool:
    return connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ? COLLATE NOCASE", (name,)
    ).fetchone() is not None


def is_windows_database(connection: sqlite3.Connection) -> bool:
    return _has_table(connection, METADATA_TABLE)


@dataclass(frozen=True)
class WindowsEventDetails:
    event_id: int
    record_id: int
    logon_type: int | None


@dataclass(frozen=True)
class WindowsMonitorStatus:
    state: str
    heartbeat_at: datetime
    interval_seconds: int
    error: str | None

    def is_recent(self, now: datetime | None = None) -> bool:
        now = now if now is not None else datetime.now(timezone.utc)
        return timedelta(0) <= now - self.heartbeat_at <= HEARTBEAT_TIMEOUT

    def display_state(self, now: datetime | None = None) -> str:
        if self.state == "active" and not self.is_recent(now):
            return "stopped"
        return self.state


class WindowsSnapshot:
    def __init__(self, store: SQLiteStore) -> None:
        self.store = store

    def latest_collection(self) -> datetime | None:
        connection = self.store.connection
        if not _has_table(connection, COLLECTIONS_TABLE):
            return None
        row = connection.execute(
            "SELECT collected_at FROM windows_collections ORDER BY collected_at DESC, id DESC LIMIT 1"
        ).fetchone()
        return datetime.fromisoformat(row[0]) if row else None

    def monitor_status(self) -> WindowsMonitorStatus | None:
        connection = self.store.connection
        if not _has_table(connection, "windows_monitor_status"):
            return None
        row = connection.execute(
            """SELECT state, heartbeat_at, interval_seconds, error
               FROM windows_monitor_status WHERE id = 1"""
        ).fetchone()
        if not row:
            return None
        state, heartbeat, interval, error = row
        return WindowsMonitorStatus(state, datetime.fromisoformat(heartbeat), interval, error)

    def revision(self) -> int:
        return self.store.connection.execute(
            "SELECT coalesce(max(event_id), 0) FROM windows_event_metadata"
        ).fetchone()[0]

    def eligible_events(self) -> list[tuple[int, SecurityEvent]]:
        """Read events with a usable source IP, excluding flagged system identities."""
        rows = self.store.connection.execute(
            """SELECT e.id, e.timestamp, e.source, e.event_type, e.username, e.source_ip,
                      e.hostname, e.outcome, w.target_domain
               FROM events AS e JOIN windows_event_metadata AS w ON w.event_id = e.id
               WHERE e.source = ? AND nullif(e.source_ip, '') IS NOT NULL
                 AND nullif(trim(e.username), '') IS NOT NULL
                 AND w.is_system_account = 0""",
            (WINDOWS_SOURCE,),
        ).fetchall()
        events = self.store._read_events(row[:-1] for row in rows)
        qualified = []
        for (event_id, event), row in zip(events, rows):
            username = (event.username or "").casefold()
            domain = (row[-1] or "").strip().casefold()
            account = f"{domain}\\{username}" if domain else username
            qualified.append((event_id, replace(event, username=account)))
        return qualified

    def detect_alerts(self) -> list[int]:
        return ThreatDetectionEngine().detect_and_store(
            self.store, self.eligible_events(), match_legacy_trigger=True
        )

    def event_details(self, event_ids: list[int]) -> dict[int, WindowsEventDetails]:
        if not event_ids:
            return {}
        rows = self.store.connection.execute(
            """SELECT event_id, windows_event_id, record_id, logon_type
               FROM windows_event_metadata
               WHERE event_id IN (SELECT value FROM json_each(?))""",
            (json.dumps(event_ids),),
        )
        return {
            event_id: WindowsEventDetails(windows_event_id, record_id, logon_type)
            for event_id, windows_event_id, record_id, logon_type in rows
        }
