"""SQLite persistence for normalized events and alerts."""

import json
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timezone

from core.events import SecurityEvent, normalize_event

_INSERT_EVENT = """INSERT INTO events
    (timestamp, source, event_type, username, source_ip, hostname, outcome)
    VALUES (?, ?, ?, ?, ?, ?, ?)"""


@dataclass(frozen=True)
class Alert:
    timestamp: datetime
    rule: str
    severity: str
    message: str
    status: str = "Open"
    event_id: int | None = None
    evidence_ids: tuple[int, ...] = ()
    dedup_key: str | None = None
    usernames: tuple[str, ...] = ()
    source_ip: str | None = None


def _utc_text(timestamp: datetime) -> str:
    if timestamp.utcoffset() is None:
        raise ValueError("Timestamp must include a timezone")
    # Fixed precision makes SQLite's text ordering match chronological ordering.
    return timestamp.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _event_values(event: SecurityEvent) -> tuple[str | None, ...]:
    return (_utc_text(event.timestamp), event.source, event.event_type, event.username,
            event.source_ip, event.hostname, event.outcome)


class SQLiteStore:
    """Use a caller-owned connection. Insert methods commit their changes."""

    def __init__(self, connection: sqlite3.Connection, *, initialize: bool = True) -> None:
        if connection.in_transaction:
            raise ValueError("Initialize storage outside an active transaction")
        self.connection = connection
        connection.execute("PRAGMA foreign_keys = ON")
        if not initialize:
            return
        connection.executescript("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY,
                timestamp TEXT NOT NULL,
                source TEXT NOT NULL,
                event_type TEXT NOT NULL,
                username TEXT,
                source_ip TEXT,
                hostname TEXT,
                outcome TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY,
                timestamp TEXT NOT NULL,
                rule TEXT NOT NULL,
                severity TEXT NOT NULL,
                message TEXT NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('Open', 'Investigating', 'Closed')),
                event_id INTEGER REFERENCES events(id)
            );
            CREATE INDEX IF NOT EXISTS events_by_time ON events(timestamp, id);
            CREATE INDEX IF NOT EXISTS alerts_by_time ON alerts(timestamp, id);
            CREATE TABLE IF NOT EXISTS alert_evidence (
                alert_id INTEGER NOT NULL REFERENCES alerts(id),
                event_id INTEGER NOT NULL REFERENCES events(id),
                position INTEGER NOT NULL,
                PRIMARY KEY (alert_id, event_id)
            );
            CREATE TABLE IF NOT EXISTS alert_details (
                alert_id INTEGER PRIMARY KEY REFERENCES alerts(id),
                dedup_key TEXT UNIQUE,
                usernames TEXT NOT NULL,
                source_ip TEXT
            );
            CREATE TABLE IF NOT EXISTS imported_files (
                digest TEXT PRIMARY KEY
            );
            CREATE TABLE IF NOT EXISTS sample_events (
                event_id INTEGER PRIMARY KEY REFERENCES events(id)
            );
        """)

    def insert_event(self, event: SecurityEvent, *, commit: bool = True) -> int:
        """Insert an event, optionally as part of a caller-owned transaction."""
        if not commit:
            if not self.connection.in_transaction:
                raise ValueError("An active transaction is required for an uncommitted insert")
            return self._insert_event(event)
        if self.connection.in_transaction:
            raise ValueError("Use an uncommitted insert inside an active transaction")
        with self.connection:
            return self._insert_event(event)

    def _insert_event(self, event: SecurityEvent) -> int:
        cursor = self.connection.execute(_INSERT_EVENT, _event_values(event))
        assert cursor.lastrowid is not None
        return cursor.lastrowid

    def import_events(
        self, digest: str, events: Iterable[SecurityEvent], *, sample: bool = False
    ) -> bool:
        """Save a file once. Return whether this call inserted its events."""
        if self.connection.in_transaction:
            raise ValueError("Import events outside an active transaction")
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            marker = self.connection.execute(
                "INSERT INTO imported_files (digest) VALUES (?) ON CONFLICT(digest) DO NOTHING",
                (digest,),
            )
            inserted = marker.rowcount == 1
            if inserted and sample:
                for event in events:
                    self.connection.execute(
                        "INSERT INTO sample_events (event_id) VALUES (?)", (self._insert_event(event),)
                    )
            elif inserted:
                self.connection.executemany(_INSERT_EVENT, map(_event_values, events))
            self.connection.execute("COMMIT")
            return inserted
        except BaseException:
            if self.connection.in_transaction:
                self.connection.execute("ROLLBACK")
            raise

    def insert_alert(self, alert: Alert, *, match_legacy_trigger: bool = False) -> int:
        """Write alert details and evidence together, or return the existing alert ID."""
        if self.connection.in_transaction:
            raise ValueError("Insert alerts outside an active transaction")
        timestamp = _utc_text(alert.timestamp)
        # Reserve the write lock before checking the key so concurrent retries agree.
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            if alert.dedup_key is not None:
                existing = self.connection.execute(
                    "SELECT alert_id FROM alert_details WHERE dedup_key = ?", (alert.dedup_key,)
                ).fetchone()
                if existing is None and match_legacy_trigger and alert.evidence_ids:
                    # Reuse alerts predating Windows account qualification when the
                    # rule and its exact stored trigger event agree.
                    existing = self.connection.execute(
                        """SELECT a.id FROM alerts AS a
                           JOIN alert_details AS d ON d.alert_id = a.id
                           JOIN alert_evidence AS e ON e.alert_id = a.id
                           WHERE a.timestamp = ? AND a.rule = ? AND d.dedup_key IS NOT NULL
                             AND e.event_id = ? AND e.position = (
                                 SELECT max(position) FROM alert_evidence WHERE alert_id = a.id
                             )
                           ORDER BY a.id LIMIT 1""",
                        (timestamp, alert.rule, alert.evidence_ids[-1]),
                    ).fetchone()
                if existing is not None:
                    self.connection.execute("COMMIT")
                    return existing[0]
            cursor = self.connection.execute(
                """INSERT INTO alerts (timestamp, rule, severity, message, status, event_id)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (timestamp, alert.rule, alert.severity, alert.message,
                 alert.status, alert.event_id),
            )
            alert_id = cursor.lastrowid
            assert alert_id is not None
            if alert.dedup_key is not None or alert.usernames or alert.source_ip is not None:
                self.connection.execute(
                    "INSERT INTO alert_details VALUES (?, ?, ?, ?)",
                    (alert_id, alert.dedup_key, json.dumps(alert.usernames), alert.source_ip),
                )
            self.connection.executemany(
                "INSERT INTO alert_evidence VALUES (?, ?, ?)",
                ((alert_id, event_id, position)
                 for position, event_id in enumerate(dict.fromkeys(alert.evidence_ids))),
            )
            self.connection.execute("COMMIT")
            return alert_id
        except BaseException:
            if self.connection.in_transaction:
                self.connection.execute("ROLLBACK")
            raise

    def _evidence_ids(self, alert_id: int) -> tuple[int, ...]:
        rows = self.connection.execute(
            "SELECT event_id FROM alert_evidence WHERE alert_id = ? ORDER BY position",
            (alert_id,),
        )
        return tuple(row[0] for row in rows)

    def list_alert_evidence(self, alert_id: int) -> list[tuple[int, SecurityEvent]]:
        """Return supporting events, including any legacy single-event link."""
        rows = self.connection.execute(
            """WITH links AS (
                   SELECT event_id, position FROM alert_evidence WHERE alert_id = ?
                   UNION ALL
                   SELECT event_id, -1 FROM alerts WHERE id = ?
               ), ordered_links AS (
                   SELECT event_id, MIN(position) AS position FROM links GROUP BY event_id
               )
               SELECT e.id, e.timestamp, e.source, e.event_type, e.username,
                      e.source_ip, e.hostname, e.outcome
               FROM ordered_links JOIN events AS e ON e.id = ordered_links.event_id
               ORDER BY ordered_links.position""",
            (alert_id, alert_id),
        )
        return self._read_events(rows)

    def list_events(
        self, *, source: str | None = None, limit: int | None = 100, search: str = ""
    ) -> list[tuple[int, SecurityEvent]]:
        """Return newest matching events as (database ID, event) pairs."""
        if limit is not None and limit < 0:
            raise ValueError("Limit must be non-negative")
        rows = self.connection.execute(
            """SELECT id, timestamp, source, event_type, username, source_ip, hostname, outcome
               FROM events WHERE (:source IS NULL OR source = :source)
                 AND (:search = '' OR instr(lower(timestamp), :search) > 0
                      OR instr(lower(source), :search) > 0
                      OR instr(lower(event_type), :search) > 0
                      OR instr(lower(username), :search) > 0
                      OR instr(lower(source_ip), :search) > 0
                      OR instr(lower(hostname), :search) > 0
                      OR instr(lower(outcome), :search) > 0)
               ORDER BY timestamp DESC, id DESC LIMIT :limit""",
            {"source": source, "search": search.strip().lower(), "limit": -1 if limit is None else limit},
        )
        return self._read_events(rows)

    def event_totals_by_day(self) -> list[tuple[str, int]]:
        """Return event counts grouped by UTC day."""
        return self.event_activity()

    def event_activity(self, *, hourly: bool = False) -> list[tuple[str, int]]:
        """Return populated UTC time buckets in chronological order."""
        return self.connection.execute(
            """SELECT substr(timestamp, 1, ?) AS bucket, count(*)
               FROM events GROUP BY bucket ORDER BY bucket""",
            (13 if hourly else 10,),
        ).fetchall()

    def authentication_activity(self, *, hourly: bool = False) -> list[tuple[str, int, int, int]]:
        """Return successful logins, failed logins, and other events per UTC bucket."""
        return self.connection.execute(
            """WITH outcomes AS (
                   SELECT substr(timestamp, 1, ?) AS bucket,
                          CASE WHEN lower(event_type) = 'login' AND lower(outcome) = 'success' THEN 1
                               WHEN lower(event_type) = 'login' AND lower(outcome) = 'failure' THEN 2
                               ELSE 0 END AS kind
                   FROM events
               )
               SELECT bucket, count(CASE WHEN kind = 1 THEN 1 END),
                      count(CASE WHEN kind = 2 THEN 1 END), count(CASE WHEN kind = 0 THEN 1 END)
               FROM outcomes GROUP BY bucket ORDER BY bucket""",
            (13 if hourly else 10,),
        ).fetchall()

    def event_kpis(self) -> tuple[int, int, int, int]:
        """Count events, failed logins, unique source IPs, and tagged sample events."""
        total, failures, ips, samples = self.connection.execute(
            """SELECT count(*),
                      count(CASE WHEN lower(event_type) = 'login' AND lower(outcome) = 'failure'
                                 THEN 1 END),
                      count(DISTINCT nullif(source_ip, '')),
                      (SELECT count(*) FROM sample_events)
               FROM events"""
        ).fetchone()
        return total, failures, ips, samples

    def sample_event_ids(self, event_ids: Iterable[int]) -> set[int]:
        ids = list(event_ids)
        if not ids:
            return set()
        rows = self.connection.execute(
            """SELECT event_id FROM sample_events
               WHERE event_id IN (SELECT value FROM json_each(?))""",
            (json.dumps(ids),),
        )
        return {event_id for (event_id,) in rows}

    def top_alert_ips(self, *, limit: int = 5) -> list[tuple[str, int, int]]:
        """Rank source IPs by alert count, with high-severity counts for context."""
        return self.connection.execute(
            """SELECT coalesce(d.source_ip, e.source_ip) AS ip, count(*) AS total,
                      count(CASE WHEN lower(a.severity) = 'high' THEN 1 END) AS high
               FROM alerts AS a
               LEFT JOIN alert_details AS d ON d.alert_id = a.id
               LEFT JOIN events AS e ON e.id = a.event_id
               WHERE coalesce(d.source_ip, e.source_ip) NOT IN ('')
               GROUP BY ip ORDER BY total DESC, high DESC, ip LIMIT ?""",
            (limit,),
        ).fetchall()

    def alert_totals_by_severity(self) -> list[tuple[str, int]]:
        return self.connection.execute(
            "SELECT lower(severity), count(*) FROM alerts GROUP BY lower(severity)"
        ).fetchall()

    @staticmethod
    def _read_events(rows: Iterable[tuple]) -> list[tuple[int, SecurityEvent]]:
        return [
            (event_id, normalize_event(timestamp=timestamp, source=event_source,
                                       event_type=event_type, username=username,
                                       source_ip=source_ip, hostname=hostname, outcome=outcome))
            for event_id, timestamp, event_source, event_type, username, source_ip, hostname, outcome
            in rows
        ]

    def list_alerts(
        self, *, severity: str | None = None, status: str | None = None, limit: int = 100
    ) -> list[tuple[int, Alert]]:
        """Return newest alerts as (database ID, alert) pairs."""
        if limit < 0:
            raise ValueError("Limit must be non-negative")
        rows = self.connection.execute(
            """SELECT id, timestamp, rule, severity, message, status, event_id,
                      dedup_key, usernames, source_ip
               FROM alerts LEFT JOIN alert_details ON alerts.id = alert_details.alert_id
               WHERE (? IS NULL OR severity = ?) AND (? IS NULL OR status = ?)
               ORDER BY timestamp DESC, id DESC LIMIT ?""",
            (severity, severity, status, status, limit),
        )
        return [
            (alert_id, Alert(
                datetime.fromisoformat(timestamp), rule, level, message, alert_status, event_id,
                evidence_ids=self._evidence_ids(alert_id), dedup_key=dedup_key,
                usernames=tuple(json.loads(usernames)) if usernames is not None else (),
                source_ip=source_ip,
            ))
            for (alert_id, timestamp, rule, level, message, alert_status, event_id,
                 dedup_key, usernames, source_ip) in rows
        ]
