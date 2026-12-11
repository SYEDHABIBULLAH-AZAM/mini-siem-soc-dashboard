import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from core.events import SecurityEvent, normalize_event
from storage.sqlite import Alert, SQLiteStore


class SQLiteStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = self.enterContext(TemporaryDirectory())
        self.path = Path(directory) / "siem.sqlite"
        self.store = SQLiteStore(self.enterContext(closing(sqlite3.connect(self.path))))
        self.timestamp = datetime(2026, 12, 10, 8, tzinfo=timezone.utc)

    def make_event(self, source: str, timestamp: datetime) -> SecurityEvent:
        return normalize_event(
            timestamp=timestamp, source=source, event_type="login", outcome="failure",
            username="o'connor", source_ip="2001:db8::1", hostname="bastion-01",
        )

    def test_event_round_trip_after_reopening_database(self) -> None:
        original = self.make_event("SSH", self.timestamp)
        event_id = self.store.insert_event(original)
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(SQLiteStore(connection).list_events(), [(event_id, original)])

    def test_event_order_filter_and_limit(self) -> None:
        old_id = self.store.insert_event(self.make_event("SSH", self.timestamp))
        newest = self.timestamp + timedelta(microseconds=1)
        new_id = self.store.insert_event(self.make_event("SSO", newest))
        same_time_id = self.store.insert_event(self.make_event("SSH", newest))

        self.assertEqual([row[0] for row in self.store.list_events()], [same_time_id, new_id, old_id])
        self.assertEqual([row[0] for row in self.store.list_events(source="SSH", limit=1)],
                         [same_time_id])
        self.assertEqual(self.store.list_events(limit=0), [])

    def test_sql_like_values_are_stored_and_matched_as_text(self) -> None:
        source = "SSH' OR 1=1 --"
        event = self.make_event(source, self.timestamp)
        event_id = self.store.insert_event(event)
        self.store.insert_event(self.make_event("SSO", self.timestamp))
        self.assertEqual(self.store.list_events(source=source), [(event_id, event)])

    def test_alert_round_trip_and_filters(self) -> None:
        event_id = self.store.insert_event(self.make_event("SSH", self.timestamp))
        alert = Alert(self.timestamp, "repeated_failures", "High", "Account 'ava'",
                      event_id=event_id)
        alert_id = self.store.insert_alert(alert)
        later = self.timestamp + timedelta(minutes=1)
        closed_id = self.store.insert_alert(Alert(later, "review", "Low", "Reviewed", "Closed"))

        self.assertEqual(self.store.list_alerts(severity="High", status="Open"), [(alert_id, alert)])
        self.assertEqual([row[0] for row in self.store.list_alerts(limit=1)], [closed_id])
        self.assertEqual(self.store.list_alerts(severity="High", status="Closed"), [])

    def test_invalid_alerts_are_rejected_and_database_remains_writable(self) -> None:
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.insert_alert(Alert(self.timestamp, "rule", "High", "Missing event", event_id=9))
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.insert_alert(Alert(self.timestamp, "rule", "High", "Bad status", "Unknown"))
        with self.assertRaisesRegex(ValueError, "timezone"):
            self.store.insert_alert(Alert(self.timestamp.replace(tzinfo=None), "rule", "High", "Bad time"))
        self.assertEqual(self.store.list_alerts(), [])
        self.store.insert_alert(Alert(self.timestamp, "rule", "High", "Valid"))
        self.assertEqual(len(self.store.list_alerts()), 1)

    def test_negative_limits_are_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.store.list_events(limit=-1)
        with self.assertRaises(ValueError):
            self.store.list_alerts(limit=-1)

    def test_dashboard_queries_search_and_count_the_full_database(self) -> None:
        event = self.make_event("SSH", self.timestamp)
        event_id = self.store.insert_event(event)
        self.store.insert_event(self.make_event("SSO", self.timestamp + timedelta(days=1)))
        self.store.insert_alert(Alert(self.timestamp, "rule", "High", "test"))

        self.assertEqual(self.store.list_events(search="O'CONNOR", source="SSH"),
                         [(event_id, event)])
        self.assertEqual(self.store.list_events(search="%"), [])
        self.assertEqual(self.store.event_totals_by_day(), [("2026-12-10", 1), ("2026-12-11", 1)])
        self.assertEqual(self.store.alert_totals_by_severity(), [("high", 1)])

    def test_upload_is_saved_atomically_and_only_once(self) -> None:
        event = self.make_event("SSH", self.timestamp)

        def interrupted_events():
            yield event
            raise ValueError("interrupted")

        with self.assertRaisesRegex(ValueError, "interrupted"):
            self.store.import_events("digest", interrupted_events())
        self.assertEqual(self.store.list_events(), [])
        self.assertTrue(self.store.import_events("digest", [event]))
        self.assertFalse(self.store.import_events("digest", [event]))
        self.assertEqual(len(self.store.list_events()), 1)

    def test_concurrent_writers_reuse_one_alert_and_one_evidence_link(self) -> None:
        event_id = self.store.insert_event(self.make_event("SSH", self.timestamp))
        alert = Alert(self.timestamp, "rule", "Medium", "test",
                      evidence_ids=(event_id,), dedup_key="same-finding")

        def write_alert(_):
            with closing(sqlite3.connect(self.path)) as connection:
                return SQLiteStore(connection, initialize=False).insert_alert(alert)

        with ThreadPoolExecutor(max_workers=2) as executor:
            ids = list(executor.map(write_alert, range(2)))
        self.assertEqual(ids[0], ids[1])
        self.assertEqual(len(self.store.list_alerts()), 1)
        self.assertEqual(len(self.store.list_alert_evidence(ids[0])), 1)

    def test_committing_insert_does_not_commit_callers_active_transaction(self) -> None:
        connection = self.store.connection
        connection.execute("BEGIN")
        event = self.make_event("SSH", self.timestamp)
        self.store.insert_event(event, commit=False)
        with self.assertRaisesRegex(ValueError, "active transaction"):
            self.store.insert_event(event)
        connection.rollback()
        self.assertEqual(self.store.list_events(), [])

    def test_soc_metrics_sample_labels_and_ranked_sources(self) -> None:
        first = self.make_event("SSH", self.timestamp)
        later = normalize_event(
            timestamp=self.timestamp + timedelta(hours=1), source="SSH", event_type="login",
            outcome="success", source_ip=first.source_ip,
        )
        no_ip = normalize_event(
            timestamp=self.timestamp, source="SSO", event_type="logout", outcome="failure",
        )
        self.assertTrue(self.store.import_events("sample", [first, later], sample=True))
        self.assertFalse(self.store.import_events("sample", [first, later], sample=True))
        regular = self.store.insert_event(no_ip)
        stored = self.store.list_events()
        tagged = self.store.sample_event_ids(event_id for event_id, _ in stored)
        self.assertEqual(tagged, {event_id for event_id, _ in stored} - {regular})
        self.assertEqual(self.store.event_kpis(), (3, 1, 1, 2))
        self.assertEqual(self.store.event_activity(hourly=True),
                         [("2026-12-10T08", 2), ("2026-12-10T09", 1)])
        self.store.insert_alert(Alert(self.timestamp, "rule", "High", "first",
                                      source_ip="192.0.2.10"))
        for severity in ("Medium", "High"):
            self.store.insert_alert(Alert(self.timestamp, "rule", severity, "second",
                                          source_ip="192.0.2.20"))
        self.store.insert_alert(Alert(self.timestamp, "rule", "High", "source unavailable"))
        self.assertEqual(self.store.top_alert_ips(), [("192.0.2.20", 2, 1), ("192.0.2.10", 1, 1)])
