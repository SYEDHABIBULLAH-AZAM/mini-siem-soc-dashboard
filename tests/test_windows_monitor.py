import io
import sqlite3
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from ingestion import windows_events, windows_monitor
from storage.sqlite import SQLiteStore
from storage.windows import WindowsSnapshot

FIXTURES = Path(__file__).with_name("fixtures")
SUCCESS = (FIXTURES / "windows_4624.xml").read_text(encoding="utf-8")
FAILURE = (FIXTURES / "windows_4625.xml").read_text(encoding="utf-8")


def login(record_id: int, seconds: int, *, success: bool = False) -> str:
    xml = SUCCESS if success else FAILURE.replace("SYSTEM", "céleste.fixture").replace(
        "S-1-5-18", "S-1-5-21-111-222-333-1001"
    ).replace("NT AUTHORITY", "EXAMPLE").replace('>-</Data>', '>192.0.2.45</Data>')
    return xml.replace(
        "2026-12-10T09:05:00.1234567Z" if success else "2026-12-10T09:03:00Z",
        f"2026-12-10T09:05:{seconds:02}Z",
    ).replace(f"<EventRecordID>{1001 if success else 1000}</EventRecordID>",
              f"<EventRecordID>{record_id}</EventRecordID>")


class MonitorTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = self.enterContext(TemporaryDirectory())
        self.database = Path(directory) / "windows.sqlite"
        connection = self.enterContext(closing(sqlite3.connect(self.database, timeout=0)))
        self.store = SQLiteStore(connection)
        windows_monitor.initialize_monitor_storage(self.store)
        self.snapshot = WindowsSnapshot(self.store)
        self.records = {}

    def read(self, limit: int, *, after: int | None = None, through: int | None = None):
        ids = sorted(self.records)
        if after is None:
            ids.reverse()
        else:
            ids = [record_id for record_id in ids if after < record_id <= through]
        return [self.records[record_id] for record_id in ids[:limit]]

    def poll(self) -> tuple[int, int]:
        return windows_monitor.collect_poll(self.store, 2, lambda: None)

    def checkpoint(self) -> int | None:
        row = self.store.connection.execute("SELECT record_id FROM windows_checkpoint").fetchone()
        return row[0] if row else None

    def test_paginates_an_initial_backlog_with_gaps_and_defers_later_events(self) -> None:
        self.records.update({record_id: login(record_id, record_id) for record_id in (1, 4, 5, 8, 9)})

        def arrive_during_poll(limit, **bounds):
            records = self.read(limit, **bounds)
            if not bounds:
                self.records[12] = login(12, 12)
            return records

        with patch.object(windows_monitor, "fetch_event_xml", side_effect=arrive_during_poll):
            self.assertEqual(self.poll(), (5, 0))
        self.assertEqual(self.checkpoint(), 9)
        with patch.object(windows_monitor, "fetch_event_xml", side_effect=self.read):
            self.assertEqual(self.poll(), (1, 0))
            self.assertEqual(self.poll(), (0, 0))
        self.assertEqual(self.checkpoint(), 12)
        self.assertEqual(len(self.store.list_events()), 6)
        self.assertIsNotNone(self.snapshot.latest_collection())

    def test_failed_page_is_retried_after_reopening_database(self) -> None:
        self.records.update({record_id: login(record_id, record_id) for record_id in range(1, 6)})

        def fail_second_page(limit, **bounds):
            if bounds.get("after") == 2:
                raise windows_events.CollectionError("Synthetic query failure")
            return self.read(limit, **bounds)

        with patch.object(windows_monitor, "fetch_event_xml", side_effect=fail_second_page):
            with self.assertRaisesRegex(windows_events.CollectionError, "Synthetic query failure"):
                self.poll()
        self.assertEqual(self.checkpoint(), 2)
        self.assertEqual(len(self.store.list_events()), 2)
        self.assertIsNone(self.snapshot.latest_collection())
        with closing(sqlite3.connect(self.database)) as connection:
            with patch.object(windows_monitor, "fetch_event_xml", side_effect=self.read):
                self.assertEqual(
                    windows_monitor.collect_poll(SQLiteStore(connection), 2, lambda: None), (3, 0)
                )
        self.assertEqual(self.checkpoint(), 5)
        self.assertEqual(len(self.store.list_events()), 5)

    def test_reset_with_reused_record_ids_replays_retained_log(self) -> None:
        self.records = {3: login(3, 3), 4: login(4, 4)}
        with patch.object(windows_monitor, "fetch_event_xml", side_effect=self.read):
            self.assertEqual(self.poll(), (2, 0))
            self.records = {2: login(2, 12), 4: login(4, 14), 5: login(5, 15)}
            self.assertEqual(self.poll(), (3, 0))
        self.assertEqual(self.checkpoint(), 5)
        self.assertEqual(len(self.store.list_events()), 5)

    def test_invalid_page_and_database_lock_do_not_advance_checkpoint(self) -> None:
        self.records = {1: "<bad", 2: login(2, 2)}
        with patch.object(windows_monitor, "fetch_event_xml", side_effect=self.read):
            with self.assertRaisesRegex(windows_events.CollectionError, "could not be normalized"):
                self.poll()
            self.assertIsNone(self.checkpoint())
            self.records[1] = login(1, 1)
            with closing(sqlite3.connect(self.database)) as lock:
                lock.execute("BEGIN IMMEDIATE")
                with self.assertRaises(sqlite3.OperationalError) as raised:
                    self.poll()
                self.assertIn("busy", windows_monitor._database_error(raised.exception))
                lock.rollback()
            self.assertEqual(self.poll(), (2, 0))
        self.assertEqual(self.checkpoint(), 2)

    def test_monitor_recovers_and_detects_across_polls_then_stops(self) -> None:
        elapsed = 0
        observed = []
        self.records = {record_id: login(record_id, record_id) for record_id in range(1, 5)}

        def fetch(limit, **bounds):
            if elapsed == 0:
                raise windows_events.CollectionError("Permission denied")
            return self.read(limit, **bounds)

        def sleep(seconds):
            nonlocal elapsed
            observed.append(self.snapshot.monitor_status().state)
            elapsed += seconds
            if elapsed == 2:
                self.records.update({5: login(5, 5), 6: login(6, 6, success=True)})
            if elapsed == 4:
                raise KeyboardInterrupt

        with (patch.object(windows_monitor, "fetch_event_xml", side_effect=fetch),
              patch.object(windows_monitor.time, "monotonic", side_effect=lambda: elapsed),
              patch.object(windows_monitor.time, "sleep", side_effect=sleep),
              redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO())):
            windows_monitor.monitor(self.store, 1, 2)
        self.assertEqual(observed, ["failed", "active", "active", "active"])
        self.assertEqual(self.snapshot.monitor_status().state, "stopped")
        self.assertEqual(self.checkpoint(), 6)
        alerts = self.store.list_alerts()
        self.assertEqual([alert.rule for _, alert in alerts],
                         ["suspicious_successful_login", "brute_force"])
        self.assertEqual(len(self.store.list_alert_evidence(alerts[0][0])), 6)

    def test_heartbeat_marks_an_abandoned_active_monitor_as_stopped(self) -> None:
        windows_monitor._write_status(self.store, "active", 30)
        status = self.snapshot.monitor_status()
        self.assertEqual(status.display_state(status.heartbeat_at + timedelta(seconds=25)), "active")
        self.assertEqual(status.display_state(status.heartbeat_at + timedelta(seconds=91)), "stopped")
        windows_monitor._write_status(self.store, "failed", 30, "Permission denied")
        status = self.snapshot.monitor_status()
        self.assertEqual(status.display_state(), "failed")
        self.assertEqual(status.error, "Permission denied")
