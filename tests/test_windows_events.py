import io
import json
import os
import sqlite3
import subprocess
import unittest
from contextlib import closing, redirect_stderr
from datetime import timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from ingestion import windows_events
from detection.engine import ThreatDetectionEngine
from storage.sqlite import SQLiteStore
from storage.windows import WindowsSnapshot, is_windows_database

FIXTURES = Path(__file__).with_name("fixtures")
SUCCESS = (FIXTURES / "windows_4624.xml").read_text(encoding="utf-8")
FAILURE = (FIXTURES / "windows_4625.xml").read_text(encoding="utf-8")


class WindowsEventTests(unittest.TestCase):
    def test_success_uses_target_fields_and_preserves_windows_precision(self) -> None:
        record = windows_events.parse_event_xml(SUCCESS)
        self.assertEqual((record.event_id, record.record_id, record.logon_type), (4624, 1001, 10))
        self.assertEqual(record.event.username, "céleste.fixture")
        self.assertEqual(record.event.source, "windows-security")
        self.assertEqual(record.event.hostname, "win-fixture.example.test")
        self.assertEqual(record.event.source_ip, "192.0.2.45")
        self.assertEqual(record.original_ip, "::ffff:192.0.2.45")
        self.assertEqual(record.event.outcome, "success")
        self.assertIs(record.event.timestamp.tzinfo, timezone.utc)
        self.assertEqual(record.event.timestamp.microsecond, 123456)
        self.assertEqual(record.system_time, "2026-12-10T09:05:00.1234567Z")
        self.assertEqual(record.target_domain, "EXAMPLE")
        self.assertFalse(record.is_system_account)

    def test_system_account_is_retained_without_an_ip(self) -> None:
        record = windows_events.parse_event_xml(FAILURE)
        self.assertEqual((record.event_id, record.record_id, record.logon_type), (4625, 1000, 5))
        self.assertEqual(record.event.outcome, "failure")
        self.assertEqual(record.event.username, "SYSTEM")
        self.assertEqual(record.target_sid, "S-1-5-18")
        self.assertTrue(record.is_system_account)
        self.assertIsNone(record.event.source_ip)

    def test_missing_fields_unspecified_and_loopback_ips(self) -> None:
        missing = FAILURE.replace('<Data Name="IpAddress">-</Data>', "").replace(
            '<Data Name="LogonType">5</Data>', ""
        ).replace('<Data Name="TargetUserName">SYSTEM</Data>', "")
        record = windows_events.parse_event_xml(missing)
        self.assertIsNone(record.event.source_ip)
        self.assertIsNone(record.event.username)
        self.assertIsNone(record.logon_type)
        for literal, expected in (("::", None), ("0.0.0.0", None), ("::1", "::1")):
            with self.subTest(literal=literal):
                record = windows_events.parse_event_xml(FAILURE.replace('>-</Data>', f'>{literal}</Data>'))
                self.assertEqual(record.event.source_ip, expected)

    def test_malformed_unsupported_or_invalid_records_are_rejected(self) -> None:
        for xml in (
            "<Event>", SUCCESS.replace("4624", "9999"), SUCCESS.replace("192.0.2.45", "300.0.0.1"),
            SUCCESS.replace("<EventRecordID>1001</EventRecordID>", ""), SUCCESS.replace("Z\"", "\""),
        ):
            with self.subTest(xml=xml[:25]), self.assertRaises(ValueError):
                windows_events.parse_event_xml(xml)

    def test_query_uses_filter_limit_xml_and_no_shell(self) -> None:
        with patch.object(windows_events.sys, "platform", "win32"), patch.object(
            windows_events.subprocess, "run",
            return_value=subprocess.CompletedProcess([], 0, json.dumps([SUCCESS]), ""),
        ) as run:
            self.assertEqual(windows_events.fetch_event_xml(), [SUCCESS])
            self.assertEqual(windows_events.fetch_event_xml(7), [SUCCESS])
        default_command = run.call_args_list[0].args[0]
        command = run.call_args.args[0]
        self.assertIn("-MaxEvents 50", default_command[-1])
        self.assertIn("-MaxEvents 7", command[-1])
        self.assertIn("LogName = 'Security'; Id = 4624, 4625", command[-1])
        self.assertIn(".ToXml()", command[-1])
        self.assertIn("-NonInteractive", command)
        self.assertFalse(run.call_args.kwargs.get("shell", False))

    def test_query_errors_empty_result_and_invalid_limit(self) -> None:
        with patch.object(windows_events.sys, "platform", "win32"), patch.object(
            windows_events.subprocess, "run",
        ) as run:
            with self.assertRaises(ValueError):
                windows_events.fetch_event_xml(0)
            run.assert_not_called()
            run.return_value = subprocess.CompletedProcess([], 0, "[]", "")
            self.assertEqual(windows_events.fetch_event_xml(), [])
            run.return_value = subprocess.CompletedProcess([], 3, "", "")
            with self.assertRaisesRegex(windows_events.CollectionError, "permission"):
                windows_events.fetch_event_xml()
            run.return_value = subprocess.CompletedProcess([], 0, "{}", "")
            with self.assertRaisesRegex(windows_events.CollectionError, "invalid event response"):
                windows_events.fetch_event_xml()
            run.side_effect = subprocess.TimeoutExpired("powershell.exe", 60)
            with self.assertRaisesRegex(windows_events.CollectionError, "timed out"):
                windows_events.fetch_event_xml()

    def test_collection_keeps_metadata_and_is_idempotent_across_runs(self) -> None:
        with TemporaryDirectory() as directory:
            database = Path(directory) / "windows_security.sqlite"
            reused_id = SUCCESS.replace("09:05:00.1234567", "09:05:00.1234568")
            with patch.object(windows_events, "fetch_event_xml", return_value=[SUCCESS, FAILURE, "<bad"]):
                first = windows_events.collect_once(database)
                replay = windows_events.collect_once(database)
            with patch.object(windows_events, "fetch_event_xml", return_value=[reused_id]):
                new = windows_events.collect_once(database)
            self.assertEqual(first, windows_events.CollectionResult(3, 2, 0, 1))
            self.assertEqual(replay, windows_events.CollectionResult(3, 0, 2, 1))
            self.assertEqual(new, windows_events.CollectionResult(1, 1, 0, 0))
            with closing(sqlite3.connect(database)) as connection:
                store = SQLiteStore(connection)
                self.assertEqual(len(store.list_events(source="windows-security")), 3)
                self.assertEqual(store.event_kpis()[3], 0)
                rows = connection.execute(
                    """SELECT record_id, windows_event_id, logon_type, target_domain, is_system_account
                       FROM windows_event_metadata ORDER BY event_id"""
                ).fetchall()
                self.assertEqual(rows, [
                    (1001, 4624, 10, "EXAMPLE", 0),
                    (1000, 4625, 5, "NT AUTHORITY", 1),
                    (1001, 4624, 10, "EXAMPLE", 0),
                ])

    def test_cli_reports_access_denied_without_creating_database(self) -> None:
        with TemporaryDirectory() as directory, patch.dict(os.environ, LOCALAPPDATA=directory):
            with patch.object(windows_events.sys, "platform", "win32"), patch.object(
                windows_events.subprocess, "run",
                return_value=subprocess.CompletedProcess([], 3, "", "sensitive details"),
            ), redirect_stderr(io.StringIO()) as stderr:
                self.assertEqual(windows_events.main(["--limit", "5"]), 1)
            self.assertIn("does not have permission", stderr.getvalue())
            self.assertNotIn("sensitive details", stderr.getvalue())
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_dashboard_snapshot_filters_missing_ips_and_flagged_accounts(self) -> None:
        system_with_ip = FAILURE.replace(">-</Data>", ">192.0.2.45</Data>")
        ordinary_without_ip = SUCCESS.replace("::ffff:192.0.2.45", "-").replace("1001", "1002")
        with TemporaryDirectory() as directory:
            database = Path(directory) / "windows_security.sqlite"
            with patch.object(windows_events, "fetch_event_xml", return_value=[
                SUCCESS, system_with_ip, ordinary_without_ip,
            ]):
                windows_events.collect_once(database)
            with closing(sqlite3.connect(database)) as connection:
                self.assertTrue(is_windows_database(connection))
                store = SQLiteStore(connection)
                snapshot = WindowsSnapshot(store)
                self.assertEqual(len(store.list_events()), 3)
                self.assertEqual([event.username for _, event in snapshot.eligible_events()],
                                 ["example\\céleste.fixture"])
                self.assertEqual(snapshot.revision(), 3)
                metadata = snapshot.event_details([1, 2])
                self.assertEqual((metadata[1].event_id, metadata[1].record_id, metadata[1].logon_type),
                                 (4624, 1001, 10))
                self.assertIsNotNone(snapshot.latest_collection())
                connection.execute("DROP TABLE windows_collections")
                self.assertIsNone(snapshot.latest_collection())
                self.assertEqual(len(store.list_events()), 3)

    def test_empty_successful_collection_records_its_time(self) -> None:
        with TemporaryDirectory() as directory:
            database = Path(directory) / "windows_security.sqlite"
            with patch.object(windows_events, "fetch_event_xml", return_value=[]):
                result = windows_events.collect_once(database)
            self.assertEqual(result, windows_events.CollectionResult(0, 0, 0, 0))
            with closing(sqlite3.connect(database)) as connection:
                snapshot = WindowsSnapshot(SQLiteStore(connection))
                self.assertTrue(is_windows_database(connection))
                self.assertEqual(snapshot.eligible_events(), [])
                self.assertEqual(snapshot.revision(), 0)
                self.assertEqual(snapshot.latest_collection().utcoffset(), timezone.utc.utcoffset(None))

    def test_detection_groups_windows_names_by_domain_and_case(self) -> None:
        base = SUCCESS.replace("<EventID>4624</EventID>", "<EventID>4625</EventID>")
        records = []
        for idx in range(11):
            username = "CASEUSER" if idx % 2 else "caseuser"
            domain = "Example" if idx < 4 or idx == 10 else f"Domain{idx}"
            records.append(base.replace("1001</EventRecordID>", f"{1001 + idx}</EventRecordID>")
                           .replace("09:05:00.1234567", f"09:05:{idx:02}")
                           .replace("céleste.fixture", username).replace("EXAMPLE", domain))
        records.append(base.replace("1001</EventRecordID>", "2010</EventRecordID>")
                       .replace('<Data Name="TargetUserName">céleste.fixture</Data>', ""))
        with TemporaryDirectory() as directory:
            database = Path(directory) / "windows_security.sqlite"
            with patch.object(windows_events, "fetch_event_xml", return_value=records):
                windows_events.collect_once(database)
            with closing(sqlite3.connect(database)) as connection:
                store = SQLiteStore(connection)
                snapshot = WindowsSnapshot(store)
                self.assertEqual(len(store.list_events()), 12)
                self.assertEqual(len(snapshot.eligible_events()), 11)
                snapshot.detect_alerts()
                alerts = store.list_alerts()
                self.assertEqual([alert.rule for _, alert in alerts], ["brute_force"])
                self.assertEqual(alerts[0][1].usernames, ("example\\caseuser",))

    def test_qualified_alert_reuses_an_existing_legacy_trigger(self) -> None:
        base = SUCCESS.replace("<EventID>4624</EventID>", "<EventID>4625</EventID>")
        records = [base.replace("1001</EventRecordID>", f"{1001 + n}</EventRecordID>")
                   .replace("09:05:00.1234567", f"09:05:{n:02}") for n in range(5)]
        with TemporaryDirectory() as directory:
            database = Path(directory) / "windows_security.sqlite"
            with patch.object(windows_events, "fetch_event_xml", return_value=records):
                windows_events.collect_once(database)
            with closing(sqlite3.connect(database)) as connection:
                store = SQLiteStore(connection)
                legacy_ids = ThreatDetectionEngine().detect_and_store(store, store.list_events())
                snapshot = WindowsSnapshot(store)
                self.assertEqual(snapshot.detect_alerts(), legacy_ids)
                self.assertEqual(len(store.list_alerts()), 1)
