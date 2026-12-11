import sqlite3
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from config.detection import DetectionConfig
from core.events import normalize_event
from detection.engine import StoredEvent, ThreatDetectionEngine
from ingestion.logs import ingest_file
from storage.sqlite import Alert, SQLiteStore


class DetectionTests(unittest.TestCase):
    start = datetime(2026, 12, 10, tzinfo=timezone.utc)
    ip = "192.0.2.7"

    def event(
        self, event_id: int, seconds: int, username: str | None = "ava",
        ip: str | None = "192.0.2.7", outcome: str = "failure", event_type: str = "login",
    ) -> StoredEvent:
        return event_id, normalize_event(
            timestamp=self.start + timedelta(seconds=seconds),
            source="sshd", event_type=event_type, outcome=outcome,
            username=username, source_ip=ip,
        )

    def failures(self) -> list[StoredEvent]:
        return [self.event(number, number * 75) for number in range(5)]

    def test_brute_force_includes_boundary_and_ignores_overlapping_windows(self) -> None:
        events = self.failures() + [self.event(5, 300)]
        alerts = ThreatDetectionEngine().detect(reversed(events))
        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self.assertEqual((alert.rule, alert.severity), ("brute_force", "Medium"))
        self.assertEqual(alert.timestamp, self.start + timedelta(minutes=5))
        self.assertEqual(alert.usernames, ("ava",))
        self.assertEqual(alert.source_ip, self.ip)
        self.assertEqual(alert.evidence_ids, (0, 1, 2, 3, 4))
        self.assertTrue(alert.message)

    def test_brute_force_excludes_old_unrelated_and_incomplete_events(self) -> None:
        events = self.failures()[:4] + [
            self.event(4, 301),
            self.event(5, 302, username="other"),
            self.event(6, 302, ip="192.0.2.8"),
            self.event(7, 302, ip=None),
            self.event(8, 302, username=None),
            self.event(9, 302, event_type="logout"),
            self.event(10, 302, outcome="unknown"),
        ]
        self.assertEqual(ThreatDetectionEngine().detect(events + [events[2]]), [])

    def test_brute_force_rearms_when_window_falls_below_threshold(self) -> None:
        events = self.failures() + [self.event(10 + n, 601 + n) for n in range(5)]
        alerts = ThreatDetectionEngine().detect(events)
        self.assertEqual([alert.rule for alert in alerts], ["brute_force", "brute_force"])
        self.assertNotEqual(alerts[0].dedup_key, alerts[1].dedup_key)

    def test_rolling_threshold_crossings_with_shared_evidence_do_not_realert(self) -> None:
        brute_force = [self.event(n, n * 75) for n in range(8)]
        spraying = [self.event(100 + n, n * 60, f"user{n}", ip="192.0.2.8") for n in range(10)]
        spraying.append(self.event(110, 601, "user10", ip="192.0.2.8"))
        alerts = ThreatDetectionEngine().detect(brute_force + spraying)
        self.assertEqual([alert.rule for alert in alerts], ["brute_force", "password_spraying"])

    def test_spraying_counts_distinct_accounts_at_exact_boundary(self) -> None:
        events = [self.event(n, n * 60, f"user{n}") for n in range(9)]
        events += [
            self.event(9, 540, "user1"),
            self.event(10, 580, "user9", ip="192.0.2.8"),
            self.event(11, 600, "user9"),
            self.event(12, 600, "user10"),
        ]
        alerts = ThreatDetectionEngine().detect(events)
        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self.assertEqual((alert.rule, alert.severity), ("password_spraying", "Medium"))
        self.assertEqual(alert.usernames, tuple(f"user{n}" for n in range(10)))
        self.assertEqual(alert.evidence_ids, (*range(10), 11))

    def test_spraying_expires_accounts_and_rearms(self) -> None:
        initial = [self.event(n, n * 60, f"user{n}") for n in range(10)]
        expired = initial[:-1] + [self.event(9, 601, "user9")]
        self.assertEqual(ThreatDetectionEngine().detect(expired), [])
        separated = initial + [self.event(10 + n, 1200 + n, f"user{n}") for n in range(10)]
        alerts = ThreatDetectionEngine().detect(separated)
        self.assertEqual([alert.rule for alert in alerts], ["password_spraying"] * 2)

    def test_success_requires_same_account_and_ip_and_includes_boundary(self) -> None:
        events = self.failures() + [
            self.event(5, 300, outcome="success"),
            self.event(6, 899, username="other", outcome="success"),
            self.event(7, 899, ip="192.0.2.8", outcome="success"),
            self.event(8, 900, outcome="success"),
            self.event(9, 901, outcome="success"),
        ]
        brute_force, success = ThreatDetectionEngine().detect(events)
        self.assertEqual((success.rule, success.severity), ("suspicious_successful_login", "High"))
        self.assertEqual(success.evidence_ids, (*brute_force.evidence_ids, 8))
        self.assertEqual(success.timestamp, self.start + timedelta(minutes=15))

    def test_success_outside_window_is_ignored(self) -> None:
        events = self.failures() + [self.event(5, 901, outcome="success")]
        self.assertEqual([a.rule for a in ThreatDetectionEngine().detect(events)], ["brute_force"])

    def test_configurable_thresholds_and_windows(self) -> None:
        settings = DetectionConfig(
            brute_force_threshold=2, brute_force_window=timedelta(seconds=1),
            spraying_threshold=2, spraying_window=timedelta(seconds=2),
            suspicious_success_window=timedelta(seconds=3),
        )
        events = [
            self.event(1, 0), self.event(2, 1),
            self.event(3, 2, username="sam"), self.event(4, 4, outcome="success"),
        ]
        alerts = ThreatDetectionEngine(settings).detect(events)
        self.assertEqual([a.rule for a in alerts], [
            "brute_force", "password_spraying", "suspicious_successful_login",
        ])
        with self.assertRaises(ValueError):
            DetectionConfig(spraying_threshold=0)
        with self.assertRaises(ValueError):
            DetectionConfig(brute_force_window=timedelta(seconds=-1))

    def test_ingestion_and_persistence_deduplicate_replayed_alerts(self) -> None:
        sample = Path(__file__).resolve().parents[1] / "sample_data" / "ssh_auth.csv"
        events = ingest_file(sample).events
        engine = ThreatDetectionEngine(DetectionConfig(brute_force_threshold=2))
        with closing(sqlite3.connect(":memory:")) as connection:
            store = SQLiteStore(connection)
            rows = [(store.insert_event(event), event) for event in events]
            alert_ids = engine.detect_and_store(store, rows)
            self.assertEqual(len(alert_ids), 2)
            self.assertEqual(engine.detect_and_store(store, rows), alert_ids)
            replay = [(store.insert_event(event), event) for event in events]
            self.assertEqual(engine.detect_and_store(store, replay), alert_ids)
            self.assertEqual(len(store.list_alerts()), 2)
            success_id, success = store.list_alerts()[0]
            self.assertEqual(success.source_ip, "198.51.100.42")
            self.assertEqual(success.usernames, ("buildsvc",))
            self.assertEqual(store.list_alert_evidence(success_id), rows[1:4])

    def test_invalid_evidence_rolls_back_alert_and_dedup_key(self) -> None:
        with closing(sqlite3.connect(":memory:", isolation_level=None)) as connection:
            store = SQLiteStore(connection)
            event_id = store.insert_event(self.event(0, 0)[1])
            with self.assertRaises(sqlite3.IntegrityError):
                store.insert_alert(Alert(
                    self.start, "rule", "Medium", "test",
                    evidence_ids=(event_id, 999), dedup_key="key",
                ))
            self.assertEqual(store.list_alerts(), [])
            alert_id = store.insert_alert(Alert(
                self.start, "rule", "Medium", "test",
                event_id=event_id, evidence_ids=(event_id, event_id), dedup_key="key",
            ))
            self.assertEqual(store.list_alert_evidence(alert_id), [(event_id, self.event(0, 0)[1])])
