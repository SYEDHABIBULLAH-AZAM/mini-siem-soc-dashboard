from datetime import datetime, timezone
import unittest

from core.events import normalize_event


class NormalizeEventTests(unittest.TestCase):
    def make_event(
        self, timestamp: datetime | str, source_ip: str | None = None
    ):
        return normalize_event(
            timestamp=timestamp,
            source="authentication",
            event_type="login",
            outcome="failure",
            source_ip=source_ip,
        )

    def test_converts_offset_to_utc(self) -> None:
        event = self.make_event("2026-12-10T01:00:00+05:30", "192.0.2.10")

        self.assertEqual(event.timestamp, datetime(2026, 12, 9, 19, 30, tzinfo=timezone.utc))
        self.assertIs(event.timestamp.tzinfo, timezone.utc)
        self.assertEqual(event.source_ip, "192.0.2.10")

    def test_accepts_z_and_normalizes_ipv6(self) -> None:
        event = self.make_event("2026-12-10T00:00:00Z", "2001:0DB8:0:0:0:0:0:1")

        self.assertEqual(event.timestamp.isoformat(), "2026-12-10T00:00:00+00:00")
        self.assertEqual(event.source_ip, "2001:db8::1")

    def test_accepts_datetime_and_missing_optional_fields(self) -> None:
        timestamp = datetime(2026, 12, 10, tzinfo=timezone.utc)
        event = self.make_event(timestamp)

        self.assertEqual(event.timestamp, timestamp)
        self.assertIsNone(event.username)
        self.assertIsNone(event.source_ip)
        self.assertIsNone(event.hostname)

    def test_rejects_invalid_ip(self) -> None:
        with self.assertRaises(ValueError):
            self.make_event("2026-12-10T00:00:00Z", "192.0.2.999")

    def test_rejects_timestamp_without_timezone(self) -> None:
        with self.assertRaisesRegex(ValueError, "timezone"):
            self.make_event("2026-12-10T00:00:00")

    def test_rejects_malformed_timestamp(self) -> None:
        with self.assertRaises(ValueError):
            self.make_event("not-a-timestamp")
