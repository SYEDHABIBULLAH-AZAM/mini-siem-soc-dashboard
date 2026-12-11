import json
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from ingestion.logs import ingest_file


class IngestFileTests(unittest.TestCase):
    def ingest_text(self, filename: str, content: str):
        with TemporaryDirectory() as directory:
            path = Path(directory) / filename
            path.write_text(content, encoding="utf-8")
            return ingest_file(path)

    def test_csv_reports_bad_rows_and_keeps_valid_events(self) -> None:
        result = self.ingest_text(
            "auth.csv",
            "\ufefftimestamp,source,event_type,outcome,source_ip,hostname\n"
            '2026-12-10T10:00:00+02:00,sshd,login,success,192.0.2.4,"east,bastion"\n'
            "2026-12-10T08:01:00Z,sshd,login,failure,999.0.0.1,server\n"
            "too,few,columns\n"
            "2026-12-10T08:02:00Z,sshd,login,,192.0.2.4,server\n"
            "2026-12-10T08:03:00Z,sshd,login,success,,\n",
        )

        self.assertEqual((result.accepted_count, result.rejected_count), (2, 3))
        self.assertEqual([error.line_number for error in result.rejections], [3, 4, 5])
        self.assertEqual(result.events[0].timestamp, datetime(2026, 12, 10, 8, tzinfo=timezone.utc))
        self.assertEqual(result.events[0].hostname, "east,bastion")
        self.assertIsNone(result.events[1].source_ip)

    def test_json_lines_reports_malformed_and_incomplete_records(self) -> None:
        valid = {
            "timestamp": "2026-12-10T08:00:00Z",
            "source": "identity-provider",
            "event_type": "login",
            "outcome": "success",
            "username": None,
            "source_ip": "2001:0db8::1",
        }
        result = self.ingest_text(
            "identity.jsonl",
            "\n".join([
                "{broken",
                "[]",
                "",
                json.dumps({"source": "identity-provider"}),
                json.dumps({**valid, "timestamp": 123}),
                json.dumps({**valid, "timestamp": "2026-12-10T08:00:00"}),
                json.dumps(valid),
            ]),
        )

        self.assertEqual((result.accepted_count, result.rejected_count), (1, 5))
        self.assertEqual([error.line_number for error in result.rejections], [1, 2, 4, 5, 6])
        self.assertEqual(result.rejections[2].reason, "timestamp is required")
        self.assertEqual(result.rejections[3].reason, "timestamp must be text")
        self.assertEqual(result.events[0].source_ip, "2001:db8::1")
        self.assertIsNone(result.events[0].username)

    def test_rejects_duplicate_csv_headers(self) -> None:
        with self.assertRaisesRegex(ValueError, "CSV header"):
            self.ingest_text("auth.csv", "timestamp,timestamp\n")

    def test_rejects_ambiguous_json_and_non_storable_text_but_keeps_valid_rows(self) -> None:
        good = '{"timestamp":"2026-12-10T08:00:00Z","source":"sshd","event_type":"login","outcome":"success"}'
        rows = [
            good[:-1] + ',"outcome":"failure"}',
            good[:-1] + ',"extra":NaN}',
            good[:-1] + r',"username":"\ud800"}',
            good[:-1] + r',"hostname":"test\u0000node"}',
            good,
        ]
        result = self.ingest_text("auth.jsonl", "\n".join(rows))
        self.assertEqual(result.accepted_count, 1)
        self.assertEqual([record.line_number for record in result.rejections], [1, 2, 3, 4])

    def test_rejects_unsupported_file_type(self) -> None:
        with self.assertRaisesRegex(ValueError, "Supported log formats"):
            self.ingest_text("auth.txt", "")

    def test_both_sample_files_load(self) -> None:
        sample_dir = Path(__file__).resolve().parents[1] / "sample_data"
        for filename in ("ssh_auth.csv", "identity_audit.jsonl"):
            with self.subTest(filename=filename):
                result = ingest_file(sample_dir / filename)
                self.assertGreater(result.accepted_count, 0)
                self.assertEqual(result.rejections, [])
