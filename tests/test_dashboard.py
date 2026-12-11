import os
import json
import sqlite3
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

import streamlit as st
from streamlit.testing.v1 import AppTest

from core.events import normalize_event
from ingestion import windows_events, windows_monitor
from storage.sqlite import SQLiteStore
from storage.windows import windows_database_path

FIXTURE = Path(__file__).with_name("fixtures") / "windows_4624.xml"
APP = Path(__file__).resolve().parents[1] / "app.py"
CLOUD_APP = APP.parent / "deploy" / "streamlit_app.py"


class DashboardTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(self.enterContext(TemporaryDirectory()))
        self.demo = root / "demo.sqlite"
        self.enterContext(patch.dict(os.environ, {
            "LOCALAPPDATA": str(root),
            "MINI_SIEM_DB": str(self.demo),
            "MINI_SIEM_ENABLE_LOCAL_WINDOWS_DATA": "1",
            "MINI_SIEM_PUBLIC_DEMO": "0",
        }))
        previous_address = st.get_option("server.address")
        self.addCleanup(st.config.set_option, "server.address", previous_address)
        st.config.set_option("server.address", "127.0.0.1")
        self.windows = windows_database_path()
        self.windows.parent.mkdir()
        with closing(sqlite3.connect(self.windows)) as connection:
            store = SQLiteStore(connection)
            windows_monitor.initialize_monitor_storage(store)
            record = windows_events.parse_event_xml(FIXTURE.read_text(encoding="utf-8"))
            windows_events.save_windows_events(store, [record], datetime.now(timezone.utc))
            windows_monitor._write_status(store, "active", 30)

    def test_public_mode_ignores_both_disk_databases_and_disables_upload_and_windows(self) -> None:
        with closing(sqlite3.connect(self.demo)) as connection:
            SQLiteStore(connection).insert_event(normalize_event(
                timestamp="2026-12-10T09:05:00Z", source="operator-local",
                event_type="login", username="private-demo-test", outcome="success",
            ))
        for address, forced in (("0.0.0.0", "0"), ("127.0.0.1", "1")):
            with self.subTest(address=address):
                st.config.set_option("server.address", address)
                os.environ["MINI_SIEM_PUBLIC_DEMO"] = forced
                dashboard = AppTest.from_file(str(APP)).run(timeout=30)
                self.assertFalse(dashboard.exception)
                self.assertTrue(any("Bundled synthetic logs only" in item.value
                                    for item in dashboard.caption))
                dashboard.radio(key="soc_navigation").set_value("Event Explorer").run(timeout=30)
                frame = dashboard.dataframe[0].value
                self.assertTrue(all(frame["Data origin"] == "Bundled sample"))
                self.assertNotIn("private-demo-test", set(frame["Username"]))
                dashboard.radio(key="soc_navigation").set_value("Ingestion").run(timeout=30)
                self.assertFalse(dashboard.button)
                dashboard.selectbox(key="soc_source").set_value("Local Windows Data").run(timeout=30)
                self.assertFalse(dashboard.dataframe)
                self.assertTrue(any("unavailable in the public demo" in item.value
                                    for item in dashboard.info))
                self.assertFalse(any(msg.HasField("auto_rerun") for msg in dashboard._last_run_msgs))

    def test_local_windows_view_schedules_refresh_and_shows_metadata(self) -> None:
        dashboard = AppTest.from_file(str(APP)).run(timeout=30)
        self.assertFalse(dashboard.exception)

        self.assertEqual(dashboard.selectbox(key="soc_source").value, "Demo Data")
        dashboard.selectbox(key="soc_source").set_value("Local Windows Data").run(timeout=30)
        self.assertFalse(dashboard.exception)
        self.assertTrue(any(msg.HasField("auto_rerun") and msg.auto_rerun.interval == 5
                            for msg in dashboard._last_run_msgs))
        panels = [item.proto.body for item in dashboard.get("html")]
        self.assertTrue(any("Collector active" in panel and "Last heartbeat" in panel for panel in panels))
        dashboard.radio(key="soc_navigation").set_value("Event Explorer").run(timeout=30)
        self.assertEqual(dashboard.dataframe[0].value.iloc[0]["Windows event ID"], 4624)
        self.assertEqual(dashboard.dataframe[0].value.iloc[0]["Record ID"], 1001)
        dashboard.radio(key="soc_navigation").set_value("Ingestion").run(timeout=30)
        self.assertFalse(dashboard.button)
        dashboard.selectbox(key="soc_source").set_value("Demo Data").run(timeout=30)
        self.assertTrue(dashboard.button)
        self.assertFalse(dashboard.exception)

    def test_cloud_entrypoint_forces_synthetic_mode_even_with_local_settings(self) -> None:
        dashboard = AppTest.from_file(str(CLOUD_APP)).run(timeout=30)
        self.assertFalse(dashboard.exception)
        self.assertTrue(any("Bundled synthetic logs only" in item.value for item in dashboard.caption))
        self.assertFalse(self.demo.exists())
        dashboard.selectbox(key="soc_source").set_value("Local Windows Data").run(timeout=30)
        self.assertFalse(dashboard.exception)
        self.assertFalse(dashboard.dataframe)
        self.assertTrue(any("unavailable in the public demo" in item.value for item in dashboard.info))

    def test_synthetic_upload_charts_timeline_and_triage(self) -> None:
        dashboard = AppTest.from_file(str(APP)).run(timeout=30)
        dashboard.radio(key="soc_navigation").set_value("Ingestion").run(timeout=30)
        sample = APP.parent / "sample_data" / "attack_simulation.csv"
        upload = SimpleNamespace(name=sample.name, getvalue=sample.read_bytes)
        with patch("ui.dashboard.st.file_uploader", return_value=upload):
            dashboard.button[0].click().run(timeout=30)
            self.assertEqual([item.value for item in dashboard.metric], ["20", "0"])
            self.assertTrue(dashboard.success)
            dashboard.button[0].click().run(timeout=30)
            self.assertTrue(any("already imported" in item.value for item in dashboard.info))

        dashboard.radio(key="soc_navigation").set_value("Overview").run(timeout=30)
        activity, severity = (json.loads(item.proto.spec) for item in dashboard.get("plotly_chart"))
        self.assertEqual(activity["layout"]["xaxis"]["ticktext"], ["10 Dec 2026"])
        self.assertEqual(activity["layout"]["yaxis"]["dtick"], 4)
        self.assertEqual([(trace["name"], trace["y"]) for trace in activity["data"]], [
            ("Successful logins", [4]), ("Failed logins", [16]), ("Other events", [0]),
        ])
        self.assertEqual(severity["data"][0]["values"], [1, 2])
        self.assertTrue(any("192.0.2.45" in item.proto.body and "2 alerts" in item.proto.body
                            for item in dashboard.get("html")))
        dashboard.radio(key="activity_interval").set_value("Hourly").run(timeout=30)
        activity = json.loads(dashboard.get("plotly_chart")[0].proto.spec)
        self.assertEqual(activity["layout"]["xaxis"]["dtick"], 3600000)
        self.assertEqual(activity["data"][1]["y"], [0, 16])

        dashboard.radio(key="soc_navigation").set_value("Alerts").run(timeout=30)
        status = next(widget for widget in dashboard.selectbox if widget.label == "Status")
        status.set_value("Closed").run(timeout=30)
        self.assertFalse(dashboard.dataframe)
        next(widget for widget in dashboard.selectbox if widget.label == "Status").set_value("Open").run(timeout=30)
        next(widget for widget in dashboard.selectbox if widget.label == "Severity").set_value("High").run(timeout=30)
        self.assertEqual(len(dashboard.dataframe[0].value), 1)
        self.assertEqual(len(dashboard.dataframe[1].value), 6)
        dashboard.radio(key="soc_navigation").set_value("Event Explorer").run(timeout=30)
        dashboard.text_input[0].set_value("orion.fable").run(timeout=30)
        self.assertEqual(len(dashboard.dataframe[0].value), 6)
        self.assertFalse(dashboard.exception)

    def test_windows_heartbeat_and_collection_failures_are_visible(self) -> None:
        dashboard = AppTest.from_file(str(APP)).run(timeout=30)
        dashboard.selectbox(key="soc_source").set_value("Local Windows Data").run(timeout=30)
        with closing(sqlite3.connect(self.windows)) as connection:
            with connection:
                stale = datetime.now(timezone.utc) - timedelta(minutes=5)
                connection.execute("UPDATE windows_monitor_status SET heartbeat_at = ?",
                                   (stale.isoformat(),))
            dashboard.run(timeout=30)
            self.assertTrue(any("heartbeat is stale" in item.value for item in dashboard.warning))
            self.assertTrue(any("Collector stopped" in item.proto.body for item in dashboard.get("html")))
            windows_monitor._write_status(SQLiteStore(connection), "failed", 30, "Synthetic query error")
            dashboard.run(timeout=30)
            self.assertTrue(any("Collector failed" in item.proto.body for item in dashboard.get("html")))
            self.assertTrue(any("Synthetic query error" in item.value for item in dashboard.warning))
        self.assertFalse(dashboard.exception)

    def test_invalid_demo_database_has_a_safe_error(self) -> None:
        self.demo.write_text("synthetic invalid sqlite file", encoding="utf-8")
        dashboard = AppTest.from_file(str(APP)).run(timeout=30)
        self.assertFalse(dashboard.exception)
        self.assertTrue(any("could not load its data" in item.value for item in dashboard.error))
        self.assertFalse(dashboard.dataframe)
