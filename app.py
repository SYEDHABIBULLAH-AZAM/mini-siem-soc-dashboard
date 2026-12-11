"""Run with streamlit run app.py from the project folder."""

import os
import sqlite3
from contextlib import closing
from hashlib import sha256
from pathlib import Path

import streamlit as st

from detection.engine import ThreatDetectionEngine
from ingestion.logs import ingest_file
from storage.sqlite import SQLiteStore
from storage.windows import WindowsSnapshot, is_windows_database, windows_database_path
from ui.dashboard import SAMPLE_DIR, WINDOWS_DATA, render_dashboard, render_sidebar

PUBLIC_SAMPLES = ("attack_simulation.csv", "identity_audit.jsonl", "ssh_auth.csv")


def _public_demo() -> bool:
    return (os.environ.get("MINI_SIEM_PUBLIC_DEMO") == "1"
            or st.get_option("server.address") not in {"127.0.0.1", "::1"})


def _render_public_demo(page: str) -> None:
    # Network-facing sessions use only the shipped fixtures, even if a local database is configured.
    with closing(sqlite3.connect(":memory:")) as connection:
        store = SQLiteStore(connection)
        for name in PUBLIC_SAMPLES:
            path = SAMPLE_DIR / name
            store.import_events(sha256(path.read_bytes()).hexdigest(), ingest_file(path).events,
                                sample=True)
        ThreatDetectionEngine().detect_and_store(store, store.list_events(limit=None))
        render_dashboard(store, page, public_demo=True)


@st.fragment(run_every="5s")
def _show_windows_dashboard(page: str, path: Path | None) -> None:
    if _public_demo() or os.environ.get("MINI_SIEM_ENABLE_LOCAL_WINDOWS_DATA") != "1":
        st.info("Local Windows Data is available only in an explicitly enabled, loopback-only session.")
        return
    if path is None or not path.is_file():
        st.info("No local Windows data found. Start the Windows monitor or collect a manual snapshot.")
        return

    try:
        # Read/write mode permits the existing manual snapshot scan without creating a new database.
        with closing(sqlite3.connect(
            f"{path.resolve().as_uri()}?mode=rw", uri=True, timeout=2
        )) as connection:
            if not is_windows_database(connection):
                st.error("The local file is missing Windows collector metadata.")
                return
            store = SQLiteStore(connection, initialize=False)
            snapshot = WindowsSnapshot(store)
            status = snapshot.monitor_status()
            monitor_running = status and status.state != "stopped" and status.is_recent()
            scan_key = (str(path), snapshot.revision())
            if not monitor_running and st.session_state.get("windows_scan_key") != scan_key:
                try:
                    snapshot.detect_alerts()
                except (sqlite3.Error, ValueError):
                    st.warning("The Windows alert scan could not finish. Stored events are still available.")
                else:
                    st.session_state["windows_scan_key"] = scan_key
            render_dashboard(store, page, snapshot)
    except (sqlite3.Error, OSError, ValueError, OverflowError):
        st.warning("The local Windows database is temporarily unavailable. This view refreshes automatically.")


def main(*, synthetic_only: bool = False) -> None:
    st.set_page_config(page_title="Mini SIEM SOC", layout="wide")
    source, page = render_sidebar()
    try:
        if synthetic_only or _public_demo():
            if source == WINDOWS_DATA:
                st.info("Local Windows Data is unavailable in the public demo.")
            else:
                _render_public_demo(page)
            return

        windows_path = windows_database_path()
        if source == WINDOWS_DATA:
            _show_windows_dashboard(page, windows_path)
            return

        default_db = Path(__file__).with_name("siem.sqlite")
        demo_path = Path(os.environ.get("MINI_SIEM_DB", str(default_db)))
        if windows_path is not None and demo_path.resolve() == windows_path.resolve():
            st.error("Demo Data requires a separate database.")
            return
        with closing(sqlite3.connect(demo_path)) as connection:
            if is_windows_database(connection):
                st.error("Demo Data cannot open a Windows collector database.")
                return
            render_dashboard(SQLiteStore(connection), page)
    except (sqlite3.Error, OSError, ValueError, OverflowError):
        st.error("The dashboard could not load its data. Check the database or bundled sample files.")


if __name__ == "__main__":
    main()
