"""Continuously poll the local Windows Security log in the foreground."""

import argparse
import sqlite3
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path

from ingestion.windows_events import (
    CollectionError,
    WindowsEvent,
    fetch_event_xml,
    initialize_windows_storage,
    parse_event_xml,
    save_windows_events,
)
from storage.sqlite import SQLiteStore
from storage.windows import WindowsSnapshot, windows_database_path

DEFAULT_INTERVAL = 30
DEFAULT_PAGE_SIZE = 250
HEARTBEAT_INTERVAL = 5
SQLITE_TIMEOUT = 5


def initialize_monitor_storage(store: SQLiteStore) -> None:
    initialize_windows_storage(store)
    store.connection.executescript("""
        CREATE TABLE IF NOT EXISTS windows_checkpoint (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            record_id INTEGER NOT NULL,
            system_time TEXT NOT NULL,
            computer TEXT NOT NULL COLLATE NOCASE
        );
        CREATE TABLE IF NOT EXISTS windows_monitor_status (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            state TEXT NOT NULL CHECK (state IN ('active', 'failed', 'stopped')),
            heartbeat_at TEXT NOT NULL,
            interval_seconds INTEGER NOT NULL,
            error TEXT
        );
    """)


def _identity(event: WindowsEvent) -> tuple[int, str, str]:
    return event.record_id, event.system_time, (event.event.hostname or "").casefold()


def collect_poll(
    store: SQLiteStore, page_size: int, heartbeat: Callable[[], None]
) -> tuple[int, int]:
    """Drain matching records through the newest ID observed at the start of the poll."""
    if type(page_size) is not int or not 0 < page_size <= 2**63 - 1:
        raise ValueError("Page size must be a positive 64-bit integer")

    def read(limit: int, **bounds: int) -> list[WindowsEvent]:
        heartbeat()
        try:
            return [parse_event_xml(xml) for xml in fetch_event_xml(limit, **bounds)]
        except (ValueError, OverflowError) as exc:
            raise CollectionError("A Windows event could not be normalized; checkpoint unchanged for that page.") from exc

    def read_at(record_id: int) -> list[WindowsEvent]:
        return read(1, after=record_id - 1, through=record_id)

    newest = read(1)
    imported = duplicates = 0
    if newest:
        upper = newest[0]
        upper_identity = _identity(upper)
        checkpoint = store.connection.execute(
            "SELECT record_id, system_time, computer FROM windows_checkpoint WHERE id = 1"
        ).fetchone()
        after = 0
        if checkpoint is not None:
            record_id, system_time, computer = checkpoint
            saved_identity = (record_id, system_time, computer.casefold())
            if upper_identity == saved_identity:
                after = record_id
            elif record_id < upper.record_id:
                anchor = read_at(record_id)
                if anchor and _identity(anchor[0]) == saved_identity:
                    after = record_id
            # If Windows cleared or rotated past the checkpoint, replay retained records.
        while after < upper.record_id:
            page = read(page_size, after=after, through=upper.record_id)
            record_ids = [record.record_id for record in page]
            if (not page or record_ids != sorted(set(record_ids))
                    or record_ids[0] <= after or record_ids[-1] > upper.record_id):
                raise CollectionError("Windows returned an incomplete or unordered page; retrying from the checkpoint.")
            if record_ids[-1] == upper.record_id:
                boundary = [page[-1]]
            else:
                boundary = read_at(upper.record_id)
            if not boundary or _identity(boundary[0]) != upper_identity:
                raise CollectionError("The Windows log changed during collection; retrying from the checkpoint.")
            added, repeated = save_windows_events(store, page, checkpoint=page[-1])
            imported += added
            duplicates += repeated
            after = record_ids[-1]
    save_windows_events(store, (), datetime.now(timezone.utc))
    return imported, duplicates


def _write_status(
    store: SQLiteStore, state: str, interval: int, error: str | None = None
) -> None:
    with store.connection:
        store.connection.execute(
            """INSERT INTO windows_monitor_status (id, state, heartbeat_at, interval_seconds, error)
               VALUES (1, ?, ?, ?, ?)
               ON CONFLICT(id) DO UPDATE SET state=excluded.state, heartbeat_at=excluded.heartbeat_at,
                   interval_seconds=excluded.interval_seconds, error=excluded.error""",
            (state, datetime.now(timezone.utc).isoformat(), interval, error),
        )


def _database_error(error: sqlite3.Error) -> str:
    code = getattr(error, "sqlite_errorcode", 0) & 0xFF
    if code in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
        return "The local Windows database is busy. Retrying on the next poll."
    return "The local Windows database operation failed. Retrying on the next poll."


def monitor(store: SQLiteStore, interval: int, page_size: int) -> None:
    """Poll until interrupted, retrying recoverable failures at the configured interval."""
    snapshot = WindowsSnapshot(store)
    scanned_revision = None
    state, failure = "active", None

    def heartbeat() -> None:
        _write_status(store, state, interval, failure)

    try:
        while True:
            started = time.monotonic()
            try:
                imported, duplicates = collect_poll(store, page_size, heartbeat)
                revision = snapshot.revision()
                if scanned_revision != revision:
                    heartbeat()
                    snapshot.detect_alerts()
                    scanned_revision = revision
                state, failure = "active", None
                if imported or duplicates:
                    print(f"Imported {imported:,}. Duplicates {duplicates:,}.", flush=True)
            except CollectionError as exc:
                state, failure = "failed", str(exc)
            except sqlite3.Error as exc:
                state, failure = "failed", _database_error(exc)
            except (ValueError, OverflowError):
                state, failure = "failed", "The local Windows alert scan failed. Retrying on the next poll."
            if failure:
                print(failure, file=sys.stderr, flush=True)

            # Measured start to start, with no concurrent polls if a poll runs long.
            deadline = max(started + interval, time.monotonic() + (1 if failure else 0))
            while True:
                try:
                    heartbeat()
                except sqlite3.Error:
                    # A lock can delay the heartbeat. A stale heartbeat is visible in the UI.
                    pass
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                time.sleep(min(remaining, HEARTBEAT_INTERVAL))
    except KeyboardInterrupt:
        try:
            _write_status(store, "stopped", interval)
        except sqlite3.Error:
            print("Could not save the stop status. The dashboard will detect the stale heartbeat.",
                  file=sys.stderr)
        print("Windows monitoring stopped.", flush=True)


@contextmanager
def _single_monitor(database: Path) -> Iterator[None]:
    """Use an OS-held lock, released automatically if the process exits."""
    import msvcrt

    with database.with_suffix(".monitor.lock").open("a+b") as lock:
        lock.seek(0)
        try:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            raise CollectionError("Another monitor is already running or its lock is unavailable.") from exc
        yield


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interval", type=int, default=DEFAULT_INTERVAL,
                        help="seconds between polls (default: %(default)s)")
    parser.add_argument("--page-size", type=int, default=DEFAULT_PAGE_SIZE,
                        help="records per query page (default: %(default)s)")
    args = parser.parse_args(argv)
    if not 0 < args.interval <= 2**31 - 1 or not 0 < args.page_size <= 2**63 - 1:
        parser.error("--interval and --page-size must be positive integers within range")
    database = windows_database_path()
    if sys.platform != "win32" or database is None:
        print("Monitoring requires Windows and a local application data folder.", file=sys.stderr)
        return 1
    try:
        database.parent.mkdir(parents=True, exist_ok=True)
        with _single_monitor(database), closing(
            sqlite3.connect(database, timeout=SQLITE_TIMEOUT, isolation_level=None)
        ) as connection:
            store = SQLiteStore(connection)
            initialize_monitor_storage(store)
            print(f"Monitoring Windows Security every {args.interval} seconds. Press Ctrl+C to stop.",
                  flush=True)
            monitor(store, args.interval, args.page_size)
    except KeyboardInterrupt:
        print("Windows monitoring stopped.", flush=True)
    except CollectionError as exc:
        print(exc, file=sys.stderr)
        return 1
    except (OSError, sqlite3.Error):
        print("The local Windows monitoring database or lock could not be opened.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
