"""Collect recent local Windows Security logons once and save them locally."""

import argparse
import json
import os
import sqlite3
import subprocess
import sys
from collections.abc import Iterable
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import IPv6Address, ip_address
from pathlib import Path
from xml.etree import ElementTree

from core.events import SecurityEvent, normalize_event
from storage.sqlite import SQLiteStore
from storage.windows import WINDOWS_SOURCE, windows_database_path

DEFAULT_LIMIT = 50
EVENT_NAMESPACE = {"ev": "http://schemas.microsoft.com/win/2004/08/events/event"}
OUTCOMES = {4624: "success", 4625: "failure"}
SYSTEM_SIDS = {"S-1-5-18", "S-1-5-19", "S-1-5-20"}

# JSON is only a transport envelope. Each entry is the record's structured XML.
POWERSHELL_QUERY = r"""
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
try {
    $filter = @{ LogName = 'Security'; Id = 4624, 4625 }
    $records = Get-WinEvent -FilterHashtable $filter -MaxEvents __LIMIT__ -ErrorAction Stop
    $xml = @($records | ForEach-Object { $_.ToXml() })
    [Console]::WriteLine((ConvertTo-Json -InputObject $xml -Compress -ErrorAction Stop))
} catch {
    if (($_.FullyQualifiedErrorId -split ',')[0] -eq 'NoMatchingEventsFound') {
        [Console]::WriteLine('[]')
        exit 0
    }
    if ($_.CategoryInfo.Category -in @('PermissionDenied', 'SecurityError')) { exit 3 }
    $errorCause = $_.Exception
    while ($null -ne $errorCause) {
        if ($errorCause -is [System.UnauthorizedAccessException] -or
            $errorCause -is [System.Security.SecurityException] -or
            $errorCause.HResult -eq -2147024891 -or
            $errorCause.NativeErrorCode -eq 5) { exit 3 }
        $errorCause = $errorCause.InnerException
    }
    exit 4
}
"""


class CollectionError(RuntimeError):
    """The Windows Security query could not be completed."""


@dataclass(frozen=True)
class WindowsEvent:
    event: SecurityEvent
    event_id: int
    record_id: int
    channel: str
    system_time: str
    logon_type: int | None
    target_domain: str | None
    target_sid: str | None
    is_system_account: bool
    original_ip: str | None


@dataclass(frozen=True)
class CollectionResult:
    collected: int
    imported: int
    duplicates: int
    rejected: int


def _present(value: str | None) -> str | None:
    text = value.strip() if value is not None else ""
    return text if text and text != "-" else None


def parse_event_xml(xml: str) -> WindowsEvent:
    """Parse a 4624 or 4625 Security record by XML element and field name."""
    try:
        root = ElementTree.fromstring(xml)
    except ElementTree.ParseError as exc:
        raise ValueError("Invalid Windows event XML") from exc

    event_id = int(root.findtext("ev:System/ev:EventID", "", EVENT_NAMESPACE))
    record_id = int(root.findtext("ev:System/ev:EventRecordID", "", EVENT_NAMESPACE))
    channel = root.findtext("ev:System/ev:Channel", "", EVENT_NAMESPACE)
    hostname = _present(root.findtext("ev:System/ev:Computer", namespaces=EVENT_NAMESPACE))
    created = root.find("ev:System/ev:TimeCreated", EVENT_NAMESPACE)
    system_time = created.get("SystemTime", "") if created is not None else ""
    if (event_id not in OUTCOMES or channel != "Security" or hostname is None
            or not 0 < record_id <= 2**63 - 1 or not system_time):
        raise ValueError("Missing or unsupported Windows event metadata")

    data = {
        node.get("Name"): _present(node.text)
        for node in root.findall("ev:EventData/ev:Data", EVENT_NAMESPACE)
    }
    original_ip = data.get("IpAddress")
    source_ip = None
    if original_ip is not None:
        address = ip_address(original_ip)
        if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        if not address.is_unspecified:
            source_ip = str(address)

    logon_type_text = data.get("LogonType")
    logon_type = int(logon_type_text) if logon_type_text is not None else None
    if logon_type is not None and not 0 <= logon_type <= 2**31 - 1:
        raise ValueError("Invalid Windows logon type")
    target_sid = data.get("TargetUserSid")
    # SIDs identify built-in service identities independently of display language.
    # Keep other identities as supplied, including account names ending in '$'.
    is_system_account = target_sid in SYSTEM_SIDS
    event = normalize_event(
        timestamp=system_time, source=WINDOWS_SOURCE, event_type="login",
        username=data.get("TargetUserName"), source_ip=source_ip, hostname=hostname,
        outcome=OUTCOMES[event_id],
    )
    return WindowsEvent(
        event, event_id, record_id, channel, system_time, logon_type,
        data.get("TargetDomainName"), target_sid, is_system_account, original_ip,
    )


def fetch_event_xml(
    limit: int = DEFAULT_LIMIT, *, after: int | None = None, through: int | None = None
) -> list[str]:
    """Read the newest matches, or read an ascending page in a record ID range."""
    if type(limit) is not int or not 0 < limit <= 2**63 - 1:
        raise ValueError("Collection limit must be a positive 64-bit integer")
    if sys.platform != "win32":
        raise CollectionError("Windows Security log collection is available only on Windows.")
    query = POWERSHELL_QUERY.replace("__LIMIT__", str(limit))
    if after is not None or through is not None:
        if (type(after) is not int or type(through) is not int
                or not 0 <= after < through <= 2**63 - 1):
            raise ValueError("Invalid Windows record ID range")
        xpath = (
            "*[System[(EventID=4624 or EventID=4625) and "
            f"(EventRecordID > {after} and EventRecordID <= {through})]]"
        )
        query = query.replace(
            "Get-WinEvent -FilterHashtable $filter",
            f"Get-WinEvent -LogName 'Security' -FilterXPath '{xpath}' -Oldest",
        )
    executable = (
        Path(os.environ.get("SystemRoot", r"C:\Windows"))
        / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    )
    try:
        result = subprocess.run(
            [str(executable), "-NoProfile", "-NonInteractive", "-Command", query],
            capture_output=True, encoding="utf-8", timeout=60,
        )
    except subprocess.TimeoutExpired as exc:
        raise CollectionError("The Windows Security log query timed out.") from exc
    except PermissionError as exc:
        raise CollectionError("The current account could not start Windows PowerShell.") from exc
    except OSError as exc:
        raise CollectionError("Windows PowerShell could not be started.") from exc
    except UnicodeError as exc:
        raise CollectionError("Windows PowerShell returned unreadable output.") from exc
    if result.returncode == 3:
        raise CollectionError("The current account does not have permission to read the Security log.")
    if result.returncode != 0:
        raise CollectionError("Windows PowerShell could not read the Security log.")
    try:
        records = json.loads(result.stdout)
    except (ValueError, RecursionError) as exc:
        raise CollectionError("Windows PowerShell returned an invalid event response.") from exc
    if (not isinstance(records, list) or len(records) > limit
            or any(not isinstance(record, str) for record in records)):
        raise CollectionError("Windows PowerShell returned an invalid event response.")
    return records


def initialize_windows_storage(store: SQLiteStore) -> None:
    connection = store.connection
    connection.execute("""
        CREATE TABLE IF NOT EXISTS windows_event_metadata (
            event_id INTEGER PRIMARY KEY REFERENCES events(id),
            computer TEXT NOT NULL COLLATE NOCASE,
            channel TEXT NOT NULL,
            record_id INTEGER NOT NULL,
            system_time TEXT NOT NULL,
            windows_event_id INTEGER NOT NULL,
            logon_type INTEGER,
            target_domain TEXT,
            target_sid TEXT,
            is_system_account INTEGER NOT NULL,
            original_ip TEXT,
            UNIQUE (computer, channel, record_id, system_time)
        )
    """)
    connection.execute("""
        CREATE TABLE IF NOT EXISTS windows_collections (
            id INTEGER PRIMARY KEY,
            collected_at TEXT NOT NULL
        )
    """)


def save_windows_events(
    store: SQLiteStore, records: Iterable[WindowsEvent], collected_at: datetime | None = None,
    *, checkpoint: WindowsEvent | None = None,
) -> tuple[int, int]:
    """Save records and optional collection time or checkpoint in one transaction."""
    connection = store.connection
    imported = duplicates = 0
    # Lock before checking the identity, and write the event and metadata together.
    connection.execute("BEGIN IMMEDIATE")
    try:
        for record in records:
            identity = (record.event.hostname, record.channel, record.record_id, record.system_time)
            existing = connection.execute(
                """SELECT 1 FROM windows_event_metadata
                   WHERE computer = ? AND channel = ? AND record_id = ? AND system_time = ?""",
                identity,
            ).fetchone()
            if existing is not None:
                duplicates += 1
                continue
            event_id = store.insert_event(record.event, commit=False)
            connection.execute(
                """INSERT INTO windows_event_metadata (
                       event_id, computer, channel, record_id, system_time, windows_event_id,
                       logon_type, target_domain, target_sid, is_system_account, original_ip
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (event_id, *identity, record.event_id, record.logon_type, record.target_domain,
                 record.target_sid, record.is_system_account, record.original_ip),
            )
            imported += 1
        if checkpoint is not None:
            connection.execute(
                """INSERT INTO windows_checkpoint (id, record_id, system_time, computer)
                   VALUES (1, ?, ?, ?)
                   ON CONFLICT(id) DO UPDATE SET record_id=excluded.record_id,
                       system_time=excluded.system_time, computer=excluded.computer""",
                (checkpoint.record_id, checkpoint.system_time, checkpoint.event.hostname),
            )
        if collected_at is not None:
            connection.execute(
                "INSERT INTO windows_collections (collected_at) VALUES (?)",
                (collected_at.isoformat(),),
            )
        connection.execute("COMMIT")
    except BaseException:
        if connection.in_transaction:
            connection.execute("ROLLBACK")
        raise
    return imported, duplicates


def collect_once(database: Path, limit: int = DEFAULT_LIMIT) -> CollectionResult:
    """Collect one batch and import validated records into the supplied local database."""
    xml_records = fetch_event_xml(limit)
    collected_at = datetime.now(timezone.utc)
    records = []
    rejected = 0
    for xml in xml_records:
        try:
            records.append(parse_event_xml(xml))
        except (ValueError, OverflowError):
            rejected += 1
    database.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(database)) as connection:
        store = SQLiteStore(connection)
        initialize_windows_storage(store)
        imported, duplicates = save_windows_events(store, records, collected_at)
    return CollectionResult(len(xml_records), imported, duplicates, rejected)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=DEFAULT_LIMIT,
                        help="newest matching events to query (default: %(default)s)")
    args = parser.parse_args(argv)
    if not 0 < args.limit <= 2**63 - 1:
        parser.error("--limit must be a positive 64-bit integer")
    database = windows_database_path()
    if sys.platform != "win32" or database is None:
        print("The collector requires Windows and a local application data folder.", file=sys.stderr)
        return 1
    try:
        result = collect_once(database, args.limit)
    except CollectionError as exc:
        print(exc, file=sys.stderr)
        return 1
    except (OSError, sqlite3.Error):
        print("The local Windows Security database could not be written.", file=sys.stderr)
        return 1
    print(f"Collected {result.collected:,}. Imported {result.imported:,}. "
          f"Duplicates {result.duplicates:,}. Rejected {result.rejected:,}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
