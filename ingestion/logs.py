"""Read CSV and JSON Lines security logs into normalized events."""

import csv
import json
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import TextIO

from core.events import SecurityEvent, normalize_event


@dataclass(frozen=True)
class RejectedRecord:
    line_number: int
    reason: str


@dataclass
class IngestionResult:
    events: list[SecurityEvent] = field(default_factory=list)
    rejections: list[RejectedRecord] = field(default_factory=list)

    @property
    def accepted_count(self) -> int:
        return len(self.events)

    @property
    def rejected_count(self) -> int:
        return len(self.rejections)


class _FieldError(ValueError):
    pass


def _optional_text(record: Mapping[str, object], name: str) -> str | None:
    value = record.get(name)
    if value is None:
        return None
    if not isinstance(value, str):
        raise _FieldError(f"{name} must be text")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise _FieldError(f"{name} contains invalid text") from exc
    if "\0" in value:
        raise _FieldError(f"{name} contains invalid text")
    return value.strip() or None


def _required_text(record: Mapping[str, object], name: str) -> str:
    value = _optional_text(record, name)
    if value is None:
        raise _FieldError(f"{name} is required")
    return value


def _csv_records(
    stream: TextIO,
) -> Iterator[tuple[int, dict[str, object] | RejectedRecord]]:
    reader = csv.reader(stream, strict=True)
    try:
        header = next(reader, None)
    except csv.Error as exc:
        raise ValueError("Invalid CSV header") from exc
    if header is None:
        return
    if not header or "" in header or len(set(header)) != len(header):
        raise ValueError("CSV header must have unique, non-empty field names")

    while True:
        # line_num counts physical lines, including lines inside quoted fields.
        line_number = reader.line_num + 1
        try:
            row = next(reader)
        except StopIteration:
            return
        except csv.Error:
            yield line_number, RejectedRecord(line_number, "Invalid CSV record")
            continue
        if not row:
            continue
        if len(row) != len(header):
            yield line_number, RejectedRecord(line_number, "CSV column count does not match header")
            continue
        yield line_number, dict(zip(header, row))


def _json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    record = dict(pairs)
    if len(record) != len(pairs):
        raise ValueError("Duplicate JSON field")
    return record


def _invalid_json_number(_: str) -> None:
    raise ValueError("Non-finite JSON constant")


def _jsonl_records(
    stream: TextIO,
) -> Iterator[tuple[int, dict[str, object] | RejectedRecord]]:
    for line_number, line in enumerate(stream, start=1):
        if not line.strip():
            continue
        try:
            record = json.loads(line, object_pairs_hook=_json_object,
                                parse_constant=_invalid_json_number)
        except (ValueError, RecursionError):
            yield line_number, RejectedRecord(line_number, "Invalid JSON record")
            continue
        if not isinstance(record, dict):
            yield line_number, RejectedRecord(line_number, "JSON record must be an object")
            continue
        yield line_number, record


def ingest_file(path: str | Path) -> IngestionResult:
    """Load a UTF-8 .csv, .jsonl, or .ndjson file and report row-level errors.

    Blank lines are ignored. File access, decoding, and header errors are
    raised to the caller because they prevent reading the file as a whole.
    """
    log_path = Path(path)
    extension = log_path.suffix.lower()
    if extension not in {".csv", ".jsonl", ".ndjson"}:
        raise ValueError("Supported log formats are CSV and JSON Lines")

    result = IngestionResult()
    with log_path.open(encoding="utf-8-sig", newline="") as stream:
        records = _csv_records(stream) if extension == ".csv" else _jsonl_records(stream)
        for line_number, record in records:
            if isinstance(record, RejectedRecord):
                result.rejections.append(record)
                continue
            try:
                event = normalize_event(
                    timestamp=_required_text(record, "timestamp"),
                    source=_required_text(record, "source"),
                    event_type=_required_text(record, "event_type"),
                    outcome=_required_text(record, "outcome"),
                    username=_optional_text(record, "username"),
                    source_ip=_optional_text(record, "source_ip"),
                    hostname=_optional_text(record, "hostname"),
                )
            except _FieldError as exc:
                result.rejections.append(RejectedRecord(line_number, str(exc)))
            except (ValueError, OverflowError):
                # Avoid returning raw log values in diagnostics.
                result.rejections.append(RejectedRecord(line_number, "Invalid timestamp or source IP"))
            else:
                result.events.append(event)
    return result
