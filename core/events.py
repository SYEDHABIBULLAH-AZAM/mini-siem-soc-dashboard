"""Shared event format for security logs."""

from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import ip_address


@dataclass(frozen=True)
class SecurityEvent:
    """A security log entry with a UTC timestamp and an optional source IP."""

    timestamp: datetime
    source: str
    event_type: str
    username: str | None
    source_ip: str | None
    hostname: str | None
    outcome: str

    def __post_init__(self) -> None:
        # A timezone is required so correlation does not depend on the host clock.
        if self.timestamp.utcoffset() is None:
            raise ValueError("Event timestamp must include a timezone")
        object.__setattr__(self, "timestamp", self.timestamp.astimezone(timezone.utc))

        # Use one representation for each address, including compressed IPv6.
        if self.source_ip is not None:
            object.__setattr__(self, "source_ip", str(ip_address(self.source_ip)))


def normalize_event(
    *,
    timestamp: datetime | str,
    source: str,
    event_type: str,
    outcome: str,
    username: str | None = None,
    source_ip: str | None = None,
    hostname: str | None = None,
) -> SecurityEvent:
    """Build an event from a datetime or an ISO 8601 timestamp."""
    if isinstance(timestamp, str):
        # Translate Z explicitly for Python versions that expect a numeric offset.
        if timestamp.endswith("Z"):
            timestamp = timestamp[:-1] + "+00:00"
        timestamp = datetime.fromisoformat(timestamp)

    return SecurityEvent(
        timestamp=timestamp,
        source=source,
        event_type=event_type,
        username=username,
        source_ip=source_ip,
        hostname=hostname,
        outcome=outcome,
    )
