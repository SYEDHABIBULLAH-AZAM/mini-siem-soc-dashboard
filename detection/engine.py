"""Evaluate authentication rules using the timestamps of stored log events."""

import json
from collections import Counter, defaultdict, deque
from collections.abc import Iterable
from datetime import datetime, timedelta
from itertools import islice

from config.detection import DetectionConfig
from core.events import SecurityEvent
from storage.sqlite import Alert, SQLiteStore

StoredEvent = tuple[int, SecurityEvent]


def _alert(
    rule: str,
    severity: str,
    event: SecurityEvent,
    ip: str,
    usernames: tuple[str, ...],
    message: str,
    evidence_ids: tuple[int, ...],
) -> Alert:
    # The trigger's identity is stable across reimports with new database IDs.
    identity = (rule, event.timestamp.isoformat(), ip)
    if rule != "password_spraying":
        identity += usernames
    return Alert(
        event.timestamp, rule, severity, message,
        evidence_ids=evidence_ids, dedup_key=json.dumps(identity),
        usernames=usernames, source_ip=ip,
    )


class ThreatDetectionEngine:
    """Evaluate a batch of stored events, including any history needed for its windows."""

    def __init__(self, config: DetectionConfig | None = None) -> None:
        self.config = config if config is not None else DetectionConfig()

    def detect(self, events: Iterable[StoredEvent]) -> list[Alert]:
        unique = dict(events)
        # A success can only use failures with strictly earlier timestamps.
        ordered = sorted(
            unique.items(),
            key=lambda item: (
                item[1].timestamp, item[1].outcome.casefold() != "success", item[0]
            ),
        )
        account_windows: dict[tuple[str, str], deque[StoredEvent]] = defaultdict(deque)
        spray_windows: dict[str, deque[tuple[datetime, int, str]]] = defaultdict(deque)
        spray_accounts: dict[str, Counter[str]] = defaultdict(Counter)
        pending: dict[tuple[str, str], tuple[datetime, tuple[int, ...]]] = {}
        last_brute_force: dict[tuple[str, str], datetime] = {}
        last_spray: dict[str, datetime] = {}
        alerts: list[Alert] = []

        for event_id, event in ordered:
            ip, username = event.source_ip, event.username
            if not ip or not username or event.event_type.casefold() != "login":
                continue
            key = (ip, username)
            outcome = event.outcome.casefold()
            if outcome == "success":
                preceding = pending.get(key)
                if preceding is not None:
                    failure_time, evidence = preceding
                    delay = event.timestamp - failure_time
                    if delay > timedelta(0):
                        del pending[key]
                        if delay <= self.config.suspicious_success_window:
                            alerts.append(_alert(
                                "suspicious_successful_login", "High", event, ip, (username,),
                                "Successful login after repeated failures for the same account and IP.",
                                (*evidence, event_id),
                            ))
                continue
            if outcome != "failure":
                continue

            failures = account_windows[key]
            while failures and event.timestamp - failures[0][1].timestamp > self.config.brute_force_window:
                failures.popleft()
            failures.append((event_id, event))
            if len(failures) >= self.config.brute_force_threshold:
                # Retain the qualifying evidence so the next success can cite it.
                recent = islice(reversed(failures), self.config.brute_force_threshold)
                evidence = tuple(reversed([failure_id for failure_id, _ in recent]))
                pending[key] = (event.timestamp, evidence)
                previous_alert = last_brute_force.get(key)
                if (len(failures) == self.config.brute_force_threshold
                        and (previous_alert is None or failures[0][1].timestamp > previous_alert)):
                    last_brute_force[key] = event.timestamp
                    alerts.append(_alert(
                        "brute_force", "Medium", event, ip, (username,),
                        f"{len(failures)} failed logins for the same account and IP within "
                        f"{self.config.brute_force_window}.", evidence,
                    ))

            attempts, accounts = spray_windows[ip], spray_accounts[ip]
            while attempts and event.timestamp - attempts[0][0] > self.config.spraying_window:
                _, _, expired_account = attempts.popleft()
                accounts[expired_account] -= 1
                if not accounts[expired_account]:
                    del accounts[expired_account]
            previous_count = len(accounts)
            attempts.append((event.timestamp, event_id, username))
            accounts[username] += 1
            previous_alert = last_spray.get(ip)
            if (previous_count < self.config.spraying_threshold <= len(accounts)
                    and (previous_alert is None or attempts[0][0] > previous_alert)):
                last_spray[ip] = event.timestamp
                alerts.append(_alert(
                    "password_spraying", "Medium", event, ip, tuple(sorted(accounts)),
                    f"Failed logins against {len(accounts)} distinct accounts from one IP within "
                    f"{self.config.spraying_window}.",
                    tuple(attempt_id for _, attempt_id, _ in attempts),
                ))
        return alerts

    def detect_and_store(
        self, store: SQLiteStore, events: Iterable[StoredEvent], *, match_legacy_trigger: bool = False
    ) -> list[int]:
        """Persist findings and return their IDs, reusing alerts from earlier runs."""
        return [
            store.insert_alert(alert, match_legacy_trigger=match_legacy_trigger)
            for alert in self.detect(events)
        ]
