"""Deterministic detection rules for the lab fixtures."""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from typing import Iterable

from .models import Detection, SecurityEvent


def _detection(rule_id: str, title: str, severity: str, confidence: float, events: list[tuple[int, SecurityEvent]], summary: str) -> Detection:
    ordered = sorted(events, key=lambda item: item[1].timestamp)
    return Detection(
        rule_id=rule_id,
        title=title,
        severity=severity,
        confidence=confidence,
        first_seen=ordered[0][1].timestamp,
        last_seen=ordered[-1][1].timestamp,
        event_ids=tuple(item[0] for item in ordered),
        trace_ids=tuple(dict.fromkeys(item[1].trace_id for item in ordered)),
        summary=summary,
    )


def failed_login_burst(events: list[tuple[int, SecurityEvent]], threshold: int = 5, window_minutes: int = 5) -> list[Detection]:
    groups: dict[tuple[str, str], list[tuple[int, SecurityEvent]]] = defaultdict(list)
    for item in events:
        event = item[1]
        if event.event_type == "authentication" and event.outcome == "failure":
            groups[(event.actor, event.source_ip)].append(item)
    detections: list[Detection] = []
    for (actor, source_ip), group in groups.items():
        group.sort(key=lambda item: item[1].timestamp)
        for index, current in enumerate(group):
            window = [item for item in group[index:] if item[1].timestamp - current[1].timestamp <= timedelta(minutes=window_minutes)]
            if len(window) >= threshold:
                detections.append(_detection(
                    "DET-AUTH-001", "Failed login burst", "high", 0.96, window,
                    f"{len(window)} failed logins for {actor} from {source_ip} within {window_minutes} minutes",
                ))
                break
    return detections


def privileged_action(events: list[tuple[int, SecurityEvent]]) -> list[Detection]:
    detections: list[Detection] = []
    for item in events:
        event = item[1]
        if event.event_type == "authorization" and event.action.startswith("admin.") and event.outcome == "success":
            expected = event.attributes.get("approved_change", False)
            if expected is not True:
                detections.append(_detection(
                    "DET-AUTHZ-002", "Unapproved privileged action", "critical", 0.99, [item],
                    f"Privileged action {event.action} by {event.actor} lacks an approved change reference",
                ))
    return detections


def policy_denial_cluster(events: list[tuple[int, SecurityEvent]], threshold: int = 3, window_minutes: int = 10) -> list[Detection]:
    groups: dict[str, list[tuple[int, SecurityEvent]]] = defaultdict(list)
    for item in events:
        event = item[1]
        if event.event_type == "policy" and event.outcome == "denied":
            groups[event.service].append(item)
    detections: list[Detection] = []
    for service, group in groups.items():
        group.sort(key=lambda item: item[1].timestamp)
        for index, current in enumerate(group):
            window = [item for item in group[index:] if item[1].timestamp - current[1].timestamp <= timedelta(minutes=window_minutes)]
            if len(window) >= threshold:
                detections.append(_detection(
                    "DET-POL-003", "Policy denial cluster", "medium", 0.91, window,
                    f"{len(window)} policy denials observed for {service} within {window_minutes} minutes",
                ))
                break
    return detections


def slo_burn(events: list[tuple[int, SecurityEvent]], threshold: int = 4, window_minutes: int = 5) -> list[Detection]:
    errors = [item for item in events if item[1].event_type == "application" and item[1].outcome == "error"]
    errors.sort(key=lambda item: item[1].timestamp)
    if not errors:
        return []
    for index, current in enumerate(errors):
        window = [item for item in errors[index:] if item[1].timestamp - current[1].timestamp <= timedelta(minutes=window_minutes)]
        if len(window) >= threshold:
            return [_detection(
                "DET-SLO-004", "Application error budget burn", "high", 0.88, window,
                f"{len(window)} application errors within {window_minutes} minutes",
            )]
    return []


def evaluate(events: Iterable[SecurityEvent]) -> list[Detection]:
    indexed = list(enumerate(events, start=1))
    detections = failed_login_burst(indexed)
    detections.extend(privileged_action(indexed))
    detections.extend(policy_denial_cluster(indexed))
    detections.extend(slo_burn(indexed))
    return sorted(detections, key=lambda item: (item.first_seen, item.rule_id))
