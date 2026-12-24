"""Replay and report pipeline for normalized security events."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable

from .models import Detection, SecurityEvent
from .rules import evaluate


def load_events(path: Path) -> list[SecurityEvent]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, list):
        raise ValueError("Fixture must contain a JSON array")
    return [SecurityEvent.from_dict(item) for item in payload]


def build_report(events: Iterable[SecurityEvent], detections: list[Detection]) -> dict[str, Any]:
    event_list = list(events)
    return {
        "schema_version": "detection-lab/v1",
        "evidence_kind": "synthetic_fixture_replay",
        "event_count": len(event_list),
        "detection_count": len(detections),
        "trace_ids": sorted({event.trace_id for event in event_list}),
        "detections": [detection.to_dict() for detection in detections],
        "disclaimer": "Synthetic replay evidence. It does not assert live SIEM ingestion, cloud activity, or remediation.",
    }


def replay_events(path: Path) -> dict[str, Any]:
    events = load_events(path)
    return build_report(events, evaluate(events))
