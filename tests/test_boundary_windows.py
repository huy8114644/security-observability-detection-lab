from datetime import datetime, timedelta, timezone

from detection_lab.models import SecurityEvent
from detection_lab.rules import evaluate


def event(index: int, offset_minutes: int) -> SecurityEvent:
    return SecurityEvent(
        timestamp=datetime(2026, 12, 25, 9, 0, tzinfo=timezone.utc) + timedelta(minutes=offset_minutes),
        event_type="authentication",
        service="order-api",
        actor="alice",
        source_ip="192.0.2.10",
        action="login",
        outcome="failure",
        trace_id=f"trace-{index}",
    )


def test_failed_login_threshold_fires_at_five_events_in_five_minutes():
    detections = evaluate([event(index, index) for index in range(5)])
    assert any(item.rule_id == "DET-AUTH-001" for item in detections)


def test_failed_login_threshold_does_not_fire_when_events_span_more_than_five_minutes():
    detections = evaluate([event(index, index * 2) for index in range(5)])
    assert not any(item.rule_id == "DET-AUTH-001" for item in detections)
