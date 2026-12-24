"""Typed event and detection models used by the offline replay pipeline."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any


@dataclass(frozen=True)
class SecurityEvent:
    """Normalized security event close to an OCSF-like common shape."""

    timestamp: datetime
    event_type: str
    service: str
    actor: str
    source_ip: str
    action: str
    outcome: str
    trace_id: str
    attributes: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "SecurityEvent":
        required = ("timestamp", "event_type", "service", "actor", "source_ip", "action", "outcome", "trace_id")
        missing = [key for key in required if not isinstance(payload.get(key), str) or not payload[key]]
        if missing:
            raise ValueError(f"Missing event fields: {', '.join(missing)}")
        timestamp = datetime.fromisoformat(payload["timestamp"].replace("Z", "+00:00"))
        if timestamp.tzinfo is None:
            raise ValueError("timestamp must include a timezone")
        attributes = payload.get("attributes", {})
        if not isinstance(attributes, dict):
            raise ValueError("attributes must be an object")
        return cls(
            timestamp=timestamp,
            event_type=payload["event_type"],
            service=payload["service"],
            actor=payload["actor"],
            source_ip=payload["source_ip"],
            action=payload["action"],
            outcome=payload["outcome"],
            trace_id=payload["trace_id"],
            attributes=attributes,
        )

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["timestamp"] = self.timestamp.isoformat().replace("+00:00", "Z")
        return payload


@dataclass(frozen=True)
class Detection:
    """A rule result with evidence references and trace correlation."""

    rule_id: str
    title: str
    severity: str
    confidence: float
    first_seen: datetime
    last_seen: datetime
    event_ids: tuple[int, ...]
    trace_ids: tuple[str, ...]
    summary: str
    status: str = "fired"

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "confidence": self.confidence,
            "first_seen": self.first_seen.isoformat().replace("+00:00", "Z"),
            "last_seen": self.last_seen.isoformat().replace("+00:00", "Z"),
            "event_ids": list(self.event_ids),
            "trace_ids": list(self.trace_ids),
            "summary": self.summary,
            "status": self.status,
        }
