#!/usr/bin/env python3
"""Generate a deterministic synthetic event stream for the detection lab."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path


def build_events(start: datetime) -> list[dict[str, object]]:
    def event(offset: int, event_type: str, service: str, actor: str, source_ip: str, action: str, outcome: str, trace_suffix: str, attributes: dict[str, object] | None = None) -> dict[str, object]:
        payload: dict[str, object] = {
            "timestamp": (start + timedelta(seconds=offset)).isoformat().replace("+00:00", "Z"),
            "event_type": event_type,
            "service": service,
            "actor": actor,
            "source_ip": source_ip,
            "action": action,
            "outcome": outcome,
            "trace_id": f"trace-{trace_suffix}",
        }
        if attributes:
            payload["attributes"] = attributes
        return payload

    events: list[dict[str, object]] = []
    for index, offset in enumerate((0, 30, 60, 90, 120), start=1):
        events.append(event(offset, "authentication", "identity-api", "unknown", "198.51.100.24", "login", "failure", f"auth-{index:02d}"))
    events.append(event(180, "authorization", "order-api", "deploy-bot", "10.0.0.10", "admin.rotate_keys", "success", "admin-01", {"approved_change": False}))
    for index, offset in enumerate((240, 260, 280), start=1):
        events.append(event(offset, "policy", "order-api", "checkout", "10.0.0.20", "egress.database", "denied", f"policy-{index:02d}"))
    for index, offset in enumerate((300, 310, 320, 330), start=1):
        events.append(event(offset, "application", "order-api", "checkout", "10.0.0.20", "request", "error", f"error-{index:02d}"))
    return events


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--start", default="2026-12-25T09:00:00Z", help="UTC ISO-8601 start timestamp")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    start = datetime.fromisoformat(args.start.replace("Z", "+00:00"))
    if start.tzinfo is None or start.utcoffset() != timezone.utc.utcoffset(start):
        raise SystemExit("--start must include a UTC timezone")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(build_events(start), indent=2) + "\n", encoding="utf-8")
    print(f"generated {len(build_events(start))} synthetic events at {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
