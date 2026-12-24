import json
import unittest
from pathlib import Path

from detection_lab.models import SecurityEvent
from detection_lab.pipeline import replay_events
from detection_lab.rules import evaluate


FIXTURE = Path(__file__).parents[1] / "fixtures" / "events.json"


class DetectionTests(unittest.TestCase):
    def test_fixture_replay_fires_four_distinct_rules(self):
        report = replay_events(FIXTURE)
        self.assertEqual(report["evidence_kind"], "synthetic_fixture_replay")
        self.assertEqual(report["detection_count"], 4)
        self.assertEqual(
            {item["rule_id"] for item in report["detections"]},
            {"DET-AUTH-001", "DET-AUTHZ-002", "DET-POL-003", "DET-SLO-004"},
        )

    def test_detection_contains_event_and_trace_evidence(self):
        report = replay_events(FIXTURE)
        for detection in report["detections"]:
            self.assertGreater(len(detection["event_ids"]), 0)
            self.assertGreater(len(detection["trace_ids"]), 0)
            self.assertGreaterEqual(detection["confidence"], 0.0)
            self.assertLessEqual(detection["confidence"], 1.0)

    def test_approved_privileged_action_does_not_fire(self):
        event = SecurityEvent.from_dict({
            "timestamp": "2026-12-25T09:00:00Z",
            "event_type": "authorization",
            "service": "order-api",
            "actor": "release-bot",
            "source_ip": "10.0.0.5",
            "action": "admin.rotate_keys",
            "outcome": "success",
            "trace_id": "trace-approved",
            "attributes": {"approved_change": True},
        })
        self.assertEqual(evaluate([event]), [])

    def test_invalid_fixture_requires_timezone(self):
        with self.assertRaises(ValueError):
            SecurityEvent.from_dict({
                "timestamp": "2026-12-25T09:00:00",
                "event_type": "application",
                "service": "order-api",
                "actor": "user",
                "source_ip": "127.0.0.1",
                "action": "request",
                "outcome": "success",
                "trace_id": "trace-no-tz",
            })

    def test_report_is_json_serializable(self):
        report = replay_events(FIXTURE)
        json.dumps(report)


if __name__ == "__main__":
    unittest.main()
