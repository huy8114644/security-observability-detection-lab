"""Command-line entry point for fixture replay."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .pipeline import replay_events


def main() -> int:
    parser = argparse.ArgumentParser(description="Replay synthetic security events against detection rules")
    subparsers = parser.add_subparsers(dest="command", required=True)
    replay = subparsers.add_parser("replay", help="Evaluate a JSON fixture")
    replay.add_argument("--input", type=Path, required=True)
    replay.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = replay_events(args.input)
    rendered = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
