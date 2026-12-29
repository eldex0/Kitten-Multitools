#!/usr/bin/env python3
"""Kitten Multitools plugin: convert Unix timestamps and ISO 8601 dates (UTC)."""
from datetime import datetime, timezone
import json
import re
import sys

MANIFEST = {
    "name": "timestamp",
    "description": "Convert Unix seconds/milliseconds and ISO 8601 dates (UTC)",
    "prompt": "Unix timestamp or ISO date (e.g. 1700000000 or 2024-01-01T12:00:00Z)",
}


def run(text):
    raw = text.strip()
    if not raw:
        raise ValueError("provide a Unix timestamp or an ISO 8601 date")
    if re.fullmatch(r"-?\d+(\.\d+)?", raw):
        value = float(raw)
        seconds = value / 1000.0 if abs(value) >= 1e11 else value
        try:
            moment = datetime.fromtimestamp(seconds, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            raise ValueError("timestamp out of range") from None
    else:
        cleaned = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
        try:
            moment = datetime.fromisoformat(cleaned)
        except ValueError:
            raise ValueError("invalid time: use Unix seconds or ISO 8601") from None
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
    moment_utc = moment.astimezone(timezone.utc)
    seconds = moment_utc.timestamp()
    return [
        f"Unix (s)  : {int(seconds)}",
        f"Unix (ms) : {int(round(seconds * 1000))}",
        f"ISO UTC   : {moment_utc.strftime('%Y-%m-%dT%H:%M:%SZ')}",
        f"Date UTC  : {moment_utc.strftime('%A, %d %B %Y')}",
        "Local calculation only. No network request.",
    ]


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "describe"
    if mode == "describe":
        print(json.dumps(MANIFEST))
    elif mode == "run":
        try:
            print(json.dumps({"lines": run(sys.stdin.read())}))
        except Exception as exc:  # noqa: BLE001
            print(json.dumps({"error": str(exc)}))
            sys.exit(1)
    else:
        print(json.dumps({"error": "unknown mode"}))
        sys.exit(2)
