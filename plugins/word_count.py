#!/usr/bin/env python3
"""Kitten Multitools plugin: count words, lines and characters."""
import json
import sys

MANIFEST = {
    "name": "word_count",
    "description": "Count words, lines and characters in text",
    "prompt": "Text to count",
}


def run(text):
    lines = text.splitlines()
    words = len(text.split())
    return [
        f"Words : {words}",
        f"Lines : {len(lines)}",
        f"Chars : {len(text)}",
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
