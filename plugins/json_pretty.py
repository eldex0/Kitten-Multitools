#!/usr/bin/env python3
"""Kitten Multitools plugin: validate and prettify JSON."""
import json
import sys

MANIFEST = {
    "name": "json_pretty",
    "description": "Validate and pretty-print JSON text",
    "prompt": "JSON text",
}


def run(text):
    value = json.loads(text)
    pretty = json.dumps(value, indent=2, ensure_ascii=False)
    return pretty.splitlines()


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "describe"
    if mode == "describe":
        print(json.dumps(MANIFEST))
    elif mode == "run":
        try:
            print(json.dumps({"lines": run(sys.stdin.read())}))
        except json.JSONDecodeError as exc:
            print(json.dumps({"error": f"invalid JSON: {exc}"}))
            sys.exit(1)
        except Exception as exc:  # noqa: BLE001
            print(json.dumps({"error": str(exc)}))
            sys.exit(1)
    else:
        print(json.dumps({"error": "unknown mode"}))
        sys.exit(2)
