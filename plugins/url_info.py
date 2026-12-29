#!/usr/bin/env python3
"""Kitten Multitools plugin: show URL parts without any network request."""
import json
import sys
from urllib.parse import parse_qs, urlparse

MANIFEST = {
    "name": "url_info",
    "description": "Split a URL into parts (no network request)",
    "prompt": "Full URL (e.g. https://example.com/path?x=1)",
}


def run(text):
    raw = text.strip()
    parsed = urlparse(raw)
    if not parsed.scheme or not parsed.netloc:
        raise ValueError("provide a full URL such as https://example.com/path")
    query_keys = sorted(parse_qs(parsed.query, keep_blank_values=True).keys())
    lines = [
        f"Scheme : {parsed.scheme}",
        f"Host   : {parsed.hostname or '-'}",
        f"Port   : {parsed.port or 'default'}",
        f"Path   : {parsed.path or '/'}",
        f"Query  : {', '.join(query_keys) if query_keys else 'none'}",
        f"Params : {len(query_keys)} key(s), values hidden",
    ]
    if parsed.fragment:
        lines.append("Fragment: present")
    return lines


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
