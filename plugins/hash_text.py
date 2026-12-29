#!/usr/bin/env python3
"""Kitten Multitools plugin: hash text locally (MD5, SHA-1, SHA-256, SHA-512)."""
import hashlib
import json
import sys

MANIFEST = {
    "name": "hash_text",
    "description": "Hash text locally (MD5, SHA-1, SHA-256, SHA-512)",
    "prompt": "Text to hash (exact input, UTF-8)",
}


def run(text):
    data = text.encode("utf-8")
    return [
        f"MD5     : {hashlib.md5(data).hexdigest()}",
        f"SHA-1   : {hashlib.sha1(data).hexdigest()}",
        f"SHA-256 : {hashlib.sha256(data).hexdigest()}",
        f"SHA-512 : {hashlib.sha512(data).hexdigest()}",
        f"Size    : {len(data)} byte(s)",
        "Hashes of the exact input text (UTF-8). Local only.",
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
