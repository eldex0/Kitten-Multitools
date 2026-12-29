#!/usr/bin/env python3
"""Kitten Multitools plugin: decode JWT header and payload locally. Signature is not verified."""
import base64
import json
import sys

MANIFEST = {
    "name": "jwt_decode",
    "description": "Decode a JWT header and payload locally (signature not verified)",
    "prompt": "JWT token (header.payload.signature)",
}


def decode_part(part, label):
    padded = part + "=" * (-len(part) % 4)
    try:
        decrypted = base64.urlsafe_b64decode(padded.encode("ascii"))
        value = json.loads(decrypted.decode("utf-8"))
    except Exception:  # noqa: BLE001
        raise ValueError(f"{label} is not valid Base64URL JSON") from None
    return json.dumps(value, indent=2, ensure_ascii=False)


def run(text):
    token = text.strip()
    parts = token.split(".")
    if len(parts) != 3 or not parts[0] or not parts[1]:
        raise ValueError("expected a JWT with three dot-separated parts")
    header = decode_part(parts[0], "header")
    payload = decode_part(parts[1], "payload")
    lines = ["JWT decoded locally. The signature is NOT verified."]
    lines.append("Header:")
    lines.extend("  " + line for line in header.splitlines())
    lines.append("Payload:")
    lines.extend("  " + line for line in payload.splitlines())
    lines.append(f"Signature: {len(parts[2])} character(s), not verified")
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
