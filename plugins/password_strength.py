#!/usr/bin/env python3
"""Kitten Multitools plugin: estimate password strength locally. The password is never echoed."""
import json
import math
import re
import sys

MANIFEST = {
    "name": "password_strength",
    "description": "Estimate password strength and entropy (password is not shown)",
    "prompt": "Password to evaluate (kept out of the output)",
}

COMMON = {
    "password",
    "123456",
    "123456789",
    "12345678",
    "qwerty",
    "azerty",
    "motdepasse",
    "admin",
    "letmein",
    "welcome",
    "iloveyou",
    "000000",
    "abc123",
}


def run(text):
    password = text.rstrip("\r\n")
    if not password:
        raise ValueError("empty password")
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(not c.isalnum() for c in password)
    kinds = sum([has_lower, has_upper, has_digit, has_symbol])
    pool = 26 * (has_lower + has_upper) + 10 * has_digit
    if has_symbol:
        pool += 33
    entropy = len(password) * math.log2(pool) if pool else 0.0
    lower = password.lower()
    issues = []
    if len(password) < 12:
        issues.append("shorter than 12 characters")
    if kinds < 3:
        issues.append("fewer than 3 character types")
    if lower in COMMON:
        issues.append("common password")
    if re.search(r"(.)\1{2,}", password):
        issues.append("repeated character run")
    if re.search(r"0123|1234|2345|abcd|qwerty|azerty|password", lower):
        issues.append("keyboard or numeric sequence")
    if issues or entropy < 40:
        rating = "Weak"
    elif entropy < 60:
        rating = "Fair"
    elif entropy < 80:
        rating = "Good"
    else:
        rating = "Strong"
    types = ", ".join(
        name
        for name, present in (
            ("lower", has_lower),
            ("upper", has_upper),
            ("digit", has_digit),
            ("symbol", has_symbol),
        )
        if present
    )
    return [
        f"Length  : {len(password)} character(s)",
        f"Types   : {kinds}/4 ({types})",
        f"Entropy : about {entropy:.0f} bits",
        f"Rating  : {rating}",
        f"Issues  : {'; '.join(issues) if issues else 'none'}",
        "Estimate only. Use a unique password for each account and enable MFA.",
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
