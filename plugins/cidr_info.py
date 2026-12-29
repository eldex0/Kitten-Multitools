#!/usr/bin/env python3
"""Kitten Multitools plugin: describe an IPv4 or IPv6 address or CIDR block."""
import ipaddress
import json
import sys

MANIFEST = {
    "name": "cidr_info",
    "description": "IPv4/IPv6 CIDR details: network, mask, range, host count",
    "prompt": "IP or CIDR (e.g. 192.168.1.0/24 or 2001:db8::/48)",
}


def run(text):
    raw = text.strip()
    if not raw:
        raise ValueError("provide an IP address or a CIDR block")
    try:
        net = ipaddress.ip_network(raw, strict=False)
    except ValueError:
        raise ValueError("invalid IPv4/IPv6 address or CIDR") from None
    lines = [
        f"Network   : {net.with_prefixlen}",
        f"Type      : IPv{net.version}",
        f"Mask      : /{net.prefixlen}",
    ]
    if net.version == 4:
        lines.append(f"Netmask   : {net.netmask}")
        lines.append(f"Wildcard  : {net.hostmask}")
        lines.append(f"Broadcast : {net.broadcast_address}")
        lines.append(f"Addresses : {net.num_addresses}")
        if net.prefixlen <= 30:
            lines.append(f"First host: {net.network_address + 1}")
            lines.append(f"Last host : {net.broadcast_address - 1}")
            lines.append(f"Usable    : {net.num_addresses - 2}")
        elif net.prefixlen == 31:
            lines.append("Hosts     : both addresses (RFC 3021 point-to-point)")
        else:
            lines.append("Hosts     : single address (/32)")
    else:
        lines.append(f"Addresses : {net.num_addresses:,}")
        lines.append(f"First     : {net.network_address}")
        lines.append(f"Last      : {net.broadcast_address}")
        if net.prefixlen < 128:
            lines.append("Hosts     : all addresses in the prefix (no broadcast in IPv6)")
        else:
            lines.append("Hosts     : single address (/128)")
    lines.append("Local calculation only. No network change is made.")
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
