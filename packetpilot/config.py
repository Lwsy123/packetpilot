"""Runtime configuration (environment variables).

PACKETPILOT_MODE           local  : fault testbed runs in-process on 127.0.0.1 (default)
                           docker : Docker Compose testbed (deploy/docker-compose.yml)
PACKETPILOT_ALLOWED_NETS   comma-separated CIDRs probes may reach (safety allowlist)
PACKETPILOT_CAPTURE        1 = capture probes on the wire with tcpdump (docker mode)
"""
from __future__ import annotations

import ipaddress
import os

MODE = os.getenv("PACKETPILOT_MODE", "local")
ALLOWED_NETS = [ipaddress.ip_network(n.strip()) for n in
                os.getenv("PACKETPILOT_ALLOWED_NETS", "127.0.0.0/8").split(",") if n.strip()]
CAPTURE = os.getenv("PACKETPILOT_CAPTURE", "0") == "1"
CAPTURE_IFACE = os.getenv("PACKETPILOT_CAPTURE_IFACE", "eth0")
FAULTBED_HOST = os.getenv("PACKETPILOT_FAULTBED_HOST", "172.28.0.10" if MODE == "docker" else "127.0.0.1")

# Real DNS implementations in the Compose testbed, all authoritative for pp.test.
REAL_SERVERS = {
    "bind9": ("172.28.0.21", "BIND 9.20 (ISC)"),
    "knot": ("172.28.0.22", "Knot DNS (CZ.NIC)"),
    "nsd": ("172.28.0.23", "NSD (NLnet Labs)"),
    "coredns": ("172.28.0.24", "CoreDNS"),
    "powerdns": ("172.28.0.25", "PowerDNS Authoritative"),
}


def host_allowed(host: str) -> bool:
    if host == "localhost":
        host = "127.0.0.1"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(ip in n for n in ALLOWED_NETS)
