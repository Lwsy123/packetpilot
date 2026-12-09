"""Test zone served by every testbed profile: pp.test.

Names are sized so that the truncation / EDNS scenarios are exercised:
  small   TXT  ~60 B response        fits anywhere
  medium  TXT  ~380 B response       > 256 but < 512  (EDNS payload < 512 test)
  big     TXT  ~1.8 KB response      > 512 and > 1232, < 4096
  huge    TXT  ~6.4 KB response      > 4096: needs TCP even with EDNS
"""
from __future__ import annotations

import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.rrset

ORIGIN = dns.name.from_text("pp.test.")
TTL = 300


def _txt_strings(prefix: str, count: int, size: int) -> list[str]:
    out = []
    for i in range(count):
        body = f"{prefix}-{i:02d}-" + ("abcdefghijklmnopqrstuvwxyz0123456789" * 8)
        out.append('"' + body[:size] + '"')
    return out


def _build() -> dict[tuple[dns.name.Name, int], dns.rrset.RRset]:
    records: dict[tuple[dns.name.Name, int], dns.rrset.RRset] = {}

    def add(rel: str, rtype: str, *rdatas: str) -> None:
        name = dns.name.from_text(rel, ORIGIN) if rel != "@" else ORIGIN
        rrset = dns.rrset.from_text_list(name, TTL, "IN", rtype, list(rdatas))
        records[(name, dns.rdatatype.from_text(rtype))] = rrset

    add("@", "SOA", "ns1.pp.test. hostmaster.pp.test. 2026120701 3600 600 86400 300")
    add("@", "NS", "ns1.pp.test.")
    add("ns1", "A", "127.0.0.1")
    add("www", "A", "192.0.2.10")
    add("www", "AAAA", "2001:db8::10")
    add("small", "TXT", '"hello from PacketPilot testbed"')
    add("medium", "TXT", *_txt_strings("medium", 3, 100))
    add("big", "TXT", *_txt_strings("big", 16, 100))
    add("huge", "TXT", *_txt_strings("huge", 24, 250))
    return records


RECORDS = _build()
NAMES = {name for name, _ in RECORDS}
SOA = RECORDS[(ORIGIN, dns.rdatatype.SOA)]

HINTS = {
    "zone": "pp.test.",
    "names": {
        "www.pp.test.": "A and AAAA records (small answer)",
        "small.pp.test.": "TXT, tiny answer (~60 bytes)",
        "medium.pp.test.": "TXT, ~380-byte response (between 256 and 512 bytes)",
        "big.pp.test.": "TXT, ~1.8 KB response (exceeds 512 and 1232, fits in 4096)",
        "huge.pp.test.": "TXT, ~6.4 KB response (exceeds 4096; only fits over TCP)",
    },
    "nonexistent_example": "nx-<random>.pp.test. (any label not listed above does not exist)",
}


def lookup(qname: dns.name.Name, qtype: int):
    """Return (rcode, answer_rrsets, authority_rrsets, authoritative)."""
    if not qname.is_subdomain(ORIGIN):
        return 5, [], [], False  # REFUSED
    if qname not in NAMES:
        return 3, [], [SOA], True  # NXDOMAIN
    rr = RECORDS.get((qname, qtype))
    if rr is None and qtype == dns.rdatatype.ANY:
        return 0, [r for (n, _), r in RECORDS.items() if n == qname], [], True
    if rr is None:
        return 0, [], [SOA], True  # NODATA
    return 0, [rr], [], True


def zonefile_text() -> str:
    """Master-file rendering of the zone, served unchanged by every real DNS server."""
    lines = [f"$ORIGIN {ORIGIN}", f"$TTL {TTL}"]
    order = sorted(RECORDS.items(), key=lambda kv: (kv[0][0] != ORIGIN, str(kv[0][0]), kv[0][1] != 6, kv[0][1]))
    for _, rrset in order:
        lines.append(rrset.to_text(origin=ORIGIN, relativize=True))
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    import sys
    out = sys.argv[1] if len(sys.argv) > 1 else "deploy/zones/pp.test.zone"
    from pathlib import Path
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(zonefile_text())
    print("wrote", out)
