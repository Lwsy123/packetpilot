"""Minimal, strict DNS wire-format parser shared by the testbed server and the
probe inspector. We parse by hand (instead of relying only on dnspython) so that
malformed / non-compliant messages can still be inspected field by field."""
from __future__ import annotations

import struct
from dataclasses import dataclass, field


class Malformed(Exception):
    pass


RCODE_NAMES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP",
               5: "REFUSED", 16: "BADVERS"}
TYPE_NAMES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 15: "MX", 16: "TXT", 28: "AAAA", 41: "OPT"}


def read_name(wire: bytes, off: int, depth: int = 0) -> tuple[str, int]:
    labels = []
    jumped = False
    end = off
    total = 0
    while True:
        if off >= len(wire):
            raise Malformed("name runs past end of message")
        n = wire[off]
        if n & 0xC0 == 0xC0:
            if off + 1 >= len(wire):
                raise Malformed("truncated compression pointer")
            ptr = ((n & 0x3F) << 8) | wire[off + 1]
            if not jumped:
                end = off + 2
            jumped = True
            depth += 1
            if depth > 20 or ptr >= len(wire):
                raise Malformed("bad compression pointer")
            off = ptr
            continue
        if n & 0xC0:
            raise Malformed(f"unsupported label type 0x{n:02x}")
        off += 1
        if n == 0:
            break
        if off + n > len(wire):
            raise Malformed(f"label length {n} exceeds remaining message bytes")
        labels.append(wire[off:off + n].decode("ascii", errors="replace"))
        total += n + 1
        if total > 255:
            raise Malformed("domain name longer than 255 octets")
        off += n
    if not jumped:
        end = off
    return (".".join(labels) + ".") if labels else ".", end


@dataclass
class OptInfo:
    payload: int
    ext_rcode: int
    version: int
    do: bool
    rdata: bytes
    options_ok: bool
    options: list[tuple[int, int]] = field(default_factory=list)  # (code, length)


@dataclass
class Parsed:
    id: int
    flags: int
    qdcount: int
    ancount: int
    nscount: int
    arcount: int
    questions: list[tuple[str, int, int]]
    answers: list[dict]
    authority: list[dict]
    additional: list[dict]
    opts: list[OptInfo]
    trailing: int

    @property
    def qr(self) -> bool: return bool(self.flags & 0x8000)
    @property
    def opcode(self) -> int: return (self.flags >> 11) & 0xF
    @property
    def aa(self) -> bool: return bool(self.flags & 0x0400)
    @property
    def tc(self) -> bool: return bool(self.flags & 0x0200)
    @property
    def rd(self) -> bool: return bool(self.flags & 0x0100)
    @property
    def ra(self) -> bool: return bool(self.flags & 0x0080)
    @property
    def rcode(self) -> int:
        ext = self.opts[0].ext_rcode if self.opts else 0
        return (ext << 4) | (self.flags & 0xF)


def _validate_options(rdata: bytes) -> tuple[bool, list[tuple[int, int]]]:
    off, opts = 0, []
    while off < len(rdata):
        if off + 4 > len(rdata):
            return False, opts
        code, length = struct.unpack("!HH", rdata[off:off + 4])
        off += 4
        if off + length > len(rdata):
            return False, opts
        opts.append((code, length))
        off += length
    return True, opts


def _read_rr(wire: bytes, off: int) -> tuple[dict, int]:
    name, off = read_name(wire, off)
    if off + 10 > len(wire):
        raise Malformed("truncated resource record header")
    rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", wire[off:off + 10])
    off += 10
    if off + rdlen > len(wire):
        raise Malformed("RDATA runs past end of message")
    rr = {"name": name, "type": rtype, "class": rclass, "ttl": ttl, "rdlen": rdlen,
          "rdata": wire[off:off + rdlen]}
    return rr, off + rdlen


def parse(wire: bytes) -> Parsed:
    if len(wire) < 12:
        raise Malformed(f"message shorter than 12-byte header ({len(wire)} bytes)")
    mid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", wire[:12])
    off = 12
    questions = []
    for _ in range(qd):
        name, off = read_name(wire, off)
        if off + 4 > len(wire):
            raise Malformed("truncated question entry")
        qtype, qclass = struct.unpack("!HH", wire[off:off + 4])
        off += 4
        questions.append((name, qtype, qclass))
    secs: list[list[dict]] = [[], [], []]
    for idx, count in enumerate((an, ns, ar)):
        for _ in range(count):
            rr, off = _read_rr(wire, off)
            secs[idx].append(rr)
    opts = []
    for rr in secs[2]:
        if rr["type"] == 41:
            ok, options = _validate_options(rr["rdata"])
            ttl = rr["ttl"]
            opts.append(OptInfo(payload=rr["class"], ext_rcode=(ttl >> 24) & 0xFF,
                                version=(ttl >> 16) & 0xFF, do=bool(ttl & 0x8000),
                                rdata=rr["rdata"], options_ok=ok, options=options))
    return Parsed(mid, flags, qd, an, ns, ar, questions, secs[0], secs[1], secs[2], opts,
                  trailing=len(wire) - off)


def header_only(wire: bytes) -> dict | None:
    if len(wire) < 12:
        return None
    mid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", wire[:12])
    return {"id": mid, "flags": flags, "qdcount": qd, "ancount": an, "nscount": ns, "arcount": ar}


def opt_rr(payload: int = 1232, version: int = 0, do: bool = False, ext_rcode: int = 0,
           rdata: bytes = b"") -> bytes:
    ttl = (ext_rcode << 24) | (version << 16) | (0x8000 if do else 0)
    return b"\x00" + struct.pack("!HHIH", 41, payload, ttl, len(rdata)) + rdata


def set_counts(wire: bytes, qd=None, an=None, ns=None, ar=None) -> bytes:
    h = list(struct.unpack("!HHHHHH", wire[:12]))
    for i, v in ((2, qd), (3, an), (4, ns), (5, ar)):
        if v is not None:
            h[i] = v
    return struct.pack("!HHHHHH", *h) + wire[12:]
