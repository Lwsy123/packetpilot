"""Fault-injecting authoritative DNS server (UDP + TCP) for the PacketPilot testbed.

One process hosts many *profiles*: a reference (compliant) server plus servers
that inject one or more faults. Every profile listens on its own 127.0.0.1 port
for both UDP and TCP, so the ground truth of each target is known.

Profiles belong to a suite:
  core       the reference server and the 20 single-fault profiles of the
             original synthetic evaluation (ports 5300-5320)
  diagnosis  composite profiles (several existing faults at once) and
             off-catalog faults whose ground-truth ids are not in the
             requirement catalog (ports 5321 and up)

Run:  uv run python -m packetpilot.testbed.server
"""
from __future__ import annotations

import os
import socket
import socketserver
import struct
import threading
import time
from dataclasses import dataclass

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from .. import config
from ..dnswire import Malformed, parse
from . import zone

HOST = os.getenv("PACKETPILOT_BIND_HOST", "127.0.0.1")  # listen address (0.0.0.0 in the faultbed container)
BASE_PORT = int(os.getenv("PACKETPILOT_BASE_PORT", "5300"))
SERVER_PAYLOAD = 4096
DEAD_SECONDS = 8.0
# neg_ttl_high: TTL given to the SOA in negative answers. The zone SOA has TTL 300 and
# MINIMUM 300, so RFC 2308 s3 caps that TTL at 300; 3600 exceeds it.
NEG_SOA_TTL = 3600


@dataclass(frozen=True)
class Profile:
    name: str
    violates: str | None  # requirement id violated (ground truth), None for compliant
    family: str
    description: str
    also: tuple = ()  # other requirements the same fault(s) necessarily violate
    components: tuple = ()  # fault names to activate; empty = the profile's own name (single fault)
    suite: str = "core"  # "core" (original synthetic suite) or "diagnosis"

    @property
    def ground_truth(self) -> set[str]:
        return ({self.violates} if self.violates else set()) | set(self.also)

    @property
    def faults(self) -> frozenset[str]:
        """Names of the faults this profile injects (empty for the compliant reference)."""
        if self.components:
            return frozenset(self.components)
        return frozenset({self.name}) if self.violates else frozenset()


PROFILES: list[Profile] = [
    Profile("compliant", None, "all", "Reference server: behaves according to RFC 1035/6891/7766."),
    # --- basic query/response (RFC 1035)
    Profile("wrong_id", "R1035_ID_COPY", "basic", "Response ID differs from the query ID."),
    Profile("rd_not_copied", "R1035_RD_COPY", "basic", "RD bit is not copied into responses."),
    Profile("nxdomain_as_noerror", "R1035_NXDOMAIN", "basic", "Non-existent names get NOERROR/NODATA instead of NXDOMAIN."),
    Profile("no_soa_negative", "R2308_SOA_NEG", "basic", "Negative answers (NXDOMAIN/NODATA) omit the SOA record."),
    # --- EDNS(0) (RFC 6891)
    Profile("no_opt_echo", "R6891_OPT_ECHO", "edns", "Drops the OPT RR from responses to EDNS queries.",
            also=("R6891_TC_KEEPS_OPT",)),
    Profile("opt_unsolicited", "R6891_NO_UNSOLICITED_OPT", "edns", "Adds an OPT RR to responses for non-EDNS queries."),
    Profile("no_badvers", "R6891_BADVERS", "edns", "Answers EDNS version 1 queries normally instead of BADVERS."),
    Profile("tiny_payload_honored", "R6891_MIN_PAYLOAD", "edns", "Honours advertised UDP payload sizes below 512 bytes."),
    # --- truncation & TCP fallback (RFC 1035 / 6891 / 7766)
    Profile("oversize_udp", "R1035_UDP_512", "truncation", "Never truncates: sends >512-byte UDP responses to non-EDNS clients."),
    Profile("no_tc", "R1035_UDP_512", "truncation", "Drops answers that do not fit but forgets to set the TC bit."),
    Profile("tc_drops_opt", "R6891_TC_KEEPS_OPT", "truncation", "Truncated EDNS responses omit the OPT RR."),
    Profile("no_tcp", "R7766_TCP_SUPPORT", "truncation", "Does not serve DNS over TCP at all."),
    Profile("tcp_truncates", "R7766_TCP_COMPLETE", "truncation", "TCP responses are also cut to 512 bytes with TC set."),
    Profile("tcp_bad_length", "R1035_TCP_LENGTH", "truncation", "TCP length prefix wrongly includes the two length octets."),
    Profile("no_pipelining", "R7766_PIPELINE", "truncation", "Answers only the first query on a TCP connection, then closes."),
    Profile("tcp_split_length", "R7766_LEN_SAME_SEGMENT", "truncation",
            "Writes the TCP length prefix and the DNS message in two separate segments (visible only on the wire)."),
    # --- malformed messages
    Profile("malformed_noerror", "R1035_FORMERR", "malformed", "Replies NOERROR to queries it cannot parse."),
    Profile("multi_opt_accepted", "R6891_MULTI_OPT", "malformed", "Accepts queries carrying two OPT RRs."),
    Profile("bad_opt_ignored", "R6891_BAD_OPTION", "malformed", "Ignores badly formatted EDNS options instead of FORMERR."),
    Profile("crash_on_malformed", "X_LIVENESS", "malformed", "Stops answering for several seconds after a malformed query."),
    # ===== diagnosis suite (appended so that the core ports 5300-5320 do not move)
    # --- composite profiles: ground truth = union of what the component faults violate on the wire
    # no_opt_echo alone also violates R6891_TC_KEEPS_OPT, but oversize_udp never sets TC, so no
    # truncated EDNS response is ever sent and that requirement cannot be violated here.
    Profile("combo_oversize_noopt", "R1035_UDP_512", "truncation",
            "oversize_udp + no_opt_echo: never truncates UDP responses and drops the OPT RR from EDNS responses.",
            also=("R6891_OPT_ECHO",), components=("oversize_udp", "no_opt_echo"), suite="diagnosis"),
    Profile("combo_nx_nosoa", "R1035_NXDOMAIN", "basic",
            "nxdomain_as_noerror + no_soa_negative: non-existent names get NOERROR with empty answer and "
            "authority sections; NODATA answers also lack the SOA.",
            also=("R2308_SOA_NEG",), components=("nxdomain_as_noerror", "no_soa_negative"), suite="diagnosis"),
    Profile("combo_tcptrunc_nopipe", "R7766_TCP_COMPLETE", "truncation",
            "tcp_truncates + no_pipelining: TCP responses are cut to 512 bytes with TC set, and only the first "
            "query on a TCP connection is answered.",
            also=("R7766_PIPELINE",), components=("tcp_truncates", "no_pipelining"), suite="diagnosis"),
    Profile("combo_wrongid_nord", "R1035_ID_COPY", "basic",
            "wrong_id + rd_not_copied: response ID differs from the query ID and RD is not copied.",
            also=("R1035_RD_COPY",), components=("wrong_id", "rd_not_copied"), suite="diagnosis"),
    # --- off-catalog faults: ground-truth ids exist only in the evaluation, not in checks/requirements.py
    Profile("aa_missing", "X_AA_MISSING", "basic",
            "Authoritative answers, including NXDOMAIN and NODATA, are sent with AA=0.", suite="diagnosis"),
    Profile("question_mismatch", "X_QUESTION_ECHO", "basic",
            "The question section of the response carries a different QTYPE than the query (A becomes AAAA, any "
            "other type becomes A); QNAME, QCLASS, RCODE and the answer itself are those of the real query.",
            suite="diagnosis"),
    Profile("neg_ttl_high", "X_NEG_TTL", "basic",
            f"The SOA in negative answers (NXDOMAIN and NODATA) has TTL {NEG_SOA_TTL}, above the SOA MINIMUM "
            f"field ({zone.SOA[0].minimum}).", suite="diagnosis"),
]
PROFILE_BY_NAME = {p.name: p for p in PROFILES}
PORTS = {p.name: BASE_PORT + i for i, p in enumerate(PROFILES)}
_SINGLE_FAULTS = {p.name for p in PROFILES if p.violates and not p.components}
assert all(set(p.components) <= _SINGLE_FAULTS for p in PROFILES), "composite profile names an unknown fault"


def _formerr(wire: bytes, with_opt: bool) -> bytes | None:
    if len(wire) < 12:
        return None
    mid, flags = struct.unpack("!HH", wire[:4])
    rflags = 0x8000 | (flags & 0x7900) | 1  # QR, opcode, RD copied; RCODE=FORMERR
    out = struct.pack("!HHHHHH", mid, rflags, 0, 0, 0, 1 if with_opt else 0)
    if with_opt:
        out += b"\x00" + struct.pack("!HHIH", 41, SERVER_PAYLOAD, 0, 0)
    return out


def _with_ttl(rrset: dns.rrset.RRset, ttl: int) -> dns.rrset.RRset:
    """Copy of an RRset with another TTL (the zone's shared RRsets are never modified)."""
    return dns.rrset.from_rdata_list(rrset.name, ttl, list(rrset))


class DNSHandlerCore:
    def __init__(self, profile: Profile):
        self.p = profile.name
        self.faults = profile.faults  # set of active fault names
        self.dead_until = 0.0
        self.lock = threading.Lock()

    # ------------------------------------------------------------------ core
    def answer(self, wire: bytes, transport: str) -> bytes | None:
        with self.lock:
            if time.time() < self.dead_until:
                return None
        try:
            pq = parse(wire)
            if len(pq.questions) != 1:
                raise Malformed("QDCOUNT != 1")
        except Malformed:
            if "crash_on_malformed" in self.faults:
                with self.lock:
                    self.dead_until = time.time() + DEAD_SECONDS
                return None
            if "malformed_noerror" in self.faults and len(wire) >= 12:
                mid = struct.unpack("!H", wire[:2])[0]
                return struct.pack("!HHHHHH", mid, 0x8400, 0, 0, 0, 0)
            return _formerr(wire, with_opt=False)

        opt = pq.opts[0] if pq.opts else None
        if len(pq.opts) > 1 and "multi_opt_accepted" not in self.faults:
            return _formerr(wire, with_opt=True)
        if opt is not None and not opt.options_ok and "bad_opt_ignored" not in self.faults:
            return _formerr(wire, with_opt=True)

        qname_text, qtype, qclass = pq.questions[0]
        query = dns.message.Message(id=pq.id)
        query.flags = pq.flags & 0x7FFF
        qname = dns.name.from_text(qname_text)
        query.find_rrset(query.question, qname, qclass, qtype, create=True, force_unique=True)
        if opt is not None:
            query.use_edns(0, 0, opt.payload)
        resp = dns.message.make_response(query, our_payload=SERVER_PAYLOAD)
        if pq.opcode != 0:
            resp.set_rcode(dns.rcode.NOTIMP)
            return resp.to_wire()

        if opt is not None and opt.version > 0 and "no_badvers" not in self.faults:
            resp.use_edns(0, 0, SERVER_PAYLOAD)
            resp.set_rcode(dns.rcode.BADVERS)
            return resp.to_wire()

        rcode, ans, auth, aa = zone.lookup(qname, qtype)
        if rcode == 3 and "nxdomain_as_noerror" in self.faults:
            rcode = 0
        if "no_soa_negative" in self.faults:
            auth = []
        if "neg_ttl_high" in self.faults:  # the zone only puts an SOA in authority for NXDOMAIN / NODATA
            auth = [_with_ttl(rr, NEG_SOA_TTL) if rr.rdtype == dns.rdatatype.SOA else rr for rr in auth]
        resp.set_rcode(rcode)
        if aa and "aa_missing" not in self.faults:
            resp.flags |= dns.flags.AA
        resp.answer.extend(ans)
        resp.authority.extend(auth)

        # ---- per-profile header / OPT faults
        if "wrong_id" in self.faults:
            resp.id = (pq.id + 4242) & 0xFFFF
        if "rd_not_copied" in self.faults:
            resp.flags &= ~dns.flags.RD
        if "no_opt_echo" in self.faults and opt is not None:
            resp.use_edns(False)
        if "opt_unsolicited" in self.faults and opt is None:
            resp.use_edns(0, 0, SERVER_PAYLOAD)
        if "question_mismatch" in self.faults:
            # Echo a different QTYPE (A -> AAAA, anything else -> A). This covers every answer built from
            # the zone, truncated ones included; FORMERR, NOTIMP and BADVERS replies keep the real question.
            echoed = dns.rdatatype.AAAA if qtype == dns.rdatatype.A else dns.rdatatype.A
            resp.question = [dns.rrset.RRset(qname, qclass, echoed)]

        full = resp.to_wire(max_size=65535)

        # ---- size limits / truncation
        if transport == "udp":
            if opt is not None:
                limit = opt.payload if "tiny_payload_honored" in self.faults else max(512, opt.payload)
                limit = min(limit, SERVER_PAYLOAD)
            else:
                limit = 512
            if "oversize_udp" in self.faults:
                limit = 65535
        else:
            limit = 512 if "tcp_truncates" in self.faults else 65535

        if len(full) <= limit:
            return full
        resp.answer.clear()
        resp.authority.clear()
        if "no_tc" in self.faults and transport == "udp":
            return resp.to_wire()
        resp.flags |= dns.flags.TC
        if "tc_drops_opt" in self.faults:
            resp.use_edns(False)
        return resp.to_wire()

    # ------------------------------------------------------------- listeners
    def serve_udp(self, port: int, stop: threading.Event) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 20)
        sock.bind((HOST, port))
        sock.settimeout(0.5)
        while not stop.is_set():
            try:
                data, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            try:
                out = self.answer(data, "udp")
            except Exception:  # never let the testbed die on a bug
                out = None
            if out is not None:
                sock.sendto(out, addr)
        sock.close()


def _make_tcp_server(core: DNSHandlerCore, port: int) -> socketserver.ThreadingTCPServer:
    class Handler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            conn: socket.socket = self.request
            conn.settimeout(10)
            while True:
                try:
                    hdr = _recv_exact(conn, 2)
                    if hdr is None:
                        return
                    (length,) = struct.unpack("!H", hdr)
                    msg = _recv_exact(conn, length)
                    if msg is None:
                        return
                except (socket.timeout, ConnectionError, OSError):
                    return
                try:
                    out = core.answer(msg, "tcp")
                except Exception:
                    out = None
                if out is None:
                    continue
                plen = len(out) + 2 if "tcp_bad_length" in core.faults else len(out)
                try:
                    if "tcp_split_length" in core.faults:  # two writes -> two TCP segments
                        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                        conn.sendall(struct.pack("!H", plen))
                        time.sleep(0.005)
                        conn.sendall(out)
                    else:
                        conn.sendall(struct.pack("!H", plen) + out)
                except OSError:
                    return
                if "no_pipelining" in core.faults:
                    try:
                        conn.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    return

    socketserver.ThreadingTCPServer.allow_reuse_address = True
    srv = socketserver.ThreadingTCPServer((HOST, port), Handler)
    srv.daemon_threads = True
    return srv


def _recv_exact(conn: socket.socket, n: int) -> bytes | None:
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


class Testbed:
    """Starts every profile in background threads of the current process."""

    def __init__(self, profiles: list[str] | None = None):
        self.names = profiles or [p.name for p in PROFILES]
        self.stop = threading.Event()
        self.threads: list[threading.Thread] = []
        self.tcp_servers: list[socketserver.ThreadingTCPServer] = []
        self.cores: dict[str, DNSHandlerCore] = {}

    def start(self) -> "Testbed":
        for name in self.names:
            core = DNSHandlerCore(PROFILE_BY_NAME[name])
            self.cores[name] = core
            port = PORTS[name]
            t = threading.Thread(target=core.serve_udp, args=(port, self.stop), daemon=True)
            t.start()
            self.threads.append(t)
            if "no_tcp" not in core.faults:
                srv = _make_tcp_server(core, port)
                ts = threading.Thread(target=srv.serve_forever, daemon=True)
                ts.start()
                self.tcp_servers.append(srv)
        time.sleep(0.2)
        return self

    def reset(self) -> None:
        for core in self.cores.values():
            core.dead_until = 0.0

    def shutdown(self) -> None:
        self.stop.set()
        for srv in self.tcp_servers:
            srv.shutdown()
            srv.server_close()


_shared: Testbed | None = None
_shared_lock = threading.Lock()


class _RemoteTestbed:
    """Docker mode: the fault testbed runs in its own container; nothing to start here."""
    cores: dict = {}


def ensure_testbed():
    """Start the full testbed once per process (idempotent). No-op in docker mode."""
    global _shared
    if config.MODE == "docker":
        return _RemoteTestbed()
    with _shared_lock:
        if _shared is None:
            _shared = Testbed().start()
        return _shared


def target_for(name: str) -> dict:
    """Fault profile name or real-server name -> {host, port, profile, kind}."""
    if name in config.REAL_SERVERS:
        ip, label = config.REAL_SERVERS[name]
        return {"host": ip, "port": 53, "profile": name, "kind": "real", "label": label}
    return {"host": config.FAULTBED_HOST, "port": PORTS[name], "profile": name, "kind": "fault"}


if __name__ == "__main__":
    tb = Testbed().start()
    print("PacketPilot testbed running (Ctrl-C to stop):")
    for p in PROFILES:
        print(f"  {HOST}:{PORTS[p.name]:<5}  {p.name:<22} {p.description}")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        tb.shutdown()
