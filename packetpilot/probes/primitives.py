"""Controlled probe primitives.

The LLM never writes or executes free-form code: it emits typed `Probe` specs
which are validated here, rendered into equivalent dnspython code for the
report, and executed by a deterministic client that records the exact wire
bytes sent and received.
"""
from __future__ import annotations

import random
import socket
import struct
import time
from typing import Literal, Optional

import dns.message
import dns.rdatatype
from pydantic import BaseModel, Field, field_validator

from .. import config
from ..dnswire import Malformed, RCODE_NAMES, TYPE_NAMES, opt_rr, parse, set_counts
UDP_TIMEOUT = 2.0
TCP_TIMEOUT = 2.0

Malformation = Literal["none", "short_header", "bad_label_length", "qdcount_mismatch",
                       "two_opt", "bad_option_length"]


class Probe(BaseModel):
    id: str = Field(description="short unique id, e.g. p1")
    purpose: str = Field(default="", description="why this probe is needed")
    transport: Literal["udp", "tcp"] = "udp"
    qname: str = "www.pp.test."
    qtype: str = "A"
    rd: bool = True
    edns: bool = False
    edns_version: int = Field(default=0, ge=0, le=255)
    payload: int = Field(default=1232, ge=0, le=65535)
    do_bit: bool = False
    malformation: Malformation = "none"
    pipeline: int = Field(default=1, ge=1, le=5, description="TCP only: queries sent back-to-back on one connection")
    expect_nonexistent: bool = Field(default=False, description="true if qname is believed not to exist")

    @field_validator("qname")
    @classmethod
    def _fqdn(cls, v: str) -> str:
        v = v.strip()
        return v if v.endswith(".") else v + "."

    @field_validator("qtype")
    @classmethod
    def _qtype(cls, v: str) -> str:
        v = v.strip().upper()
        try:
            dns.rdatatype.from_text(v)
        except Exception:
            raise ValueError(f"unknown qtype {v!r}")
        return v

    @property
    def wellformed(self) -> bool:
        return self.malformation == "none"


def build_query(p: Probe, qid: int) -> bytes:
    q = dns.message.make_query(p.qname, p.qtype, id=qid, use_edns=False)
    if not p.rd:
        q.flags &= ~0x0100
    wire = q.to_wire()
    if p.edns or p.malformation in ("two_opt", "bad_option_length"):
        rdata = b""
        if p.malformation == "bad_option_length":
            # unknown option (code 65001) claiming 20 bytes of data but carrying only 8
            rdata = struct.pack("!HH", 65001, 20) + bytes(range(8))
        wire = set_counts(wire, ar=1) + opt_rr(p.payload if p.edns else 1232, p.edns_version, p.do_bit, rdata=rdata)
        if p.malformation == "two_opt":
            wire = set_counts(wire, ar=2) + opt_rr(p.payload if p.edns else 1232, p.edns_version, p.do_bit)
    if p.malformation == "short_header":
        wire = wire[:7]
    elif p.malformation == "bad_label_length":
        wire = wire[:12] + bytes([63]) + wire[13:]
    elif p.malformation == "qdcount_mismatch":
        wire = set_counts(wire, qd=2)
    return wire


def render_code(p: Probe, host: str, port: int) -> str:
    """Equivalent, human-readable dnspython snippet (for the report)."""
    lines = [f"# {p.id}: {p.purpose}".rstrip(), "import dns.message, dns.query",
             f"q = dns.message.make_query({p.qname!r}, {p.qtype!r}" +
             (f", use_edns={p.edns_version}, payload={p.payload}, want_dnssec={p.do_bit}" if p.edns else "") + ")"]
    if not p.rd:
        lines.append("q.flags &= ~dns.flags.RD")
    if p.malformation != "none":
        lines.append(f"wire = mutate(q.to_wire(), {p.malformation!r})  # PacketPilot malformation primitive")
    call = "dns.query.tcp" if p.transport == "tcp" else "dns.query.udp"
    if p.transport == "tcp" and p.pipeline > 1:
        lines.append(f"# send {p.pipeline} queries back-to-back on one TCP connection")
    lines.append(f"r = {call}(q, {host!r}, port={port}, timeout=2)")
    return "\n".join(lines)


def summarize_response(wire: bytes, query_id: int, query_rd: bool, query_q: tuple[str, str] | None = None) -> dict:
    out: dict = {"len": len(wire)}
    if len(wire) < 12:
        out["parse_error"] = "short message"
        return out
    mid, flags = struct.unpack("!HH", wire[:4])
    out.update({"id": mid, "id_matches": mid == query_id, "qr": bool(flags & 0x8000),
                "opcode": (flags >> 11) & 0xF, "aa": bool(flags & 0x400), "tc": bool(flags & 0x200),
                "rd": bool(flags & 0x100), "ra": bool(flags & 0x80), "rd_copied": bool(flags & 0x100) == query_rd,
                "rcode": flags & 0xF})
    try:
        m = parse(wire)
        out.update({"qdcount": m.qdcount, "ancount": m.ancount, "nscount": m.nscount, "arcount": m.arcount,
                    "rcode": m.rcode, "opt_present": bool(m.opts), "opt_count": len(m.opts),
                    "answer_types": sorted({TYPE_NAMES.get(r["type"], str(r["type"])) for r in m.answers}),
                    "answer_rdata_bytes": sum(r["rdlen"] for r in m.answers),
                    "authority_types": sorted({TYPE_NAMES.get(r["type"], str(r["type"])) for r in m.authority}),
                    "question": [f"{n} {TYPE_NAMES.get(t, t)}" for n, t, _ in m.questions],
                    "trailing_bytes": m.trailing})
        if m.opts:
            o = m.opts[0]
            out.update({"opt_version": o.version, "opt_payload": o.payload, "opt_ext_rcode": o.ext_rcode})
        # Extra measurements (TTLs, SOA MINIMUM, question echo) used by the agent.
        out["answer_ttls"] = sorted({r["ttl"] for r in m.answers})
        soa = next((r for r in m.authority if r["type"] == 6 and len(r["rdata"]) >= 20), None)
        if soa is not None:
            out["soa_ttl"] = soa["ttl"]
            out["soa_minimum"] = struct.unpack("!I", soa["rdata"][-4:])[0]
        if query_q is not None:
            want = (query_q[0].rstrip(".").lower(), int(dns.rdatatype.from_text(query_q[1])))
            got = [(str(n).rstrip(".").lower(), int(t)) for n, t, _ in m.questions]
            out["question_matches"] = got == [want]
    except Malformed as e:
        out["parse_error"] = str(e)
    out["rcode_name"] = RCODE_NAMES.get(out["rcode"], str(out["rcode"]))
    return out


def _check_target(host: str) -> None:
    """Safety: probes may only reach the authorized testbed networks."""
    if not config.host_allowed(host):
        raise PermissionError(f"target {host} is not in the authorized testbed allowlist")


def execute(p: Probe, host: str, port: int) -> dict:
    """Run one probe; return an observation with wire-level evidence."""
    _check_target(host)
    t0 = time.time()
    obs: dict = {"probe_id": p.id, "probe": p.model_dump(), "target": f"{host}:{port}",
                 "exchanges": [], "responses": [], "status": "ok"}
    ids = [random.randint(1, 0xFFFF) for _ in range(p.pipeline if p.transport == "tcp" else 1)]
    queries = [build_query(p, qid) for qid in ids]
    obs["query_ids"] = ids
    obs["sent_len"] = len(queries[0])
    if p.transport == "udp":
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(UDP_TIMEOUT)
        sock.bind(("", 0))
        sport = sock.getsockname()[1]
        obs["udp_sport"] = sport
        try:
            sock.sendto(queries[0], (host, port))
            obs["exchanges"].append({"dir": "out", "t": time.time(), "data": queries[0].hex(), "sport": sport})
            data, _ = sock.recvfrom(65535)
            obs["exchanges"].append({"dir": "in", "t": time.time(), "data": data.hex(), "sport": sport})
            obs["responses"].append(summarize_response(data, ids[0], p.rd, (p.qname, p.qtype)))
        except socket.timeout:
            obs["status"] = "timeout"
        finally:
            sock.close()
    else:
        _tcp_exchange(p, host, port, queries, ids, obs)
    obs["elapsed_ms"] = round((time.time() - t0) * 1000, 1)
    return obs


def _tcp_exchange(p: Probe, host: str, port: int, queries: list[bytes], ids: list[int], obs: dict) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(TCP_TIMEOUT)
    try:
        sock.connect((host, port))
    except ConnectionRefusedError:
        obs["status"] = "refused"
        sock.close()
        return
    except socket.timeout:
        obs["status"] = "connect_timeout"
        sock.close()
        return
    sport = sock.getsockname()[1]
    obs["tcp_sport"] = sport
    try:
        for q in queries:  # pipelined: do not wait for replies in between
            framed = struct.pack("!H", len(q)) + q
            sock.sendall(framed)
            obs["exchanges"].append({"dir": "out", "t": time.time(), "data": framed.hex(), "sport": sport})
        buf = b""
        for _ in queries:
            hdr = _recv_n(sock, 2, buf)
            if hdr is None:
                obs["status"] = "closed" if not obs["responses"] else "closed_early"
                break
            declared = struct.unpack("!H", hdr[:2])[0]
            body = _recv_upto(sock, declared)
            framed = hdr + body
            obs["exchanges"].append({"dir": "in", "t": time.time(), "data": framed.hex(), "sport": sport})
            r = summarize_response(body, _match_id(body, ids), p.rd, (p.qname, p.qtype))
            r["tcp_declared_len"] = declared
            r["tcp_received_len"] = len(body)
            # The prefix must equal the DNS message length: no missing bytes and no
            # trailing bytes after the parsed message (which would swallow the next frame).
            r["tcp_length_ok"] = declared == len(body) and r.get("trailing_bytes", 0) == 0 and "parse_error" not in r
            obs["responses"].append(r)
            if not r["tcp_length_ok"]:
                obs["status"] = "length_mismatch"
                break
        if obs["status"] == "ok" and len(obs["responses"]) < len(queries):
            obs["status"] = "closed_early"
    except socket.timeout:
        obs["status"] = "timeout" if not obs["responses"] else "partial_timeout"
    finally:
        sock.close()


def _match_id(body: bytes, ids: list[int]) -> int:
    if len(body) >= 2:
        mid = struct.unpack("!H", body[:2])[0]
        if mid in ids:
            return mid
    return ids[0]


def _recv_n(sock: socket.socket, n: int, _buf: bytes) -> bytes | None:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            return None
        data += chunk
    return data


def _recv_upto(sock: socket.socket, n: int) -> bytes:
    """Read up to n bytes; on timeout return what arrived (length-field mismatch evidence)."""
    data = b""
    sock.settimeout(1.0)
    try:
        while len(data) < n:
            chunk = sock.recv(n - len(data))
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    sock.settimeout(TCP_TIMEOUT)
    return data


def compact(obs: dict) -> dict:
    """Observation without raw bytes, for LLM prompts and tables."""
    p = obs["probe"]
    desc = {k: p[k] for k in ("transport", "qname", "qtype", "rd", "edns") if k in p}
    if p.get("edns"):
        desc.update(edns_version=p["edns_version"], payload=p["payload"])
    if p.get("malformation", "none") != "none":
        desc["malformation"] = p["malformation"]
    if p.get("pipeline", 1) > 1:
        desc["pipeline"] = p["pipeline"]
    if p.get("expect_nonexistent"):
        desc["expect_nonexistent"] = True
    keep = ("len", "id_matches", "qr", "aa", "tc", "rd", "rcode_name", "ancount", "answer_rdata_bytes", "authority_types",
            "opt_present", "opt_count", "opt_version", "opt_payload", "tcp_declared_len", "tcp_received_len",
            "parse_error")
    out = {"probe_id": obs["probe_id"], "probe": desc, "status": obs["status"],
           "responses": [{k: r[k] for k in keep if k in r} for r in obs["responses"]]}
    w = obs.get("wire")
    if w:
        out["wire"] = {k: v for k, v in w.items() if k in ("ip_fragments", "df", "syn_ack", "rst_from_server",
                                                            "server_data_segments", "len_prefix_alone", "wire_matches_socket")}
    return out


def execute_batch(probes: list[Probe], host: str, port: int) -> tuple[list[dict], str | None, str | None]:
    """Run probes in order. In capture mode, wrap the batch in a tcpdump capture and
    annotate every observation with wire-level evidence. Returns (observations, pcap, error)."""
    from .capture import WireCapture, annotate
    _check_target(host)
    if not config.CAPTURE:
        return [execute(p, host, port) for p in probes], None, None
    with WireCapture(host, port) as cap:
        obs = [execute(p, host, port) for p in probes]
    if cap.error:
        return obs, None, cap.error
    annotate(obs, cap.path, host)
    return obs, cap.path, None
