"""Measurement facts for the agent.

Code measures, the LLM judges. This module turns raw observations into a flat
dictionary of measured values addressed by stable paths (``p2.r0.tc``), renders
them for prompts, computes static facts about planned probes for the Auditor,
and checks that evidence cited by the LLM matches what was measured.
Nothing here decides whether a server is compliant.
"""
from __future__ import annotations

import json
import re
from typing import Any

from ..probes.primitives import Probe, build_query
from ..testbed.zone import HINTS

PROBE_KEYS = ("transport", "qname", "qtype", "rd", "edns", "edns_version", "payload", "do_bit", "malformation", "pipeline")
RESP_KEYS = ("len", "id_matches", "qr", "opcode", "aa", "tc", "rd", "ra", "rd_copied", "rcode_name", "qdcount",
             "ancount", "nscount", "arcount", "question_matches", "answer_types", "authority_types", "answer_ttls",
             "soa_ttl", "soa_minimum", "opt_present", "opt_count", "opt_version", "opt_payload", "opt_ext_rcode",
             "trailing_bytes", "tcp_declared_len", "tcp_received_len", "tcp_length_ok", "parse_error")
WIRE_KEYS = ("ip_fragments", "df", "syn_ack", "rst_from_server", "server_data_segments", "len_prefix_alone",
             "wire_matches_socket")


# --------------------------------------------------------------- flattening
def probe_params(p: dict) -> dict:
    out = {k: p[k] for k in ("transport", "qname", "qtype", "rd", "edns") if k in p}
    if p.get("edns"):
        out.update(edns_version=p.get("edns_version", 0), payload=p.get("payload"), do_bit=p.get("do_bit", False))
    if p.get("malformation", "none") != "none":
        out["malformation"] = p["malformation"]
    if p.get("pipeline", 1) > 1:
        out["pipeline"] = p["pipeline"]
    return out


def flatten(observations: list[dict]) -> dict[str, Any]:
    facts: dict[str, Any] = {}
    for o in observations:
        pid, p = o["probe_id"], o["probe"]
        for k, v in probe_params(p).items():
            facts[f"{pid}.q.{k}"] = v
        facts[f"{pid}.status"] = o.get("status")
        facts[f"{pid}.sent_len"] = o.get("sent_len")
        facts[f"{pid}.n_responses"] = len(o.get("responses") or [])
        for i, r in enumerate(o.get("responses") or []):
            for k in RESP_KEYS:
                if k in r:
                    facts[f"{pid}.r{i}.{k}"] = r[k]
            if "len" in r:
                facts[f"{pid}.r{i}.len_gt_512"] = r["len"] > 512
                if p.get("edns"):
                    facts[f"{pid}.r{i}.len_gt_payload"] = r["len"] > p.get("payload", 0)
        for k, v in (o.get("wire") or {}).items():
            if k in WIRE_KEYS:
                facts[f"{pid}.wire.{k}"] = v
    return facts


def _fmt(v: Any) -> str:
    return json.dumps(v, separators=(",", ":")) if not isinstance(v, str) else v


def render(observations: list[dict]) -> str:
    """One block per probe: the query, then one line per response (path prefix + key=value)."""
    lines = []
    for o in observations:
        pid = o["probe_id"]
        q = " ".join(f"{k}={_fmt(v)}" for k, v in probe_params(o["probe"]).items())
        lines.append(f"{pid} [round {o.get('round', '?')}] query: {q} | {pid}.status={o.get('status')} "
                     f"{pid}.n_responses={len(o.get('responses') or [])} purpose: {o['probe'].get('purpose', '')}")
        flat = flatten([o])
        for i, _ in enumerate(o.get("responses") or []):
            pre = f"{pid}.r{i}."
            kv = " ".join(f"{k[len(pre):]}={_fmt(v)}" for k, v in flat.items() if k.startswith(pre))
            lines.append(f"  {pid}.r{i}: {kv}")
        w = " ".join(f"{k.split('.', 2)[2]}={_fmt(v)}" for k, v in flat.items() if k.startswith(f"{pid}.wire."))
        if w:
            lines.append(f"  {pid}.wire: {w}")
    return "\n".join(lines)


# ------------------------------------------------------------- static facts
_SIZE = {"small": 60, "medium": 380, "big": 1800, "huge": 6400}


def _known_names() -> set[str]:
    return set(HINTS["names"])


def expected_answer(p: Probe) -> dict:
    """What the zone hints say about this question (the agent's own knowledge, not the server's)."""
    name = p.qname.lower()
    if name not in _known_names():
        return {"name_exists": False, "expected_response_bytes": "about 100 (negative answer with SOA)"}
    label = name.split(".")[0]
    if label in _SIZE and p.qtype == "TXT":
        return {"name_exists": True, "expected_response_bytes": _SIZE[label]}
    if label == "www" and p.qtype in ("A", "AAAA"):
        return {"name_exists": True, "expected_response_bytes": 60}
    return {"name_exists": True, "expected_response_bytes": "about 100 (NODATA: name exists, type has no records)"}


def static_facts(probes: list[dict]) -> list[dict]:
    out = []
    for pd in probes:
        p = Probe(**pd)
        exp = expected_answer(p)
        f = {"probe_id": p.id, **probe_params(pd), "query_bytes": len(build_query(p, 1)), **exp}
        size = exp["expected_response_bytes"]
        if isinstance(size, int) and p.malformation == "none":
            f["answer_exceeds_512"] = size > 512
            if p.edns:
                f["answer_exceeds_advertised_payload"] = size > p.payload
        if p.malformation != "none":
            f["note"] = "malformed query: a compliant server is expected to answer FORMERR or drop it"
        out.append(f)
    return out


# ---------------------------------------------------------------- grounding
def _norm(v: Any) -> Any:
    if isinstance(v, bool) or v is None:
        return v
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, (list, tuple)):
        return sorted(str(_norm(x)).upper() for x in v)
    s = str(v).strip()
    low = s.lower()
    if low in ("true", "false"):
        return low == "true"
    if low in ("none", "null"):
        return None
    try:
        return float(s)
    except ValueError:
        pass
    if s.startswith("["):
        try:
            return _norm(json.loads(s))
        except ValueError:
            pass
    return s.upper()


_PATH_RE = re.compile(r"^p\d+\.(?:q\.\w+|status|sent_len|n_responses|r\d+\.\w+|wire\.\w+)$")


def check_evidence(evidence: list[dict], facts: dict[str, Any]) -> list[str]:
    """Return a list of mismatches (empty = every cited value equals the measured value)."""
    problems = []
    if not evidence:
        return ["no evidence cited"]
    for e in evidence:
        if not isinstance(e, dict):
            problems.append(f"malformed evidence item {e!r}")
            continue
        path = str(e.get("path", "")).strip()
        if not _PATH_RE.match(path) or path not in facts:
            problems.append(f"{path or '?'}: no such measured fact")
            continue
        if _norm(e.get("value")) != _norm(facts[path]):
            problems.append(f"{path}: cited {e.get('value')!r} but measured {facts[path]!r}")
    return problems
