"""PacketPilot agent: a six-role diagnosis loop (see DESIGN_v2.md).

    Planner -> Probe Generator <-> Auditor -> Probe Executor -> Verifier -> (Planner | Probe Generator | Reporter)

Every decision is made by an LLM role. Code only measures (probes, capture, facts) and guards: it validates
schemas, verifies RFC quotes and cited evidence, enforces budgets and applies the routing rule.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph

from .. import config, llm
from ..checks.requirements import REQ
from ..probes.capture import merge_for_run
from ..probes.pcap import write_pcap
from ..probes.primitives import Probe, execute_batch, render_code
from ..rfc.chunks import get_chunk_index, render_chunks
from ..rfc.retriever import get_index
from ..testbed.zone import HINTS
from . import facts as F
from . import prompts as P

RUNS_DIR = Path(__file__).resolve().parents[2] / "runs"
CAPTURE_NOTE = ("All probes are captured on the wire (tcpdump), so transport-level behaviour such as IP fragmentation, "
                "TCP segmentation of the length prefix and TCP resets is observable.")
MAX_ROUNDS = 3            # diagnosis rounds (a revise or evidence round counts as one)
MAX_REWORKS = 2           # auditor rejections per round before the approved part runs anyway
MAX_HYPS = 6              # hypotheses per planning step
MAX_INITIAL_PROBES = 10
MAX_ROUND_PROBES = 6
MAX_LLM_CALLS = 24
MAX_SECONDS = 300
MAX_CHUNKS = 16

STATUSES = ("confirmed", "refuted", "inconclusive", "untested", "not_applicable")
SEVERITIES = ("must_violation", "definition_violation", "should_deviation", "robustness", "allowed_variation",
              "unclassified")
PROBLEM_SEVERITIES = ("must_violation", "definition_violation", "should_deviation", "robustness")


class AgentState(TypedDict, total=False):
    objective: str
    target: dict
    with_report: bool
    max_rounds: int
    started: float
    round: int
    next: str
    intent: dict
    retrieval: dict
    hypotheses: list[dict]
    to_test: list[str]
    evidence_retried: list[str]
    plan: dict
    audit_rounds: int
    tests: list[dict]
    pending: list[dict]
    observations: list[dict]
    anomalies: list[dict]
    allowed: list[dict]
    unexplained: list[str]
    progress: str
    findings: list[dict]
    verdict: str
    report: str
    rejected: list[dict]
    trace: list[dict]
    usage: dict
    probe_stats: dict
    stop_reason: str
    wire_pcaps: list[str]


# ----------------------------------------------------------------- helpers
_SEC_RE = re.compile(r"(\d+(?:\.\d+)*)")


def _rfc(v: Any) -> str:
    m = re.search(r"\d{3,4}", str(v or ""))
    return m.group(0) if m else ""


def _sec(v: Any) -> str:
    """Normalise a section label such as '4.2.2 TCP usage (part 1/1)' or '§4.2.2.' to '4.2.2'."""
    m = _SEC_RE.search(str(v or "").replace("§", " "))
    return m.group(1) if m else ""


def _event(state: AgentState, node: str, title: str, detail: Any = None) -> list[dict]:
    return (state.get("trace") or []) + [{"t": time.time(), "node": node, "title": title, "detail": detail}]


def _names() -> str:
    return "\n".join(f"  - {n}: {d}" for n, d in HINTS["names"].items())


def _tags() -> str:
    return "\n".join(f"  - {r.id}: {r.summary}" for r in REQ.values())


def _target_str(state: AgentState) -> str:
    t = state["target"]
    return f"{t['host']}:{t['port']}"


def _budget_left(state: AgentState, reserve: int = 0) -> bool:
    calls = (state.get("usage") or {}).get("llm_calls", 0)
    return calls + reserve < MAX_LLM_CALLS and time.time() - state.get("started", time.time()) < MAX_SECONDS


def _merge_chunks(old: list[dict], new: list[dict]) -> list[dict]:
    seen = {(c["rfc"], c["section"], c["part"]) for c in old}
    out = list(old)
    for c in new:
        k = (c["rfc"], c["section"], c["part"])
        if k not in seen:
            seen.add(k)
            out.append(c)
    return out


def _hyp_text(hyps: list[dict], with_status: bool = False) -> str:
    out = []
    for h in hyps:
        d = {"id": h["id"], "statement": h["statement"],
             "rfc_basis": [{k: b[k] for k in ("rfc", "section", "strength", "quote")} for b in h["rfc_basis"] if b.get("verified")],
             "predictions": h["predictions"]}
        if h.get("audit_note"):
            d["audit_note"] = h["audit_note"]
        if with_status:
            d["status"] = h.get("status")
            if h.get("status_reason"):
                d["reason"] = h["status_reason"]
        out.append(json.dumps(d, ensure_ascii=False))
    return "\n".join(out) or "(none)"


def _ground_hypotheses(raw: list, start: int, round_no: int, from_anomalies: list[str]) -> tuple[list[dict], list[dict]]:
    """Guard: keep only hypotheses with at least one verbatim-verified quote and a discriminating prediction."""
    ix = get_index()
    kept, rejected = [], []
    for item in (raw or [])[:MAX_HYPS]:
        if not isinstance(item, dict):
            continue
        basis = []
        for b in item.get("rfc_basis") or []:
            if not isinstance(b, dict):
                continue
            rfc, sec = _rfc(b.get("rfc")), _sec(b.get("section"))
            v = ix.verify_quote(rfc, sec, str(b.get("quote", "")))
            basis.append({"rfc": rfc, "section": sec, "quote": str(b.get("quote", "")),
                          "strength": str(b.get("strength", "")), "verified": v["ok"], "verification": v["reason"]})
        preds = [p for p in item.get("predictions") or [] if isinstance(p, dict)
                 and str(p.get("if_fault", "")).strip() and str(p.get("if_fault", "")).strip() != str(p.get("if_compliant", "")).strip()]
        statement = str(item.get("statement", "")).strip()
        reason = None
        if not statement:
            reason = "empty statement"
        elif not any(b["verified"] for b in basis):
            reason = "no RFC quote verified: " + "; ".join(b["verification"] for b in basis)[:300] if basis else "no RFC basis given"
        elif not preds:
            reason = "no prediction that distinguishes a faulty from a compliant server"
        if reason:
            rejected.append({"kind": "hypothesis", "statement": statement, "reason": reason, "basis": basis})
            continue
        tag = item.get("catalog_tag")
        hid = f"H{start + len(kept)}"
        kept.append({"id": hid, "statement": statement, "rfc_basis": basis,
                     "predictions": [{k: str(p.get(k, "")) for k in ("condition", "if_fault", "if_compliant")} for p in preds],
                     "catalog_tag": tag if tag in REQ else None, "status": "proposed", "status_reason": "",
                     "origin": {"round": round_no, "from_anomalies": from_anomalies}})
    return kept, rejected


# ----------------------------------------------------------------- Planner
def planner(state: AgentState) -> dict:
    usage = dict(state.get("usage") or {})
    rnd = state.get("round", 0)
    ix = get_chunk_index()
    rejected = list(state.get("rejected") or [])
    if rnd == 0:
        intent = llm.chat_json(P.PLANNER_INTENT_SYSTEM, P.PLANNER_INTENT_USER.format(objective=state["objective"]), usage)
        if not intent.get("in_scope", True):
            return {"intent": intent, "usage": usage, "next": "reporter", "round": 1, "hypotheses": [],
                    "stop_reason": "request outside the supported scope", "verdict": "OUT OF SCOPE",
                    "findings": [], "trace": _event(state, "planner", "Request is out of scope", {"intent": intent})}
        queries = [str(q) for q in (intent.get("queries") or []) if str(q).strip()][:4] or [state["objective"]]
        chunks = ix.search_many(queries, k_each=4, limit=12)
        user = P.PLANNER_HYP_USER.format(
            objective=state["objective"], interpretation=intent.get("interpretation", ""),
            families=", ".join(intent.get("families") or []), zone=HINTS["zone"], names=_names(),
            nonexistent=HINTS["nonexistent_example"], chunks=render_chunks(chunks), tags=_tags())
        system = P.PLANNER_HYP_SYSTEM.format(max_hyps=MAX_HYPS)
        out = llm.chat_json(system, user, usage)
        hyps, rej = _ground_hypotheses(out.get("hypotheses"), 1, 1, [])
        if rej and len(hyps) < max(1, len(rej)):  # guard: most hypotheses ungrounded -> one retry with reasons
            fb = "\n\nYour previous hypotheses were rejected by code:\n" + "\n".join(f"- {r['statement'][:120]}: {r['reason']}" for r in rej)
            out = llm.chat_json(system, user + fb + "\nCopy quotes character for character from the passages.", usage)
            hyps2, rej2 = _ground_hypotheses(out.get("hypotheses"), 1, 1, [])
            if len(hyps2) >= len(hyps):
                hyps, rej = hyps2, rej + rej2
        rejected += rej
        retrieval = {"queries": queries, "chunks": chunks}
        detail = {"intent": intent, "queries": queries,
                  "retrieved": [f"RFC {c['rfc']} §{c['section']} {c['title']} ({c['part']}/{c['parts']})" for c in chunks],
                  "hypotheses": hyps, "rejected": rej}
        nxt = "generator" if hyps else "reporter"
        return {"intent": intent, "retrieval": retrieval, "hypotheses": hyps, "to_test": [h["id"] for h in hyps],
                "round": 1, "audit_rounds": 0, "usage": usage, "rejected": rejected, "next": nxt,
                **({} if hyps else {"stop_reason": "no grounded hypothesis could be formed",
                                    "verdict": "INCONCLUSIVE (no grounded hypothesis could be formed)"}),
                "trace": _event(state, "planner", f"Round 1 plan: {len(hyps)} hypotheses from {len(chunks)} RFC passages"
                                + (f", {len(rej)} rejected" if rej else ""), detail)}

    # ---- revise: explain the unexplained anomalies
    anomalies = {a["id"]: a for a in state.get("anomalies") or []}
    unexpl = [anomalies[i] for i in state.get("unexplained") or [] if i in anomalies]
    queries = [a["description"] for a in unexpl][:4]
    chunks = ix.search_many(queries, k_each=3, limit=10)
    for a in unexpl:
        if a.get("rfc") and a.get("section"):
            chunks = _merge_chunks(chunks, ix.section_chunks(a["rfc"], a["section"])[:2])
    hyps_all = list(state.get("hypotheses") or [])
    user = P.PLANNER_REVISE_USER.format(
        objective=state["objective"], hypotheses=_hyp_text(hyps_all, True),
        anomalies="\n".join(json.dumps({k: a[k] for k in ("id", "description", "evidence", "severity")}) for a in unexpl),
        facts=F.render(state.get("observations") or []), names=_names(), nonexistent=HINTS["nonexistent_example"],
        chunks=render_chunks(chunks), tags=_tags(), next_id=f"H{len(hyps_all) + 1}")
    out = llm.chat_json(P.PLANNER_REVISE_SYSTEM.format(max_hyps=MAX_HYPS), user, usage)
    new, rej = _ground_hypotheses(out.get("hypotheses"), len(hyps_all) + 1, rnd + 1, [a["id"] for a in unexpl])
    allowed = list(state.get("allowed") or [])
    gix = get_index()
    for av in out.get("allowed_variations") or []:
        if not isinstance(av, dict):
            continue
        v = gix.verify_quote(_rfc(av.get("rfc")), _sec(av.get("section")), str(av.get("quote", "")))
        a = anomalies.get(av.get("anomaly_id"))
        if v["ok"] and a:
            allowed.append({"description": a["description"], "evidence": a["evidence"], "rfc": _rfc(av.get("rfc")),
                            "section": _sec(av.get("section")), "quote": av.get("quote"), "reason": av.get("reason", "")})
        else:
            rej.append({"kind": "allowed_variation", "statement": str(av.get("reason", "")), "reason": v["reason"]})
    rejected += rej
    retrieval = dict(state.get("retrieval") or {})
    retrieval["queries"] = list(retrieval.get("queries") or []) + queries
    retrieval["chunks"] = _merge_chunks(list(retrieval.get("chunks") or []), chunks)
    detail = {"anomalies": [a["id"] for a in unexpl], "queries": queries,
              "retrieved": [f"RFC {c['rfc']} §{c['section']} {c['title']} ({c['part']}/{c['parts']})" for c in chunks],
              "hypotheses": new, "allowed": allowed[len(state.get("allowed") or []):], "rejected": rej,
              "notes": out.get("notes", "")}
    upd = {"hypotheses": hyps_all + new, "allowed": allowed, "retrieval": retrieval, "usage": usage,
           "rejected": rejected, "round": rnd + 1, "audit_rounds": 0, "to_test": [h["id"] for h in new],
           "trace": _event(state, "planner", f"Round {rnd + 1} revise: {len(new)} new hypotheses for "
                           f"{len(unexpl)} unexplained anomalies", detail)}
    if new:
        upd["next"] = "generator"
    else:
        upd["next"] = "verifier" if len(allowed) > len(state.get("allowed") or []) else "reporter"
        if upd["next"] == "reporter":
            upd["stop_reason"] = "planner found no new hypothesis for the unexplained anomalies"
    return upd


# --------------------------------------------------------- Probe Generator
def _validate_plan(raw_probes: list, raw_tests: list, state: AgentState, cap: int, hyp_ids: set[str]) -> tuple[list, list, dict]:
    stats = dict(state.get("probe_stats") or {"proposed": 0, "valid": 0, "invalid": 0, "errors": []})
    n = len(state.get("observations") or [])
    probes, id_map = [], {}
    for item in (raw_probes or [])[:cap]:
        stats["proposed"] += 1
        try:
            item = dict(item)
            old = str(item.get("id", ""))
            item["id"] = f"p{n + len(probes) + 1}"
            p = Probe(**item)
            probes.append(p.model_dump())
            id_map[old] = p.id
            stats["valid"] += 1
        except Exception as e:
            stats["invalid"] += 1
            stats["errors"] = (stats.get("errors") or [])[-9:] + [str(e).splitlines()[0][:200]]
    tests = []
    for t in raw_tests or []:
        if not isinstance(t, dict) or str(t.get("probe_id")) not in id_map or t.get("hypothesis_id") not in hyp_ids:
            continue
        try:
            pred = int(t.get("prediction", 0) or 0)
        except (TypeError, ValueError):
            pred = 0
        tests.append({"probe_id": id_map[str(t["probe_id"])], "hypothesis_id": t["hypothesis_id"], "prediction": pred,
                      "role": "control" if t.get("role") == "control" else "discriminating"})
    return probes, tests, stats


def _previous(state: AgentState) -> str:
    return "\n".join(f"{o['probe_id']}: " + " ".join(f"{k}={F._fmt(v)}" for k, v in F.probe_params(o["probe"]).items())
                     + f" -> status={o['status']}" for o in state.get("observations") or []) or "(none)"


def generator(state: AgentState) -> dict:
    if not _budget_left(state, reserve=4):
        return {"next": "reporter", "stop_reason": "LLM-call or time budget spent",
                "trace": _event(state, "generator", "Budget spent: skipping to the report")}
    usage = dict(state.get("usage") or {})
    hyps = [h for h in state.get("hypotheses") or [] if h["id"] in (state.get("to_test") or [])]
    cap = MAX_INITIAL_PROBES if not state.get("observations") else MAX_ROUND_PROBES
    plan = state.get("plan") or {}
    issues = ""
    if state.get("audit_rounds", 0) > 0 and plan.get("issues"):
        issues = P.GENERATOR_ISSUES.format(
            issues="\n".join(f"- {json.dumps(i)}" for i in plan["issues"]),
            previous_plan=json.dumps({"probes": plan.get("probes"), "tests": plan.get("tests")}, separators=(",", ":")))
    out = llm.chat_json(P.GENERATOR_SYSTEM, P.GENERATOR_USER.format(
        hypotheses=_hyp_text(hyps), zone=HINTS["zone"], names=_names(), nonexistent=HINTS["nonexistent_example"],
        capture_note=CAPTURE_NOTE if config.CAPTURE else "", previous=_previous(state), issues=issues,
        schema=P.PROBE_SCHEMA, cap=cap), usage)
    probes, tests, stats = _validate_plan(out.get("probes"), out.get("tests"), state, cap, {h["id"] for h in hyps})
    attempt = state.get("audit_rounds", 0) + 1
    return {"plan": {"probes": probes, "tests": tests}, "probe_stats": stats, "usage": usage, "next": "auditor",
            "trace": _event(state, "generator", f"Proposed {len(probes)} probes for {len(hyps)} hypotheses"
                            + (f" (rework {attempt - 1})" if attempt > 1 else ""),
                            {"probes": probes, "tests": tests, "invalid": stats["invalid"]})}


# ------------------------------------------------------------------ Auditor
def auditor(state: AgentState) -> dict:
    usage = dict(state.get("usage") or {})
    plan = dict(state.get("plan") or {})
    probes, tests = plan.get("probes") or [], plan.get("tests") or []
    hyps = [h for h in state.get("hypotheses") or [] if h["id"] in (state.get("to_test") or [])]
    # Guard: mapping completeness is a deterministic check, reported like any other issue.
    covered = {t["hypothesis_id"] for t in tests if t["role"] == "discriminating"}
    code_issues = [{"hypothesis_id": h["id"], "probe_id": None, "problem": "no discriminating probe is mapped to this hypothesis",
                    "fix": "add a probe whose outcome differs between the fault and compliant predictions", "by": "code"}
                   for h in hyps if h["id"] not in covered]
    if not probes:
        out = {"approved": False, "issues": [], "summary": "no valid probes were proposed"}
    else:
        static = F.static_facts(probes)
        by_id = {s["probe_id"]: s for s in static}
        ptxt = "\n".join(json.dumps({**by_id[p["id"]], "purpose": p.get("purpose", "")}) for p in probes)
        out = llm.chat_json(P.AUDITOR_SYSTEM, P.AUDITOR_USER.format(
            hypotheses=_hyp_text(hyps), probes=ptxt, tests="\n".join(json.dumps(t) for t in tests)), usage)
    untestable = {str(u.get("hypothesis_id")): str(u.get("reason", "")) for u in out.get("untestable") or []
                  if isinstance(u, dict) and u.get("hypothesis_id") in {h["id"] for h in hyps}}
    code_issues = [i for i in code_issues if i["hypothesis_id"] not in untestable]
    issues = [i for i in out.get("issues") or [] if isinstance(i, dict) and i.get("hypothesis_id") not in untestable] + code_issues
    blocking = [i for i in issues if i.get("by") == "code" or i.get("severity", "blocking") != "minor"]
    approved = not blocking and bool(probes)
    rounds = state.get("audit_rounds", 0) + 1
    plan["issues"] = blocking
    plan["approved"] = approved
    hyps_all = [dict(h, audit_note=f"Auditor: untestable with the available probes ({untestable[h['id']]})")
                if h["id"] in untestable else h for h in state.get("hypotheses") or []]
    detail = {"approved": approved, "issues": issues, "untestable": untestable, "summary": out.get("summary", ""), "attempt": rounds}
    if approved or rounds > MAX_REWORKS or not _budget_left({**state, "usage": usage}, reserve=3):
        title = "Approved" if approved else f"Not approved after {rounds} reviews: running what was proposed"
        return {"plan": plan, "audit_rounds": rounds, "usage": usage, "pending": probes, "hypotheses": hyps_all,
                "tests": list(state.get("tests") or []) + tests, "next": "executor",
                "trace": _event(state, "auditor", f"{title}: {len(probes)} probes", detail)}
    return {"plan": plan, "audit_rounds": rounds, "usage": usage, "next": "generator", "hypotheses": hyps_all,
            "trace": _event(state, "auditor", f"Rejected: {len(blocking)} blocking issues, back to the Probe Generator", detail)}


# ----------------------------------------------------------- Probe Executor
def executor(state: AgentState) -> dict:
    t = state["target"]
    probes = [Probe(**pd) for pd in state.get("pending") or []]
    new, pcap, err = execute_batch(probes, t["host"], t["port"]) if probes else ([], None, None)
    for o in new:
        o["round"] = state.get("round", 1)
        o["iteration"] = state.get("round", 1)
    obs = list(state.get("observations") or []) + new
    pcaps = list(state.get("wire_pcaps") or []) + ([pcap] if pcap else [])
    title = f"Executed {len(new)} probes" + (" (captured on the wire)" if pcap else "") + (f"; capture failed: {err}" if err else "")
    return {"observations": obs, "pending": [], "wire_pcaps": pcaps, "next": "verifier",
            "trace": _event(state, "executor", title, {"facts": F.render(new), "probe_ids": [o["probe_id"] for o in new]})}


# ----------------------------------------------------------------- Verifier
def _check_verifier(out: dict, facts: dict, hyps: dict, obs_status: dict, disc: dict) -> tuple[list[dict], dict, list[str]]:
    """Guard the Verifier's output. Returns (grounded anomalies, statuses, problems)."""
    gix = get_index()
    problems, anomalies = [], []
    for i, a in enumerate(out.get("anomalies") or []):
        if not isinstance(a, dict):
            continue
        aid = str(a.get("id") or f"A{i + 1}")
        ev = [e for e in a.get("evidence") or [] if isinstance(e, dict)]
        bad = F.check_evidence(ev, facts)
        if bad:
            problems.append(f"anomaly {aid}: evidence does not match the measurements ({'; '.join(bad[:3])})")
            continue
        sev = a.get("severity") if a.get("severity") in SEVERITIES else "unclassified"
        quote_ok = None
        if a.get("quote") and a.get("rfc") and a.get("section"):
            quote_ok = gix.verify_quote(_rfc(a["rfc"]), _sec(a["section"]), str(a["quote"]))["ok"]
        if sev == "allowed_variation" and not quote_ok:
            problems.append(f"anomaly {aid}: allowed_variation needs a verbatim RFC quote")
            sev = "unclassified"
        anomalies.append({"id": aid, "description": str(a.get("description", "")), "evidence": ev, "severity": sev,
                          "rfc": _rfc(a.get("rfc")) or None, "section": _sec(a.get("section")) or None,
                          "quote": a.get("quote") if quote_ok else None,
                          "quote_verified": quote_ok, "in_scope": a.get("in_scope", True) is not False,
                          "explained_by": [h for h in a.get("explained_by") or [] if h in hyps]})
    statuses = {}
    for h in out.get("hypotheses") or []:
        if isinstance(h, dict) and h.get("id") in hyps:
            st = h.get("status") if h.get("status") in STATUSES else "inconclusive"
            pids = [p for p in h.get("probe_ids") or [] if p in obs_status]
            tag = h.get("catalog_tag")
            statuses[h["id"]] = {"status": st, "reason": str(h.get("reason", "")), "probe_ids": pids,
                                 "catalog_tag": tag if tag in REQ else None}
    for hid, s in statuses.items():
        if s["status"] == "confirmed" and not any(hid in a["explained_by"] and a["severity"] != "allowed_variation" for a in anomalies):
            problems.append(f"{hid}: confirmed, but no grounded anomaly is explained by it")
        if s["status"] in ("confirmed", "refuted") and disc.get(hid) and not set(s["probe_ids"]) & disc[hid]:
            problems.append(f"{hid}: {s['status']} without citing any of its discriminating probes {sorted(disc[hid])}")
        if s["status"] == "refuted" and not any(obs_status[p] == "ok" for p in s["probe_ids"]):
            problems.append(f"{hid}: refuted, but no cited probe ran successfully")
    for hid in hyps:
        if hid not in statuses:
            problems.append(f"{hid}: no status given")
    return anomalies, statuses, problems


def _apply_downgrades(anomalies: list[dict], statuses: dict, hyps: dict, obs_status: dict, disc: dict) -> dict:
    for hid in hyps:
        s = statuses.setdefault(hid, {"status": "untested", "reason": "the Verifier gave no status", "probe_ids": []})
        if s["status"] == "confirmed" and not any(hid in a["explained_by"] and a["severity"] != "allowed_variation" for a in anomalies):
            s["status"], s["reason"] = "inconclusive", s["reason"] + " [downgraded by code: no grounded anomaly supports it]"
        if s["status"] == "refuted" and not any(obs_status[p] == "ok" for p in s["probe_ids"]):
            s["status"], s["reason"] = "untested", s["reason"] + " [downgraded by code: no successful probe cited]"
        if s["status"] in ("confirmed", "refuted") and disc.get(hid) and not set(s["probe_ids"]) & disc[hid]:
            s["status"], s["reason"] = "inconclusive", s["reason"] + " [downgraded by code: no discriminating probe cited]"
    return statuses


def _verdict(hyps: list[dict], anomalies: list[dict], unexplained: list[str]) -> str:
    confirmed = {h["id"] for h in hyps if h["status"] == "confirmed"}
    probs = [a for a in anomalies if a["in_scope"] and a["severity"] in PROBLEM_SEVERITIES
             and set(a["explained_by"]) & confirmed]
    sev = {a["severity"] for a in probs}
    if sev & {"must_violation", "definition_violation"}:
        v = "NON-COMPLIANT"
    elif "should_deviation" in sev:
        v = "COMPLIANT WITH SHOULD-LEVEL DEVIATIONS"
    elif "robustness" in sev:
        v = "ANOMALY (robustness issue)"
    elif unexplained:
        v = f"INCONCLUSIVE ({len(unexplained)} unexplained anomal{'y' if len(unexplained) == 1 else 'ies'})"
    elif any(h["status"] in ("untested", "inconclusive") for h in hyps):
        v = "INCONCLUSIVE / PARTIAL"
    else:
        v = "COMPLIANT (no problem found within scope)"
    if unexplained and not v.startswith("INCONCLUSIVE"):
        v += f" + {len(unexplained)} unexplained"
    other = [a for a in anomalies if not a["in_scope"] and a["severity"] in PROBLEM_SEVERITIES + ("unclassified",)]
    if other:
        v += f" (+{len(other)} observation{'s' if len(other) > 1 else ''} outside the request)"
    return v


def _findings(hyps: list[dict], anomalies: list[dict], unexplained: list[str]) -> list[dict]:
    """Flat per-hypothesis view (req_id = catalog tag or hypothesis id) for the evaluation runner."""
    out = []
    for h in hyps:
        sevs = {a["severity"] for a in anomalies if h["id"] in a["explained_by"]}
        if h["status"] == "confirmed":
            status = "anomaly" if sevs <= {"robustness"} and sevs else "non_compliant"
        else:
            status = {"refuted": "compliant", "inconclusive": "inconclusive"}.get(h["status"], "not_exercised")
        cite = next((b for b in h["rfc_basis"] if b.get("verified")), None)
        ev = [f"{e['path']}={F._fmt(e['value'])}" for a in anomalies if h["id"] in a["explained_by"] for e in a["evidence"]]
        out.append({"req_id": h.get("catalog_tag") or h["id"], "hypothesis_id": h["id"], "statement": h["statement"],
                    "status": status, "hypothesis_status": h["status"],
                    "strength": (cite or {}).get("strength") or "", "explanation": h.get("status_reason", ""),
                    "evidence": ev[:6], "citation": cite and {**cite, "verified": True}, "in_scope": True})
    for a in anomalies:
        if a["id"] in unexplained or (not a["in_scope"] and a["severity"] in PROBLEM_SEVERITIES):
            out.append({"req_id": a["id"], "hypothesis_id": None, "statement": a["description"],
                        "status": "anomaly", "hypothesis_status": "unexplained" if a["id"] in unexplained else "other",
                        "strength": "", "explanation": a["description"],
                        "evidence": [f"{e['path']}={F._fmt(e['value'])}" for e in a["evidence"]],
                        "citation": None, "in_scope": a["in_scope"]})
    return out


def verifier(state: AgentState) -> dict:
    usage = dict(state.get("usage") or {})
    obs = state.get("observations") or []
    facts = F.flatten(obs)
    hyps_list = [dict(h) for h in state.get("hypotheses") or []]
    hyps = {h["id"]: h for h in hyps_list}
    obs_status = {o["probe_id"]: o["status"] for o in obs}
    disc: dict[str, set] = {}
    for t in state.get("tests") or []:
        if t["role"] == "discriminating" and t["probe_id"] in obs_status:
            disc.setdefault(t["hypothesis_id"], set()).add(t["probe_id"])
    chunks = (state.get("retrieval") or {}).get("chunks") or []
    allowed_txt = "\n".join(json.dumps({k: a[k] for k in ("description", "rfc", "section", "quote")}) for a in state.get("allowed") or []) or "(none)"
    user = P.VERIFIER_USER.format(
        objective=state["objective"], hypotheses=_hyp_text(hyps_list),
        tests="\n".join(json.dumps(t) for t in state.get("tests") or []) or "(none)", facts=F.render(obs),
        allowed=allowed_txt, chunks=render_chunks(chunks[:MAX_CHUNKS]), tags=_tags(), feedback="{feedback}")
    out = llm.chat_json(P.VERIFIER_SYSTEM, user.replace("{feedback}", ""), usage)
    anomalies, statuses, problems = _check_verifier(out, facts, hyps, obs_status, disc)
    first_problems = list(problems)
    if problems and _budget_left({**state, "usage": usage}, reserve=1):
        out2 = llm.chat_json(P.VERIFIER_SYSTEM, user.replace("{feedback}", P.VERIFIER_FEEDBACK.format(
            problems="\n".join(f"- {p}" for p in problems))), usage)
        a2, s2, p2 = _check_verifier(out2, facts, hyps, obs_status, disc)
        if len(p2) <= len(problems):
            out, anomalies, statuses, problems = out2, a2, s2, p2
    statuses = _apply_downgrades(anomalies, statuses, hyps, obs_status, disc)
    rejected = list(state.get("rejected") or []) + [{"kind": "verifier", "reason": p} for p in problems]
    # renumber anomalies so ids stay unique across rounds
    for i, a in enumerate(anomalies, 1):
        a["id"] = f"A{i}"
    for h in hyps_list:
        s = statuses[h["id"]]
        h["status"], h["status_reason"], h["probe_ids"] = s["status"], s["reason"], s["probe_ids"]
        if s.get("catalog_tag"):
            h["catalog_tag"] = s["catalog_tag"]  # evaluation bookkeeping only
    confirmed = {h["id"] for h in hyps_list if h["status"] == "confirmed"}
    unexplained = [a["id"] for a in anomalies if a["in_scope"] and a["severity"] != "allowed_variation"
                   and not set(a["explained_by"]) & confirmed]
    # ---- routing rule (code)
    rnd = state.get("round", 1)
    max_rounds = state.get("max_rounds", MAX_ROUNDS)
    sig = json.dumps([sorted(e["path"] for e in a["evidence"]) for a in anomalies if a["id"] in unexplained]
                     + sorted(f"{h['id']}:{h['status']}" for h in hyps_list))
    progress = sig != state.get("progress")
    can_go = rnd < max_rounds and _budget_left({**state, "usage": usage}, reserve=4)
    untested = [h["id"] for h in hyps_list if h["status"] == "untested" and h["id"] not in (state.get("evidence_retried") or [])]
    upd: dict = {}
    if unexplained and can_go and progress:
        nxt, why = "planner", f"{len(unexplained)} unexplained anomalies: back to the Planner"
    elif untested and can_go:
        nxt, why = "generator", f"{len(untested)} hypotheses untested: one more evidence round"
        upd = {"to_test": untested, "evidence_retried": list(state.get("evidence_retried") or []) + untested,
               "round": rnd + 1, "audit_rounds": 0, "plan": {}}
    else:
        nxt = "reporter"
        if unexplained:
            why = "unexplained anomalies remain, but " + ("the round limit was reached" if rnd >= max_rounds else
                                                          "the last round made no progress" if not progress else "the budget is spent")
        else:
            why = "every anomaly is explained" if anomalies else "no anomaly observed"
        upd["stop_reason"] = why
    verdict = _verdict(hyps_list, anomalies, unexplained)
    detail = {"anomalies": anomalies, "hypotheses": [{k: h.get(k) for k in ("id", "statement", "status", "status_reason", "probe_ids")} for h in hyps_list],
              "unexplained": unexplained, "summary": out.get("summary", ""), "guard_problems": first_problems,
              "remaining_problems": problems, "route": nxt, "why": why, "verdict": verdict}
    n_conf = len(confirmed)
    return {**upd, "hypotheses": hyps_list, "anomalies": anomalies, "unexplained": unexplained, "progress": sig,
            "usage": usage, "rejected": rejected, "next": nxt, "verdict": verdict,
            "findings": _findings(hyps_list, anomalies, unexplained),
            "trace": _event(state, "verifier", f"{len(anomalies)} anomalies, {n_conf} confirmed, {len(unexplained)} unexplained: {why}", detail)}


# ----------------------------------------------------------------- Reporter
_CITE_RE = re.compile(r"RFC\s?(\d{3,4})[,\s]*(?:§|[Ss]ection|[Ss]ec\.?|s)\s*(\d+(?:\.\d+)*)")


def reporter(state: AgentState) -> dict:
    if not state.get("with_report", True):
        return {"report": "", "trace": _event(state, "reporter", "Report skipped")}
    usage = dict(state.get("usage") or {})
    hyps = state.get("hypotheses") or []
    if state.get("verdict") == "OUT OF SCOPE":
        it = state.get("intent") or {}
        report = ("## Summary\n\n**Verdict: OUT OF SCOPE.** " + str(it.get("reason", "")) + "\n\n" + P.SCOPE)
        return {"report": report, "trace": _event(state, "reporter", "Report written (out of scope)")}
    htxt = "\n".join(json.dumps({"id": h["id"], "statement": h["statement"], "status": h.get("status"),
                                 "reason": h.get("status_reason", ""), "catalog_tag": h.get("catalog_tag"),
                                 "verified_quotes": [{k: b[k] for k in ("rfc", "section", "strength", "quote")}
                                                     for b in h["rfc_basis"] if b.get("verified")]}) for h in hyps)
    atxt = "\n".join(json.dumps({**{k: a[k] for k in ("id", "description", "evidence", "severity", "in_scope", "explained_by")},
                                 "unexplained": a["id"] in (state.get("unexplained") or [])}) for a in state.get("anomalies") or [])
    report = llm.chat_text(P.REPORTER_SYSTEM, P.REPORTER_USER.format(
        objective=state["objective"], target=_target_str(state), verdict=state.get("verdict", ""),
        rounds=state.get("round", 1), n_probes=len(state.get("observations") or []), hypotheses=htxt or "(none)",
        anomalies=atxt or "(none)", facts=F.render(state.get("observations") or [])), usage)
    allowed = {(b["rfc"], b["section"]) for h in hyps for b in h["rfc_basis"] if b.get("verified")}
    allowed |= {(str(a["rfc"]), str(a["section"])) for a in state.get("allowed") or []}
    allowed |= {(str(a["rfc"]), str(a["section"])) for a in state.get("anomalies") or [] if a.get("quote_verified")}
    bad = sorted({f"RFC {a} §{b}" for a, b in _CITE_RE.findall(report) if (a, b) not in allowed})
    if bad:
        report += ("\n\n> **Citation check:** these references are not backed by a verified quote and should be "
                   f"disregarded: {', '.join(bad)}")
    return {"report": report, "usage": usage,
            "trace": _event(state, "reporter", "Report written" + (f" ({len(bad)} unverified references flagged)" if bad else ""))}


# -------------------------------------------------------------------- graph
NODES = {"planner": planner, "generator": generator, "auditor": auditor, "executor": executor,
         "verifier": verifier, "reporter": reporter}
ROUTES = {"planner": ("generator", "reporter", "verifier"), "generator": ("auditor", "reporter"),
          "auditor": ("generator", "executor"), "executor": ("verifier",), "verifier": ("planner", "generator", "reporter")}


def build_graph():
    g = StateGraph(AgentState)
    for name, fn in NODES.items():
        g.add_node(name, fn)
    g.add_edge(START, "planner")
    for src, dests in ROUTES.items():
        g.add_conditional_edges(src, lambda s: s["next"], {d: d for d in dests})
    g.add_edge("reporter", END)
    return g.compile()


_APP = None


def app():
    global _APP
    if _APP is None:
        _APP = build_graph()
    return _APP


def initial_state(objective: str, target: dict, max_rounds: int = MAX_ROUNDS, with_report: bool = True) -> AgentState:
    return {"objective": objective, "target": target, "max_rounds": max_rounds, "with_report": with_report,
            "started": time.time(), "round": 0, "observations": [], "trace": [], "usage": {}, "rejected": [],
            "hypotheses": [], "tests": [], "anomalies": [], "allowed": [], "unexplained": [], "evidence_retried": [],
            "pending": [], "findings": [], "verdict": ""}


def run(objective: str, target: dict, max_rounds: int = MAX_ROUNDS, with_report: bool = True) -> AgentState:
    return app().invoke(initial_state(objective, target, max_rounds, with_report), {"recursion_limit": 100})


def stream(objective: str, target: dict, max_rounds: int = MAX_ROUNDS, with_report: bool = True):
    """Yield the state after every node (for the UI)."""
    yield from app().stream(initial_state(objective, target, max_rounds, with_report),
                            {"recursion_limit": 100}, stream_mode="values")


def save_run(state: AgentState, tag: str = "") -> Path:
    slug = re.sub(r"[^a-z0-9]+", "-", state["objective"].lower())[:40].strip("-")
    d = RUNS_DIR / f"{time.strftime('%Y%m%d-%H%M%S')}-{tag or slug}"
    d.mkdir(parents=True, exist_ok=True)
    if state.get("wire_pcaps"):
        merge_for_run(state["wire_pcaps"], state["observations"], d / "wire.pcap")  # real on-the-wire capture
    else:
        write_pcap(state["observations"], d / "probes.pcap")  # reconstructed from socket bytes
    t = state["target"]
    (d / "probes.py").write_text("\n\n".join(render_code(Probe(**o["probe"]), t["host"], t["port"]) for o in state["observations"]))
    (d / "report.md").write_text(state.get("report") or "")
    keep = {k: v for k, v in state.items() if k not in ("trace",)}
    (d / "state.json").write_text(json.dumps(keep, indent=1, default=str))
    (d / "trace.json").write_text(json.dumps(state.get("trace", []), indent=1, default=str))
    return d
