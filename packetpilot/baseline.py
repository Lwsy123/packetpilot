"""One-shot LLM baseline: same model, same RFC retrieval, same catalog and the
same probe primitives, but a single planning pass, LLM-judged verdicts, no
deterministic inspector, no citation verifier and no feedback loop."""
from __future__ import annotations

import json

from . import llm
from . import baseline_prompts as P
from .checks.requirements import REQ, catalog_text
from .probes.primitives import Probe, compact, execute_batch
from .rfc.retriever import get_index
from .testbed.zone import HINTS


def run_baseline(objective: str, target: dict) -> dict:
    usage: dict = {}
    ix = get_index()
    secs = ix.search(objective, k=6)
    sec_txt = "\n\n".join(f"### RFC {s['rfc']} Section {s['section']} ({s['title']})\n{s['text'][:3000]}" for s in secs)
    names = "\n".join(f"  - {n}: {d}" for n, d in HINTS["names"].items())
    out = llm.chat_json(P.BASELINE_PLAN_SYSTEM, P.BASELINE_PLAN_USER.format(
        objective=objective, target=f"{target['host']}:{target['port']}", zone=HINTS["zone"], names=names,
        nonexistent=HINTS["nonexistent_example"], sections=sec_txt, catalog=catalog_text(), schema=P.PROBE_SCHEMA), usage)
    stats = {"proposed": 0, "valid": 0, "invalid": 0}
    probes = []
    for i, item in enumerate((out.get("probes") or [])[:10]):
        stats["proposed"] += 1
        try:
            item = dict(item)
            item["id"] = f"p{i + 1}"
            probes.append(Probe(**item))
        except Exception:
            stats["invalid"] += 1
            continue
        stats["valid"] += 1
    observations, _pcap, _err = execute_batch(probes, target["host"], target["port"])
    obs_txt = "\n".join(json.dumps(compact(o), separators=(",", ":")) for o in observations)
    judged = llm.chat_json(P.BASELINE_JUDGE_SYSTEM, P.BASELINE_JUDGE_USER.format(
        objective=objective, catalog=catalog_text(), sections=sec_txt, observations=obs_txt or "(no probes executed)"), usage)
    findings = []
    for f in judged.get("findings", []):
        if not isinstance(f, dict):
            continue
        rid = f.get("requirement_id")
        f["requirement_id"] = rid if rid in REQ else None
        if f.get("quote"):
            v = ix.verify_quote(str(f.get("rfc", "")), str(f.get("section", "")), str(f["quote"]))
            f["citation_verified"] = v["ok"]
        findings.append(f)
    return {"objective": objective, "target": target, "observations": observations, "findings": findings,
            "summary": judged.get("summary", ""), "usage": usage, "probe_stats": stats}
