"""Benchmark the PacketPilot agent against the one-shot baseline.

  uv run python -m eval.run_eval --systems agent_v2,baseline --workers 6
  uv run python -m eval.run_eval --systems agent_v2 --suite diagnosis     # Suite B (DESIGN_v2.md s9.3)
  uv run python -m eval.run_eval --summarize          # recompute metrics from saved results
Results are appended to eval/results/<system>.jsonl (re-running skips finished cases).
The current agent is the system "agent_v2". Result files named agent*, no_loop* and real_agent* come from the
retired first agent (v1, see DESIGN.md); they are kept unchanged because the website and slides cite them.
"""
from __future__ import annotations

import argparse
import contextlib
import json
import threading
import time
import traceback
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import yaml

from packetpilot.agent.facts import flatten
from packetpilot.agent.graph import run as run_agent
from packetpilot.checks.requirements import REQ
from packetpilot.baseline import run_baseline
from packetpilot.testbed.server import PROFILE_BY_NAME, PROFILES, ensure_testbed, target_for

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"
FLAG = ("non_compliant", "anomaly")
# Suite B: off-catalog faults are matched by the measured value their evidence cites (rule fixed before the runs):
# AA=0 -> X_AA_MISSING, question_matches=false -> X_QUESTION_ECHO, SOA TTL above SOA MINIMUM -> X_NEG_TTL.
X_IDS = ("X_AA_MISSING", "X_QUESTION_ECHO", "X_NEG_TTL")
ALL_IDS = sorted(set(REQ) | set(X_IDS))


def v2_flagged(st: dict) -> set[str]:
    """Faults diagnosed by the v2 agent: catalog tags of confirmed hypotheses, plus off-catalog ids whose
    measured field appears in the evidence of an anomaly explained by a confirmed hypothesis."""
    flagged = {f["req_id"] for f in st.get("findings") or [] if f["status"] in FLAG and f["req_id"] in REQ}
    confirmed = {h["id"] for h in st.get("hypotheses") or [] if h.get("status") == "confirmed"}
    facts = flatten(st.get("observations") or [])
    for a in st.get("anomalies") or []:
        if not (set(a.get("explained_by") or []) & confirmed) or a.get("severity") == "allowed_variation":
            continue
        for e in a.get("evidence") or []:  # the cited measured value itself must show the fault
            path = e["path"]
            field = path.rsplit(".", 1)[-1]
            if field == "aa" and facts.get(path) is False:
                flagged.add("X_AA_MISSING")
            elif field == "question_matches" and facts.get(path) is False:
                flagged.add("X_QUESTION_ECHO")
            elif field in ("soa_ttl", "soa_minimum"):
                pre = path.rsplit(".", 1)[0]
                ttl, mn = facts.get(pre + ".soa_ttl"), facts.get(pre + ".soa_minimum")
                if ttl is not None and mn is not None and ttl > mn:
                    flagged.add("X_NEG_TTL")
    return flagged


def load_cases(suite: str = "synthetic") -> list[dict]:
    objs = yaml.safe_load((HERE / "objectives.yaml").read_text())
    cases = []
    if suite == "diagnosis":
        for c in yaml.safe_load((HERE / "diagnosis_cases.yaml").read_text()):
            cases.append({"case_id": f"{c['case_id']}/{c['profile']}", "objective_id": c["objective_id"],
                          "family": c["family"], "objective": c["objective"], "scope": ALL_IDS,
                          "profile": c["profile"], "gt": sorted(c["gt"]), "in_scope": sorted(c.get("in_scope") or [])})
        return cases
    if suite == "real":
        # Real implementations: reference labels from the exhaustive deterministic battery
        # (tests/test_deterministic.py, manually cross-checked), restricted to each objective's scope.
        ref = json.loads((HERE / "real_reference.json").read_text())
        for o in objs:
            for server, r in ref.items():
                cases.append({"case_id": f"{o['id']}/{server}", "objective_id": o["id"], "family": o["family"],
                              "objective": o["objective"], "scope": sorted(o["scope"]), "profile": server,
                              "gt": sorted(set(r["flagged"]) & set(o["scope"]))})
        return cases
    for o in objs:
        scope = set(o["scope"])
        # Only the original single-fault profiles; diagnosis-suite profiles are in eval/diagnosis_cases.yaml.
        profs = [p.name for p in PROFILES if p.suite == "core" and p.ground_truth & scope]
        profs += ["compliant", o["distractor"]]
        for pn in profs:
            gt = sorted(PROFILE_BY_NAME[pn].ground_truth & scope)
            cases.append({"case_id": f"{o['id']}/{pn}", "objective_id": o["id"], "family": o["family"],
                          "objective": o["objective"], "scope": sorted(scope), "profile": pn, "gt": gt})
    return cases


_locks: dict[str, threading.Lock] = defaultdict(threading.Lock)


def run_case(system: str, case: dict) -> dict:
    tb = ensure_testbed()
    # Only the crash profile keeps state between queries; serialize runs against it.
    lock = _locks[case["profile"]] if case["profile"] == "crash_on_malformed" else contextlib.nullcontext()
    with lock:
        if case["profile"] in getattr(tb, "cores", {}):
            tb.cores[case["profile"]].dead_until = 0.0
        t0 = time.time()
        rec = {"system": system, **case}
        try:
            target = target_for(case["profile"])
            if system == "baseline":
                st = run_baseline(case["objective"], target)
                flagged = {f["requirement_id"] for f in st["findings"] if f.get("status") in FLAG and f.get("requirement_id")}
                cites = [f for f in st["findings"] if f.get("quote")]
                statuses = {f["requirement_id"]: f.get("status") for f in st["findings"] if f.get("requirement_id")}
                rec.update(n_citations=len(cites), n_citations_ok=sum(1 for f in cites if f.get("citation_verified")),
                           llm_scope=None, statuses=statuses)
            elif system == "agent_v2":
                st = run_agent(case["objective"], target, 3, with_report=False)
                flagged = v2_flagged(st)
                final_cites = [f for f in st["findings"] if f.get("citation") and f["status"] in FLAG]
                statuses: dict = {}
                for f in st["findings"]:
                    if f["req_id"] in REQ and statuses.get(f["req_id"]) not in FLAG:
                        statuses[f["req_id"]] = f["status"]
                hyps = st.get("hypotheses") or []
                rec.update(n_citations=len(final_cites), n_citations_ok=len(final_cites), llm_scope=None,
                           statuses=statuses, iterations=st.get("round"), verdict=st.get("verdict"),
                           v2={"rounds": st.get("round"), "hypotheses": len(hyps),
                               "status_counts": {k: sum(1 for h in hyps if h.get("status") == k) for k in
                                                 ("confirmed", "refuted", "inconclusive", "untested", "not_applicable")},
                               "anomalies": len(st.get("anomalies") or []), "unexplained": len(st.get("unexplained") or []),
                               "guard_rejections": len(st.get("rejected") or []), "stop_reason": st.get("stop_reason")})
            else:
                raise ValueError(f"unknown system {system!r} (use agent_v2 or baseline)")
            rec.update(pred=sorted(flagged & set(case["scope"])), pred_all=sorted(flagged),
                       n_probes=len(st["observations"]), probe_stats={k: v for k, v in (st.get("probe_stats") or {}).items() if k != "errors"},
                       usage=st.get("usage", {}), error=None)
        except Exception as e:
            rec.update(pred=None, error=f"{e}\n{traceback.format_exc()[-800:]}")
        rec["seconds"] = round(time.time() - t0, 1)
        return rec


def summarize(systems: list[str], prefix: str = "") -> dict:
    out = {}
    for s in systems:
        f = RESULTS / f"{prefix}{s}.jsonl"
        if not f.exists():
            continue
        recs = [json.loads(line) for line in f.read_text().splitlines() if line.strip()]
        recs = [r for r in recs if r.get("error") is None]
        tp = fp = fn = exact = 0
        fam = defaultdict(lambda: [0, 0, 0, 0, 0])  # tp fp fn exact n
        for r in recs:
            g, p = set(r["gt"]), set(r["pred"])
            a, b, c = len(g & p), len(p - g), len(g - p)
            tp, fp, fn, exact = tp + a, fp + b, fn + c, exact + (g == p)
            x = fam[r["family"]]
            x[0] += a; x[1] += b; x[2] += c; x[3] += (g == p); x[4] += 1

        def prf(a, b, c):
            P = a / (a + b) if a + b else 1.0
            R = a / (a + c) if a + c else 1.0
            F = 2 * P * R / (P + R) if P + R else 0.0
            return round(P, 3), round(R, 3), round(F, 3)

        P, R, F = prf(tp, fp, fn)
        n = len(recs) or 1
        ps = [r.get("probe_stats") or {} for r in recs]
        proposed = sum(x.get("proposed", 0) for x in ps)
        valid = sum(x.get("valid", 0) for x in ps)
        nc = sum(r.get("n_citations", 0) for r in recs)
        nco = sum(r.get("n_citations_ok", 0) for r in recs)
        out[s] = {
            "cases": len(recs), "precision": P, "recall": R, "f1": F, "case_accuracy": round(exact / n, 3),
            "executable_probe_rate": round(valid / proposed, 3) if proposed else None,
            "citation_accuracy": round(nco / nc, 3) if nc else None, "citations": nc,
            "analyst_quote_accuracy": (round(sum(r.get("analyst_quotes_ok", 0) for r in recs) / max(1, sum(r.get("analyst_quotes", 0) for r in recs)), 3)
                                       if s != "baseline" else None),
            "unsupported_verdict_rate": round(sum(len(r.get("unsupported", [])) for r in recs) / max(1, sum(r.get("claimed", 0) for r in recs)), 3),
            "avg_probes": round(sum(r["n_probes"] for r in recs) / n, 2),
            "avg_llm_calls": round(sum(r["usage"].get("llm_calls", 0) for r in recs) / n, 2),
            "avg_tokens": round(sum(r["usage"].get("prompt_tokens", 0) + r["usage"].get("completion_tokens", 0) for r in recs) / n),
            "avg_seconds": round(sum(r["seconds"] for r in recs) / n, 1),
            "per_family": {k: dict(zip(("precision", "recall", "f1"), prf(*v[:3])), case_accuracy=round(v[3] / v[4], 3), cases=v[4])
                           for k, v in sorted(fam.items())},
        }
    path = RESULTS / f"summary{'_' + prefix.rstrip('_') if prefix else ''}.json"
    merged = json.loads(path.read_text()) if path.exists() else {}
    merged.update(out)  # keep other systems' summaries
    path.write_text(json.dumps(merged, indent=1))
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--systems", default="agent_v2,baseline")
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--only", default="", help="comma-separated objective ids")
    ap.add_argument("--summarize", action="store_true")
    ap.add_argument("--suite", default="synthetic", choices=["synthetic", "real", "diagnosis"])
    ap.add_argument("--fast", action="store_true", help="DeepSeek reasoning off (weaker-model experiment)")
    a = ap.parse_args()
    systems = a.systems.split(",")
    prefix = ("fast_" if a.fast else "") + ({"real": "real_", "diagnosis": "diag_"}.get(a.suite, ""))
    if a.fast:
        from packetpilot import llm
        llm.THINKING = False
    RESULTS.mkdir(exist_ok=True)
    if not a.summarize:
        cases = load_cases(a.suite)
        if a.only:
            cases = [c for c in cases if c["objective_id"] in a.only.split(",")]
        if a.limit:
            cases = cases[: a.limit]
        ensure_testbed()
        jobs = []
        for s in systems:
            f = RESULTS / f"{prefix}{s}.jsonl"
            done = set()
            if f.exists():
                done = {json.loads(l)["case_id"] for l in f.read_text().splitlines() if l.strip() and json.loads(l).get("error") is None}
            jobs += [(s, c) for c in cases if c["case_id"] not in done]
        print(f"{len(jobs)} runs to do")
        wlock = threading.Lock()
        with ThreadPoolExecutor(a.workers) as ex:
            futs = {ex.submit(run_case, s, c): (s, c) for s, c in jobs}
            for i, fut in enumerate(as_completed(futs), 1):
                rec = fut.result()
                with wlock, open(RESULTS / f"{prefix}{rec['system']}.jsonl", "a") as fh:
                    fh.write(json.dumps(rec) + "\n")
                mark = "ERR" if rec["error"] else ("ok " if set(rec["gt"]) == set(rec["pred"]) else "MISS")
                print(f"[{i}/{len(jobs)}] {mark} {rec['system']:<8} {rec['case_id']:<28} gt={rec['gt']} pred={rec['pred']} {rec['seconds']}s")
    print(json.dumps(summarize(systems, prefix), indent=1))


if __name__ == "__main__":
    main()
