"""Naive one-shot baseline (closest to the proposal's wording): the LLM writes its own
Python probe script in one shot, the script runs once in an isolated sandbox container,
and the LLM judges the script's printed output. Same model, same RFC excerpts and the same
requirement catalog as the scaffolded baseline, but no typed probe primitives, no packet
parser, no wire evidence, no deterministic inspector, no verifier and no loop.

Runs on the host (needs the docker CLI); the sandbox is the `ppsandbox` internal network:
no route outside the testbed, all capabilities dropped, 512 MB / 1 CPU / 128 pids, read-only
root filesystem, 60 s time limit.

  uv run python -m eval.run_naive --suite synthetic
  uv run python -m eval.run_naive --suite real
"""
from __future__ import annotations

import argparse
import contextlib
import json
import re
import subprocess
import threading
import time
import traceback
import uuid
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from eval.run_eval import FLAG, RESULTS, load_cases, summarize
from packetpilot import config, llm
from packetpilot import baseline_prompts as P
from packetpilot.checks.requirements import REQ, catalog_text
from packetpilot.rfc.retriever import get_index
from packetpilot.testbed.server import PORTS
from packetpilot.testbed.zone import HINTS

SANDBOX_NET = "packetpilot_ppsandbox"
IMAGE = "packetpilot-runner"
ART = RESULTS / "naive_artifacts"

CODE_SYSTEM = """You are an expert DNS protocol tester. You write ONE self-contained Python 3 script that probes an
authorized DNS server in order to answer a testing objective. The script runs once, unattended, in a sandbox:
- no root privileges: raw sockets and Scapy packet sending are NOT available; use UDP/TCP sockets and dnspython 2.x
  (dns.message, dns.query, dns.rdatatype, dns.flags, dns.rcode, dns.edns, dns.name are installed);
- network access only to the target server;
- every network operation must use a timeout of at most 2 seconds; the whole script must finish within 60 seconds.
Print a clear log: for each test, what was sent and every relevant field of what came back (or the error/timeout).
Catch exceptions per test and continue with the next test. Keep the script concise (at most about 250 lines).
Return only the script in one ```python code block."""

CODE_USER = """Testing objective:
{objective}

Target: DNS server at {host} port {port} (authoritative for zone {zone}).
Known names in the zone:
{names}
Non-existent names: {nonexistent}

Relevant RFC excerpts:
{sections}

Your script's printed log will later be used to judge compliance with these requirements:
{catalog}"""

JUDGE_USER = """Testing objective:
{objective}

Requirement catalog:
{catalog}

Relevant RFC excerpts:
{sections}

The following script was run against the server:
```python
{code}
```

Exit status: {status}
Script output (stdout):
{stdout}

stderr:
{stderr}

Return JSON:
{{"findings": [{{"requirement_id": "<catalog id>", "status": "compliant|non_compliant|anomaly|inconclusive",
   "explanation": "<evidence-based reasoning>", "rfc": "<number>", "section": "<number>", "quote": "<verbatim RFC text>"}}],
  "summary": "<one paragraph>"}}"""


def sandbox_target(name: str) -> tuple[str, int]:
    if name in config.REAL_SERVERS:
        return config.REAL_SERVERS[name][0].replace("172.28.0.", "172.29.0."), 53
    return "172.29.0.10", PORTS[name]


def run_in_sandbox(code: str, limit: int = 60) -> dict:
    name = f"pp-naive-{uuid.uuid4().hex[:10]}"
    cmd = ["docker", "run", "--rm", "-i", "--name", name, "--network", SANDBOX_NET, "--cap-drop", "ALL",
           "--security-opt", "no-new-privileges", "--memory", "512m", "--cpus", "1", "--pids-limit", "128",
           "--read-only", "--tmpfs", "/tmp", IMAGE, "timeout", str(limit), "python", "-"]
    t0 = time.time()
    try:
        p = subprocess.run(cmd, input=code, capture_output=True, text=True, timeout=limit + 30)
        rc, out, err = p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "kill", name], capture_output=True)
        rc, out, err = -9, "", "killed: host-side timeout"
    status = "ok" if rc == 0 else ("timeout" if rc in (124, -9) else f"error (exit {rc})")
    return {"rc": rc, "status": status, "stdout": out, "stderr": err, "seconds": round(time.time() - t0, 1)}


def _clip(s: str, n: int) -> str:
    return s if len(s) <= n else s[: n // 2] + f"\n... [{len(s) - n} chars omitted] ...\n" + s[-n // 2:]


def run_naive(objective: str, target_name: str) -> dict:
    usage: dict = {}
    ix = get_index()
    secs = ix.search(objective, k=6)
    sec_txt = "\n\n".join(f"### RFC {s['rfc']} Section {s['section']} ({s['title']})\n{s['text'][:3000]}" for s in secs)
    names = "\n".join(f"  - {n}: {d}" for n, d in HINTS["names"].items())
    host, port = sandbox_target(target_name)
    info: dict = {}
    text = llm.chat_text(CODE_SYSTEM, CODE_USER.format(objective=objective, host=host, port=port, zone=HINTS["zone"],
                                                        names=names, nonexistent=HINTS["nonexistent_example"],
                                                        sections=sec_txt, catalog=catalog_text()), usage, temperature=0.0,
                         max_tokens=65536, info=info)
    m = re.search(r"```(?:python)?[^\n]*\n(.*?)```", text, re.S)
    if m:
        code = m.group(1).strip()
    else:  # no closing fence: strip an opening fence if present
        code = re.sub(r"^```(?:python)?[^\n]*\n", "", text.strip())
    if info.get("finish_reason") == "length":
        run = {"rc": None, "status": "truncated output", "stdout": "", "stderr": "model output hit the token limit", "seconds": 0}
    else:
        run = run_in_sandbox(code)
    judged = llm.chat_json(P.BASELINE_JUDGE_SYSTEM, JUDGE_USER.format(
        objective=objective, catalog=catalog_text(), sections=sec_txt, code=_clip(code, 12000), status=run["status"],
        stdout=_clip(run["stdout"], 9000) or "(empty)", stderr=_clip(run["stderr"], 3000) or "(empty)"), usage)
    findings = []
    for f in judged.get("findings", []):
        if not isinstance(f, dict):
            continue
        f["requirement_id"] = f.get("requirement_id") if f.get("requirement_id") in REQ else None
        if f.get("quote"):
            f["citation_verified"] = ix.verify_quote(str(f.get("rfc", "")), str(f.get("section", "")), str(f["quote"]))["ok"]
        findings.append(f)
    return {"code": code, "run": run, "findings": findings, "usage": usage}


_locks: dict[str, threading.Lock] = defaultdict(threading.Lock)


def run_case(case: dict) -> dict:
    lock = _locks[case["profile"]] if case["profile"] == "crash_on_malformed" else contextlib.nullcontext()
    rec = {"system": "naive", **case}
    t0 = time.time()
    with lock:
        try:
            st = run_naive(case["objective"], case["profile"])
            flagged = {f["requirement_id"] for f in st["findings"] if f.get("status") in FLAG and f.get("requirement_id")}
            cites = [f for f in st["findings"] if f.get("quote")]
            ok = st["run"]["status"] == "ok"
            slug = case["case_id"].replace("/", "__")
            ART.mkdir(parents=True, exist_ok=True)
            (ART / f"{slug}.py").write_text(st["code"])
            (ART / f"{slug}.out").write_text(f"# status: {st['run']['status']}\n{st['run']['stdout']}\n# stderr\n{st['run']['stderr']}")
            rec.update(pred=sorted(flagged & set(case["scope"])), pred_all=sorted(flagged), n_probes=0,
                       probe_stats={"proposed": 1, "valid": 1 if ok else 0}, exec_status=st["run"]["status"],
                       stderr_tail=st["run"]["stderr"][-300:], n_citations=len(cites),
                       n_citations_ok=sum(1 for f in cites if f.get("citation_verified")),
                       statuses={f["requirement_id"]: f.get("status") for f in st["findings"] if f.get("requirement_id")},
                       usage=st["usage"], error=None)
        except Exception as e:
            rec.update(pred=None, error=f"{e}\n{traceback.format_exc()[-800:]}")
    rec["seconds"] = round(time.time() - t0, 1)
    return rec


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", default="synthetic", choices=["synthetic", "real"])
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--limit", type=int, default=0)
    a = ap.parse_args()
    prefix = "real_" if a.suite == "real" else ""
    out = RESULTS / f"{prefix}naive.jsonl"
    cases = load_cases(a.suite)
    if a.limit:
        cases = cases[: a.limit]
    done = set()
    if out.exists():
        done = {json.loads(l)["case_id"] for l in out.read_text().splitlines() if l.strip() and json.loads(l).get("error") is None}
    jobs = [c for c in cases if c["case_id"] not in done]
    print(f"{len(jobs)} runs to do", flush=True)
    wlock = threading.Lock()
    with ThreadPoolExecutor(a.workers) as ex:
        futs = [ex.submit(run_case, c) for c in jobs]
        for i, fut in enumerate(as_completed(futs), 1):
            rec = fut.result()
            with wlock, open(out, "a") as fh:
                fh.write(json.dumps(rec) + "\n")
            mark = "ERR" if rec["error"] else ("ok " if set(rec["gt"]) == set(rec["pred"]) else "MISS")
            print(f"[{i}/{len(jobs)}] {mark} {rec['case_id']:<28} exec={rec.get('exec_status')} gt={rec['gt']} pred={rec['pred']} {rec['seconds']}s", flush=True)
    print(json.dumps(summarize(["naive"], prefix), indent=1))


if __name__ == "__main__":
    main()
