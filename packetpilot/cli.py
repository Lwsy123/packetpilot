"""Command-line entry point.

  uv run python -m packetpilot.cli "Determine whether this DNS server handles large responses correctly." --profile no_tc
"""
from __future__ import annotations

import argparse
import json

from . import config
from .agent.graph import MAX_ROUNDS, run, save_run
from .testbed.server import PROFILE_BY_NAME, ensure_testbed, target_for


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("objective")
    ap.add_argument("--profile", default="compliant", choices=sorted(config.REAL_SERVERS) + sorted(PROFILE_BY_NAME),
                    help="fault profile, or a real server name (docker mode only)")
    ap.add_argument("--max-rounds", type=int, default=MAX_ROUNDS, help="diagnosis rounds (revise or evidence rounds count)")
    ap.add_argument("--no-report", action="store_true")
    ap.add_argument("--fast", action="store_true", help="disable DeepSeek reasoning")
    a = ap.parse_args()
    if a.profile in config.REAL_SERVERS and config.MODE != "docker":
        ap.error(f"'{a.profile}' is a real server; it is only reachable in docker mode (see README: Docker testbed)")
    if a.fast:
        from . import llm
        llm.THINKING = False
    ensure_testbed()
    st = run(a.objective, target_for(a.profile), a.max_rounds, not a.no_report)
    for ev in st["trace"]:
        print(f"[{ev['node']}] {ev['title']}")
    print("\nhypotheses:")
    for h in st.get("hypotheses") or []:
        print(f"  {h['id']:<4} {h.get('status', ''):<15} tag={h.get('catalog_tag')}  {h['statement'][:110]}")
    print("anomalies:")
    for x in st.get("anomalies") or []:
        mark = "UNEXPLAINED " if x["id"] in (st.get("unexplained") or []) else ""
        print(f"  {x['id']:<4} {mark}{x['severity']:<22} by={x['explained_by']} in_scope={x['in_scope']}  {x['description'][:100]}")
    rej = st.get("rejected") or []
    if rej:
        print(f"guard rejections: {len(rej)}")
        for r in rej[:8]:
            print(f"  - {r.get('kind')}: {str(r.get('reason'))[:150]}")
    print("\nverdict:", st.get("verdict"), "| stop:", st.get("stop_reason"), "| usage:", json.dumps(st.get("usage")),
          "| probes:", len(st.get("observations") or []), "| rounds:", st.get("round"))
    d = save_run(st, a.profile)
    print("saved to", d)
    if st.get("report"):
        print("\n" + st["report"])


if __name__ == "__main__":
    main()
