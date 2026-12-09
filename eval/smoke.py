"""Smoke run for the agent: a few labelled cases, run concurrently, with a printed summary.

  cd deploy && docker-compose run --rm runner python -m eval.smoke [profile,profile,...] [--reasoning]
"""
import json, sys, time
from concurrent.futures import ThreadPoolExecutor
from packetpilot import llm
from packetpilot.testbed.server import ensure_testbed, target_for, PROFILE_BY_NAME
from packetpilot.agent.graph import run, save_run

T1 = "Determine whether this DNS server handles large responses correctly."
B2 = "Does this server answer correctly when I ask for a name that does not exist in its zone?"
E1 = "Assess whether the server implements EDNS(0) correctly."
M1 = "Check how the server handles malformed queries."
CASES = {"no_tc": T1, "compliant": T1, "tc_drops_opt": T1, "nxdomain_as_noerror": B2, "no_badvers": E1,
         "malformed_noerror": M1}
def one(item):
    prof, obj = item
    t0 = time.time()
    try:
        st = run(obj, target_for(prof), 3, False)
    except Exception as e:
        return prof, None, repr(e), time.time() - t0
    d = save_run(st, prof)
    return prof, st, str(d), time.time() - t0


def main() -> None:
    global CASES
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if args:
        CASES = {k: v for k, v in CASES.items() if k in args[0].split(",")}
    llm.THINKING = "--reasoning" in sys.argv
    ensure_testbed()
    with ThreadPoolExecutor(6) as ex:
        for prof, st, info, secs in ex.map(one, CASES.items()):
            print(f"\n=== {prof}  ({secs:.0f}s)  gt={sorted(PROFILE_BY_NAME[prof].ground_truth)}")
            if st is None:
                print("ERROR", info); continue
            for ev in st["trace"]:
                print(f"  [{ev['node']}] {ev['title']}")
            for h in st.get("hypotheses") or []:
                print(f"  {h['id']:<4} {h.get('status',''):<15} tag={h.get('catalog_tag')}  {h['statement'][:95]}")
            for a in st.get("anomalies") or []:
                print(f"  {a['id']:<4} {'UNEXPL ' if a['id'] in st.get('unexplained', []) else ''}{a['severity']:<20} by={a['explained_by']} scope={a['in_scope']} {a['description'][:90]}")
            flagged = sorted({f['req_id'] for f in st['findings'] if f['status'] in ('non_compliant', 'anomaly')})
            print(f"  verdict={st.get('verdict')} | flagged={flagged} | calls={st['usage'].get('llm_calls')} probes={len(st['observations'])} rounds={st.get('round')} rejected={len(st.get('rejected') or [])}")
            print(f"  saved {info}")


if __name__ == "__main__":
    main()
