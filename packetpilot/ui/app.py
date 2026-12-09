"""Gradio web interface for PacketPilot.

  uv run python -m packetpilot.ui.app        # http://127.0.0.1:7860
"""
from __future__ import annotations

import html
import json
import os
import time

import gradio as gr

from .. import config, llm
from ..agent import graph as agent
from ..testbed.server import PORTS, PROFILES, ensure_testbed, target_for

EXAMPLES = [
    "Determine whether this DNS server handles large responses correctly.",
    "Assess whether the server implements EDNS(0) correctly.",
    "Test how robust the server is against malformed DNS queries.",
    "Verify DNS-over-TCP support: can clients fall back to TCP, is the TCP framing correct, and are several queries pipelined on one connection all answered?",
    "Check that the server's responses correctly match my queries: message IDs, header flags and response codes, including for names that do not exist.",
]

# (node, label, kind): kind decides the colour of the node tag. llm = language model, code = deterministic.
# Six roles (DESIGN_v2.md); only the Probe Executor is plain code.
NODES = [("planner", "Planner", "llm"), ("generator", "Probe Generator", "llm"), ("auditor", "Auditor", "llm"),
            ("executor", "Probe Executor", "code"), ("verifier", "Verifier", "llm"), ("reporter", "Reporter", "llm")]
NODE_LABEL = {n: label for n, label, _ in NODES}
NODE_KIND = {n: kind for n, _, kind in NODES}
STATUS_LABEL = {"compliant": "compliant", "non_compliant": "non-compliant", "anomaly": "anomaly",
                "inconclusive": "inconclusive", "not_exercised": "not exercised",
                # hypothesis statuses, anomaly severities and audit issue severities
                "confirmed": "confirmed", "refuted": "refuted", "untested": "untested", "not_applicable": "not applicable",
                "proposed": "proposed", "must_violation": "MUST violation", "definition_violation": "definition violation",
                "should_deviation": "SHOULD deviation", "robustness": "robustness", "allowed_variation": "allowed variation",
                "unclassified": "unclassified", "blocking": "blocking", "minor": "minor"}
ROUTE_LABEL = {"planner": "back to the Planner", "generator": "back to the Probe Generator", "reporter": "on to the Reporter"}

CSS = """
footer { display: none !important; }
.gradio-container { max-width: 1320px !important; margin: 0 auto !important; }
.generating { border-color: var(--block-border-color) !important; }

.pp-head { display: flex; justify-content: space-between; align-items: baseline; flex-wrap: wrap; gap: 10px 24px;
  border-bottom: 1px solid #dddcd6; padding: 4px 2px 12px; }
.pp-logo { font-family: var(--font-mono); font-weight: 700; font-size: 1.4rem; letter-spacing: -0.02em; color: #1f1f1c; }
.pp-logo::before { content: ""; display: inline-block; width: 11px; height: 11px; margin-right: 9px; background: #1f6fd1;
  vertical-align: 2px; border-radius: 1px; box-shadow: 4px 4px 0 #f47230; }
.pp-sub { margin-left: 12px; color: #6b6a63; font-size: .95rem; }
.pp-facts { display: flex; flex-wrap: wrap; gap: 6px; }
.pp-facts span { font-family: var(--font-mono); font-size: .76rem; color: #4a4944; border: 1px solid #dddcd6;
  background: #fff; padding: 1px 7px; border-radius: 3px; }
.pp-intro { color: #45443f; margin: 10px 2px 2px; max-width: 920px; font-size: .94rem; line-height: 1.55; }

.pp-idle { color: #77766f; font-size: .92rem; padding: 12px 14px; border: 1px dashed #d4d3cc; border-radius: 4px; background: #fbfbf9; }
.pp-progress { border: 1px solid #dddcd6; border-radius: 4px; background: #fff; padding: 10px 14px; }
.pp-steps { display: flex; flex-wrap: wrap; align-items: center; gap: 4px; margin-bottom: 7px; }
.pp-step { font-size: .8rem; padding: 2px 9px; border-radius: 3px; border: 1px solid #dddcd6; color: #8a8982; background: #fafaf8; }
.pp-step.done { color: #3d3c38; background: #efeee9; }
.pp-step.on.k-llm { color: #fff; background: #1f6fd1; border-color: #1f6fd1; }
.pp-step.on.k-code { color: #fff; background: #4a4944; border-color: #4a4944; }
.pp-arrow { color: #b5b4ad; font-size: .8rem; }
.pp-now { font-size: .86rem; color: #4a4944; }
.pp-spin { display: inline-block; width: 9px; height: 9px; margin-right: 8px; border: 2px solid #c9c8c1;
  border-top-color: #1f6fd1; border-radius: 50%; animation: pp-spin 0.8s linear infinite; vertical-align: -1px; }
@keyframes pp-spin { to { transform: rotate(360deg); } }

.pp-verdict { border: 1px solid #dddcd6; border-left-width: 5px; border-radius: 4px; background: #fff; padding: 10px 16px; }
.pp-verdict.v-fail { border-left-color: #c0392b; } .pp-verdict.v-warn { border-left-color: #c77700; }
.pp-verdict.v-ok { border-left-color: #2e7d32; } .pp-verdict.v-open { border-left-color: #8a8982; }
.pp-verdict.v-error { border-left-color: #c0392b; background: #fdf6f5; }
.pp-vk { font-size: .72rem; text-transform: uppercase; letter-spacing: .08em; color: #77766f; }
.pp-vv { font-size: 1.25rem; font-weight: 700; margin: 1px 0 3px; color: #1f1f1c; }
.pp-verdict.v-fail .pp-vv { color: #a8321f; } .pp-verdict.v-ok .pp-vv { color: #276b2b; } .pp-verdict.v-warn .pp-vv { color: #9a5c00; }
.pp-vs { font-family: var(--font-mono); font-size: .8rem; color: #5d5c56; }
.pp-verdict.v-error .pp-vs { font-family: inherit; font-size: .92rem; color: #5a2a22; }

.pp-trace { display: flex; flex-direction: column; gap: 10px; }
.pp-ev { border: 1px solid #e3e2dc; border-left: 3px solid #4a4944; border-radius: 3px; padding: 8px 12px 10px; background: #fff; }
.pp-ev.k-llm { border-left-color: #1f6fd1; } .pp-ev.k-loop { border-left-color: #f47230; background: #fffaf6; }
.pp-ev-head { display: flex; align-items: baseline; gap: 10px; flex-wrap: wrap; }
.pp-t { font-family: var(--font-mono); font-size: .75rem; color: #8a8982; min-width: 52px; }
.pp-node { font-size: .74rem; font-weight: 600; padding: 1px 7px; border-radius: 3px; color: #fff; background: #4a4944; }
.pp-node.k-llm { background: #1f6fd1; } .pp-node.k-loop { background: #f47230; }
.pp-ev-title { font-weight: 600; color: #262624; font-size: .93rem; }
.pp-ev-body { margin-top: 6px; font-size: .9rem; color: #33322e; }
.pp-ev-body p { margin: 4px 0; }
.pp-k { font-size: .72rem; text-transform: uppercase; letter-spacing: .06em; color: #77766f; margin-right: 6px; }
.pp-list { margin: 4px 0 2px; padding-left: 0; list-style: none; }
.pp-list li { margin: 3px 0; line-height: 1.45; }
.pp-ids { font-family: var(--font-mono); font-size: .76rem; color: #5d5c56; margin-left: 4px; }
.pp-chip { display: inline-block; font-size: .76rem; border: 1px solid #dddcd6; border-radius: 3px; padding: 0 6px; margin: 2px 4px 2px 0; background: #fafaf8; color: #4a4944; }
.pp-tag { display: inline-block; font-size: .7rem; font-weight: 600; border-radius: 3px; padding: 0 6px; margin-right: 6px; border: 1px solid #dddcd6; color: #5d5c56; background: #f4f3ef; vertical-align: 1px; }
.pp-tag.ok { color: #276b2b; border-color: #b9d8bb; background: #eef6ee; }
.pp-tag.bad { color: #a8321f; border-color: #ebc2bb; background: #fbefed; }
.pp-muted { color: #77766f; font-size: .84rem; }
q { quotes: "\\201C" "\\201D"; color: #3d3c38; }

.pp-scroll { overflow-x: auto; margin-top: 4px; }
.pp-table { border-collapse: collapse; width: 100%; font-size: .84rem; border: 1px solid #e3e2dc !important; }
.pp-table th { text-align: left; font-weight: 600; font-size: .74rem; text-transform: uppercase; letter-spacing: .04em; color: #6b6a63;
  background: #f4f3ef; border: none !important; border-bottom: 1px solid #dddcd6 !important; padding: 5px 8px; white-space: nowrap; }
.pp-table td { border: none !important; border-bottom: 1px solid #ecebe6 !important; padding: 5px 8px; vertical-align: top; }
.pp-table td.m, .pp-table code { font-family: var(--font-mono); font-size: .8rem; }
.pp-table code, .pp-ev-body code { background: none; padding: 0; color: #1f1f1c; }
.pp-table tr.bad td { background: #fdf6f5; }
.pp-badge { display: inline-block; min-width: 92px; text-align: center; white-space: nowrap; font-size: .74rem; font-weight: 600;
  padding: 1px 7px; border-radius: 3px; border: 1px solid; }
.s-compliant { color: #276b2b; border-color: #b9d8bb; background: #eef6ee; }
.s-non_compliant { color: #a8321f; border-color: #ebc2bb; background: #fbefed; }
.s-anomaly { color: #9a5c00; border-color: #ecd3a6; background: #fdf5e6; }
.s-inconclusive, .s-not_exercised { color: #5d5c56; border-color: #dddcd6; background: #f4f3ef; }
.s-confirmed, .s-must_violation, .s-definition_violation, .s-blocking { color: #a8321f; border-color: #ebc2bb; background: #fbefed; }
.s-refuted, .s-allowed_variation { color: #276b2b; border-color: #b9d8bb; background: #eef6ee; }
.s-should_deviation, .s-robustness { color: #9a5c00; border-color: #ecd3a6; background: #fdf5e6; }
.s-untested, .s-not_applicable, .s-proposed, .s-unclassified, .s-minor { color: #5d5c56; border-color: #dddcd6; background: #f4f3ef; }
.pp-step-k { font-size: .66rem; letter-spacing: .04em; margin-left: 5px; opacity: .75; }
.pp-pre { font-family: var(--font-mono); font-size: .76rem; line-height: 1.45; white-space: pre-wrap; word-break: break-word;
  color: #33322e; background: #fafaf8; border: 1px solid #ecebe6; border-radius: 3px; padding: 6px 9px; margin: 4px 0 0;
  max-height: 360px; overflow: auto; }
.pp-pred { margin: 0; padding-left: 0; list-style: none; }
.pp-pred li { margin: 0 0 5px; line-height: 1.4; }
.pp-sec { margin: 14px 2px 2px; }
.pp-idle .pp-steps { margin: 8px 0 0; }
.pp-cite .pp-src { font-family: var(--font-mono); font-size: .78rem; font-weight: 600; }
.pp-cite q { display: block; margin-top: 3px; font-size: .82rem; }
.pp-empty { color: #8a8982; font-size: .9rem; padding: 6px 2px; }

.pp-report { max-width: 900px; }
.pp-report td, .pp-report th { word-break: normal !important; overflow-wrap: normal !important; min-width: 6.5em; }
.pp-report h1 { font-size: 1.3rem; } .pp-report h2 { font-size: 1.1rem; margin-top: 1.2em; } .pp-report h3 { font-size: 1rem; }
"""

# Gradio localises its built-in strings ("Error", "Use via API", ...) from the browser language, and follows the
# system dark mode. The project is English-only and the custom panels are designed for a light page, so pin both
# before Gradio's scripts run.
FORCE_EN_HEAD = """<script>
(function () {
  try {
    Object.defineProperty(window.navigator, "language", {get: function () { return "en-US"; }, configurable: true});
    Object.defineProperty(window.navigator, "languages", {get: function () { return ["en-US", "en"]; }, configurable: true});
  } catch (e) {}
  document.documentElement.lang = "en";
  function light() { if (document.body && document.body.classList.contains("dark")) document.body.classList.remove("dark"); }
  document.addEventListener("DOMContentLoaded", function () {
    light();
    new MutationObserver(light).observe(document.body, {attributes: true, attributeFilter: ["class"]});
  });
})();
</script>"""


def esc(x) -> str:
    return html.escape(str(x))


def _badge(status: str) -> str:
    return f"<span class='pp-badge s-{esc(status)}'>{esc(STATUS_LABEL.get(status, status))}</span>"


def _table(head: list[str], rows: list[list[str]], row_classes: list[str] | None = None) -> str:
    th = "".join(f"<th>{h}</th>" for h in head)
    body = "\n".join(f"<tr class='{(row_classes or [''] * len(rows))[i]}'>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>"
                     for i, r in enumerate(rows))
    return f"<div class='pp-scroll'><table class='pp-table'><thead><tr>{th}</tr></thead><tbody>\n{body}\n</tbody></table></div>\n"


def _special(p: dict) -> str:
    out = []
    if p.get("malformation", "none") != "none":
        out.append(p["malformation"])
    if p.get("pipeline", 1) > 1:
        out.append(f"pipeline x{p['pipeline']}")
    if p.get("expect_nonexistent"):
        out.append("nonexistent name")
    return ", ".join(out)




def _query_cell(p: dict) -> str:
    q = f"{esc(p['transport'].upper())} <code>{esc(p['qname'])} {esc(p['qtype'])}</code>"
    if p.get("edns"):
        q += f" <span class='pp-muted'>EDNS v{p.get('edns_version', 0)}/{p.get('payload')}</span>"
    extra = _special({k: v for k, v in p.items() if k != "expect_nonexistent"})
    if extra:
        q += f" <span class='pp-muted'>{esc(extra)}</span>"
    return q


def _wire_cell(o: dict) -> str:
    w = o.get("wire")
    if not w:
        return "-"
    if o["probe"]["transport"] == "udp":
        n = w.get("ip_fragments", 0)
        txt = f"{n} IP fragments" if n > 1 else ("1 packet" if n == 1 else "nothing came back")
        if w.get("df"):
            txt += ", DF"
    elif w.get("rst_from_server"):
        txt = "server sent RST"
    else:
        txt = "segments " + "+".join(str(n) for n in w.get("server_data_segments", [])[:6])
        if w.get("len_prefix_alone"):
            txt += " <span class='pp-tag bad'>length prefix sent alone</span>"
    if w.get("wire_matches_socket") is True:
        txt += " <span class='pp-muted'>= socket</span>"
    elif w.get("wire_matches_socket") is False:
        txt += " <span class='pp-tag bad'>differs from socket</span>"
    return txt


def _status_cell(s: str) -> str:
    return esc(s) if s == "ok" else f"<b>{esc(s)}</b>"


def _obs_rows(obs: list[dict]) -> str:
    """Probe evidence tab: every probe of the run, one row per response."""
    if not obs:
        return "<p class='pp-empty'>Probe results show up here as soon as the first batch has run.</p>"
    rows, classes = [], []
    for o in obs:
        for r in (o["responses"] or [{}]):
            flags = " ".join(f for f, on in (("QR", r.get("qr")), ("AA", r.get("aa")), ("TC", r.get("tc")), ("RD", r.get("rd"))) if on)
            size = str(r.get("len", "-"))
            if "tcp_declared_len" in r and r.get("tcp_declared_len") != r.get("tcp_received_len"):
                size += f" <span class='pp-tag bad'>length field {r['tcp_declared_len']}, got {r['tcp_received_len']}</span>"
            rows.append([f"<code>{esc(o['probe_id'])}</code>", str(o.get("iteration", "")), _query_cell(o["probe"]),
                         _status_cell(o["status"]), f"<code>{esc(r.get('rcode_name', '-'))}</code>", size, f"<code>{flags or '-'}</code>",
                         str(r.get("ancount", "-")), f"v{r.get('opt_version')}" if r.get("opt_present") else "-", _wire_cell(o)])
            classes.append("" if o["status"] == "ok" else "bad")
    return _table(["probe", "round", "query", "status", "rcode", "bytes", "flags", "answers", "OPT", "on the wire"], rows, classes)








# ------------------------------------------------------------------ trace parts






def _val(v) -> str:
    return v if isinstance(v, str) else json.dumps(v, separators=(",", ":"))


def _chips(items) -> str:
    return "".join(f"<span class='pp-chip'>{esc(x)}</span>" for x in items)


def _ids(items) -> str:
    return ", ".join(f"<code>{esc(x)}</code>" for x in items) or "-"


def _rfc_ref(rfc, section) -> str:
    return f"<code>RFC {esc(rfc)} §{esc(section)}</code>"


def _basis_html(b: dict) -> str:
    """One RFC quote a hypothesis rests on, with the result of the verbatim check."""
    strength = f" <span class='pp-muted'>{esc(b['strength'])}</span>" if b.get("strength") else ""
    if b.get("verified"):
        return (f"<div class='pp-cite'><span class='pp-tag ok'>quote checked</span>{_rfc_ref(b.get('rfc'), b.get('section'))}"
                f"{strength}<q>{esc(b.get('quote', ''))}</q></div>")
    return (f"<div class='pp-cite'><span class='pp-tag bad'>rejected</span>{_rfc_ref(b.get('rfc'), b.get('section'))}{strength}"
            f"<q>{esc(str(b.get('quote', ''))[:200])}</q><span class='pp-muted'>{esc(b.get('verification', ''))}</span></div>")


def _predictions_html(preds: list[dict]) -> str:
    if not preds:
        return "-"
    return "<ul class='pp-pred'>" + "".join(
        f"<li><span class='pp-muted'>{esc(p.get('condition', ''))}</span><br><span class='pp-tag bad'>fault</span>{esc(p.get('if_fault', ''))}"
        f"<br><span class='pp-tag ok'>compliant</span>{esc(p.get('if_compliant', ''))}</li>" for p in preds) + "</ul>"


def _hypotheses_table(hyps: list[dict]) -> str:
    if not hyps:
        return "<p class='pp-muted'>No hypothesis survived the quote check.</p>"
    rows = []
    for h in hyps:
        cell = esc(h.get("statement", ""))
        if h.get("catalog_tag"):
            cell += f"<div class='pp-muted'>catalog tag: <code>{esc(h['catalog_tag'])}</code></div>"
        src = (h.get("origin") or {}).get("from_anomalies") or []
        if src:
            cell += f"<div class='pp-muted'>to explain {_ids(src)}</div>"
        rows.append([f"<code>{esc(h.get('id'))}</code>", cell, "".join(_basis_html(b) for b in h.get("rfc_basis") or []) or "-",
                     _predictions_html(h.get("predictions") or [])])
    return _table(["id", "hypothesis (suspected fault)", "RFC basis", "predictions: fault vs compliant"], rows)


def _rejected_html(rej: list[dict]) -> str:
    if not rej:
        return ""
    items = []
    for r in rej:
        what = "allowed-variation claim" if r.get("kind") == "allowed_variation" else "hypothesis"
        items.append(f"<li><span class='pp-tag bad'>rejected</span><span class='pp-muted'>{what}:</span> {esc(r.get('statement', ''))}"
                     f" <span class='pp-muted'>({esc(r.get('reason', ''))})</span></li>")
    return f"<p class='pp-sec'><span class='pp-k'>Rejected by code</span></p><ul class='pp-list'>{''.join(items)}</ul>"


def _planner_ev(d: dict) -> str:
    it = d.get("intent") or {}
    body = ""
    if it.get("interpretation"):
        body += f"<p><span class='pp-k'>Read as</span>{esc(it['interpretation'])}</p>"
    if "hypotheses" not in d:  # out of scope: only the intent exists
        return body + f"<p><span class='pp-tag bad'>out of scope</span>{esc(it.get('reason', ''))}</p>"
    if it.get("families"):
        body += f"<p><span class='pp-k'>Problem families</span>{_chips(it['families'])}</p>"
    if d.get("anomalies"):
        body += f"<p><span class='pp-k'>Unexplained anomalies</span>{_ids(d['anomalies'])}</p>"
    if d.get("queries"):
        body += "<p><span class='pp-k'>Retrieval queries</span></p><ul class='pp-list'>" + "".join(
            f"<li><q>{esc(q)}</q></li>" for q in d["queries"]) + "</ul>"
    if d.get("retrieved"):
        body += f"<p><span class='pp-k'>RFC passages retrieved</span>{_chips(d['retrieved'])}</p>"
    body += f"<p class='pp-sec'><span class='pp-k'>{'New hypotheses' if 'anomalies' in d else 'Hypotheses'}</span></p>"
    body += _hypotheses_table(d.get("hypotheses") or [])
    if d.get("allowed"):
        body += "<p class='pp-sec'><span class='pp-k'>Allowed variations</span></p><ul class='pp-list'>" + "".join(
            f"<li><span class='pp-tag ok'>quote checked</span>{esc(a.get('description', ''))} {_rfc_ref(a.get('rfc'), a.get('section'))}"
            f"<q>{esc(a.get('quote', ''))}</q></li>" for a in d["allowed"]) + "</ul>"
    body += _rejected_html(d.get("rejected") or [])
    if d.get("notes"):
        body += f"<p><span class='pp-k'>Notes</span>{esc(d['notes'])}</p>"
    return body


def _probe_rows(probes: list[dict], tests: list[dict]) -> str:
    if not probes:
        return "<p class='pp-muted'>No probes.</p>"
    by_probe: dict[str, list[dict]] = {}
    for t in tests or []:
        by_probe.setdefault(t.get("probe_id"), []).append(t)
    rows = []
    for p in probes:
        maps = by_probe.get(p["id"], [])
        tcell = "<br>".join(f"<code>{esc(t.get('hypothesis_id'))}</code> " + (
            "<span class='pp-tag'>control</span>" if t.get("role") == "control" else "<span class='pp-muted'>discriminating</span>")
            for t in maps) or "<span class='pp-muted'>not mapped</span>"
        rows.append([f"<code>{esc(p['id'])}</code>", esc(p["transport"].upper()), f"<code>{esc(p['qname'])} {esc(p['qtype'])}</code>",
                     f"<code>v{p.get('edns_version', 0)}/{p.get('payload')}</code>" if p.get("edns") else "-",
                     esc(_special(p)) or "-", tcell, esc(p.get("purpose", ""))])
    return _table(["id", "proto", "question", "EDNS", "special", "tests", "why this probe"], rows)


def _generator_ev(d: dict) -> str:
    body = _probe_rows(d.get("probes") or [], d.get("tests") or [])
    if d.get("invalid"):
        body += f"<p class='pp-muted'>{d['invalid']} proposed probe(s) did not match the schema and were dropped.</p>"
    return body


def _auditor_ev(d: dict) -> str:
    tag = "<span class='pp-tag ok'>approved</span>" if d.get("approved") else "<span class='pp-tag bad'>rejected</span>"
    body = f"<p>{tag}<span class='pp-k'>Review {esc(d.get('attempt', 1))}</span>{esc(d.get('summary', ''))}</p>"
    issues = d.get("issues") or []
    if issues:
        rows, classes = [], []
        for i in issues:
            blocking = i.get("by") == "code" or i.get("severity", "blocking") != "minor"
            fix = esc(i.get("fix", ""))
            if i.get("by") == "code":
                fix += " <span class='pp-tag'>found by code</span>"
            rows.append([_badge("blocking" if blocking else "minor"), f"<code>{esc(i.get('hypothesis_id') or '-')}</code>",
                         f"<code>{esc(i.get('probe_id') or '-')}</code>", esc(i.get("problem", "")), fix])
            classes.append("bad" if blocking else "")
        body += _table(["severity", "hypothesis", "probe", "problem", "suggested fix"], rows, classes)
    if d.get("untestable"):
        body += "<p class='pp-sec'><span class='pp-k'>Untestable with the available probes</span></p><ul class='pp-list'>" + "".join(
            f"<li><code>{esc(h)}</code> {esc(r)}</li>" for h, r in d["untestable"].items()) + "</ul>"
    return body


def _evidence_html(ev: list[dict]) -> str:
    return "<br>".join(f"<code>{esc(e.get('path'))}={esc(_val(e.get('value')))}</code>" for e in ev or []) or "-"


def _anomaly_rfc(a: dict) -> str:
    if not a.get("rfc"):
        return "-"
    out = _rfc_ref(a["rfc"], a.get("section"))
    if a.get("quote") and a.get("quote_verified"):
        out = f"<div class='pp-cite'><span class='pp-tag ok'>quote checked</span>{out}<q>{esc(a['quote'])}</q></div>"
    return out


def _anomalies_table(anomalies: list[dict], unexplained: list[str]) -> str:
    rows, classes = [], []
    for a in anomalies:
        if a["id"] in unexplained:
            expl = "<span class='pp-tag bad'>unexplained</span>"
        elif a.get("explained_by"):
            expl = _ids(a["explained_by"])
        else:
            expl = "<span class='pp-muted'>none</span>"
        scope = "yes" if a.get("in_scope", True) else "<span class='pp-tag'>outside the request</span>"
        rows.append([f"<code>{esc(a['id'])}</code>", esc(a.get("description", "")), _evidence_html(a.get("evidence")),
                     _badge(a.get("severity", "unclassified")), _anomaly_rfc(a), expl, scope])
        classes.append("bad" if a["id"] in unexplained else "")
    return _table(["id", "anomaly", "evidence (measured)", "severity", "RFC", "explained by", "in scope"], rows, classes)


def _status_board(hyps: list[dict]) -> str:
    rows = [[f"<code>{esc(h.get('id'))}</code>", _badge(h.get("status") or "proposed"), esc(h.get("statement", "")),
             f"<span class='pp-muted'>{esc(h.get('status_reason') or '')}</span>", _ids(h.get("probe_ids") or [])] for h in hyps]
    return _table(["id", "status", "hypothesis", "reason", "probes cited"], rows)


def _verifier_ev(d: dict) -> str:
    body = f"<p>{esc(d['summary'])}</p>" if d.get("summary") else ""
    anomalies, unexpl = d.get("anomalies") or [], d.get("unexplained") or []
    counted = [a for a in anomalies if a.get("in_scope", True) and a.get("severity") != "allowed_variation"]
    cover = f" <span class='pp-muted'>{len(counted) - len(unexpl)} of {len(counted)} in-scope anomalies explained</span>" if counted else ""
    body += f"<p class='pp-sec'><span class='pp-k'>Anomalies</span>{cover}</p>"
    body += _anomalies_table(anomalies, unexpl) if anomalies else "<p class='pp-muted'>No anomaly found in the measurements.</p>"
    body += "<p class='pp-sec'><span class='pp-k'>Hypothesis status</span></p>" + _status_board(d.get("hypotheses") or [])
    if d.get("guard_problems"):
        body += ("<p class='pp-sec'><span class='pp-tag bad'>rejected by code</span>Parts of the Verifier's answer broke a guard rule "
                 "(evidence must match the measurements, statuses must be backed by probes):</p><ul class='pp-list'>"
                 + "".join(f"<li>{esc(p)}</li>" for p in d["guard_problems"]) + "</ul>")
        if d.get("remaining_problems"):
            body += ("<p class='pp-muted'>Still failing after the retry, so code downgraded the affected hypotheses:</p><ul class='pp-list'>"
                     + "".join(f"<li>{esc(p)}</li>" for p in d["remaining_problems"]) + "</ul>")
        else:
            body += "<p class='pp-muted'>The Verifier was asked again and its second answer passed the checks.</p>"
    route = ROUTE_LABEL.get(d.get("route"), d.get("route") or "")
    why = str(d.get("why", "")).split(": back to the")[0]  # the reason text may already name the destination
    body += f"<p class='pp-sec'><span class='pp-k'>Next</span><b>{esc(route)}</b> &middot; {esc(why)}</p>"
    if d.get("verdict"):
        body += f"<p><span class='pp-k'>Verdict so far</span><code>{esc(d['verdict'])}</code></p>"
    return body


def _executor_ev(d: dict) -> str:
    return (f"<p><span class='pp-k'>Measured facts</span><span class='pp-muted'>values only, no judgement; the Verifier must cite "
            f"these paths</span></p><pre class='pp-pre'>{esc(d.get('facts', ''))}</pre>")


def _event_body(ev: dict) -> str:
    node, d = ev["node"], ev.get("detail")
    if not isinstance(d, dict):
        return ""
    fn = {"planner": _planner_ev, "generator": _generator_ev, "auditor": _auditor_ev, "executor": _executor_ev,
          "verifier": _verifier_ev}.get(node)
    return fn(d) if fn else ""


def _event_head(ev: dict) -> tuple[str, str]:
    d = ev.get("detail")
    if ev["node"] == "planner" and isinstance(d, dict) and "anomalies" in d:
        return "loop", "Planner (revise)"
    return NODE_KIND.get(ev["node"], "code"), NODE_LABEL.get(ev["node"], ev["node"])


# ------------------------------------------------------------------ trace
def render_event(ev: dict, t: float | None = None) -> str:
    kind, label = _event_head(ev)
    body = _event_body(ev)
    stamp = f"<span class='pp-t'>+{t:.1f}s</span>" if t is not None else ""
    return (f"<div class='pp-ev k-{kind}'><div class='pp-ev-head'>{stamp}<span class='pp-node k-{kind}'>{esc(label)}</span>"
            f"<span class='pp-ev-title'>{esc(ev['title'])}</span></div>" + (f"<div class='pp-ev-body'>{body}</div>" if body else "") + "</div>\n")


def render_trace(events: list[dict], stamps: list[float] | None = None) -> str:
    if not events:
        return "<p class='pp-empty'>The agent's steps show up here while it runs.</p>"
    return "<div class='pp-trace'>\n" + "".join(render_event(e, stamps[i] if stamps and i < len(stamps) else None)
                                                for i, e in enumerate(events)) + "</div>"




_STATUS_ORDER = {"confirmed": 0, "inconclusive": 1, "untested": 2, "not_applicable": 3, "refuted": 4, "proposed": 5}


def _hnum(hid) -> int:
    s = str(hid).lstrip("H")
    return int(s) if s.isdigit() else 0


def findings_html(state: dict) -> str:
    """Findings tab: one row per hypothesis, then the anomalies no confirmed hypothesis explains."""
    hyps = state.get("hypotheses") or []
    anomalies = state.get("anomalies") or []
    unexpl = state.get("unexplained") or []
    if not hyps and not anomalies:
        if state.get("verdict") == "OUT OF SCOPE":
            return "<p class='pp-empty'>The request is outside the supported scope, so no hypothesis was formed.</p>"
        if state.get("stop_reason"):
            return f"<p class='pp-empty'>No findings: {esc(state['stop_reason'])}.</p>"
        return "<p class='pp-empty'>Findings appear once the Planner has formed hypotheses; the Verifier then sets their status.</p>"
    out = ""
    if hyps:
        rows, classes = [], []
        for h in sorted(hyps, key=lambda h: (_STATUS_ORDER.get(h.get("status"), 9), _hnum(h["id"]))):
            st = h.get("status") or "proposed"
            cell = f"<code>{esc(h['id'])}</code> {esc(h.get('statement', ''))}"
            cite = next((b for b in h.get("rfc_basis") or [] if b.get("verified")), None)
            meta = []
            if h.get("catalog_tag"):
                meta.append(f"catalog tag: <code>{esc(h['catalog_tag'])}</code>")
            if cite and cite.get("strength"):
                meta.append(f"strength: {esc(cite['strength'])}")
            origin = h.get("origin") or {}
            if origin.get("round", 1) > 1:
                meta.append(f"added in round {esc(origin['round'])}" + (f" to explain {_ids(origin['from_anomalies'])}"
                                                                         if origin.get("from_anomalies") else ""))
            cell += "".join(f"<div class='pp-muted'>{m}</div>" for m in meta)
            ev = [e for a in anomalies if h["id"] in (a.get("explained_by") or []) for e in a.get("evidence") or []]
            evidence = _evidence_html(ev[:6]) if ev else ""
            if h.get("probe_ids"):
                evidence += ("<br>" if evidence else "") + f"<span class='pp-muted'>probes</span> {_ids(h['probe_ids'])}"
            reason = esc(h.get("status_reason") or "")
            if h.get("audit_note"):
                reason += f"<div class='pp-muted'>{esc(h['audit_note'])}</div>"
            cite_html = (f"<div class='pp-cite'><span class='pp-src'>RFC {esc(cite['rfc'])} §{esc(cite['section'])}</span> "
                         f"<span class='pp-tag ok'>quote checked</span><q>{esc(cite['quote'])}</q></div>") if cite else "-"
            rows.append([_badge(st), cell, reason or "-", evidence or "-", cite_html])
            classes.append("bad" if st == "confirmed" else "")
        out += ("<p class='pp-muted'>Each hypothesis is a suspected fault. <b>confirmed</b>: the predicted fault was measured; "
                "<b>refuted</b>: a discriminating probe ran and the fault did not appear.</p>")
        out += _table(["status", "hypothesis", "what the Verifier saw", "evidence", "RFC text"], rows, classes)
    open_ = [a for a in anomalies if a["id"] in unexpl]
    other = [a for a in anomalies if not a.get("in_scope", True) and a["id"] not in unexpl]
    for title, items in (("Unexplained anomalies (no confirmed hypothesis explains them)", open_),
                         ("Other observations (outside the request)", other)):
        if items:
            rows = [[_badge(a.get("severity", "unclassified")), f"<code>{esc(a['id'])}</code> {esc(a.get('description', ''))}",
                     _evidence_html(a.get("evidence")), _anomaly_rfc(a)] for a in items]
            out += f"<p class='pp-sec'><span class='pp-k'>{title}</span></p>" + _table(["severity", "anomaly", "evidence (measured)", "RFC"], rows)
    if state.get("allowed"):
        out += "<p class='pp-sec'><span class='pp-k'>Allowed variations (the RFC permits this behaviour)</span></p><ul class='pp-list'>" + "".join(
            f"<li><span class='pp-tag ok'>quote checked</span>{esc(a.get('description', ''))} {_rfc_ref(a.get('rfc'), a.get('section'))}"
            f"<q>{esc(a.get('quote', ''))}</q></li>" for a in state["allowed"]) + "</ul>"
    return out




def _verdict_class(v: str) -> str:
    if v.startswith("NON-COMPLIANT"):
        return "fail"
    if v.startswith(("COMPLIANT WITH", "ANOMALY")):
        return "warn"
    if v.startswith("COMPLIANT"):
        return "ok"
    return "open"




def verdict_text(state: dict) -> str:
    """Verdict text; a run that stopped before any hypothesis was tested has none, so say why."""
    v = state.get("verdict") or ""
    if not v and state.get("stop_reason"):
        v = f"INCONCLUSIVE ({state['stop_reason']})"
    return v or "INCONCLUSIVE"


def _verdict_card(state: dict, run_dir, secs: float) -> str:
    v = verdict_text(state)
    u = state.get("usage", {})
    n_rounds = state.get("round") or 1
    tokens = u.get("prompt_tokens", 0) + u.get("completion_tokens", 0)
    hyps = state.get("hypotheses") or []
    counts = {s: sum(h.get("status") == s for h in hyps) for s in ("confirmed", "refuted")}
    stats = (f"{len(state.get('observations') or [])} probes · {n_rounds} diagnosis round{'s' if n_rounds != 1 else ''} · "
             f"{len(hyps)} hypotheses ({counts['confirmed']} confirmed, {counts['refuted']} refuted) · "
             f"{len(state.get('unexplained') or [])} unexplained · "
             f"{u.get('llm_calls', 0)} LLM calls · {tokens / 1000:.1f}k tokens · {secs:.0f} s")
    stop = f"<div class='pp-vs'>stopped: {esc(state['stop_reason'])}</div>" if state.get("stop_reason") else ""
    return (f"<div class='pp-verdict v-{_verdict_class(v)}' data-verdict='{esc(v)}'><div class='pp-vk'>Verdict</div>"
            f"<div class='pp-vv'>{esc(v)}</div><div class='pp-vs'>{stats}</div>{stop}"
            f"<div class='pp-vs'>saved to runs/{esc(run_dir.name)}/</div></div>")


def _steps(nodes: list[tuple], events: list[dict] | None = None) -> str:
    events = events or []
    seen = {e["node"] for e in events}
    last = events[-1]["node"] if events else None
    return "<span class='pp-arrow'>&rarr;</span>".join(
        f"<span class='pp-step k-{kind}{' on' if n == last else ' done' if n in seen else ''}'>{label}"
        f"<span class='pp-step-k'>{'LLM' if kind == 'llm' else 'code'}</span></span>" for n, label, kind in nodes)


def _progress(events: list[dict], n_probes: int, secs: float, nodes: list[tuple] = NODES, extra: str = "") -> str:
    now = esc(events[-1]["title"]) if events else "Starting the planner"
    return (f"<div class='pp-progress'><div class='pp-steps'>{_steps(nodes, events)}</div><div class='pp-now'><span class='pp-spin'></span>{now}"
            f" <span class='pp-muted'>· {extra}{n_probes} probes so far · {secs:.0f} s</span></div></div>")


def _error_box(msg: str) -> str:
    return f"<div class='pp-verdict v-error'><div class='pp-vk'>Run failed</div><div class='pp-vs'>{esc(msg)}</div></div>"


IDLE = ("<div class='pp-idle'>Nothing has run yet. Results and the agent's steps appear below."
        f"<div class='pp-steps'>{_steps(NODES)}</div></div>")


def _known_target(name) -> bool:
    return name in config.REAL_SERVERS or name in PORTS


def _fail_msg(e: Exception) -> str:
    msg = str(e) or e.__class__.__name__
    if isinstance(e, llm.LLMError) or "DEEPSEEK" in msg:
        msg = f"The language model call failed ({msg}). Check DEEPSEEK_API_KEY in .env and the network connection."
    return msg


def _check_inputs(objective: str, profile: str) -> str | None:
    if not objective:
        return "Type a testing objective first, or click one of the examples."
    if not _known_target(profile):
        return "Choose a target server from the list."
    return None




def run_ui(objective: str, profile: str, max_rounds: int, fast: bool):
    """Run the agent and stream its progress (max_rounds: diagnosis rounds, 1-3)."""
    objective = (objective or "").strip()
    err = _check_inputs(objective, profile)
    if err:
        yield (_error_box(err), "", "", "", "", None)
        return
    rounds = min(3, max(1, int(max_rounds or 3)))
    try:
        ensure_testbed()
        llm.THINKING = not fast
        target = target_for(profile)
        states = agent.stream(objective, target, rounds, True)
    except Exception as e:
        yield (_error_box(f"Could not start the run: {e}"), "", "", "", "", None)
        return
    t0 = time.monotonic()
    stamps: list[float] = []
    trace_html = render_trace([])
    last: dict = {}
    yield (_progress([], 0, 0, NODES), trace_html, findings_html({}), "", _obs_rows([]), None)
    try:
        for state in states:
            last = state
            evs = state.get("trace", [])
            now = time.monotonic() - t0
            stamps += [now] * (len(evs) - len(stamps))
            trace_html = render_trace(evs, stamps)
            extra = f"round {state.get('round') or 1} of {rounds} · "
            yield (_progress(evs, len(state.get("observations", [])), now, NODES, extra), trace_html,
                   findings_html(state), "", _obs_rows(state.get("observations", [])), None)
    except Exception as e:
        yield (_error_box(_fail_msg(e)), trace_html, findings_html(last), "", _obs_rows(last.get("observations", [])), None)
        return
    d = agent.save_run(last, profile)
    files = [str(d / n) for n in ("report.md", "wire.pcap", "probes.pcap", "probes.py", "state.json") if (d / n).exists()]
    yield (_verdict_card(last, d, time.monotonic() - t0), trace_html, findings_html(last),
           last.get("report", ""), _obs_rows(last.get("observations", [])), files)




def _header() -> str:
    model = os.getenv("DEEPSEEK_MODEL", "deepseek-flash")
    facts = [f"mode: {config.MODE}", f"capture: {'tcpdump' if config.CAPTURE else 'off'}", f"model: {model}"]
    if config.MODE == "docker":
        facts.append(f"{len(config.REAL_SERVERS)} real servers")
    facts.append(f"{len(PROFILES)} fault profiles")
    return ("<div class='pp-head'><div><span class='pp-logo'>PacketPilot</span><span class='pp-sub'>DNS compliance lab</span></div>"
            "<div class='pp-facts'>" + "".join(f"<span>{esc(f)}</span>" for f in facts) + "</div></div>"
            "<p class='pp-intro'>Write down what you want to check, pick a server and press Run PacketPilot. Language-model "
            "roles turn the request into fault hypotheses grounded in RFC text, design and review the probes, and judge the "
            "measurements; anomalies that no hypothesis explains send the agent back for new hypotheses. Plain code sends the "
            "packets, reads the answers and checks every RFC quote and every cited measurement. "
            "The agent only ever sees an address and a port.</p>")


def build() -> gr.Blocks:
    choices = []
    if config.MODE == "docker":
        choices += [(f"{name}  ·  {ip}:53  ·  {label}", name) for name, (ip, label) in config.REAL_SERVERS.items()]
    choices += [(f"fault/{p.name}  ·  {config.FAULTBED_HOST}:{PORTS[p.name]}", p.name) for p in PROFILES]
    with gr.Blocks(title="PacketPilot") as demo:
        gr.HTML(_header())
        with gr.Row(equal_height=False):
            with gr.Column(scale=3):
                objective = gr.Textbox(label="Objective", value=EXAMPLES[0], lines=3,
                                       placeholder="e.g. Does this server handle large responses correctly?")
                gr.Examples(EXAMPLES, inputs=objective, label="Objectives from our test set")
            with gr.Column(scale=2):
                profile = gr.Dropdown(choices, value="no_tc", label="Target server",
                                      info="Real servers first, then fault profiles that each break one rule on purpose.")
                rounds = gr.Slider(1, 3, value=3, step=1, label="Max diagnosis rounds",
                                   info="A revise round (new hypotheses) or an evidence round (more probes) counts as one.")
                fast = gr.Checkbox(value=True, label="Fast mode (reasoning off)", info="About 30 s per run instead of 1 to 2 minutes.")
                btn = gr.Button("Run PacketPilot", variant="primary")
        verdict = gr.HTML(IDLE)
        with gr.Tabs():
            with gr.Tab("Agent trace"):
                trace = gr.HTML(render_trace([]))
            with gr.Tab("Findings"):
                table = gr.HTML(findings_html({}))
            with gr.Tab("Report"):
                report = gr.Markdown(elem_classes=["pp-report"])
            with gr.Tab("Probe evidence"):
                obs = gr.HTML(_obs_rows([]))
            with gr.Tab("Downloads"):
                files = gr.File(label="Files from this run (also kept under runs/)", file_count="multiple")
        btn.click(run_ui, [objective, profile, rounds, fast], [verdict, trace, table, report, obs, files],
                  show_progress="hidden")
    return demo


def _theme() -> gr.themes.Base:
    sans = ["-apple-system", "BlinkMacSystemFont", "Segoe UI", "Helvetica Neue", "Arial", "sans-serif"]
    mono = ["ui-monospace", "SF Mono", "Menlo", "Consolas", "monospace"]
    return gr.themes.Base(primary_hue=gr.themes.colors.blue, neutral_hue=gr.themes.colors.stone,
                          radius_size=gr.themes.sizes.radius_sm, font=sans, font_mono=mono).set(
        body_background_fill="#f5f5f2", body_text_color="#1f1f1c", body_text_color_subdued="#6b6a63",
        background_fill_secondary="#f0efea", border_color_primary="#dddcd6",
        block_background_fill="#ffffff", block_border_color="#dddcd6", block_border_width="1px", block_shadow="none",
        block_radius="4px", block_label_background_fill="transparent", block_label_text_color="#55554f",
        block_label_border_width="0px", block_title_text_color="#2b2b28", block_title_text_weight="600",
        input_background_fill="#ffffff", input_border_color="#d4d3cc", input_shadow="none",
        button_primary_background_fill="#1f6fd1", button_primary_background_fill_hover="#195db0",
        button_primary_text_color="#ffffff", button_primary_border_color="#1f6fd1", button_primary_shadow="none",
        button_large_radius="4px", button_secondary_background_fill="#ffffff", button_secondary_border_color="#d4d3cc",
        slider_color="#1f6fd1", checkbox_background_color_selected="#1f6fd1", checkbox_border_color_selected="#1f6fd1",
        table_border_color="#dddcd6", layout_gap="14px")


def create_app(head_prefix: str = FORCE_EN_HEAD):
    """FastAPI app hosting the Gradio UI. A middleware keeps every page English-only:
    it overrides Accept-Language (server-side rendering) and injects `head_prefix` at the very top
    of <head>, so the browser language is pinned before Gradio's own scripts initialise i18n."""
    import re

    from fastapi import FastAPI, Request
    from fastapi.responses import Response

    api = FastAPI()

    @api.middleware("http")
    async def english_only(request: Request, call_next):
        hdrs = [(k, v) for k, v in request.scope["headers"] if k.lower() != b"accept-language"]
        request.scope["headers"] = hdrs + [(b"accept-language", b"en-US,en;q=0.9")]
        response = await call_next(request)
        if response.headers.get("content-type", "").startswith("text/html") and head_prefix:
            body = b"".join([chunk async for chunk in response.body_iterator])
            body = re.sub(rb"<head[^>]*>", lambda m: m.group(0) + head_prefix.encode(), body, count=1)
            headers = {k: v for k, v in response.headers.items() if k.lower() != "content-length"}
            return Response(content=body, status_code=response.status_code, headers=headers)
        return response

    return gr.mount_gradio_app(api, build(), path="/", css=CSS, theme=_theme(), show_error=True)


def main() -> None:
    import uvicorn
    ensure_testbed()
    uvicorn.run(create_app(), host=os.getenv("PACKETPILOT_UI_HOST", "127.0.0.1"),
                port=int(os.getenv("PACKETPILOT_UI_PORT", "7860")), log_level="warning")


if __name__ == "__main__":
    main()
