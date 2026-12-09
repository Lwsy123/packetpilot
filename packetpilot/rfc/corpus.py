"""RFC corpus: parse plain-text RFCs into section-level records.

Each record is {"rfc": "1035", "section": "4.2.1", "title": "UDP usage", "text": "..."}.
Page headers/footers and form feeds are removed so that quotes spanning a
page break can still be matched by the citation verifier.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parents[2] / "data" / "rfc"
RFCS = ["1035", "2308", "6891", "7766"]
SECTIONS_JSON = DATA_DIR / "sections.json"

_HEADER_RE = re.compile(r"^(\d{1,2}(?:\.\d{1,2})*)\.?\s{1,3}(?:-\s+)?([A-Z][^\n]{1,70})$")
_PAGE_LINE_RE = re.compile(r"^(RFC \d{3,4} .*\d{4}\s*$|.*\[Page \d+\]\s*$)")
_SKIP_TITLES = {"references", "normative references", "informative references",
                "authors' addresses", "author's address", "acknowledgements",
                "acknowledgments", "references and bibliography"}


def _is_successor(prev: tuple[int, ...] | None, new: tuple[int, ...]) -> bool:
    if prev is None:
        return new == (1,)
    if new == prev + (1,):
        return True
    for depth in range(len(prev), 0, -1):
        if new == prev[: depth - 1] + (prev[depth - 1] + 1,):
            return True
    return False


def _clean_lines(raw: str) -> list[str]:
    out = []
    for line in raw.replace("\f", "\n").splitlines():
        if _PAGE_LINE_RE.match(line):
            continue
        out.append(line.rstrip())
    return out


def parse_rfc(rfc: str, raw: str) -> list[dict]:
    lines = _clean_lines(raw)
    sections: list[dict] = []
    current = None
    prev_num = None
    for line in lines:
        m = _HEADER_RE.match(line)
        if m:
            num = tuple(int(x) for x in m.group(1).split("."))
            if num[0] <= 12 and _is_successor(prev_num, num):
                prev_num = num
                current = {"rfc": rfc, "section": m.group(1), "title": m.group(2).strip(), "lines": []}
                sections.append(current)
                continue
        if current is not None:
            current["lines"].append(line)
    records = []
    for s in sections:
        text = re.sub(r"\n{3,}", "\n\n", "\n".join(s["lines"]).strip("\n"))
        if s["title"].strip().lower() in _SKIP_TITLES:
            continue
        records.append({"rfc": s["rfc"], "section": s["section"], "title": s["title"], "text": text})
    return records


def build_corpus() -> list[dict]:
    records = []
    for rfc in RFCS:
        raw = (DATA_DIR / f"rfc{rfc}.txt").read_text(encoding="utf-8", errors="replace")
        records.extend(parse_rfc(rfc, raw))
    SECTIONS_JSON.write_text(json.dumps(records, indent=1), encoding="utf-8")
    return records


def load_corpus() -> list[dict]:
    if not SECTIONS_JSON.exists():
        return build_corpus()
    return json.loads(SECTIONS_JSON.read_text(encoding="utf-8"))


if __name__ == "__main__":
    recs = build_corpus()
    for rfc in RFCS:
        secs = [r for r in recs if r["rfc"] == rfc]
        print(f"RFC {rfc}: {len(secs)} sections; e.g. {[s['section'] for s in secs[:12]]}")
