"""Section-level BM25 retrieval over the RFC corpus, plus citation verification."""
from __future__ import annotations

import re
from functools import lru_cache

from rank_bm25 import BM25Okapi

from .corpus import load_corpus

_TOKEN_RE = re.compile(r"[a-z0-9]+")
_STOP = set("""a an the of to in and or for is are be by on with as that this it its
from at not no may can if any all which when will than then these those such into
there their them they been has have was were would should must shall""".split())


def _tokens(text: str) -> list[str]:
    return [t for t in _TOKEN_RE.findall(text.lower()) if t not in _STOP]


def normalize(text: str) -> str:
    """Collapse whitespace and undo line-wrap hyphenation for quote matching."""
    text = text.replace("’", "'").replace("‘", "'").replace("“", '"').replace("”", '"')
    text = re.sub(r"-\s*\n\s*", "-", text)
    return re.sub(r"\s+", " ", text).strip()


class RFCIndex:
    def __init__(self) -> None:
        self.records = load_corpus()
        self.by_key = {(r["rfc"], r["section"]): r for r in self.records}
        docs = [_tokens(f"{r['title']} {r['title']} {r['text']}") for r in self.records]
        self.bm25 = BM25Okapi(docs)

    def search(self, query: str, k: int = 5, rfcs: list[str] | None = None) -> list[dict]:
        scores = self.bm25.get_scores(_tokens(query))
        ranked = sorted(range(len(self.records)), key=lambda i: scores[i], reverse=True)
        out = []
        for i in ranked:
            r = self.records[i]
            if rfcs and r["rfc"] not in rfcs:
                continue
            out.append({**r, "score": round(float(scores[i]), 3)})
            if len(out) >= k:
                break
        return out

    def get(self, rfc: str, section: str) -> dict | None:
        rfc = str(rfc).upper().replace("RFC", "").strip()
        section = str(section).strip().lstrip("§").rstrip(".").strip()
        return self.by_key.get((rfc, section))

    def verify_quote(self, rfc: str, section: str, quote: str) -> dict:
        """Deterministic citation check: section exists and quote appears verbatim
        (modulo whitespace / line wrapping) inside it."""
        rec = self.get(rfc, section)
        if rec is None:
            return {"ok": False, "reason": f"RFC {rfc} section {section} does not exist in the corpus"}
        q = normalize(quote).strip(" .\"'")
        if len(q) < 12:
            return {"ok": False, "reason": "quote too short to be verifiable"}
        if q.lower() in normalize(rec["text"]).lower():
            return {"ok": True, "reason": "quote found verbatim in cited section"}
        # Locate the quote elsewhere to give a helpful diagnosis.
        for (r2, s2), other in self.by_key.items():
            if q.lower() in normalize(other["text"]).lower():
                return {"ok": False, "reason": f"quote exists but in RFC {r2} section {s2}, not {section}"}
        return {"ok": False, "reason": "quote not found in the cited section"}


@lru_cache(maxsize=1)
def get_index() -> RFCIndex:
    return RFCIndex()
