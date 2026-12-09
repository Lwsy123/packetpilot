"""Paragraph-level retrieval over the RFC corpus (agent).

Sections from ``corpus.py`` are split into paragraph chunks (never across a
section boundary) and indexed with BM25. Every chunk is a verbatim slice of its
section, so a quote copied from a chunk passes ``verify_quote``.
"""
from __future__ import annotations

import re
from functools import lru_cache

from rank_bm25 import BM25Okapi

from .corpus import load_corpus
from .retriever import _tokens

MAX_CHARS = 1400
_STRENGTH_RE = re.compile(r"\b(MUST NOT|MUST|SHALL NOT|SHALL|SHOULD NOT|SHOULD|MAY|REQUIRED|RECOMMENDED)\b")


def _paragraphs(text: str) -> list[str]:
    return [p for p in re.split(r"\n\s*\n", text) if p.strip()]


def chunk_section(rec: dict) -> list[dict]:
    chunks, buf = [], ""
    for para in _paragraphs(rec["text"]):
        if buf and len(buf) + len(para) > MAX_CHARS:
            chunks.append(buf)
            buf = ""
        buf = f"{buf}\n\n{para}" if buf else para
    if buf:
        chunks.append(buf)
    out = []
    for i, c in enumerate(chunks):
        kw = sorted(set(_STRENGTH_RE.findall(c)))
        out.append({"rfc": rec["rfc"], "section": rec["section"], "title": rec["title"], "part": i + 1,
                    "parts": len(chunks), "text": c.strip("\n"), "keywords": kw})
    return out


class ChunkIndex:
    def __init__(self) -> None:
        self.chunks = [c for rec in load_corpus() for c in chunk_section(rec)]
        self.bm25 = BM25Okapi([_tokens(f"{c['title']} {c['title']} {c['text']}") for c in self.chunks])

    def search(self, query: str, k: int = 6, rfcs: list[str] | None = None) -> list[dict]:
        scores = self.bm25.get_scores(_tokens(query))
        order = sorted(range(len(self.chunks)), key=lambda i: scores[i], reverse=True)
        out = []
        for i in order:
            c = self.chunks[i]
            if scores[i] <= 0 or (rfcs and c["rfc"] not in rfcs):
                continue
            out.append({**c, "score": round(float(scores[i]), 2)})
            if len(out) >= k:
                break
        return out

    def search_many(self, queries: list[str], k_each: int = 4, limit: int = 12) -> list[dict]:
        """Run several queries; merge by best rank so every query contributes its top hits."""
        ranked: dict[tuple, tuple[int, float, dict]] = {}
        for q in queries:
            for rank, c in enumerate(self.search(q, k_each)):
                key = (c["rfc"], c["section"], c["part"])
                cur = ranked.get(key)
                if cur is None or (rank, -c["score"]) < (cur[0], -cur[1]):
                    ranked[key] = (rank, c["score"], {**c, "query": q})
        return [v[2] for v in sorted(ranked.values(), key=lambda v: (v[0], -v[1]))[:limit]]

    def section_chunks(self, rfc: str, section: str) -> list[dict]:
        rfc = str(rfc).upper().replace("RFC", "").strip()
        section = str(section).strip().lstrip("§").rstrip(".").strip()
        return [c for c in self.chunks if c["rfc"] == rfc and c["section"] == section]


@lru_cache(maxsize=1)
def get_chunk_index() -> ChunkIndex:
    return ChunkIndex()


def render_chunks(chunks: list[dict]) -> str:
    return "\n\n".join(f"[RFC {c['rfc']} §{c['section']} {c['title']} (part {c['part']}/{c['parts']})]\n{c['text']}"
                       for c in chunks)
