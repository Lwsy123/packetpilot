"""Static checks for the PacketPilot project page (standard library only).

    python3 website/tools/check_site.py

Checks
  1. every local href/src in website/index.html points to an existing file;
  2. no absolute "/..." paths (they break under https://OWNER.github.io/REPOSITORY/);
  3. no external scripts, stylesheets or images are loaded (the one exception: a YouTube video embed);
  4. every in-page anchor (#id) exists;
  5. every element with data-src="file:path" shows the value from eval/results/<file>.json,
     formatted with data-fmt (f1, f2, pct0, s0, k1, int);
  6. every bar width (--v) next to a data-src value matches that value;
  7. no CJK characters (project rule: English only) and no obvious secrets in website files.

Exit status 0 when everything passes.
"""
from __future__ import annotations

import json
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlparse

SITE = Path(__file__).resolve().parents[1]
ROOT = SITE.parent
RESULTS = ROOT / "eval" / "results"
SOURCES = {"fast": "summary_fast.json", "diag": "summary_fast_diag.json", "fast_real": "summary_fast_real.json"}
CJK = re.compile("[" + "".join(f"{chr(a)}-{chr(b)}" for a, b in
                               [(0x3000, 0x303F), (0x3400, 0x4DBF), (0x4E00, 0x9FFF), (0xF900, 0xFAFF), (0xFF00, 0xFFEF)]) + "]")
VIDEO_EMBEDS = ("https://www.youtube-nocookie.com/embed/", "https://www.youtube.com/embed/")
SECRET = re.compile(r"(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|"
                    r"(?:API_KEY|SECRET|TOKEN|PASSWORD)\s*=\s*['\"]?[A-Za-z0-9_\-]{12,})")


class Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.ids: set[str] = set()
        self.refs: list[tuple[str, str, str]] = []      # (tag, attr, value)
        self.values: list[tuple[str, str, str]] = []    # (src, fmt, text)
        self._stack: list[list] = []                    # open data-src elements: [src, fmt, text, depth]
        self._depth = 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "id" in a:
            self.ids.add(a["id"])
        for attr in ("href", "src"):
            if attr in a and a[attr] is not None:
                self.refs.append((tag, attr, a[attr]))
        if tag in ("img", "br", "meta", "link", "input", "source"):
            return
        self._depth += 1
        if "data-src" in a:
            self._stack.append([a["data-src"], a.get("data-fmt", ""), "", self._depth])

    def handle_endtag(self, tag):
        if tag in ("img", "br", "meta", "link", "input", "source"):
            return
        if self._stack and self._stack[-1][3] == self._depth:
            src, fmt, text, _ = self._stack.pop()
            self.values.append((src, fmt, text.strip()))
        self._depth -= 1

    def handle_data(self, data):
        for item in self._stack:
            item[2] += data


def fmt(value, kind: str) -> str:
    if kind == "f2":
        return f"{value:.2f}"
    if kind == "f1":
        return f"{value:.1f}"
    if kind == "pct0":
        return f"{value:.0%}"
    if kind == "s0":
        return f"{value:.0f}"
    if kind == "k1":
        return f"{value / 1000:.1f}k"
    if kind == "int":
        return str(int(value))
    raise ValueError(f"unknown data-fmt {kind!r}")


def resolve(src: str):
    name, _, path = src.partition(":")
    data = json.loads((RESULTS / SOURCES[name]).read_text())
    for part in path.split("."):
        data = data[part]
    return data


def main() -> int:
    html = (SITE / "index.html").read_text(encoding="utf-8")
    parser = Collector()
    parser.feed(html)
    errors: list[str] = []

    for tag, attr, value in parser.refs:
        url = urlparse(value)
        if url.scheme in ("http", "https"):
            if tag == "iframe" and value.startswith(VIDEO_EMBEDS):
                continue                                # the demo video embed
            if tag in ("script", "link", "img", "iframe", "source"):
                errors.append(f"external resource loaded: <{tag} {attr}={value}>")
            continue
        if url.scheme in ("mailto", "data"):
            continue
        if value.startswith("#"):
            if value[1:] and value[1:] not in parser.ids:
                errors.append(f"missing anchor target: {value}")
            continue
        if value.startswith("/"):
            errors.append(f"absolute path breaks under a repository subpath: {value}")
            continue
        target = (SITE / url.path).resolve()
        if not target.exists():
            errors.append(f"missing file: {value}")

    checked = 0
    if not RESULTS.is_dir():
        print("WARNING: eval/results not found next to website/; skipping the number checks")
        parser.values = []
    for src, kind, text in parser.values:
        try:
            expected = fmt(resolve(src), kind)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"cannot resolve data-src {src}: {exc}")
            continue
        checked += 1
        if text != expected:
            errors.append(f"value mismatch for {src}: page shows {text!r}, data gives {expected!r}")

    bars = 0
    for v, src in [] if not RESULTS.is_dir() else re.findall(r'--v:([0-9.]+)"></span></span><b data-src="([^"]+)"', html) + \
            re.findall(r'<td style="--v:([0-9.]+)"><span data-src="([^"]+)"', html):
        bars += 1
        if abs(float(v) - float(resolve(src))) > 0.0015:
            errors.append(f"bar width --v:{v} does not match {src} = {resolve(src)}")

    for p in sorted(SITE.rglob("*")):
        if p.is_dir() or p.suffix.lower() in (".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2"):
            continue
        text = p.read_text(encoding="utf-8", errors="ignore")
        if CJK.search(text):
            errors.append(f"CJK characters in {p.relative_to(ROOT)}")
        if p.name != "check_site.py" and SECRET.search(text):
            errors.append(f"possible secret in {p.relative_to(ROOT)}")

    print(f"links/assets: {len(parser.refs)} references, anchors: {len(parser.ids)} ids")
    print(f"numbers checked against eval/results: {checked}, bar widths checked: {bars}")
    for e in errors:
        print("ERROR:", e)
    print("OK" if not errors else f"{len(errors)} problem(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
