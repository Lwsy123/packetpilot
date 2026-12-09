# PacketPilot project website

A compact, static project webpage for PacketPilot (IERG 5050, Fall 2026), published at
<https://lwsy123.github.io/packetpilot/>. It is plain HTML, CSS and a small optional script: no framework, no build
step, no web fonts, no CDN and no external requests.

It covers the course's webpage requirements, one section each:

| Course requirement | Section |
|---|---|
| Motivation | `#motivation` |
| Problem definition | `#problem`: input, output and scope |
| Solution approach | `#approach`: four steps, overview figure, key highlights |
| System architecture | `#architecture`: architecture figure, the six roles, guards and budgets |
| Implementation details | `#implementation`: testbed figure, stack, typed probes and measured facts, safety |
| (extra) Results | `#results`: first results on the fault-server, diagnosis and real-server suites, with their limits |
| Demo or direct access | `#demo`: video slot and the four parts of the five-minute walkthrough, the narration of the recorded video; `#access`: run instructions (the UI is never hosted publicly, see DESIGN_v2.md §10) |

The page describes the current agent only: the six-role diagnosis loop of [`DESIGN_v2.md`](../DESIGN_v2.md)
(Planner, Probe Generator, Auditor, Probe Executor, Verifier, Reporter). The retired first agent (v1) and
its results are not on the page. Every result on the page comes from a v2 run with
DeepSeek in fast mode (reasoning off), one run per case:

| Numbers on the page | Source in `eval/results/` |
|---|---|
| 50 fault-server cases: PacketPilot (`agent_v2`) vs the scaffolded one-shot `baseline`; the 50% in `#motivation` | `summary_fast.json` |
| 10 diagnosis cases | `summary_fast_diag.json` |
| 50 real-server cases: precision, F1, the 49 cases with a verdict | `summary_fast_real.json` |
| 13 of 14 reference violations found, 5 false alarms (4 on `R6891_MIN_PAYLOAD`, 1 on `R6891_TC_KEEPS_OPT`), the M1/BIND crash | `fast_real_agent_v2.jsonl` (not in a summary file, so `check_site.py` cannot check them) |
| Demo note: both walkthrough objectives also ended non-compliant in our evaluation runs | `fast_agent_v2.jsonl` (T1 on `no_tc`), `fast_real_agent_v2.jsonl` (M2 on PowerDNS) |

Per-family numbers and cost per run are in `DESIGN_v2.md` §15.

```
website/
├── index.html              the page, one <section> per course requirement plus hero and resources
├── assets/
│   ├── css/style.css       styles (colors, layout, responsive rules)
│   ├── js/main.js          optional: highlights the current section in the navigation bar
│   ├── favicon.svg
│   └── figures/            overview.svg (approach), architecture.svg (six roles), testbed.svg
├── tools/check_site.py     link, asset, CJK and secret checks (Python 3, standard library)
├── .nojekyll               only matters for branch-based deployment (option B)
└── README.md               this file
```

## Local preview

From the repository root (the folder that contains `website/`):

```bash
python3 -m http.server 8000 --directory website
```

Open <http://127.0.0.1:8000/>. Opening `website/index.html` directly in a browser also works.

To preview the page exactly as GitHub Pages serves it, under the repository subpath `/packetpilot/`, serve a
folder that contains a link named after the repository:

```bash
mkdir -p /tmp/pages-root && ln -sfn "$PWD/website" /tmp/pages-root/packetpilot
python3 -m http.server 8000 --directory /tmp/pages-root
```

Then open <http://127.0.0.1:8000/packetpilot/>. All paths in the site are relative, so nothing changes between
the two URLs.

## Checks

```bash
python3 website/tools/check_site.py
```

It verifies that every local link and image exists, that no path starts with `/` (such paths break under
`https://OWNER.github.io/REPOSITORY/`), that no external script, stylesheet or image is loaded (a YouTube video embed is the one exception), that every in-page
anchor exists, and that the website files contain no CJK characters and nothing that looks like an API key. If a
number is annotated with `data-src` (see below), it is compared with `eval/results/*.json`. It prints `OK` and exits
with status 0 when everything passes. The deployment workflow runs it before publishing.

The project-wide English-only check still applies: `python3 -m tests.test_no_cjk` from the repository root (the
tests are kept locally by the developers, not in the repository).

## Deploy to GitHub Pages (free)

### Option A: GitHub Actions (in use)

The workflow `.github/workflows/deploy-website.yml` (at the repository root) runs the checks, copies `index.html`
and `assets/` into an artifact and deploys it. It runs on every push to `main` that changes `website/**` or the
workflow file, and can be started by hand from the **Actions** tab.

One-time setup, already done for this repository: **Settings → Pages → Build and deployment → Source: GitHub
Actions**. To publish a change:

```bash
git add -A
```

```bash
git commit -m "Update the website"
```

```bash
git push
```

The site updates about a minute after the push. If your default branch is not `main`, change `branches: [main]` in
the workflow.

### Option B: deploy from a branch, without Actions

GitHub Pages can only serve a branch from its root or from `/docs`. To publish `website/` that way, push it as the
root of a separate branch:

```bash
git subtree push --prefix website origin gh-pages
```

Then choose **Settings → Pages → Source: Deploy from a branch → `gh-pages` / `/ (root)`**. Repeat the command after
each change.

## Links

The repository, design document (`DESIGN_v2.md`) and README links point to
`https://github.com/Lwsy123/packetpilot`, and the Direct access section shows
`git clone https://github.com/Lwsy123/packetpilot.git`. If the repository is renamed or moved, search
`index.html` for `github.com/Lwsy123/packetpilot` and update those links. The run commands in the Direct access
section are copied from the root `README.md`; update both together.

## Before you make changes public

- `.env` holds the DeepSeek API key. It is git-ignored; confirm with `git status` before committing.
- The Gradio UI must stay on `127.0.0.1`. The website describes the system; it does not host it.

## Demo video

The Demo section has a 16:9 slot that shows a placeholder until the recorded video is added. Upload the video (YouTube "Unlisted" works), then in `index.html` replace the whole `<div class="video-empty">…</div>` inside `<div class="video-slot">` with the embed; the comment there has the exact markup:

```html
<iframe src="https://www.youtube-nocookie.com/embed/VIDEO_ID" title="PacketPilot demo video"
        allow="fullscreen; picture-in-picture" allowfullscreen loading="lazy"></iframe>
```

`check_site.py` accepts embeds from `youtube.com/embed/` and `youtube-nocookie.com/embed/`; any other external iframe fails the check, and with it the deployment.

## Editing content

- All text lives in `index.html`, one `<section>` per topic, in the order of the navigation bar. Keep the page
  short: new technical detail belongs in `DESIGN_v2.md`.
- If you add a number from the evaluation, annotate it so the checker can compare it with the results, for example
  `<b data-src="fast:agent_v2.f1" data-fmt="f2">0.93</b>` (`eval/results/summary_fast.json` → `agent_v2.f1`, two
  decimals). Sources used by the page: `fast` (`summary_fast.json`: `agent_v2` and `baseline`), `diag`
  (`summary_fast_diag.json`) and `fast_real` (`summary_fast_real.json`). The `agent` entries in these files hold the retired
  v1 agent's results; do not cite them on the page.
  Formats: `f1`, `f2`, `pct0`, `s0`, `k1`, `int`. A bar in the results chart must carry the same value in its
  `--v` width, which the checker also compares.

## Design notes

- Colors keep the meaning used in the project's figures and slides: blue `#257de0` for PacketPilot and the language
  model, grey for deterministic code, orange `#f47230` for the diagnosis loop, green `#00b894` for the scaffolded
  one-shot baseline in the results chart. Status badges pair color with a symbol (✓ ✗) and a word.
- Fonts are the system UI and monospace stacks, so the page needs no font downloads.
- The layout is responsive: the nine navigation links move to their own row at 1100 px, the hero, steps and cards
  collapse at 960 px and 720 px, the results chart stacks its bars on phones, and the figures scroll horizontally on
  phones instead of shrinking.
