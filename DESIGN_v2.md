# PacketPilot v2: Design Proposal

**Status:** implemented and running end to end (see §15). This is the only agent in the repository. It replaced a first agent (v1) that checked a fixed requirement catalog with code; v1 is no longer part of the repository.
**Date:** 2026-12-09.
**Authors:** Wu Kaidong, Wang Siyu.

---

## 1. Why a v2

### 1.1 What v1 fixes in advance

v1 already lets the LLM design probes: the Planner emits typed `Probe` specs, and fixed code turns them into packets. Two other things, though, are fixed in advance:

1. **The hypothesis space.** The Planner can only choose from the 20-entry requirement catalog (`checks/requirements.py`). It never reads RFC text while planning: each requirement reaches it as one line (ID, strength, RFC section, one-sentence meaning).
2. **The verdicts.** Twenty deterministic checks (`checks/checks.py`) decide every verdict. The revise loop is mechanical: a requirement whose check found no usable evidence is "open", and the `SUGGEST` table proposes follow-up probes for it.

### 1.2 Consequences

- **The LLM decides little.** A run makes 2.4 LLM calls on average, and the revise loop ran in only 11 of 50 synthetic runs.
- **Anything outside the catalog is invisible.** If a server misbehaves in a way no catalog entry describes, v1 cannot form a hypothesis about it, and no check will flag it.
- **The loop does not reason about evidence.** It asks "which requirement still lacks evidence?" and never "what do these results tell us, and what else could be wrong?"

### 1.3 Goal

Move the decisions of the troubleshooting loop into LLM roles:

- understanding the request;
- retrieving the relevant RFC text;
- forming hypotheses;
- designing probes;
- auditing probe coverage;
- diagnosing the results;
- deciding whether the diagnosis is complete.

Code is limited to two jobs: **measuring** (sending probes, capturing packets, extracting exact field values) and **guarding** (rejecting invalid or ungrounded output and enforcing budgets). Code no longer decides any verdict.

### 1.4 Non-goals

- Other protocols, recursive resolvers, DNSSEC validation.
- RFCs beyond the current corpus: RFC 1035, 2308, 6891 and 7766.
- Probing hosts outside the authorized testbed.

---

## 2. Design principles

| # | Principle | Meaning |
|---|---|---|
| P1 | **LLM decides; code measures and guards** | Each judgement is made by an LLM role. Code only validates, measures, and enforces limits. A guard may reject an output and ask for it again, but it never substitutes its own verdict. |
| P2 | **Every claim is grounded** | A claim about the RFC must carry a quote that is found verbatim in the cited section (`verify_quote`, reused from v1). A claim about the server must cite probe ID, field and value, and code checks that value against the measurements. |
| P3 | **Hypotheses are falsifiable** | Each hypothesis predicts what a faulty server and a compliant server would each show. A hypothesis that predicts nothing testable is rejected. |
| P4 | **Diagnose, do not tick boxes** | The Verifier explains the observed anomalies with the hypotheses. An anomaly nothing explains starts a new round of hypotheses. |
| P5 | **Bounded** | Hard caps on rounds, rework, probes, hypotheses and LLM calls. The run always ends with a report. |
| P6 | **v1 as the reference point** | v1's results were the comparison point during development. Its code was removed after v2 ran end to end (§15). |

---

## 3. Architecture

### 3.1 The loop

```mermaid
flowchart TD
    U[User objective] --> P[Planner<br/>intent, RFC retrieval, fault hypotheses]
    P -->|out of scope| R
    P --> G[Probe Generator<br/>probe parameters per hypothesis]
    G --> A[Auditor<br/>coverage and discrimination review]
    A -->|gaps, max 2 reworks per round| G
    A -->|approved| X[Probe Executor - code<br/>send, capture, measure]
    X --> V[Verifier<br/>anomalies, explanation, hypothesis status]
    V -->|unexplained anomalies| P
    V -->|hypotheses not yet tested| G
    V -->|all explained, or budget spent| R[Reporter]
```

### 3.2 Roles

| Role | Kind | Input | Output | Can send work back to |
|---|---|---|---|---|
| Planner | LLM, 2 calls | Objective; later also unexplained anomalies | Intent, retrieval queries, fault hypotheses with RFC quotes and predictions | none |
| Probe Generator | LLM | Hypotheses, zone hints, earlier observations, auditor issues | `Probe` specs, each mapped to the hypotheses it tests | none |
| Auditor | LLM | Hypotheses, probes, static probe facts computed by code | Approved, or a list of coverage issues | Probe Generator |
| Probe Executor | Code | Approved probes | Observations, pcap, measurement facts | none |
| Verifier | LLM | Hypotheses, measurement facts, RFC chunks | Anomalies, anomaly-to-hypothesis map, hypothesis status | Planner, Probe Generator |
| Reporter | LLM | Final state | Markdown report with verified citations | none |

### 3.3 Routing

The Verifier states its conclusions. Code applies the routing rule to them, so the stopping condition is deterministic and auditable.

| Condition after the Verifier | Next node |
|---|---|
| Some anomaly is unexplained, and `round < max_rounds` | Planner (revise mode) |
| Every anomaly is explained, some hypothesis is `untested` and has not had an evidence round yet, and `round < max_rounds` | Probe Generator (more evidence) |
| Every anomaly is explained, and every `untested` hypothesis has already had its evidence round | Reporter; those hypotheses are reported as not exercised |
| Round cap reached, LLM-call budget spent, or no progress (see §7) | Reporter |

---

## 4. Shared state

All roles read and write one `AgentStateV2` object, as in v1.

| Field | Written by | Content |
|---|---|---|
| `objective`, `target` | caller | User request and the `host:port` under test |
| `intent` | Planner | `{families, in_scope, reason}` |
| `retrieval` | Planner and code | Search queries and the RFC chunks returned |
| `hypotheses` | Planner and Verifier | Hypothesis list; the Verifier sets `status` |
| `probes`, `tests` | Probe Generator | Probe specs, and which hypothesis/prediction each probe tests |
| `audit` | Auditor | Verdict and issues for each round |
| `observations`, `facts`, `pcaps` | Executor | Raw observations, flattened measurement facts, capture files |
| `anomalies` | Verifier | Anomaly list with grounded evidence |
| `explanation` | Verifier | Map from anomaly ID to hypothesis IDs |
| `unexplained` | code | Anomalies not explained by any confirmed hypothesis |
| `round`, `audit_rounds`, `budget` | code | Loop counters, LLM calls and tokens used |
| `rejected` | guards | Everything a guard rejected, and why; shown in the trace |
| `events`, `report` | all | UI trace events and the final report |

---

## 5. RFC knowledge base (RAG)

### 5.1 Starting point

v1 already has a retriever:

- **Corpus:** `rfc/corpus.py` parses the four RFCs into 131 sections, about 185k characters.
- **Search:** `rfc/retriever.py` runs BM25 at section level.
- **Citation check:** `verify_quote` confirms that a quote appears verbatim in the cited section.

v2 keeps the corpus and `verify_quote`, and changes how text is chunked and searched.

### 5.2 Chunking

- Split each section into paragraph chunks of about 150 to 400 words. Never cross a section boundary. Each chunk keeps its `rfc`, `section` and `title`.
- Tag every sentence that contains an RFC 2119 keyword (MUST, MUST NOT, SHOULD, SHOULD NOT, MAY) with that strength. RFC 1035 predates RFC 2119, so its rules keep the v1 strength `definition`.
- Build the chunks offline into `data/rfc/chunks.json`.

### 5.3 Hybrid retrieval

- **Lexical:** BM25 over the chunks, using the existing `rank-bm25` dependency.
- **Dense:** a small embedding model, for example `bge-small-en-v1.5` through `fastembed` (ONNX, no PyTorch).
  - DeepSeek is used for chat only. The embedding model runs inside the runner container, so nothing is installed on the host and no second API is needed.
  - Embeddings are built once, at image build time, into `data/rfc/embeddings.npy`.
- **Fusion:** reciprocal rank fusion (RRF, k = 60) of the two rankings, with optional filtering by RFC. Return the top 8 chunks.
- **Query rewriting:** the Planner writes 2 to 4 search queries in RFC vocabulary, rather than searching with the user's words. For example, "big answers" becomes "truncation TC bit UDP message size 512".

**Why not BM25 alone:** user wording and RFC wording often differ ("large responses" against "truncation"). Dense retrieval covers paraphrase, and BM25 covers exact field names such as `QDCOUNT`. §9.4 measures this rather than assuming it.

### 5.4 Interface

Two functions:

- `rfc_search(query, k=8, rfcs=None) -> [chunk]`
- `rfc_get(rfc, section) -> section`

`verify_quote(rfc, section, quote)` is unchanged.

The LLM never calls these functions itself. Roles that need retrieval run in two steps:

1. the LLM writes the queries;
2. code runs the search and passes the chunks to the next LLM call.

This needs only JSON mode, which `llm.chat_json` already supports, and no tool-calling support from the model.

---

## 6. Roles in detail

### 6.1 Planner

**Call 1: intent and queries.**

- Classify the objective into one or more families: `basic`, `edns`, `truncation`, `malformed`. These are the four problem classes from the proposal.
- If the objective fits none of them, return `out_of_scope`. Code then ends the run with a short report explaining the supported scope.
- Write 2 to 4 retrieval queries in RFC vocabulary.

**Code** runs `rfc_search` for each query and merges the results.

**Call 2: hypotheses.** Read the retrieved chunks and write at most 6 fault hypotheses. A hypothesis says what the server may be doing wrong:

```json
{
  "id": "H1",
  "statement": "The server sends UDP responses larger than 512 bytes to non-EDNS clients instead of truncating them.",
  "rfc_basis": [{"rfc": "1035", "section": "4.2.1", "quote": "<verbatim text from the chunk>", "strength": "definition"}],
  "predictions": [
    {"condition": "UDP query without EDNS for a name whose answer exceeds 512 bytes",
     "if_fault": "response longer than 512 bytes, TC=0",
     "if_compliant": "response at most 512 bytes; TC=1 if records were dropped"}
  ],
  "catalog_tag": "R1035_UDP_512",
  "origin": {"round": 1, "from_anomalies": []}
}
```

- `predictions` makes the hypothesis falsifiable (P3). Each prediction must differ between `if_fault` and `if_compliant`.
- `catalog_tag` is optional. It is used **only for evaluation scoring** (§9.2), never for routing or verdicts. A hypothesis outside the catalog leaves it empty.

**Guards (code):**

- Every quote goes through `verify_quote`. A hypothesis with no verified quote is rejected and logged in `rejected`.
- If more than half of the hypotheses are rejected, the Planner is asked once more, with the reasons.
- At most 6 hypotheses per round.

**Revise mode.** The input adds:

- the unexplained anomalies;
- every hypothesis and its current status;
- new chunks, retrieved with queries written from the anomalies.

The output is new hypotheses, each with `origin.from_anomalies` set. The Planner may also mark an anomaly as an allowed variation, but only with a verified quote showing that the RFC permits the behaviour.

### 6.2 Probe Generator

**Input:**

- the hypotheses that are new or `untested`;
- zone hints (`testbed/zone.py` `HINTS`, giving name sizes from about 60 bytes to about 6.4 KB);
- earlier observations, so that probes are not repeated;
- auditor issues, during rework.

**Output:**

- `Probe` specs, unchanged from v1. The LLM writes only parameters (transport, qname, qtype, RD, EDNS version and payload, DO bit, malformation, pipeline depth); `build_query` builds the bytes.
- A `tests` list linking each probe to hypotheses:
  ```json
  {"probe_id": "p2", "hypothesis_id": "H1", "prediction": 0, "role": "discriminating"}
  ```
  `role` is either `discriminating` (the two outcomes differ on this probe) or `control` (a reference for comparison, for example the same question over TCP).

**Guards (code):** pydantic validation and renumbering, through v1's `_validate_probes`. At most 10 probes in the first round and 6 in each later round.

### 6.3 Auditor

**Problem.** If the Auditor saw only the probe JSON, it would be the same model reviewing its own work.

**Remedy.** Code first computes **static probe facts** that the generator did not state explicitly, and the Auditor reviews with those facts. For each probe:

- query wire size;
- transport;
- whether EDNS is present, and the advertised payload;
- malformation;
- the expected answer size of the queried name, from `HINTS`;
- whether that size exceeds 512 bytes and exceeds the advertised payload;
- whether the name exists.

**The Auditor checks:**

1. **Coverage:** every hypothesis has at least one discriminating probe.
2. **Discrimination:** under that probe, `if_fault` and `if_compliant` really lead to different observable values. *Example:* a truncation hypothesis tested with `small.pp.test.` (about 60 bytes) can never trigger truncation, so the probe cannot discriminate.
3. **Controls:** comparisons have a reference probe, for example the same name over TCP.
4. **Redundancy:** no probe merely repeats another.

**Output:**

```json
{"approved": false,
 "issues": [{"hypothesis_id": "H1", "probe_id": "p2",
             "problem": "small.pp.test. answers in ~60 bytes, below 512",
             "fix": "use big.pp.test. (~1.8 KB)"}]}
```

**Loop:**

- If not approved, the issues go back to the Probe Generator.
- At most 2 reworks per round.
- If the cap is reached, the approved probes run, and hypotheses still uncovered are marked `untested`.

### 6.4 Probe Executor (code)

**Unchanged from v1:**

- the target allowlist (`_check_target`);
- `execute` and `execute_batch`;
- the tcpdump capture around each batch;
- the Scapy wire annotation (IP fragments, TCP segments, RST, whether the length prefix arrived alone).

**New: measurement facts.**

- The observations are flattened into a dictionary keyed by stable paths, for example `p2.r0.tc`, `p2.r0.len`, `p2.status`, `p5.wire.ip_fragments`.
- The values come from v1's `summarize_response`, plus a few new fields:
  - answer TTLs;
  - TTL and MINIMUM of the SOA in the authority section;
  - `question_matches`: whether the response's question section equals the query's;
  - simple comparisons: `len_gt_512`, `len_gt_payload`.
- **Facts are measurements, never judgements.** There is no `ok` or `violates` field.
- Only structured values are passed on. Server-controlled text, such as TXT contents, is never placed in a prompt, so a target server cannot inject instructions.

### 6.5 Verifier

The Verifier diagnoses the server in one call with three steps. Its input is the hypotheses, the `tests` map, the measurement facts and the RFC chunks retrieved so far.

**Step 1: find anomalies.** An anomaly is a measured fact that contradicts an RFC expectation, a prediction, or another probe. Two examples of the last kind: the same question answered differently over UDP and TCP, beyond truncation; or an answer that is empty while the name exists.

```json
{"id": "A1",
 "description": "big.pp.test. TXT over UDP without EDNS returned an empty answer with TC=0, while the same question over TCP returned the record",
 "evidence": [{"path": "p2.r0.ancount", "value": 0}, {"path": "p2.r0.tc", "value": false},
              {"path": "p3.r0.ancount", "value": 1}],
 "severity": "definition_violation",
 "rfc_ref": {"rfc": "1035", "section": "4.1.1"}}
```

`severity` takes one of these values:

| Value | Meaning | Counts as a problem? |
|---|---|---|
| `must_violation` / `definition_violation` | Breaks a MUST, or contradicts a field definition (RFC 1035 style) | yes |
| `should_deviation` | Departs from a SHOULD | yes |
| `allowed_variation` | Behaviour the RFC permits; needs a verified quote | no |
| `unclassified` | No RFC text retrieved yet to judge it | treated as unexplained |

**Step 2: anomaly to hypothesis (explanation).** Map each anomaly to the hypotheses that explain it, or to none.

**Step 3: hypothesis to evidence (confirmation).** Give each hypothesis a status:

| Status | Rule |
|---|---|
| `confirmed` | A discriminating probe ran and showed the `if_fault` signature. At least one grounded anomaly is mapped to the hypothesis. |
| `refuted` | A discriminating probe ran successfully and the `if_fault` signature did not appear. Any other unexpected value on that probe is recorded as an anomaly. |
| `inconclusive` | Discriminating probes disagree with each other. |
| `untested` | No discriminating probe produced a usable result (not run, timed out, refused). |
| `not_applicable` | The hypothesis's condition cannot occur on this server, as shown by grounded facts or a confirmed hypothesis. *Example:* "truncated EDNS responses drop OPT" cannot be tested on a server that never sets TC. |

Step 3 prevents **over-explaining**. Without it, the Planner could propose many hypotheses and claim that they "explain" everything. A hypothesis whose predicted fault does not appear when tested is refuted. If no anomaly appears at all, every hypothesis is refuted, and the conclusion is "no problem found within scope".

**Guards (code):**

- **Evidence grounding:** every `{path, value}` in an anomaly must resolve in `facts` and be equal to the measured value. Anomalies that fail are rejected, and the Verifier is asked once more, with the mismatches listed. This is the observation-side counterpart of `verify_quote`.
- **Consistency:**
  - `confirmed` requires a grounded anomaly mapped to the hypothesis;
  - `refuted` requires a cited discriminating probe with status `ok`;
  - `allowed_variation` requires a verified quote.

  An output that breaks a rule is rejected and retried once. If it still fails, the affected hypothesis becomes `inconclusive`.
- **Coverage is computed by code**, not counted by the LLM. An anomaly is unexplained if it has severity other than `allowed_variation` and no `confirmed` hypothesis explains it.
- **Second opinion (logging only):** v1's 20 checks also run on the same observations, and every disagreement with the Verifier is logged. This yields an agreement metric and changes no verdict.

**Scope.** Anomalies unrelated to the objective's families still appear in the report, under "Other observations". They do not start a new round, and they are not scored as in-scope findings (§9.2).

### 6.6 Reporter

- **Input:** confirmed, refuted, inconclusive and untested hypotheses; anomalies; unexplained leftovers; verified quotes; evidence paths.
- **Report sections:**
  - summary verdict;
  - confirmed problems, each with RFC quote, strength and evidence;
  - hypotheses ruled out;
  - unexplained observations;
  - other observations;
  - the probes and the pcap.
- **Guards (code):**
  - Every citation must be one of the verified quotes; this is v1's regex check.
  - Every evidence path must exist in `facts`.
  - Anything else is removed from the report and logged.

---

## 7. Loop control and budgets

| Limit | Value | When reached |
|---|---|---|
| Diagnosis rounds (`max_rounds`) | 3 | Go to Reporter; unexplained anomalies are listed as such |
| Auditor reworks per round | 2 | Run the approved probes; mark uncovered hypotheses `untested` |
| Hypotheses per round | 6 | Extra hypotheses are dropped |
| Probes | 10 in the first round, 6 in each later round | Extra probes are dropped (as in v1) |
| LLM calls per run | 24 | Go to Reporter |
| No progress | A round adds no new anomaly and no status change | Go to Reporter |
| Run time | 5 minutes | Go to Reporter |

**Expected cost.**

- **Shortest path:** 6 LLM calls (Planner 2, Probe Generator 1, Auditor 1, Verifier 1, Reporter 1). v1 averages 2.4.
- **Each additional diagnosis round:** about 5 calls.
- **Each Auditor rework:** 2 calls.

We expect 6 to 12 calls per run, and about 1.5 to 3 minutes with reasoning on. These are estimates for §9 to measure. Fast mode (reasoning off) remains available.

---

## 8. Worked example (illustrative)

**Setup.** Objective T1, *"Determine whether this DNS server handles large responses correctly."* The target is the existing `no_tc` fault profile: when a UDP answer does not fit, the server removes the records but forgets to set TC.

**Round 1.**

1. **Planner.**
   - Intent: `truncation`.
   - Queries: "truncation TC bit UDP 512", "TCP fallback complete response", "EDNS payload size truncation OPT".
   - Hypotheses:
     - H1: oversize UDP responses are not truncated;
     - H2: truncated EDNS responses drop OPT;
     - H3: TCP is not served.
2. **Probe Generator.** Proposes `small.pp.test.` over UDP for H1. The Auditor rejects it: an answer of about 60 bytes cannot exceed 512. The Generator switches to `big.pp.test.` and adds the same question over TCP as a control.
3. **Executor.** UDP without EDNS returns 29 bytes (header and question only), `ancount=0`, `tc=false`. TCP returns the full ~1.8 KB answer.
4. **Verifier.**
   - Anomaly A1: the name exists, but the UDP answer is empty and TC=0.
   - H1 is **refuted**: the response is not oversize.
   - H3 is **refuted**: TCP works.
   - H2 is **not applicable**: the server never set TC, so no truncated EDNS response occurred.
   - A1 is **unexplained**, so the run goes back to the Planner.

**Round 2.**

1. **Planner.** Retrieves with queries written from A1 and proposes H4: *the server drops records that do not fit but does not set TC*. Its basis is the definition of TC in RFC 1035 §4.1.1.
2. **Probes.**
   - `medium.pp.test.` (about 380 bytes, fits) over UDP;
   - `big.pp.test.` over UDP, without EDNS and with a 512-byte payload;
   - `big.pp.test.` over TCP.
3. **Verifier.** `medium` is answered in full. `big` comes back empty with TC=0. TCP is complete. H4 is **confirmed** and explains A1. Nothing is left unexplained, so the run goes to the Reporter.

**What it shows.** v1 also flags `R1035_UDP_512` on this profile, but only because a fixed check exists for it. v2 reaches the same answer by ruling out a wrong hypothesis and following the anomaly. That ability is what the off-catalog cases in §9.3 test.

---

## 9. Evaluation plan

### 9.1 Systems compared

| System | Role in the comparison |
|---|---|
| v1 agent | Baseline: fixed catalog, code verdicts |
| v2 agent | This design |
| v2 without Auditor | Ablation |
| v2 with one round only | Ablation: no diagnosis loop |
| Scaffolded one-shot LLM | Existing baseline from v1 |

### 9.2 Suite A: regression (existing cases)

- The existing synthetic suite (50 cases) and real suite (50 cases), with unchanged objectives and ground truth.
- **Scoring:** v2's flagged set is the `catalog_tag` of each confirmed hypothesis whose severity counts as a problem, restricted to the objective's scope, exactly as in v1.
- **Purpose:** show that v2 does not regress. v1 already scores F1 1.00 on both suites, so v2 cannot gain here.

### 9.3 Suite B: diagnosis (new cases)

New faultbed profiles, on ports 5321 and up:

**Multi-fault profiles.** One fault matches the objective's wording, and a second one shows up only as an anomaly. Candidates:

- `oversize_udp + no_opt_echo` with objective T1;
- `nxdomain_as_noerror + no_soa_negative` with objective B2;
- `tcp_truncates + no_pipelining` with objective T1;
- `wrong_id + rd_not_copied` with objective B2.

**Off-catalog faults.** These faults have no catalog entry and no v1 check. Their IDs exist only in the evaluation ground truth and are never shown to the agent. Each RFC anchor below is to be confirmed with `verify_quote` during implementation.

- `X_AA_MISSING`: authoritative answers with AA=0. Basis: the AA bit definition, RFC 1035 §4.1.1.
- `X_QUESTION_ECHO`: the response's question section differs from the query's. Basis: RFC 1035 §4.1.1 and §4.1.2.
- `X_NEG_TTL`: the SOA in negative answers has a TTL above the SOA MINIMUM. Basis: RFC 2308 §3, which sets that TTL from the minimum of the SOA's MINIMUM field and its own TTL. This needs the TTL facts from §6.4.

**Scoring.**

- **In-scope F1:** comparable with Suite A.
- **Diagnosis recall:** all injected faults, including the second fault and the off-catalog faults. A finding outside the catalog matches its ground-truth ID if a human reviewer, or a fixed mapping table written before the runs, assigns that confirmed hypothesis to the fault.
- v1 cannot detect off-catalog faults by construction. This is stated openly; the suite measures flexibility, which is the point of v2.

### 9.4 Retrieval evaluation

- **Queries:** the 20 catalog one-line descriptions and the 10 objectives.
- **Gold:** the catalog anchor sections; for an objective, the anchors of its scope.
- **Metrics:** recall@5 and MRR.
- **Variants:** BM25 alone, dense alone, hybrid, and hybrid with LLM query rewriting.

### 9.5 Metrics

v1's metrics, all kept:

- precision, recall, F1 and case accuracy;
- citation accuracy;
- unsupported verdicts;
- probes, LLM calls, tokens and seconds per run;
- repeatability over 3 runs.

New metrics:

- explained-anomaly rate, and unexplained anomalies per run;
- rounds used, and hypotheses refuted per run;
- guard rejections (ungrounded evidence, unverified quotes, consistency violations);
- Verifier agreement with v1's checks (§6.5).

---

## 10. Safety

The v1 controls are unchanged:

- target allowlist;
- typed probes with no code execution;
- probe caps;
- capture limited to the testbed network;
- the Gradio UI bound to 127.0.0.1.

v2 adds:

- **Prompt injection from targets:** prompts receive only structured measurement facts. Server-controlled text is never passed.
- **Prompt injection from the corpus:** the RFC corpus is a fixed local copy, not fetched at run time.
- **Runaway loops:** the budgets in §7, with a mandatory report at the end.
- **The Auditor is not a security control.** Safety never depends on an LLM approving a probe.

---

## 11. Implementation plan

### 11.1 Code map

| Area | Action |
|---|---|
| `probes/primitives.py`, `probes/capture.py`, `probes/pcap.py`, `dnswire.py` | Reuse. `summarize_response` gains the TTL, SOA MINIMUM and question-match fields |
| `rfc/corpus.py`, `rfc/retriever.py` | Reuse `load_corpus` and `verify_quote` |
| `rfc/chunks.py` (new) | Paragraph chunking and strength tagging |
| `rfc/hybrid.py` (new) | Dense index, RRF fusion, `rfc_search`, `rfc_get` |
| `agent/facts.py` (new) | Fact flattening, static probe facts, evidence grounding |
| `agent/prompts.py`, `agent/graph.py` (replaced) | The six roles, routing, guards and budgets (output validation is done in code inside `graph.py` rather than with separate pydantic models) |
| `checks/` | `requirements.py` stays as the label set (testbed ground truth, evaluation tags). v1's 20 checks moved to the developers' local tests, where they validate the testbed and derive the real-server labels |
| `testbed/server.py` | Multi-fault and off-catalog profiles |
| `ui/app.py` | Agent version selector; trace views for hypotheses with predictions, audit issues, the anomaly table with evidence paths, the hypothesis status board, explanation coverage, and rounds |
| `eval/run_eval.py` | `agent_v2` system, Suite B, retrieval evaluation |
| `deploy/runner.Dockerfile` | Add `fastembed` and the embedding model; build the index at image build time |

### 11.2 Milestones

| # | Work | Estimate |
|---|---|---|
| M1 | Schemas, facts layer, evidence grounding guard | 0.5 day |
| M2 | Chunking, hybrid index, retrieval evaluation | 1 day |
| M3 | Planner, Probe Generator, Auditor and their graph wiring | 1 day |
| M4 | Verifier, routing, budgets, Reporter | 1 day |
| M5 | UI trace for the new roles | 0.5 day |
| M6 | New testbed profiles, evaluation runner, full runs | 1 to 1.5 days |
| M7 | Webpage, slides and video updates | 1 day |

Total: about 5 to 6 days. Prompt tuning and full evaluation runs dominate, because both are limited by API latency. v1 remains the submitted system until v2 has passed Suite A.

---

## 12. Risks

| Risk | Mitigation |
|---|---|
| The LLM Verifier raises false alarms or is inconsistent. v1's own data warns about this: the one-shot baseline, which judges observations itself, reaches precision 0.82 and is repeatable in 36 of 45 cases, against 45 of 45 for v1. | Exact measurement facts, evidence grounding, severity classes, temperature 0, the v1 second-opinion log; repeatability is measured, not assumed |
| Over-explaining with many hypotheses | Refutation rule (§6.5), cap of 6 hypotheses per round |
| The loop oscillates or never converges | Round, call and time budgets; the no-progress stop |
| Cost and latency rise 3 to 5 times | Budgets, fast mode, reporting cost per run |
| Retrieval misses the relevant rule | Hybrid search, query rewriting, measured recall |
| Requests outside the supported scope | Intent classification with an explicit `out_of_scope` exit |
| v2 results are not comparable with v1 | `catalog_tag` scoring on Suite A; Suite B reported separately |
| DeepSeek JSON drift | Pydantic validation, one repair retry, then a logged failure |
| Schedule | v2 is built after the 2026-12-09 submission; v1 is never modified |

---

## 13. Open questions for the team

1. Should anomalies outside the objective's scope be reported? This proposal says yes, under "Other observations", without scoring them as findings.
2. Is a cap of 3 diagnosis rounds right, or should it be 2, to keep demo runs short?
3. Should RFC 1123 or RFC 2181 join the corpus? This proposal says no, because it would widen the scope.
4. Should the main evaluation run with reasoning on or off?
5. Do we present v2 at the Q&A as a working system, or as future work?

---

## 14. Glossary

| Term | Meaning |
|---|---|
| Hypothesis | A suspected server fault, with an RFC basis and predictions |
| Prediction | For one probe condition, what a faulty server and a compliant server would each show |
| Measurement fact | A value extracted by code from a response or the capture, addressed by a path such as `p2.r0.tc` |
| Anomaly | A grounded set of facts that contradicts an RFC expectation, a prediction, or another probe |
| Grounded | Checked by code: quotes found verbatim in the cited section; evidence values equal to the measured values |
| Explained | Mapped to a confirmed hypothesis |
| Confirmed / refuted / inconclusive / untested / not applicable | Hypothesis status assigned by the Verifier under the rules in §6.5 |

---

## 15. Implementation status (2026-12-09, first pass)

### 15.1 What is built

**The six-role loop** is in `packetpilot/agent/`:
- `graph.py`: roles, guards, routing and budgets;
- `prompts.py`;
- `facts.py`: measurement facts, static probe facts and evidence grounding.

**Retrieval** uses paragraph-level BM25 over the existing corpus (`rfc/chunks.py`, 202 chunks). The dense embedding index and RRF from §5.3 are **not built yet**; this simpler version was chosen to get the loop running first.

**New measurements** in `summarize_response`: answer TTLs, SOA TTL and MINIMUM, and `question_matches`. v1 ignores these fields.

**Testbed** (`testbed/server.py`): 7 new profiles with `suite="diagnosis"` on ports 5321–5327.
- 4 combine two faults: `combo_oversize_noopt`, `combo_nx_nosoa`, `combo_tcptrunc_nopipe`, `combo_wrongid_nord`.
- 3 are off-catalog: `aa_missing`, `question_mismatch`, `neg_ttl_high`.
- The 21 existing profiles answer byte for byte as before.

**Evaluation:**
- `eval/run_eval.py` adds the `agent_v2` system and `--suite diagnosis` (`eval/diagnosis_cases.yaml`, 10 cases).
- Off-catalog faults are scored by a fixed rule: the cited measured value itself must show the fault (AA=0, `question_matches=false`, SOA TTL above SOA MINIMUM).
- `eval/smoke.py` runs a few cases and prints their traces.

**Entry points:**
- CLI (`packetpilot.cli`) and web UI run this agent only.

### 15.2 Deviations from the design found during the first runs

- **Section labels.** The model often wrote the section title into the section field ("4.2.2 TCP usage"). Code now normalises the field to the leading section number before `verify_quote`. Before this fix, every hypothesis in some runs was rejected.
- **Auditor severity.** Issues are marked `blocking` or `minor`, and only blocking issues send the plan back. Before this, the Auditor rejected most plans twice over minor points, which cost 4 extra calls per run. The Auditor can also mark a hypothesis `untestable` with the available zone names.
- **Verifier citations.** A `confirmed` or `refuted` status must cite one of the hypothesis's discriminating probes. This is a code check; failing it downgrades the status to `inconclusive`.
- **Parsimony.** The Verifier prompt requires the hypothesis that the evidence singles out to be confirmed, with near-duplicates marked `inconclusive`. Without this, several overlapping hypotheses were confirmed for one fault.
- **Malformed queries.** All roles share one convention: responses to malformed queries are judged only on RCODE or drop behaviour and on liveness, not on header-copy rules.
- **Catalog tags.** The Verifier, not only the Planner, assigns `catalog_tag`, for evaluation only. The Planner rarely tagged hypotheses it formed in revise rounds.

### 15.3 First results

All runs below used fast mode (reasoning off), one run per case, in the Docker testbed with packet capture.

| Suite | System | P | R | F1 | Case acc. | LLM calls/run | s/run |
|---|---|---|---|---|---|---|---|
| Diagnosis (10 cases) | v2 | 1.00 | 0.85 | **0.92** | 80% | 6.2 | 18.5 |
| Diagnosis (10 cases) | v1 | 1.00 | 0.62 | **0.76** | 50% | 2.8 | 9.1 |
| Synthetic (50 cases, Suite A) | v2 | 0.93 | 0.93 | **0.93** | 92% | 6.6 | 22.6 |
| Synthetic (50 cases, Suite A) | v1 (from `summary_fast.json`) | 1.00 | 1.00 | **1.00** | 100% | | 9.6 |

**Diagnosis suite.**
- v2 diagnosed the AA-bit and question-section faults, which v1 cannot see.
- It found the negative-TTL fault in a single CLI run but missed it in the evaluation run (LLM variance).
- It missed `R7766_PIPELINE` in the TCP composite.

**Suite A.** The four v2 errors:
- 2 false positives: an extra `R6891_MIN_PAYLOAD` on `no_opt_echo`, and an extra `R7766_PIPELINE` on `tcp_bad_length`;
- 2 misses: `R7766_LEN_SAME_SEGMENT`, a wire-level segmentation property, and `X_LIVENESS`.

**Interpretation.** The trade-off is as §12 predicted:
- v2 gains flexibility on faults outside the catalog;
- v2 loses a little precision and repeatability on the catalog;
- each run costs about 2 to 2.5 times as many LLM calls.

### 15.4 Not done yet

- Dense retrieval with RRF, and the retrieval evaluation (§5.3, §9.4).
- Runs with reasoning on, repeated runs for repeatability, and the ablations (§9.1).
- The v1 second-opinion agreement log (§6.5); with v1's checks now kept only in the local tests, this would be an offline analysis.
