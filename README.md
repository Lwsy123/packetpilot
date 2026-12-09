# PacketPilot

An RFC-grounded agent for adaptive DNS probe generation and compliance diagnosis
(IERG 5050, Fall 2026, Option 1 — Wu Kaidong & Wang Siyu).

A user states a troubleshooting objective in natural language ("Determine whether this DNS
server handles large responses correctly"). PacketPilot retrieves the relevant RFC text, forms
fault hypotheses grounded in verbatim quotes, designs probes and has them audited, runs them
against an authorized testbed server while capturing the traffic on the wire, and then diagnoses
the measurements: anomalies that no hypothesis explains send it back for new hypotheses. The
final report cites only verified RFC text and measured values.

Design and rationale: [DESIGN_v2.md](DESIGN_v2.md).

## Quick start (Docker testbed — recommended)

Requires Homebrew on macOS (installs only `colima`, `lima`, `docker`, `docker-compose`).

```bash
cd packetpilot
cp .env.example .env                       # put DEEPSEEK_API_KEY=... into .env
brew install colima docker docker-compose
deploy/up.sh                               # starts the VM + 7 containers; UI at http://127.0.0.1:7860
```

Inside the testbed:

```bash
cd deploy
docker-compose run --rm runner python -m packetpilot.cli "Assess whether the server implements EDNS(0) correctly." --profile powerdns
docker-compose run --rm runner python -m eval.smoke                         # six labelled cases, printed traces
docker-compose run --rm runner python -m eval.run_eval --suite synthetic   # benchmark on labelled fault servers
docker-compose run --rm runner python -m eval.run_eval --suite diagnosis   # multi-fault and off-catalog cases
docker-compose run --rm runner python -m eval.run_eval --suite real --systems agent_v2,baseline
```

Naive one-shot baseline (the LLM writes its own probe script, executed in an isolated sandbox container;
run on the host because it starts sandbox containers):

```bash
uv run python -m eval.run_naive --suite synthetic
uv run python -m eval.run_naive --suite real
```

Remove everything again: `deploy/cleanup.sh`.

Tests are kept locally by the developers and are not part of this repository.

## Quick start (local mode, no Docker)

```bash
cd packetpilot && uv sync
uv run python -m packetpilot.ui.app        # in-process fault servers on 127.0.0.1:5300-5327
```

Local mode has no real DNS implementations and no packet capture (PCAPs are reconstructed
from socket bytes), so wire-only checks are reported as *not exercised*.

## Architecture

```
objective ─▶ Planner (LLM: intent, RFC retrieval, fault hypotheses with verified quotes and predictions)
                ▲                     │
                │                     ▼
                │        Probe Generator (LLM) ◀──▶ Auditor (LLM: coverage, discrimination)
                │                     │ approved
                │                     ▼
                │        Probe Executor (code: send, tcpdump, measure)
                │                     │
                │                     ▼
                └── unexplained ── Verifier (LLM: anomalies, explanation, hypothesis status)
                    anomalies         │ all explained / budget spent
                                      ▼
                                   Reporter (LLM)
```

Orchestrated as a LangGraph `StateGraph` (`packetpilot/agent/graph.py`). Every decision is made by an
LLM role; code only measures and guards.

| Component | LLM? | What it does |
|---|---|---|
| Planner | yes | classifies the request into the supported problem families (or out of scope), writes RFC search queries, reads the retrieved passages (paragraph-level BM25 over RFC 1035/2308/6891/7766) and writes fault hypotheses, each with a verbatim quote and predictions of what a faulty and a compliant server would show; in later rounds, new hypotheses for unexplained anomalies |
| Probe Generator | yes | typed `Probe` specs for the hypotheses, each mapped to the hypotheses it tests (discriminating or control) |
| Auditor | yes | reviews the probes with static facts computed by code (expected answer sizes, limits); blocking issues send them back to the Probe Generator |
| Probe Executor | no | runs the probes (UDP/TCP, EDNS, payload size, malformations, TCP pipelining) against allowlisted targets; in Docker mode each batch is captured with tcpdump; flattens every response into measured facts (`p2.r0.tc`, `p3.r0.soa_ttl`, ...) |
| Verifier | yes | lists anomalies with cited measurements, maps each to the hypotheses that explain it, and sets each hypothesis to confirmed / refuted / inconclusive / untested / not applicable; unexplained anomalies go back to the Planner |
| Reporter | yes | human-readable report; any RFC reference not backed by a verified quote is flagged |

Guards in code (they reject, never decide): pydantic validation of every LLM output, verbatim
quote verification, evidence values checked against the measured facts, consistency rules on
hypothesis status, and budgets on rounds, probes, LLM calls and time.

The LLM never writes or runs free-form code: it emits typed probe specs, validated by
pydantic, executed only against allowlisted networks (`127.0.0.0/8`, or `172.28.0.0/24` in Docker).

## Testbed (`deploy/docker-compose.yml`)

Isolated bridge network `172.28.0.0/24`, MTU 1500. All servers are authoritative for the same
zone `pp.test.` (`deploy/zones/pp.test.zone`, generated from `packetpilot/testbed/zone.py`).

| Server | Address | Implementation |
|---|---|---|
| bind9 | 172.28.0.21:53 | ISC BIND 9.20 (official image) |
| knot | 172.28.0.22:53 | Knot DNS (official image) |
| nsd | 172.28.0.23:53 | NSD (Alpine package) |
| coredns | 172.28.0.24:53 | CoreDNS (official image) |
| powerdns | 172.28.0.25:53 | PowerDNS Authoritative, bind backend (Alpine package) |
| faultbed | 172.28.0.10:5300–5327 | 28 fault-injection servers: one compliant reference and 20 that each violate one requirement (5300–5320), plus 7 diagnosis-suite profiles with several or off-catalog faults (5321–5327) |
| runner | dynamic | agent, executor, tcpdump, Gradio UI (published on 127.0.0.1:7860 only) |

## Wire evidence

Per probe: number of IP fragments and DF bit of UDP responses, TCP SYN-ACK / RST, sizes of the
server's data segments, whether the 2-byte length prefix travelled alone in a segment (RFC 7766 §8),
and whether the DNS bytes on the wire equal what the socket API returned. Run outputs
(`runs/<time>-<target>/`): `report.md`, `wire.pcap` (real capture; in Wireshark use
*Decode As… → DNS* for the fault-server ports), `probes.py`, `state.json`, `trace.json`.
Checksums show as "incorrect" in captures because of veth checksum offload.

## Changes from the proposal

| Proposal | Implemented | Note |
|---|---|---|
| Docker Compose testbed | ✔ Compose testbed with 5 real DNS implementations + fault-injection servers | runs in a Colima VM |
| tshark capture | tcpdump on-the-wire capture, analysed with Scapy | |
| LlamaIndex hybrid retrieval | paragraph-level BM25 (rank-bm25) with LLM-written queries | small corpus with very specific terminology; dense retrieval is future work |
| RFC 2308 (stretch goal) | ✔ SOA in negative answers (RFC 2308 §3) | negative *caching* by resolvers not covered |
| PCAP upload | not implemented | time |
| 30–50 objectives, 100–150 labelled traces | 12 objectives; 50 labelled fault cases + 50 real-server cases + 10 diagnosis cases | labels from fault configuration / exhaustive deterministic battery |
