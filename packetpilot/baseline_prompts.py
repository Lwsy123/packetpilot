"""Prompt templates for the one-shot LLM baselines (scaffolded and naive), used only in the evaluation."""

from .agent.prompts import PROBE_SCHEMA  # noqa: F401  (same typed probe spec as the agent)

BASELINE_PLAN_SYSTEM = """You are a DNS testing assistant. Given an objective and RFC excerpts, design the DNS probes to send
in ONE shot (you will not get a second chance to probe). Always answer with a single JSON object."""

BASELINE_PLAN_USER = """Testing objective:
{objective}

Target: DNS server at {target} (zone {zone}). Known names:
{names}
Non-existent names: {nonexistent}

Relevant RFC excerpts:
{sections}

Requirement catalog:
{catalog}

{schema}

Return JSON: {{"probes": [ <probe objects, at most 10> ]}}"""

BASELINE_JUDGE_SYSTEM = """You are a DNS compliance expert. Judge the server against the objective using the probe
observations and RFC excerpts. Cite the RFC text supporting each finding verbatim. Always answer with a single JSON object."""

BASELINE_JUDGE_USER = """Testing objective:
{objective}

Requirement catalog:
{catalog}

Relevant RFC excerpts:
{sections}

Observations:
{observations}

Return JSON:
{{"findings": [{{"requirement_id": "<catalog id>", "status": "compliant|non_compliant|anomaly|inconclusive",
   "explanation": "<evidence-based reasoning>", "rfc": "<number>", "section": "<number>", "quote": "<verbatim RFC text>"}}],
  "summary": "<one paragraph>"}}"""
