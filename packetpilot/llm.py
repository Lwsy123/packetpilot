"""DeepSeek chat client (OpenAI-compatible API) with JSON mode and usage accounting."""
from __future__ import annotations

import json
import os
import re
import time
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv
from openai import OpenAI

load_dotenv(Path(__file__).resolve().parents[1] / ".env")


class LLMError(RuntimeError):
    pass


@lru_cache(maxsize=1)
def client() -> OpenAI:
    key = os.getenv("DEEPSEEK_API_KEY", "").strip()
    if not key:
        raise LLMError("DEEPSEEK_API_KEY is empty: put your key in packetpilot/.env")
    return OpenAI(api_key=key, base_url=os.getenv("DEEPSEEK_BASE_URL", "https://api.deepseek.com"), timeout=120)


def model_name() -> str:
    return os.getenv("DEEPSEEK_MODEL", "deepseek-flash")


# deepseek-flash / v4-pro reason before answering; reasoning tokens count against max_tokens.
# THINKING=False sends thinking={"type": "disabled"} (faster, used by the UI's fast mode).
THINKING = os.getenv("DEEPSEEK_THINKING", "enabled").lower() != "disabled"
MAX_TOKENS = int(os.getenv("DEEPSEEK_MAX_TOKENS", "32000"))


def _extra() -> dict:
    return {} if THINKING else {"extra_body": {"thinking": {"type": "disabled"}}}


def _usage_add(usage: dict | None, resp) -> None:
    if usage is None:
        return
    usage["llm_calls"] = usage.get("llm_calls", 0) + 1
    u = getattr(resp, "usage", None)
    if u is not None:
        usage["prompt_tokens"] = usage.get("prompt_tokens", 0) + (u.prompt_tokens or 0)
        usage["completion_tokens"] = usage.get("completion_tokens", 0) + (u.completion_tokens or 0)


def _extract_json(text: str) -> dict:
    text = re.sub(r"<!--.*?-->", "", text).strip()  # stray HTML comments seen in some outputs
    m = re.search(r"```(?:json)?\s*(.*?)```", text, re.S)
    if m:
        text = m.group(1)
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end < 0:
        raise ValueError("no JSON object in model output")
    return json.loads(text[start:end + 1])


def chat_json(system: str, user: str, usage: dict | None = None, temperature: float = 0.0,
              max_tokens: int | None = None, retries: int = 2) -> dict:
    """Call the model in JSON mode and return the parsed object."""
    messages = [{"role": "system", "content": system}, {"role": "user", "content": user}]
    last_err = None
    for attempt in range(retries + 1):
        try:
            resp = client().chat.completions.create(
                model=model_name(), messages=messages, temperature=temperature,
                max_tokens=max_tokens or MAX_TOKENS, response_format={"type": "json_object"}, **_extra())
            _usage_add(usage, resp)
            content = resp.choices[0].message.content or ""
            if resp.choices[0].finish_reason == "length":
                raise ValueError("output hit the token limit")
            return _extract_json(content)
        except (ValueError, json.JSONDecodeError) as e:
            last_err = e
            messages = messages + [{"role": "user", "content": f"Your previous output was not valid JSON ({e}). Reply with one JSON object only."}]
        except Exception as e:  # network / rate limit
            last_err = e
            time.sleep(2 * (attempt + 1))
    raise LLMError(f"LLM call failed: {last_err}")


def chat_text(system: str, user: str, usage: dict | None = None, temperature: float = 0.2,
              max_tokens: int | None = None, info: dict | None = None) -> str:
    last_err = None
    for attempt in range(3):
        try:
            resp = client().chat.completions.create(
                model=model_name(), messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
                temperature=temperature, max_tokens=max_tokens or MAX_TOKENS, **_extra())
            _usage_add(usage, resp)
            if info is not None:
                info["finish_reason"] = resp.choices[0].finish_reason
            return resp.choices[0].message.content or ""
        except Exception as e:
            last_err = e
            time.sleep(2 * (attempt + 1))
    raise LLMError(f"LLM call failed: {last_err}")
