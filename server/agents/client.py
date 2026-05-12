"""
SPECTRA Universal LLM Client
Supports both Anthropic Claude and OpenAI APIs.
Auto-detects provider from API key prefix:
  sk-ant-* → Claude (anthropic)
  sk-*      → OpenAI

All calls are non-streaming by default; pass stream=True for generator mode.
"""

import json
import logging
import time
from typing import Any, Dict, Generator, Optional

logger = logging.getLogger(__name__)

# Maximum retries for transient failures
MAX_RETRIES = 3
RETRY_BACKOFF = [1, 2, 4]  # seconds

CLAUDE_MODEL = "claude-sonnet-4-6"
OPENAI_MODEL = "gpt-4o"


def _is_claude_key(api_key: str) -> bool:
    """Return True if the API key belongs to Anthropic/Claude."""
    return api_key.startswith("sk-ant-")


# ─────────────────────────────────────────────────────────────────────────────
# Non-streaming call — returns the full content string
# ─────────────────────────────────────────────────────────────────────────────

def call_llm(
    api_key: str,
    system_prompt: str,
    user_message: str,
    max_tokens: int = 4096,
    temperature: float = 0.1,
) -> str:
    """
    Call Claude or OpenAI with the given prompts.
    Returns the full response content as a string.
    Raises RuntimeError on failure after retries.
    """
    for attempt in range(MAX_RETRIES):
        try:
            if _is_claude_key(api_key):
                return _call_claude(api_key, system_prompt, user_message, max_tokens, temperature)
            else:
                return _call_openai(api_key, system_prompt, user_message, max_tokens, temperature)
        except Exception as exc:
            logger.warning(f"LLM call attempt {attempt + 1} failed: {exc}")
            if attempt < MAX_RETRIES - 1:
                time.sleep(RETRY_BACKOFF[attempt])
            else:
                raise RuntimeError(f"LLM call failed after {MAX_RETRIES} attempts: {exc}") from exc
    return ""


def _call_claude(
    api_key: str,
    system_prompt: str,
    user_message: str,
    max_tokens: int,
    temperature: float,
) -> str:
    import anthropic  # type: ignore
    client = anthropic.Anthropic(api_key=api_key)
    message = client.messages.create(
        model=CLAUDE_MODEL,
        max_tokens=max_tokens,
        temperature=temperature,
        system=system_prompt,
        messages=[{"role": "user", "content": user_message}],
    )
    return message.content[0].text


def _call_openai(
    api_key: str,
    system_prompt: str,
    user_message: str,
    max_tokens: int,
    temperature: float,
) -> str:
    from openai import OpenAI  # type: ignore
    client = OpenAI(api_key=api_key)
    response = client.chat.completions.create(
        model=OPENAI_MODEL,
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_message},
        ],
        max_tokens=max_tokens,
        temperature=temperature,
    )
    return response.choices[0].message.content or ""


# ─────────────────────────────────────────────────────────────────────────────
# Streaming call — yields SSE-formatted "data: {...}\n\n" strings
# ─────────────────────────────────────────────────────────────────────────────

def stream_llm(
    api_key: str,
    system_prompt: str,
    user_message: str,
    max_tokens: int = 4096,
    temperature: float = 0.1,
) -> Generator[str, None, None]:
    """
    Stream LLM response as SSE data events.
    Each yielded string is a "data: {...}\\n\\n" line.
    Yields "data: [DONE]\\n\\n" at the end.
    """
    try:
        if _is_claude_key(api_key):
            yield from _stream_claude(api_key, system_prompt, user_message, max_tokens, temperature)
        else:
            yield from _stream_openai(api_key, system_prompt, user_message, max_tokens, temperature)
    except Exception as exc:
        logger.error(f"Stream LLM error: {exc}")
        yield f"data: {json.dumps({'error': str(exc)})}\n\n"


def _stream_claude(
    api_key: str,
    system_prompt: str,
    user_message: str,
    max_tokens: int,
    temperature: float,
) -> Generator[str, None, None]:
    import anthropic  # type: ignore
    client = anthropic.Anthropic(api_key=api_key)
    with client.messages.stream(
        model=CLAUDE_MODEL,
        max_tokens=max_tokens,
        temperature=temperature,
        system=system_prompt,
        messages=[{"role": "user", "content": user_message}],
    ) as stream:
        for text in stream.text_stream:
            yield f"data: {json.dumps({'content': text})}\n\n"
    yield "data: [DONE]\n\n"


def _stream_openai(
    api_key: str,
    system_prompt: str,
    user_message: str,
    max_tokens: int,
    temperature: float,
) -> Generator[str, None, None]:
    from openai import OpenAI  # type: ignore
    client = OpenAI(api_key=api_key)
    stream = client.chat.completions.create(
        model=OPENAI_MODEL,
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_message},
        ],
        max_tokens=max_tokens,
        temperature=temperature,
        stream=True,
    )
    for chunk in stream:
        delta = chunk.choices[0].delta.content
        if delta is not None:
            yield f"data: {json.dumps({'content': delta})}\n\n"
    yield "data: [DONE]\n\n"


# ─────────────────────────────────────────────────────────────────────────────
# JSON-safe call — wraps call_llm and strips markdown code fences
# ─────────────────────────────────────────────────────────────────────────────

def call_llm_json(
    api_key: str,
    system_prompt: str,
    user_message: str,
    max_tokens: int = 4096,
    temperature: float = 0.1,
) -> Dict[str, Any]:
    """
    Call LLM and parse the response as JSON.
    Strips ```json fences if present.
    Raises ValueError if the response cannot be parsed.
    """
    raw = call_llm(api_key, system_prompt, user_message, max_tokens, temperature)
    clean = raw.strip()
    # Strip markdown code fences
    if clean.startswith("```"):
        clean = clean.split("```", 2)[-1] if clean.count("```") >= 2 else clean
        clean = clean.lstrip("json").lstrip("\n").rsplit("```", 1)[0].strip()
    try:
        return json.loads(clean)
    except json.JSONDecodeError as exc:
        raise ValueError(f"LLM returned non-JSON response: {exc}\nRaw: {raw[:500]}") from exc
