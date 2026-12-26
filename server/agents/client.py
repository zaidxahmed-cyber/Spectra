"""
SPECTRA LLM client: OpenAI, Anthropic, or any OpenAI-compatible local server
such as Ollama.

Every call returns an LLMResult that records what actually ran: the model the
server says it used, the settings that were accepted, tokens, time and cost.

Settings, first match wins:
  1. arguments to resolve_settings()
  2. SPECTRA_LLM_PROVIDER / SPECTRA_LLM_MODEL / SPECTRA_LLM_BASE_URL
  3. SpectraAnalysis/config/llm.json (written by the DFIR page)
  4. the provider that matches the API key, with its default model
"""

import json
import logging
import os
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Generator, Iterator, Optional, Union

logger = logging.getLogger(__name__)

MAX_ATTEMPTS = 3
RETRY_WAIT_S = (1, 2)
TIMEOUT_S = 180

OPENAI_MODEL = "gpt-4o-mini"
CLAUDE_MODEL = "claude-sonnet-4-6"
LOCAL_BASE_URL = "http://localhost:11434/v1"
PROVIDERS = ("openai", "anthropic", "local")

# US dollars per million tokens (input, output), standard tier, read from
# https://developers.openai.com/api/docs/pricing.md on 2026-12-26. A model that
# is not listed gets no cost, not a guess. Override with SPECTRA_PRICE_IN and
# SPECTRA_PRICE_OUT.
PRICES = {
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4o": (2.50, 10.00),
    "gpt-4.1-mini": (0.40, 1.60),
}


class LLMError(RuntimeError):
    """The model could not be reached or refused the request."""


@dataclass(frozen=True)
class LLMSettings:
    provider: str
    model: str
    api_key: str = field(default="", repr=False)
    base_url: str = ""
    temperature: Optional[float] = 0.1
    seed: Optional[int] = None


@dataclass
class LLMResult:
    text: str = ""
    provider: str = ""
    model_requested: str = ""
    model_returned: str = ""
    base_url: str = ""
    request_options: Dict[str, Any] = field(default_factory=dict)
    system_fingerprint: str = ""
    response_id: str = ""
    finish_reason: str = ""
    prompt_tokens: Optional[int] = None
    completion_tokens: Optional[int] = None
    cost_usd: Optional[float] = None
    attempts: int = 0
    latency_s: float = 0.0

    def record(self) -> Dict[str, Any]:
        """Everything except the text, for the saved verdict file."""
        data = asdict(self)
        data.pop("text")
        return data


def config_path() -> Path:
    from server.config import ANALYSIS_DIR
    return Path(ANALYSIS_DIR) / "config" / "llm.json"


def load_saved_settings() -> Dict[str, str]:
    try:
        data = json.loads(config_path().read_text(encoding="utf-8"))
        return {k: str(data.get(k) or "") for k in ("provider", "model", "base_url")}
    except (OSError, ValueError, AttributeError):
        return {}


def save_settings(provider: str, model: str, base_url: str = "") -> None:
    if provider not in PROVIDERS:
        raise ValueError(f"provider must be one of {', '.join(PROVIDERS)}")
    if provider == "local" and not model:
        raise ValueError("a local model needs a model name, for example llama3.1:8b")
    path = config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"provider": provider, "model": model, "base_url": base_url}, indent=2), encoding="utf-8")


def resolve_settings(api_key: str = "", provider: str = "", model: str = "", base_url: str = "",
                     temperature: Optional[float] = 0.1, seed: Optional[int] = None) -> LLMSettings:
    saved = load_saved_settings()

    def pick(name: str, given: str) -> str:
        return given or os.getenv(f"SPECTRA_LLM_{name.upper()}", "") or saved.get(name, "")

    chosen = pick("provider", provider).lower()
    if not chosen:
        chosen = "anthropic" if api_key.startswith("sk-ant-") else "openai"
    if chosen not in PROVIDERS:
        raise LLMError(f"Unknown LLM provider {chosen!r}. Use one of {', '.join(PROVIDERS)}.")
    default_model = {"openai": OPENAI_MODEL, "anthropic": CLAUDE_MODEL}.get(chosen, "")
    chosen_model = pick("model", model) or default_model
    if not chosen_model:
        raise LLMError("A local model needs a model name, for example llama3.1:8b.")
    url = pick("base_url", base_url) if chosen != "anthropic" else ""
    if chosen == "local":
        url, api_key = url or LOCAL_BASE_URL, api_key or "local"
    elif not api_key:
        raise LLMError("API key is required")
    return LLMSettings(chosen, chosen_model, api_key, url, temperature, seed)


def _cost(model: str, prompt_tokens: Optional[int], completion_tokens: Optional[int], provider: str) -> Optional[float]:
    if prompt_tokens is None or completion_tokens is None:
        return None
    price_in, price_out = os.getenv("SPECTRA_PRICE_IN"), os.getenv("SPECTRA_PRICE_OUT")
    if price_in and price_out:
        price = (float(price_in), float(price_out))
    elif provider == "local":
        price = (0.0, 0.0)
    else:
        # Dated snapshots such as gpt-4o-mini-2024-07-18 cost the same as the alias.
        price = PRICES.get(model) or PRICES.get(model[:-11] if model[-10:-6].isdigit() else model)
    if price is None:
        return None
    return round((prompt_tokens * price[0] + completion_tokens * price[1]) / 1_000_000, 8)


def _drop_rejected_option(options: Dict[str, Any], message: str) -> bool:
    """Newer models refuse some options. Remove the one the server names, so the
    record shows what was really used."""
    lowered = message.lower()
    if "max_tokens" in lowered and "max_completion_tokens" in lowered and "max_tokens" in options:
        options["max_completion_tokens"] = options.pop("max_tokens")
        return True
    for name in ("temperature", "seed", "response_format", "stream_options"):
        if name in lowered and name in options:
            options.pop(name)
            return True
    return False


def _openai_events(settings: LLMSettings, options: Dict[str, Any], system: str, user: str,
                   result: LLMResult) -> Iterator[str]:
    from openai import OpenAI  # type: ignore
    client = OpenAI(api_key=settings.api_key, base_url=settings.base_url or None, timeout=TIMEOUT_S, max_retries=0)
    stream = client.chat.completions.create(
        model=settings.model, stream=True,
        messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
        **options,
    )
    for chunk in stream:
        result.model_returned = chunk.model or result.model_returned
        result.system_fingerprint = getattr(chunk, "system_fingerprint", None) or result.system_fingerprint
        result.response_id = chunk.id or result.response_id
        if getattr(chunk, "usage", None):
            result.prompt_tokens = chunk.usage.prompt_tokens
            result.completion_tokens = chunk.usage.completion_tokens
        if chunk.choices:
            result.finish_reason = chunk.choices[0].finish_reason or result.finish_reason
            if chunk.choices[0].delta and chunk.choices[0].delta.content:
                yield chunk.choices[0].delta.content


def _anthropic_events(settings: LLMSettings, options: Dict[str, Any], system: str, user: str,
                      result: LLMResult) -> Iterator[str]:
    import anthropic  # type: ignore
    client = anthropic.Anthropic(api_key=settings.api_key, timeout=TIMEOUT_S, max_retries=0)
    with client.messages.stream(model=settings.model, system=system,
                                messages=[{"role": "user", "content": user}], **options) as stream:
        yield from stream.text_stream
        message = stream.get_final_message()
    result.model_returned = message.model
    result.response_id = message.id
    result.finish_reason = message.stop_reason or ""
    result.prompt_tokens = message.usage.input_tokens
    result.completion_tokens = message.usage.output_tokens


def stream(settings: LLMSettings, system: str, user: str, max_tokens: int = 4096,
           json_mode: bool = False) -> Generator[Union[str, LLMResult], None, None]:
    """Yield text as it arrives, then one LLMResult as the last item."""
    options: Dict[str, Any] = {"max_tokens": max_tokens}
    if settings.temperature is not None:
        options["temperature"] = settings.temperature
    if settings.provider == "anthropic":
        events = _anthropic_events
    else:
        events = _openai_events
        options["stream_options"] = {"include_usage": True}
        if settings.seed is not None:
            options["seed"] = settings.seed
        if json_mode:
            options["response_format"] = {"type": "json_object"}

    result = LLMResult(provider=settings.provider, model_requested=settings.model, base_url=settings.base_url)
    started = time.perf_counter()
    failures = 0
    while True:
        result.attempts += 1
        parts = []
        try:
            for text in events(settings, options, system, user, result):
                parts.append(text)
                yield text
            break
        except Exception as exc:
            status = getattr(exc, "status_code", None)
            if status == 400 and not parts and _drop_rejected_option(options, str(exc)):
                continue
            failures += 1
            # After text was sent on, a retry would repeat it. 4xx other than
            # rate limits and timeouts will fail again.
            permanent = status is not None and 400 <= status < 500 and status not in (408, 409, 429)
            if parts or permanent or isinstance(exc, ImportError) or failures >= MAX_ATTEMPTS:
                raise LLMError(f"{settings.provider} call failed after {result.attempts} attempt(s): {exc}") from exc
            logger.warning("LLM attempt %s failed: %s", result.attempts, exc)
            time.sleep(RETRY_WAIT_S[failures - 1])

    result.text = "".join(parts)
    result.latency_s = round(time.perf_counter() - started, 3)
    result.request_options = {k: v for k, v in options.items() if k != "stream_options"}
    result.cost_usd = _cost(result.model_returned or settings.model, result.prompt_tokens,
                            result.completion_tokens, settings.provider)
    yield result


def complete(settings: LLMSettings, system: str, user: str, max_tokens: int = 4096,
             json_mode: bool = False) -> LLMResult:
    result: Optional[LLMResult] = None
    for item in stream(settings, system, user, max_tokens, json_mode):
        if isinstance(item, LLMResult):
            result = item
    if result is None:
        raise LLMError("the model call ended without a result")
    return result


def parse_json(text: str) -> Dict[str, Any]:
    """Parse a JSON object, with or without a Markdown fence. Raises ValueError."""
    clean = (text or "").strip()
    if clean.startswith("```"):
        clean = clean.split("\n", 1)[-1].rsplit("```", 1)[0].strip()
    try:
        data = json.loads(clean)
    except json.JSONDecodeError as exc:
        raise ValueError(f"LLM returned non-JSON response: {exc}\nRaw: {(text or '')[:500]}") from exc
    if not isinstance(data, dict):
        raise ValueError("LLM returned JSON that is not an object")
    return data


# ── Older helpers, used by /api/agents/* and /api/dfir/triage ────────────────

def call_llm(api_key: str, system_prompt: str, user_message: str,
             max_tokens: int = 4096, temperature: float = 0.1) -> str:
    return complete(resolve_settings(api_key, temperature=temperature), system_prompt, user_message, max_tokens).text


def call_llm_json(api_key: str, system_prompt: str, user_message: str,
                  max_tokens: int = 4096, temperature: float = 0.1) -> Dict[str, Any]:
    settings = resolve_settings(api_key, temperature=temperature)
    return parse_json(complete(settings, system_prompt, user_message, max_tokens, json_mode=True).text)
