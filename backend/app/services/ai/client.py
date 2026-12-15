"""LLM client wrapper. The backend is the ONLY caller of the LLM API.

[INPUT]: Runtime inference policy, provider settings, prompts, and local fallbacks
[OUTPUT]: Structured inference results and local call counters
[POS]: Gates external inference before creating or using a provider client
[PROTOCOL]: Update this header on change, then check AGENTS.md

Provider is selected by AI_PROVIDER: "nvidia" (default), "groq" or "anthropic".
Both paths return parsed JSON or None; the service layer is provider-agnostic.

JSON shape is enforced server-side via structured outputs (Groq/Nvidia response_format
json_schema or json_object / Anthropic output_config json_schema); the fence-strip/json.loads
path remains as a defensive net. Transport retries (429/5xx) are handled by each SDK. Never
raises to the router.
"""
from __future__ import annotations

import json
import logging
import re
import time

from app.config import Settings, get_settings
from app.core.egress import EgressCapability, egress_allowed

logger = logging.getLogger("drishti")

_FENCE = re.compile(r"^```(?:json)?\s*|\s*```$", re.MULTILINE)

# in-memory AI call telemetry for GET /api/stats
_AI_STATS: dict[str, object] = {
    "calls": 0,
    "fallbacks": 0,
    "total_latency_ms": 0.0,
}

_client = None


def _external_inference_enabled(settings: Settings) -> bool:
    return not settings.ai_mock and egress_allowed(EgressCapability.EXTERNAL_INFERENCE)


def _get_client():
    """Build the provider client once and reuse it (connection pooling)."""
    global _client
    settings = get_settings()
    if not _external_inference_enabled(settings):
        return None
    if _client is None:
        if settings.ai_provider == "anthropic":
            import anthropic

            _client = anthropic.Anthropic(
                api_key=settings.anthropic_api_key,
                timeout=settings.ai_timeout_seconds,
            )
        elif settings.ai_provider == "nvidia":
            from openai import OpenAI

            _client = OpenAI(
                base_url=settings.nvidia_base_url or "https://integrate.api.nvidia.com/v1",
                api_key=settings.nvidia_api_key,
                timeout=settings.ai_timeout_seconds,
                max_retries=1,
            )
        else:  # groq
            from groq import Groq

            _client = Groq(
                api_key=settings.groq_api_key,
                timeout=settings.ai_timeout_seconds,
                max_retries=1,
            )
    return _client


def _extract_json(text: str) -> dict | None:
    cleaned = _FENCE.sub("", text).strip()
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError:
        parsed = None
    if isinstance(parsed, dict):
        return parsed
    # try to locate the first {...} span
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end > start:
        try:
            parsed = json.loads(cleaned[start : end + 1])
        except json.JSONDecodeError:
            return None
        if isinstance(parsed, dict):
            return parsed
    return None


def _call_model(system: str, user_json: str, schema: dict | None = None) -> dict | None:
    """Single LLM call → parsed JSON, or None on parse/API failure.

    Dispatches on AI_PROVIDER. With a schema the provider constrains the
    response to valid JSON of that shape (structured outputs), so the parse net
    almost never has to work.
    """
    settings = get_settings()
    if not _external_inference_enabled(settings):
        return None
    try:
        client = _get_client()
    except Exception as exc:  # SDK import or client init failed
        logger.warning("AI client initialization failed (%s)", type(exc).__name__)
        return None
    if client is None:
        return None

    if settings.ai_provider == "anthropic":
        return _call_anthropic(client, settings, system, user_json, schema)
    return _call_groq(client, settings, system, user_json, schema)


def _call_anthropic(client, settings, system, user_json, schema) -> dict | None:
    if not _external_inference_enabled(settings):
        return None
    kwargs: dict = {
        "model": settings.resolved_ai_model,
        "max_tokens": settings.ai_max_tokens,
        "system": system,
        "messages": [{"role": "user", "content": user_json}],
        # Fast, deterministic JSON tasks — skip thinking for demo latency.
        # (Sonnet 5 defaults to adaptive thinking when the field is omitted.)
        "thinking": {"type": "disabled"},
    }
    if schema is not None:
        kwargs["output_config"] = {"format": {"type": "json_schema", "schema": schema}}

    for attempt in range(2):
        try:
            resp = client.messages.create(**kwargs)
        except Exception as exc:
            logger.warning("AI request failed (attempt %d, %s)", attempt, type(exc).__name__)
            return None
        if resp.stop_reason == "refusal":
            return {"refused": True, "reason": "The model declined this request for safety reasons."}
        if resp.stop_reason == "max_tokens":
            logger.warning("ai response truncated at max_tokens=%d", settings.ai_max_tokens)
        text = "".join(b.text for b in resp.content if getattr(b, "type", None) == "text")
        parsed = _extract_json(text)
        if parsed is not None:
            return parsed
        logger.warning("ai response was not valid JSON (attempt %d)", attempt)
    return None


def _call_groq(client, settings, system, user_json, schema) -> dict | None:
    if not _external_inference_enabled(settings):
        return None
    # Groq is OpenAI-compatible: system + user messages, chat.completions.
    # json_schema mode needs a strict schema (additionalProperties:false, all
    # keys required); our task schemas aren't strict, so use json_object mode
    # and lean on the _extract_json net. Unlike Anthropic's output_config, that
    # mode only guarantees *valid* JSON, not the right KEYS — so we inline the
    # schema into the system prompt to steer the model to the exact shape (and
    # the literal word "JSON", which json_object mode requires in the prompt).
    if schema is not None:
        system = (
            f"{system}\n\nRespond with ONLY a single JSON object — no prose, no "
            "markdown code fences — that conforms exactly to this JSON Schema "
            "(use these exact keys):\n"
            f"{json.dumps(schema)}"
        )
    kwargs: dict = {
        "model": settings.resolved_ai_model,
        "max_tokens": settings.ai_max_tokens,
        "temperature": 0,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user_json},
        ],
        "response_format": {"type": "json_object"},
    }

    for attempt in range(2):
        try:
            resp = client.chat.completions.create(**kwargs)
        except Exception as exc:
            logger.warning("AI request failed (attempt %d, %s)", attempt, type(exc).__name__)
            return None
        choice = resp.choices[0]
        if choice.finish_reason == "length":
            logger.warning("ai response truncated at max_tokens=%d", settings.ai_max_tokens)
        text = choice.message.content or ""
        parsed = _extract_json(text)
        if parsed is not None:
            return parsed
        logger.warning("ai response was not valid JSON (attempt %d)", attempt)
    return None


def generate(
    system: str,
    user_json: str,
    fallback: dict | str | None = None,
    schema: dict | None = None,
    *args,
    **kwargs,
) -> dict:
    """Run an AI task against the configured LLM provider.

    Returns parsed JSON from the LLM or a templated fallback — never raises.
    """
    # Defensive handling for callers passing mock_key as 3rd arg:
    # generate(system, user_json, mock_key, fallback, schema)
    if isinstance(fallback, str) or (fallback is None and isinstance(schema, dict) and not any(k in schema for k in ("properties", "required", "type"))):
        real_fallback = schema if isinstance(schema, dict) else {}
        real_schema = args[0] if args else kwargs.get("schema")
    elif isinstance(fallback, dict):
        real_fallback = fallback
        real_schema = schema
    else:
        real_fallback = kwargs.get("fallback") or {}
        real_schema = schema

    start = time.perf_counter()
    parsed = _call_model(system, user_json, real_schema)
    if parsed is None:
        _AI_STATS["fallbacks"] = int(_AI_STATS.get("fallbacks", 0)) + 1
        result = real_fallback
    else:
        result = parsed
        _AI_STATS["calls"] = int(_AI_STATS.get("calls", 0)) + 1

    _AI_STATS["total_latency_ms"] = float(_AI_STATS.get("total_latency_ms", 0.0)) + round(
        (time.perf_counter() - start) * 1000, 1
    )
    return result


def ai_stats() -> dict:
    return dict(_AI_STATS)
