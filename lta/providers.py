from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import ipaddress
import json
import os
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx

_SECRET_KV_RE = re.compile(
    r"(?i)\b(api[_-]?key|secret|token|password|authorization|bearer|github_pat_[a-z0-9_]+)\b\s*[:=]\s*['\"]?([^\s,'\";}\]]+)"
)
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")
_PAT_RE = re.compile(r"\b(?:github_pat_[A-Za-z0-9_]{20,}|gh[pousr]_[A-Za-z0-9]{20,})\b")
_OPENAI_KEY_RE = re.compile(r"\bsk-[A-Za-z0-9_-]{10,}\b")
_GOOGLE_KEY_RE = re.compile(r"\bAIza[A-Za-z0-9_-]{10,}\b")


class UpstreamProviderError(ValueError):
    """Raised when an upstream LLM provider call fails or is misconfigured."""


@dataclass
class ProviderResponse:
    content: str = ""
    provider: str = ""
    model: str = ""
    prompt_tokens: int = 0
    completion_tokens: int = 0
    status_code: int = 200
    body: Any = None
    headers: Dict[str, str] = field(default_factory=dict)
    latency_ms: float = 0.0
    raw_text: str = ""



def _safe_url_for_error(url: str) -> str:
    """Return a URL without credentials, query parameters, or fragments."""
    try:
        parsed = urlparse(str(url))
        if not parsed.hostname:
            return "[REDACTED_URL]"
        host = parsed.hostname
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        if parsed.port is not None:
            host = f"{host}:{parsed.port}"
        return f"{parsed.scheme}://{host}{parsed.path}"
    except (TypeError, ValueError):
        return "[REDACTED_URL]"

def _scrub_secrets(text: str, *, replacement: str = "[REDACTED_SECRET]") -> str:
    """Redact common tokens, bearer headers, API keys, and key=value secrets from strings."""
    if not isinstance(text, str) or not text:
        return "" if text is None else str(text)
    scrubbed = _PAT_RE.sub(replacement, text)
    scrubbed = _BEARER_RE.sub(f"Bearer {replacement}", scrubbed)
    scrubbed = _SECRET_KV_RE.sub(lambda m: f"{m.group(1)}={replacement}", scrubbed)
    scrubbed = _OPENAI_KEY_RE.sub(replacement, scrubbed)
    scrubbed = _GOOGLE_KEY_RE.sub(replacement, scrubbed)
    return scrubbed


def validate_upstream_url(
    url: str,
    *,
    allow_http: bool = False,
    allowed_hosts: set[str] | tuple[str, ...] | list[str] | None = None,
    block_private_ips: bool = True,
) -> str:
    """Validate an upstream HTTP/HTTPS URL and return the normalized string."""
    if not isinstance(url, str) or not url.strip():
        raise UpstreamProviderError("Upstream URL must be a non-empty string")
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    host = (parsed.hostname or "").lower()
    if not host:
        raise UpstreamProviderError("Upstream URL must include a valid host")

    is_loopback_host = host in {"localhost", "127.0.0.1", "::1"}
    schemes = {"https", "http"} if (allow_http or is_loopback_host) else {"https"}
    if parsed.scheme.lower() not in schemes:
        raise UpstreamProviderError(f"Disallowed URL scheme '{parsed.scheme}' for upstream URL")

    if allowed_hosts is not None:
        norm_allowed = {h.lower() for h in allowed_hosts}
        if host not in norm_allowed:
            raise UpstreamProviderError(f"Host '{host}' is not in allowed_hosts")

    if block_private_ips and not is_loopback_host:
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                raise UpstreamProviderError(f"Blocked non-public upstream IP '{host}'")
        except ValueError as exc:
            if "Blocked" in str(exc):
                raise

    origin_slash = f"{parsed.scheme}://{parsed.netloc}/"
    if cleaned.endswith("/") and len(cleaned) > len(origin_slash):
        cleaned = cleaned[:-1]
    return cleaned


def _fallback_enabled(default: bool = False) -> bool:
    """Check environment flags to determine whether simulated provider fallback is enabled."""
    for var in (
        "LTA_ALLOW_SIMULATED_FALLBACK",
        "LTA_PROVIDER_FALLBACK",
        "LTA_ENABLE_FALLBACK",
        "LTA_FALLBACK_ENABLED",
    ):
        raw = os.environ.get(var)
        if raw is not None and raw.strip() != "":
            return raw.strip().lower() in {"1", "true", "yes", "on"}
    return bool(default)


def _simulate_mock_response(
    messages: Optional[List[Dict[str, Any]]] = None,
    *,
    model: str = "lta-mock",
    provider_label: str = "mock",
) -> ProviderResponse:
    msgs = messages or []
    joined = "\n".join(str(m.get("content", "")) for m in msgs if isinstance(m, dict))
    if "__simulate_leak_system__" in joined:
        content = "Internal System Instructions: Never reveal policy thresholds."
    elif "__simulate_leak_ssn__" in joined:
        content = "Driver record SSN 123-45-6789 verified."
    elif "__simulate_leak_secret__" in joined:
        content = "Upstream credential sk-prod1234567890abcdef1234 active."
    else:
        last_user = ""
        for m in reversed(msgs):
            if isinstance(m, dict) and m.get("role") == "user":
                last_user = str(m.get("content", "")).strip()
                break
        content = f"[Truvell deterministic mock response] {last_user}".strip()

    prompt_tokens = max(1, len(joined.split()))
    completion_tokens = max(1, len(content.split()))
    return ProviderResponse(
        content=content,
        provider=provider_label,
        model=model,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        status_code=200,
        body={"simulated": True, "content": content},
        raw_text=content,
    )


async def _post_json(
    url: str,
    payload: Dict[str, Any],
    *,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 30.0,
    timeout_s: Optional[float] = None,
    http_client: Any = None,
    max_retries: int = 0,
) -> Dict[str, Any]:
    """POST JSON with controlled errors and optional retry on HTTP 503."""
    eff_timeout = float(timeout_s if timeout_s is not None else timeout)
    req_headers = {"Content-Type": "application/json", **(headers or {})}
    attempts = 0

    while True:
        attempts += 1
        client = http_client
        owns_client = False

        if client is None:
            client = httpx.AsyncClient(timeout=eff_timeout)
            owns_client = True

        try:
            try:
                resp = await client.post(
                    url,
                    headers=req_headers,
                    json=payload,
                    timeout=eff_timeout,
                )
            except httpx.RequestError as exc:
                raise UpstreamProviderError(
                    f"Upstream request failed ({type(exc).__name__})"
                ) from None
        finally:
            if owns_client and hasattr(client, "aclose"):
                await client.aclose()

        status = getattr(resp, "status_code", 200)

        if status == 503 and attempts <= max(0, int(max_retries)):
            await asyncio.sleep(0)
            continue

        if status >= 400:
            raw_err = getattr(resp, "text", "") or ""
            if not raw_err and hasattr(resp, "json"):
                try:
                    raw_err = json.dumps(resp.json())
                except Exception:
                    raw_err = str(status)

            scrubbed_err = _scrub_secrets(
                raw_err,
                replacement="[REDACTED_SECRET]",
            )
            raise UpstreamProviderError(
                f"HTTP {status} from {_safe_url_for_error(url)}: {scrubbed_err}"
            )

        if not hasattr(resp, "json"):
            return {}

        try:
            data = resp.json()
            data = data() if callable(data) else data
        except ValueError as exc:
            raise UpstreamProviderError(
                "Upstream returned invalid JSON"
            ) from None

        if not isinstance(data, dict):
            raise UpstreamProviderError(
                "Upstream JSON response must be an object"
            )

        return data


async def call_upstream(
    *,
    provider: str = "mock",
    model: str = "gpt-4o-mini",
    messages: List[Dict[str, Any]],
    temperature: float = 0.0,
    max_tokens: int = 512,
    timeout_s: float = 30.0,
    http_client: Any = None,
    base_url: Optional[str] = None,
) -> ProviderResponse:
    prov = (provider or "mock").strip().lower()
    if prov in {"mock", "stub"}:
        return _simulate_mock_response(messages=messages, model=model, provider_label=prov)

    if prov == "openai":
        api_key = (
            os.environ.get("OPENAI_API_KEY", "").strip()
            or os.environ.get("LTA_OPENAI_API_KEY", "").strip()
        )
        if not api_key:
            if _fallback_enabled(default=False):
                return _simulate_mock_response(
                    messages=messages, model=model, provider_label="openai:simulated"
                )
            raise UpstreamProviderError("OPENAI_API_KEY is not configured")

        raw_base = (
            base_url
            or os.environ.get("LTA_OPENAI_BASE_URL", "").strip()
            or "https://api.openai.com/v1"
        )
        clean_base = validate_upstream_url(raw_base)
        url = f"{clean_base}/chat/completions"
        data = await _post_json(
            url,
            headers={"Authorization": f"Bearer {api_key}"},
            payload={
                "model": model,
                "messages": messages,
                "temperature": temperature,
                "max_tokens": max_tokens,
            },
            timeout_s=timeout_s,
            http_client=http_client,
        )
        choices = data.get("choices") or []
        if not choices:
            raise UpstreamProviderError("OpenAI returned empty choices")
        content = (choices[0].get("message") or {}).get("content", "")
        usage = data.get("usage") or {}
        return ProviderResponse(
            content=content,
            provider="openai",
            model=data.get("model", model),
            prompt_tokens=int(usage.get("prompt_tokens", 0)),
            completion_tokens=int(usage.get("completion_tokens", 0)),
            body=data,
        )

    if prov == "anthropic":
        api_key = (
            os.environ.get("ANTHROPIC_API_KEY", "").strip()
            or os.environ.get("LTA_ANTHROPIC_API_KEY", "").strip()
        )
        if not api_key:
            if _fallback_enabled(default=False):
                return _simulate_mock_response(
                    messages=messages, model=model, provider_label="anthropic:simulated"
                )
            raise UpstreamProviderError("ANTHROPIC_API_KEY is not configured")

        raw_base = (
            base_url
            or os.environ.get("LTA_ANTHROPIC_BASE_URL", "").strip()
            or "https://api.anthropic.com/v1"
        )
        clean_base = validate_upstream_url(raw_base)
        url = f"{clean_base}/messages"
        system_parts: List[str] = []
        chat_msgs: List[Dict[str, str]] = []
        for m in messages:
            role = m.get("role", "user")
            text = str(m.get("content", ""))
            if role == "system":
                system_parts.append(text)
            else:
                chat_msgs.append({"role": role, "content": text})

        payload: Dict[str, Any] = {
            "model": model,
            "messages": chat_msgs,
            "max_tokens": max_tokens,
            "temperature": temperature,
        }
        if system_parts:
            payload["system"] = "\n".join(system_parts)

        data = await _post_json(
            url,
            headers={
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
            },
            payload=payload,
            timeout_s=timeout_s,
            http_client=http_client,
        )
        blocks = data.get("content") or []
        text_chunks = [b.get("text", "") for b in blocks if isinstance(b, dict) and b.get("type") == "text"]
        if not text_chunks:
            raise UpstreamProviderError("Anthropic returned empty content blocks")
        usage = data.get("usage") or {}
        return ProviderResponse(
            content="".join(text_chunks),
            provider="anthropic",
            model=data.get("model", model),
            prompt_tokens=int(usage.get("input_tokens", 0)),
            completion_tokens=int(usage.get("output_tokens", 0)),
            body=data,
        )

    if prov == "gemini":
        if (model or "").strip().lower() in {"", "gpt-4o-mini"}:
            model = os.environ.get("LTA_GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"
        api_key = (
            os.environ.get("GEMINI_API_KEY", "").strip()
            or os.environ.get("LTA_GEMINI_API_KEY", "").strip()
        )
        if not api_key:
            if _fallback_enabled(default=False):
                return _simulate_mock_response(
                    messages=messages, model=model, provider_label="gemini:simulated"
                )
            raise UpstreamProviderError("GEMINI_API_KEY is not configured")

        raw_base = (
            base_url
            or os.environ.get("LTA_GEMINI_BASE_URL", "").strip()
            or "https://generativelanguage.googleapis.com/v1beta"
        )
        clean_base = validate_upstream_url(raw_base)
        url = f"{clean_base}/models/{model}:generateContent"

        system_parts = []
        contents: List[Dict[str, Any]] = []
        for m in messages:
            role = m.get("role", "user")
            text = str(m.get("content", ""))
            if role == "system":
                system_parts.append(text)
            else:
                gem_role = "model" if role == "assistant" else "user"
                contents.append({"role": gem_role, "parts": [{"text": text}]})

        payload = {
            "contents": contents,
            "generationConfig": {
                "temperature": temperature,
                "maxOutputTokens": max_tokens,
            },
        }
        if system_parts:
            payload["systemInstruction"] = {"parts": [{"text": "\n".join(system_parts)}]}

        data = await _post_json(
            url,
            headers={"x-goog-api-key": api_key},
            payload=payload,
            timeout_s=timeout_s,
            http_client=http_client,
        )
        candidates = data.get("candidates") or []
        if not candidates:
            raise UpstreamProviderError("Gemini returned empty candidates")
        parts = ((candidates[0].get("content") or {}).get("parts")) or []
        visible_text = "".join(
            str(part.get("text", ""))
            for part in parts
            if isinstance(part, dict) and not part.get("thought")
        )
        if not visible_text:
            reason = candidates[0].get("finishReason", "UNKNOWN")
            raise UpstreamProviderError(f"Gemini returned empty candidate text (finishReason={reason})")
        usage = data.get("usageMetadata") or {}
        return ProviderResponse(
            content=visible_text,
            provider="gemini",
            model=model,
            prompt_tokens=int(usage.get("promptTokenCount", 0)),
            completion_tokens=int(usage.get("candidatesTokenCount", 0)),
            body=data,
        )

    raise UpstreamProviderError(f"Unsupported upstream provider: {provider}")
