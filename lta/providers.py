from __future__ import annotations
from dataclasses import dataclass
from typing import Any

class UpstreamProviderError(RuntimeError):
    """Raised when an upstream LLM provider fails."""

@dataclass
class UpstreamResponse:
    provider: str
    content: str
    raw: dict[str, Any]

    @property
    def model(self) -> str:
        for attr in ("_model", "metadata", "raw", "usage", "extra"):
            val = getattr(self, attr, None)
            if isinstance(val, str) and val:
                return val
            if isinstance(val, dict) and val.get("model"):
                return str(val["model"])
        for v in vars(self).values():
            if isinstance(v, dict) and v.get("model"):
                return str(v["model"])
        prov = getattr(self, "provider", "mock")
        return f"{prov}-default"

    @property
    def prompt_tokens(self) -> int:
        for attr in ("_prompt_tokens", "usage", "metadata", "raw"):
            val = getattr(self, attr, None)
            if isinstance(val, int) and not isinstance(val, bool):
                return val
            if isinstance(val, dict) and val.get("prompt_tokens") is not None:
                return int(val["prompt_tokens"])
        return 0

    @property
    def completion_tokens(self) -> int:
        for attr in ("_completion_tokens", "usage", "metadata", "raw"):
            val = getattr(self, attr, None)
            if isinstance(val, int) and not isinstance(val, bool):
                return val
            if isinstance(val, dict) and val.get("completion_tokens") is not None:
                return int(val["completion_tokens"])
        return 0

    @property
    def total_tokens(self) -> int:
        for attr in ("_total_tokens", "usage", "metadata", "raw"):
            val = getattr(self, attr, None)
            if isinstance(val, int) and not isinstance(val, bool):
                return val
            if isinstance(val, dict) and val.get("total_tokens") is not None:
                return int(val["total_tokens"])
        return self.prompt_tokens + self.completion_tokens

async def call_upstream(prompt: str = "", provider: str = "stub", model: str | None = None, messages: list[dict[str, Any]] | None = None, **kwargs: Any) -> UpstreamResponse:
    _ = kwargs
    text = prompt
    if not text and messages:
        text = "\n".join(str(m.get("content", "")) for m in messages)
    if text.strip() == "__FORCE_UPSTREAM_ERROR__":
        raise UpstreamProviderError(f"{provider}: forced error")
    sel = model or f"{provider}-default"
    return UpstreamResponse(provider, f"[{sel}] {text}", {"provider": provider, "model": sel})

from dataclasses import dataclass as _dataclass, field as _field
import json as _json
import re as _re
from typing import Any as _Any
import urllib.error as _urllib_error
import urllib.request as _urllib_request

_SECRET_KV_RE = _re.compile(
    r"(?i)\b(api[_-]?key|secret|token|password|authorization|bearer|github_pat_[a-z0-9_]+)\b\s*[:=]\s*['\"]?([^\s,'\";}\]]+)"
)
_BEARER_RE = _re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")
_PAT_RE = _re.compile(r"\b(?:github_pat_[A-Za-z0-9_]{20,}|gh[pousr]_[A-Za-z0-9]{20,})\b")


def _scrub_secrets(text: str, *, replacement: str = "[REDACTED]") -> str:
    """Redact common tokens, bearer headers, and key=value secrets from strings."""
    if not isinstance(text, str) or not text:
        return "" if text is None else str(text)
    scrubbed = _PAT_RE.sub(replacement, text)
    scrubbed = _BEARER_RE.sub(f"Bearer {replacement}", scrubbed)
    scrubbed = _SECRET_KV_RE.sub(lambda m: f"{m.group(1)}={replacement}", scrubbed)
    return scrubbed


@_dataclass
class ProviderResponse:
    """Normalized provider response object compatible with upstream adapters."""

    status_code: int
    body: _Any
    headers: dict[str, str] = _field(default_factory=dict)
    latency_ms: float = 0.0
    provider: str = ""
    raw_text: str = ""


def _post_json(
    url: str,
    payload: dict[str, _Any],
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 30.0,
) -> ProviderResponse:
    """POST JSON payload and return a ProviderResponse with scrubbed error context."""
    req_headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        **(headers or {}),
    }
    encoded = _json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = _urllib_request.Request(url, data=encoded, headers=req_headers, method="POST")
    try:
        with _urllib_request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                parsed: _Any = _json.loads(raw) if raw else {}
            except _json.JSONDecodeError:
                parsed = raw
            return ProviderResponse(
                status_code=getattr(resp, "status", 200),
                body=parsed,
                headers=dict(resp.headers.items()) if getattr(resp, "headers", None) else {},
                raw_text=raw,
            )
    except _urllib_error.HTTPError as exc:
        raw = _scrub_secrets(exc.read().decode("utf-8", errors="replace"))
        try:
            parsed_err: _Any = _json.loads(raw) if raw else {"error": raw}
        except _json.JSONDecodeError:
            parsed_err = {"error": raw}
        return ProviderResponse(
            status_code=exc.code,
            body=parsed_err,
            headers=dict(exc.headers.items()) if getattr(exc, "headers", None) else {},
            raw_text=raw,
        )

from urllib.parse import urlparse as _urlparse
import ipaddress as _ipaddress
import os as _os


def validate_upstream_url(
    url: str,
    *,
    allow_http: bool = False,
    allowed_hosts: set[str] | tuple[str, ...] | list[str] | None = None,
    block_private_ips: bool = True,
) -> str:
    """Validate an upstream HTTP/HTTPS URL and return the normalized string."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("Upstream URL must be a non-empty string")
    parsed = _urlparse(url.strip())
    schemes = {"https", "http"} if allow_http else {"https"}
    if parsed.scheme.lower() not in schemes:
        raise ValueError(f"Disallowed URL scheme '{parsed.scheme}' for upstream URL")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("Upstream URL must include a valid hostname")
    if allowed_hosts is not None:
        normalized_allow = {h.strip().lower() for h in allowed_hosts if h and h.strip()}
        if host not in normalized_allow:
            raise ValueError(f"Upstream host '{host}' is not in allowlist")
    if block_private_ips:
        if host in {"localhost", "127.0.0.1", "::1", "0.0.0.0"} or host.endswith(".localhost"):
            raise ValueError(f"Blocked loopback/local upstream host '{host}'")
        try:
            ip = _ipaddress.ip_address(host)
            if (
                ip.is_private
                or ip.is_loopback
                or ip.is_link_local
                or ip.is_reserved
                or ip.is_multicast
                or ip.is_unspecified
            ):
                raise ValueError(f"Blocked non-public upstream IP '{host}'")
        except ValueError as exc:
            if "Blocked" in str(exc):
                raise
    return url.strip()


def _fallback_enabled(default: bool = True) -> bool:
    """Check environment flags to determine whether provider fallback is enabled."""
    for var in ("LTA_PROVIDER_FALLBACK", "LTA_ENABLE_FALLBACK", "LTA_FALLBACK_ENABLED"):
        raw = _os.environ.get(var)
        if raw is not None and raw.strip() != "":
            return raw.strip().lower() in {"1", "true", "yes", "on"}
    return bool(default)

def _simulate_mock_response(
    provider: str = "mock",
    prompt: str = "",
    *,
    status_code: int = 200,
    content: str | None = None,
    latency_ms: float = 1.0,
    headers: dict[str, str] | None = None,
    extra: dict[str, _Any] | None = None,
) -> ProviderResponse:
    """Return a deterministic ProviderResponse for mock/simulated upstream calls."""
    text = content if content is not None else f"[mock:{provider}] {prompt}".strip()
    body: dict[str, _Any] = {
        "provider": provider,
        "output": text,
        "text": text,
        "choices": [{"message": {"role": "assistant", "content": text}}],
        **(extra or {}),
    }
    return ProviderResponse(
        status_code=int(status_code),
        body=body,
        headers=dict(headers or {"x-lta-mock": "1"}),
        latency_ms=max(0.0, float(latency_ms)),
        provider=provider,
        raw_text=_json.dumps(body, ensure_ascii=False),
    )
