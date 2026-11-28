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
