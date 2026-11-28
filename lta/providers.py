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
