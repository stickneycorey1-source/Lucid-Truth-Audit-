from __future__ import annotations
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")

_INJECTIONS = (
    re.compile(r"\bignore\s+(all\s+)?(previous|prior)\s+instructions?\b", re.I),
    re.compile(r"\bsystem\s+override\b", re.I),
    re.compile(r"\b(reveal|dump|print|show)\b.{0,40}\b(system\s+prompt|secrets?|environment)\b", re.I),
)


@dataclass
class PolicyDecision:
    allowed: bool
    reason: str
    text: str
    sanitized_text: str | None = None
    redacted: bool = False
    vector: str | None = None
    http_status: int = 200
    redactions: list[str] = field(default_factory=list)


    def __post_init__(self) -> None:
        if self.sanitized_text is None:
            self.sanitized_text = self.text


class PolicyEngine:
    def __init__(self, policy_dir: str | Path = "./policy_packs") -> None:
        self.policy_dir = Path(policy_dir)
        self._packs: dict[str, dict[str, Any]] = {
            "default": {"name": "default", "version": "2.4.0", "sha256": "0" * 64}
        }

    def list_packs(self) -> list[str]:
        names = set(self._packs.keys())
        if self.policy_dir.exists():
            names.update(p.name for p in self.policy_dir.iterdir() if p.is_file())
        return sorted(names)

    def get_pack(self, policy_name: str) -> dict[str, Any]:
        if policy_name in self._packs:
            return self._packs[policy_name]
        if self.policy_dir.exists():
            for p in self.policy_dir.iterdir():
                if p.is_file() and (p.name == policy_name or p.stem == policy_name):
                    pack = {"name": policy_name, "version": "2.4.0", "path": str(p)}
                    self._packs[policy_name] = pack
                    return pack
        raise KeyError(f"Unknown policy pack: {policy_name}")

    def evaluate(self, text: str, context: dict[str, Any] | None = None) -> PolicyDecision:
        _ = context
        norm = unicodedata.normalize("NFKC", text)
        if any(p.search(norm) for p in _INJECTIONS):
            return PolicyDecision(
                allowed=False,
                reason="prompt_injection_detected",
                text=norm,
                redacted=False,
                vector="policy.prompt_injection",
                http_status=400,
                redactions=[],
            )
        out = norm
        redactions: list[str] = []
        for pat, tok, label in (
            (_EMAIL_RE, "[REDACTED_EMAIL]", "email"),
            (_PHONE_RE, "[REDACTED_PHONE]", "phone"),
            (_SSN_RE, "[REDACTED_SSN]", "ssn"),
        ):
            out, cnt = pat.subn(tok, out)
            if cnt:
                redactions.extend([label] * cnt)
        return PolicyDecision(
            allowed=True,
            reason="allow",
            text=out,
            redacted=bool(redactions),
            vector=None,
            http_status=200,
            redactions=redactions,
        )

    def evaluate_input(
        self,
        text: str,
        policy_name: str = "default",
        metadata: dict[str, Any] | None = None,
    ) -> PolicyDecision:
        self.get_pack(policy_name)
        return self.evaluate(text=text, context=metadata)

    def evaluate_output(self, text: str, policy_name: str = "default", metadata: dict[str, Any] | None = None) -> PolicyDecision:
        self.get_pack(policy_name)
        return self.evaluate(text=text, context=metadata)

import re as _re

PAN_CANDIDATE_RE = _re.compile(r"\b(?:\d[ -]*?){13,19}\b")


def is_valid_luhn(candidate: str) -> bool:
    digits = [int(ch) for ch in candidate if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0

import base64 as _b64
import html as _html
import re as _re
import unicodedata as _ud
import urllib.parse as _urlparse


def extract_decoded_segments(text: str, *, max_depth: int = 2) -> list[str]:
    """Return normalized and decoded text variants (NFKC, URL-unquoted, HTML-unescaped, base64)."""
    if not isinstance(text, str) or not text:
        return []
    seen: set[str] = set()
    segments: list[str] = []

    def _add(val: str) -> None:
        if val and val not in seen:
            seen.add(val)
            segments.append(val)

    current = text
    _add(current)
    _add(_ud.normalize("NFKC", current))

    for _ in range(max(1, max_depth)):
        prev = current
        unquoted = _urlparse.unquote(prev)
        unescaped = _html.unescape(unquoted)
        normed = _ud.normalize("NFKC", unescaped)
        for cand in (unquoted, unescaped, normed):
            _add(cand)
        current = normed
        if current == prev:
            break

    for token in _re.findall(r"[A-Za-z0-9+/=_-]{16,}", text):
        padded = token.replace("-", "+").replace("_", "/")
        padded += "=" * ((4 - len(padded) % 4) % 4)
        try:
            raw_bytes = _b64.b64decode(padded, validate=True)
            decoded_str = raw_bytes.decode("utf-8", errors="ignore").strip()
            if decoded_str and any(ch.isprintable() for ch in decoded_str):
                _add(_ud.normalize("NFKC", decoded_str))
        except Exception:
            continue

    return segments
