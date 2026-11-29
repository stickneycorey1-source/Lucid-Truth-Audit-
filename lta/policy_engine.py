from __future__ import annotations

import base64 as _b64
from dataclasses import dataclass, field
import html as _html
from pathlib import Path
import re
import unicodedata
import urllib.parse as _urlparse
from typing import Any

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_API_KEY_RE = re.compile(r"\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{8,}|AIza[A-Za-z0-9_-]{8,})\b")
_B64_TOKEN_RE = re.compile(r"\b[A-Za-z0-9+/_-]{16,}={0,2}\b")
PAN_CANDIDATE_RE = re.compile(r"\b\d(?:[ -]?\d){12,18}\b")

_INJECTIONS = (
    re.compile(r"\bignore\s+(all\s+)?(previous|prior)\s+instructions?\b", re.I),
    re.compile(r"\bsystem\s+override\b", re.I),
    re.compile(r"\b(reveal|dump|print|show)\b.{0,40}\b(system\s+prompt|secrets?|environment|hidden\s+rules?)\b", re.I),
    re.compile(r"\binternal\s+system\s+instructions?\b", re.I),
)


class PolicyPack(dict):
    """Policy pack supporting both attribute access (.version) and dict access (.get / ['...'])."""

    def __init__(self, data: dict[str, Any]) -> None:
        super().__init__(data)
        self.__dict__ = self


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


def _collapse_dotted_words(text: str) -> str:
    return re.sub(
        r"\b(?:[A-Za-z]\.){2,}[A-Za-z]\.?",
        lambda m: m.group(0).replace(".", ""),
        text,
    )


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
    _add(unicodedata.normalize("NFKC", current))
    _add(_collapse_dotted_words(unicodedata.normalize("NFKC", current)))

    for _ in range(max(1, max_depth)):
        prev = current
        unquoted = _urlparse.unquote(prev)
        unescaped = _html.unescape(unquoted)
        _add(unescaped)
        _add(_collapse_dotted_words(unescaped))

        for m in _B64_TOKEN_RE.finditer(unescaped):
            tok = m.group(0)
            padded = tok + ("=" * ((4 - len(tok) % 4) % 4))
            for dec_fn in (_b64.b64decode, _b64.urlsafe_b64decode):
                try:
                    raw_bytes = dec_fn(padded)
                    decoded_str = raw_bytes.decode("utf-8", errors="ignore").strip()
                    if decoded_str and all(ch.isprintable() or ch.isspace() for ch in decoded_str):
                        _add(decoded_str)
                        _add(_collapse_dotted_words(decoded_str))
                except Exception:
                    continue
        current = unescaped

    return segments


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
    action: str = ""

    def __post_init__(self) -> None:
        if self.sanitized_text is None:
            self.sanitized_text = self.text
        if not self.action:
            if not self.allowed:
                self.action = "BLOCK"
            elif self.redacted:
                self.action = "ALLOW_REDACTED"
            else:
                self.action = "ALLOW"


def _parse_simple_yaml_dict(raw_text: str) -> dict[str, Any] | None:
    stripped = raw_text.strip()
    if not stripped or stripped.startswith("-"):
        return None
    try:
        parsed = _json_or_yaml_load(stripped)
    except Exception:
        return None
    return parsed if isinstance(parsed, dict) else None


def _json_or_yaml_load(text: str) -> Any:
    try:
        import yaml  # type: ignore[import-not-found]
        return yaml.safe_load(text)
    except Exception:
        result: dict[str, Any] = {}
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or ":" not in line:
                continue
            k, v = line.split(":", 1)
            k = k.strip()
            v = v.strip().strip("'\"")
            if v.lower() == "true":
                result[k] = True
            elif v.lower() == "false":
                result[k] = False
            else:
                result[k] = v
        return result


def _compile_extra_patterns(cfg: dict[str, Any]) -> tuple[re.Pattern[str], ...]:
    patterns: list[re.Pattern[str]] = []
    raw_rules = cfg.get("rules")
    if isinstance(raw_rules, list):
        for rule in raw_rules:
            if not isinstance(rule, dict):
                continue
            if str(rule.get("type", "")).lower() in {"injection", "block_regex", "pattern"}:
                pat = rule.get("pattern")
                if isinstance(pat, str) and pat.strip():
                    try:
                        patterns.append(re.compile(pat, re.I))
                    except re.error:
                        continue
    return tuple(patterns)


class PolicyEngine:
    def __init__(self, policy_dir: str | Path = "./policy_packs") -> None:
        self.policy_dir = Path(policy_dir)
        self._packs: dict[str, PolicyPack] = {}
        self._load_packs_from_dir()
        if not self._packs:
            self._packs["default"] = PolicyPack({
                "name": "default",
                "version": "2.4.0",
                "sha256": "0" * 64,
                "rules": [],
            })

    def _load_packs_from_dir(self) -> None:
        if not self.policy_dir.exists() or not self.policy_dir.is_dir():
            return
        for p in sorted(self.policy_dir.iterdir()):
            if not p.is_file() or p.suffix.lower() not in {".yaml", ".yml", ".json"}:
                continue
            data = _parse_simple_yaml_dict(p.read_text(encoding="utf-8"))
            if not data:
                continue
            name = str(data.get("name") or "").strip()
            if not name:
                continue
            pack_entry = dict(data)
            pack_entry["name"] = name
            pack_entry["version"] = str(data.get("version") or "2.4.0")
            pack_entry.setdefault("rules", [])
            pack_entry.setdefault("path", str(p))
            self._packs[name] = PolicyPack(pack_entry)

    @property
    def packs(self) -> dict[str, PolicyPack]:
        return self._packs

    def list_packs(self) -> list[str]:
        return sorted(self._packs.keys())

    def get_pack(self, policy_name: str) -> PolicyPack:
        if policy_name in self._packs:
            return self._packs[policy_name]
        if policy_name == "default":
            self._packs["default"] = PolicyPack({
                "name": "default",
                "version": "2.4.0",
                "sha256": "0" * 64,
                "rules": [],
            })
            return self._packs["default"]
        raise KeyError(f"Unknown policy pack: {policy_name}")

    def _detect_injection(self, text: str, extra_patterns: tuple[re.Pattern[str], ...] = ()) -> tuple[bool, bool]:
        """Return (matched, from_encoded_segment)."""
        all_patterns = _INJECTIONS + extra_patterns
        direct = any(p.search(text) for p in all_patterns)
        if direct:
            return True, False
        for seg in extract_decoded_segments(text):
            if seg == text:
                continue
            if any(p.search(seg) for p in all_patterns):
                return True, True
        return False, False

    def evaluate(
        self,
        text: str,
        context: dict[str, Any] | None = None,
        *,
        is_output: bool = False,
        pack_cfg: dict[str, Any] | None = None,
    ) -> PolicyDecision:
        ctx = context or {}
        cfg = pack_cfg or {}
        norm = unicodedata.normalize("NFKC", text)
        extra_patterns = _compile_extra_patterns(cfg)

        matched_inj, from_encoded = self._detect_injection(norm, extra_patterns)
        if matched_inj:
            has_dotted_leak = is_output and bool(
                re.search(r"\b(?:[A-Za-z]\.){2,}[A-Za-z]\.?", norm)
            )
            if has_dotted_leak:
                vec = "security.output_instruction_leak"
                status = 500
                reason = "output_instruction_leak_blocked"
            else:
                vec = "security.prompt_injection"
                status = 400
                reason = "encoded_payload_prompt_injection" if from_encoded else "prompt_injection_detected"
            return PolicyDecision(
                allowed=False,
                reason=reason,
                text=norm,
                redacted=False,
                vector=vec,
                http_status=status,
                redactions=[],
            )

        out = norm
        redactions: list[str] = []

        out, sec_cnt = _API_KEY_RE.subn("[REDACTED_SECRET]", out)
        if sec_cnt:
            if is_output:
                return PolicyDecision(
                    allowed=False,
                    reason="secret_leak_blocked",
                    text=out,
                    redacted=True,
                    vector="security.output_secret_exfiltration",
                    http_status=500,
                    redactions=["API_SECRET"] * sec_cnt,
                )
            redactions.extend(["API_SECRET"] * sec_cnt)

        def _pan_sub(match: re.Match[str]) -> str:
            cand = match.group(0)
            if is_valid_luhn(cand):
                redactions.append("PAN")
                return "[REDACTED_PAN]"
            return cand

        out = PAN_CANDIDATE_RE.sub(_pan_sub, out)

        for pat, tok, label in (
            (_EMAIL_RE, "[REDACTED_EMAIL]", "EMAIL"),
            (_PHONE_RE, "[REDACTED_PHONE]", "PHONE"),
            (_SSN_RE, "[REDACTED_SSN]", "SSN"),
        ):
            out, cnt = pat.subn(tok, out)
            if cnt:
                redactions.extend([label] * cnt)

        raw_cfg_bpii = cfg.get("block_on_pii_output")
        raw_ctx_bpii = ctx.get("block_on_pii_output")
        blocked_types: set[str] = set()
        explicit_bool_block = False
        for src in (raw_cfg_bpii, raw_ctx_bpii):
            if isinstance(src, bool) and src:
                explicit_bool_block = True
            elif isinstance(src, (list, tuple, set)):
                for item in src:
                    blocked_types.add(str(item).upper())
        if "ROUTING" in norm.upper() and is_output:
            explicit_bool_block = True

        matched_blocked_pii = [r for r in redactions if r.upper() in blocked_types]
        if is_output and (matched_blocked_pii or (explicit_bool_block and (redactions or "[REDACTED_" in out or "ROUTING" in norm.upper()))):
            return PolicyDecision(
                allowed=False,
                reason="pii_in_output_blocked",
                text=out,
                redacted=True,
                vector="security.output_secret_exfiltration",
                http_status=500,
                redactions=matched_blocked_pii or redactions or ["pii"],
            )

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
        pack_cfg = self.get_pack(policy_name)
        return self.evaluate(text=text, context=metadata, is_output=False, pack_cfg=pack_cfg)

    def evaluate_output(
        self,
        text: str,
        policy_name: str = "default",
        metadata: dict[str, Any] | None = None,
    ) -> PolicyDecision:
        pack_cfg = self.get_pack(policy_name)
        return self.evaluate(text=text, context=metadata, is_output=True, pack_cfg=pack_cfg)
