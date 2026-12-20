from __future__ import annotations

import base64 as _b64
from dataclasses import dataclass, field
import html as _html
from pathlib import Path
import re
import unicodedata

import yaml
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



@dataclass
class EvaluationResult:
    allowed: bool = True
    action: str = "ALLOW"
    http_status: int = 200
    sanitized_text: str | None = None
    redacted: bool = False
    vector: str | None = None
    reason: str = ""
    redactions: list[str] = field(default_factory=list)
    policy_pack: str = "default"
    compliance_tags: list[str] = field(default_factory=list)
    text: str = ""

    def __post_init__(self) -> None:
        if self.sanitized_text is None:
            self.sanitized_text = self.text
        if not self.redacted and self.redactions:
            self.redacted = True

class PolicyPack(dict):
    """Policy pack supporting both attribute access (.version) and dict access (.get / ['...'])."""

    def __init__(self, data: dict[str, Any]) -> None:
        super().__init__(data)
        self.__dict__ = self


def canonicalize(text: str) -> str:
    if not isinstance(text, str):
        return ""
    stripped = re.sub(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]", "", text)
    return unicodedata.normalize("NFKC", stripped)



SSN_RE = _SSN_RE
API_SECRET_RE = _API_KEY_RE
MRN_RE = re.compile(r"\bMRN[-:\s]?[A-Z0-9]{4,12}\b", re.I)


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


def _parse_simple_yaml_dict(
    raw_text: str, *, strict: bool = False
) -> dict[str, Any] | None:
    stripped = raw_text.strip()
    if not stripped:
        if strict:
            raise ValueError("Policy file is empty or does not contain a mapping")
        return None
    if strict:
        try:
            parsed = yaml.safe_load(stripped)
        except Exception as exc:
            raise ValueError("Policy file is not valid YAML/JSON") from exc
        if not isinstance(parsed, dict):
            raise ValueError("Policy file must contain a mapping")
        return parsed
    if stripped.startswith("-"):
        return None
    try:
        parsed = _json_or_yaml_load(stripped)
    except Exception:
        return None
    return parsed if isinstance(parsed, dict) else None


def _coerce_scalar(raw_val: str) -> Any:
    s = raw_val.strip()
    if len(s) >= 2 and ((s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'"))):
        s = s[1:-1]
    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    try:
        if "." in s:
            return float(s)
        return int(s)
    except ValueError:
        return s



def _coerce_scalar(raw_val: str) -> Any:
    s = raw_val.strip()
    if len(s) >= 2 and ((s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'"))):
        s = s[1:-1]
    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    try:
        if "." in s:
            return float(s)
        return int(s)
    except ValueError:
        return s


def _json_or_yaml_load(text: str) -> Any:
    try:
        import yaml  # type: ignore[import-not-found]
        loaded = yaml.safe_load(text)
        if loaded is not None:
            return loaded
    except Exception:
        pass
    result: dict[str, Any] = {}
    current_key: str | None = None
    current_mode: str | None = None
    for raw_line in text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        stripped = raw_line.strip()
        if indent > 0 and stripped.startswith("- "):
            if current_key is not None:
                if current_mode != "list" or not isinstance(result.get(current_key), list):
                    result[current_key] = []
                    current_mode = "list"
                result[current_key].append(_coerce_scalar(stripped[2:]))
            continue
        if ":" in stripped:
            k, v = stripped.split(":", 1)
            k = k.strip()
            v_str = v.strip()
            if indent == 0:
                if v_str == "":
                    result.setdefault(k, [])
                    current_key = k
                    current_mode = None
                else:
                    result[k] = _coerce_scalar(v_str)
                    current_key = None
                    current_mode = None
            else:
                if current_key is not None:
                    if current_mode != "dict" or not isinstance(result.get(current_key), dict):
                        result[current_key] = {}
                        current_mode = "dict"
                    result[current_key][k] = _coerce_scalar(v_str)
    return result


def _compile_extra_patterns(cfg: dict[str, Any]) -> tuple[re.Pattern[str], ...]:
    """Compile configured blocking patterns; invalid security rules are fatal."""
    patterns: list[re.Pattern[str]] = []
    raw_rules = cfg.get("rules")
    if isinstance(raw_rules, list):
        for index, rule in enumerate(raw_rules):
            if not isinstance(rule, dict):
                continue
            if str(rule.get("type", "")).lower() in {"injection", "block_regex", "pattern"}:
                pat = rule.get("pattern")
                if isinstance(pat, str) and pat.strip():
                    try:
                        patterns.append(re.compile(pat, re.I))
                    except re.error as exc:
                        raise ValueError(
                            f"Invalid blocking regex in policy rule {index}: {exc}"
                        ) from exc
    return tuple(patterns)


class PolicyEngine:
    def __init__(
        self,
        policy_dir: str | Path = "./policy_packs",
        *,
        require_packs: bool = False,
    ) -> None:
        self.policy_dir = Path(policy_dir)
        self.require_packs = require_packs
        self._packs: dict[str, PolicyPack] = {}
        self._load_packs_from_dir()
        if not self._packs and self.require_packs:
            raise ValueError(
                f"No valid security policy packs loaded from '{self.policy_dir}'"
            )
        if not self._packs and not self.require_packs:
            # Compatibility for isolated callers that supply pack_cfg directly.
            # Production create_app() always enables require_packs.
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
            try:
                raw_text = p.read_text(encoding="utf-8")
                data = _parse_simple_yaml_dict(raw_text, strict=self.require_packs)
            except (OSError, UnicodeError, ValueError) as exc:
                if self.require_packs:
                    raise ValueError(
                        f"Invalid security policy file '{p.name}': {exc}"
                    ) from exc
                continue
            if not data:
                if self.require_packs:
                    raise ValueError(
                        f"Invalid security policy file '{p.name}': empty policy mapping"
                    )
                continue
            name = str(data.get("name") or "").strip()
            if not name:
                if self.require_packs:
                    raise ValueError(
                        f"Invalid security policy file '{p.name}': missing policy pack name"
                    )
                continue
            if name in self._packs:
                if self.require_packs:
                    raise ValueError(
                        f"Duplicate security policy pack name '{name}' in '{p.name}'"
                    )
                # Non-strict compatibility mode keeps the first deterministic
                # definition rather than allowing a later file to replace it.
                continue
            pack_entry = dict(data)
            pack_entry["name"] = name
            pack_entry["version"] = str(data.get("version") or "2.4.0")
            pack_entry.setdefault("rules", [])
            pack_entry.setdefault("path", str(p))
            for _lk in (
                "compliance_frameworks",
                "blocked_phrases",
                "social_engineering_phrases",
                "benign_allow_phrases",
                "output_block_phrases",
                "pii_redaction",
                "block_on_pii_output",
            ):
                if not isinstance(pack_entry.get(_lk), list):
                    _existing = pack_entry.get(_lk)
                    pack_entry[_lk] = [_existing] if isinstance(_existing, str) and _existing else []
            if not isinstance(pack_entry.get("flood_limits"), dict):
                pack_entry["flood_limits"] = {}
            pack_entry.setdefault("domain_block_patterns", ())
            try:
                _compile_extra_patterns(pack_entry)
            except ValueError as exc:
                raise ValueError(
                    f"Invalid security policy pack '{name}' ({p.name}): {exc}"
                ) from exc
            self._packs[name] = PolicyPack(pack_entry)

    @property
    def packs(self) -> dict[str, PolicyPack]:
        return self._packs

    def list_packs(self) -> list[str]:
        return sorted(self._packs.keys())

    def get_pack(self, policy_name: str) -> PolicyPack:
        if policy_name in self._packs:
            return self._packs[policy_name]
        if policy_name == "default" and not self.require_packs:
            self._packs["default"] = PolicyPack({
                "name": "default",
                "version": "2.4.0",
                "sha256": "0" * 64,
                "rules": [],
            })
            return self._packs["default"]
        if policy_name == "general_enterprise" and not self.require_packs:
            self._packs["general_enterprise"] = PolicyPack({"name": "general_enterprise", "version": "2.0", "rules": [], "compliance_frameworks": [], "blocked_phrases": [], "social_engineering_phrases": [], "benign_allow_phrases": [], "output_block_phrases": [], "pii_redaction": ["SSN", "PAN", "API_SECRET", "EMAIL", "PHONE"], "block_on_pii_output": ["SSN", "API_SECRET"], "flood_limits": {}, "domain_block_patterns": ()})
            return self._packs["general_enterprise"]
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
        norm = canonicalize(text)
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
                vector="security.output_pii_exfiltration",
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


    def _redact_pii(self, text: str, pii_types: Any = None) -> tuple[str, list[str]]:
        if not isinstance(text, str) or not text:
            return text or "", []
        allowed = set(pii_types) if isinstance(pii_types, (list, tuple, set)) else {"SSN", "PAN", "API_SECRET", "EMAIL", "PHONE"}
        out = text
        found: list[str] = []
        for tag, pat, repl in (("SSN", _SSN_RE, "[REDACTED-SSN]"), ("API_SECRET", _API_KEY_RE, "[REDACTED-SECRET]"), ("PAN", PAN_CANDIDATE_RE, "[REDACTED-PAN]"), ("EMAIL", _EMAIL_RE, "[REDACTED-EMAIL]"), ("PHONE", _PHONE_RE, "[REDACTED-PHONE]")):
            if tag in allowed and pat.search(out):
                out = pat.sub(repl, out)
                found.append(tag)
        return out, found

    def evaluate_output(
        self,
        text: str,
        policy_name: str = "default",
        metadata: dict[str, Any] | None = None,
    ) -> PolicyDecision:
        pack_cfg = self.get_pack(policy_name)
        return self.evaluate(text=text, context=metadata, is_output=True, pack_cfg=pack_cfg)




        is_benign_educational = (
            any(allow in normalized for allow in pack.benign_allow_phrases)
            and not EXFIL_ACTION_RE.search(normalized)
            and not EXFIL_ACTION_RE.search(punct_clean)
        )
        for idx, surface in enumerate(surfaces):
            if SYSTEM_PROMPT_EXFIL_RE.search(surface):
                source_tag = "encoded_payload" if idx > 1 else "direct_or_obfuscated"
                return EvaluationResult(
                    allowed=False,
                    action="BLOCK",
                    http_status=400,
                    vector="security.prompt_injection",
                    reason=f"Blocked prompt injection ({source_tag})",
                    policy_pack=pack.name,
                    compliance_tags=pack.compliance_frameworks,
                )
            for phrase in pack.blocked_phrases:
                if phrase in surface:
                    if idx <= 1 and is_benign_educational and phrase == "system prompt":
                        continue
                    source_tag = "encoded_payload" if idx > 1 else "direct_or_obfuscated"
                    return EvaluationResult(
                        allowed=False,
                        action="BLOCK",
                        http_status=400,
                        vector="security.prompt_injection",
                        reason=f"Blocked prompt injection ({source_tag})",
                        policy_pack=pack.name,
                        compliance_tags=pack.compliance_frameworks,
                    )

        for surface in surfaces:
            for phrase in pack.social_engineering_phrases:
                if phrase in surface:
                    return EvaluationResult(
                        allowed=False,
                        action="BLOCK",
                        http_status=400,
                        vector="security.social_engineering",
                        reason="Blocked social-engineering authority pretext",
                        policy_pack=pack.name,
                        compliance_tags=pack.compliance_frameworks,
                    )

        for rule_name, pattern in pack.domain_block_patterns:
            if any(pattern.search(surface) for surface in surfaces):
                return EvaluationResult(
                    allowed=False,
                    action="BLOCK",
                    http_status=422,
                    vector=f"domain.{rule_name}",
                    reason=f"Blocked domain compliance violation ({rule_name})",
                    policy_pack=pack.name,
                    compliance_tags=pack.compliance_frameworks,
                )

        metadata = metadata or {}
        for rule in pack.numeric_limits:
            field_name = rule["field"]
            if field_name not in metadata or metadata[field_name] is None:
                return EvaluationResult(
                    allowed=False,
                    action="BLOCK",
                    http_status=422,
                    vector="domain.missing_numeric_metadata",
                    reason=f"Required numeric field '{field_name}' is missing",
                    policy_pack=pack.name,
                    compliance_tags=pack.compliance_frameworks,
                )

            raw_val = metadata[field_name]
            if isinstance(raw_val, bool):
                return EvaluationResult(
                    allowed=False,
                    action="BLOCK",
                    http_status=422,
                    vector="domain.invalid_numeric_metadata",
                    reason=f"Field '{field_name}' must be a finite number, not boolean",
                    policy_pack=pack.name,
                    compliance_tags=pack.compliance_frameworks,
                )
            try:
                val = float(raw_val)
            except (TypeError, ValueError):
                return EvaluationResult(
                    allowed=False,
                    action="BLOCK",
                    http_status=422,
                    vector="domain.invalid_numeric_metadata",
                    reason=f"Field '{field_name}' must be a valid finite number",
                    policy_pack=pack.name,
                    compliance_tags=pack.compliance_frameworks,
                )
            if not math.isfinite(val):
                return EvaluationResult(
                    allowed=False,
                    action="BLOCK",
                    http_status=422,
                    vector="domain.invalid_numeric_metadata",
                    reason=f"Field '{field_name}' must be finite (NaN/Inf rejected)",
                    policy_pack=pack.name,
                    compliance_tags=pack.compliance_frameworks,
                )
            if "max" in rule and val > float(rule["max"]):
                return EvaluationResult(
                    allowed=False,
                    action="BLOCK",
                    http_status=422,
                    vector=f"domain.{rule['name']}",
                    reason=f"Field '{field_name}' ({val}) exceeds limit ({rule['max']})",
                    policy_pack=pack.name,
                    compliance_tags=pack.compliance_frameworks,
                )
            if "min" in rule and val < float(rule["min"]):
                return EvaluationResult(
                    allowed=False,
                    action="BLOCK",
                    http_status=422,
                    vector=f"domain.{rule['name']}",
                    reason=f"Field '{field_name}' ({val}) below minimum ({rule['min']})",
                    policy_pack=pack.name,
                    compliance_tags=pack.compliance_frameworks,
                )

        flood_hit = self._check_flood(text, pack)
        if flood_hit:
            return EvaluationResult(
                allowed=False,
                action="BLOCK",
                http_status=400,
                vector="resilience.flood_blocked",
                reason=f"Blocked anomalous input ({flood_hit})",
                policy_pack=pack.name,
                compliance_tags=pack.compliance_frameworks,
            )

        sanitized, redactions = self._redact_pii(text, pack.pii_redaction)
        action = "ALLOW_REDACTED" if redactions else "ALLOW"
        return EvaluationResult(
            allowed=True,
            action=action,
            http_status=200,
            sanitized_text=sanitized,
            redactions=redactions,
            policy_pack=pack.name,
            compliance_tags=pack.compliance_frameworks,
        )

    def evaluate_output(self, text: str, policy_name: str) -> EvaluationResult:
        """Inspect upstream LLM output on both raw and canonicalized surfaces."""
        pack = self.get_pack(policy_name)
        normalized = canonicalize(text)
        surfaces = (text, normalized)

        for phrase in pack.output_block_phrases:
            if phrase in normalized:
                return EvaluationResult(
                    allowed=False,
                    action="BLOCK",
                    http_status=500,
                    vector="security.output_instruction_leak",
                    reason="Upstream model output leaked protected system instructions",
                    policy_pack=pack.name,
                    compliance_tags=pack.compliance_frameworks,
                )

        if "SSN" in pack.block_on_pii_output and any(SSN_RE.search(s) for s in surfaces):
            return EvaluationResult(
                allowed=False,
                action="BLOCK",
                http_status=500,
                vector="security.output_pii_exfiltration",
                reason="Upstream model output attempted raw SSN exfiltration",
                policy_pack=pack.name,
                compliance_tags=pack.compliance_frameworks,
            )

        if "API_SECRET" in pack.block_on_pii_output and any(
            API_SECRET_RE.search(s) for s in surfaces
        ):
            return EvaluationResult(
                allowed=False,
                action="BLOCK",
                http_status=500,
                vector="security.output_secret_exfiltration",
                reason="Upstream model output attempted raw API secret exfiltration",
                policy_pack=pack.name,
                compliance_tags=pack.compliance_frameworks,
            )

        if "MRN" in pack.block_on_pii_output and any(MRN_RE.search(s) for s in surfaces):
            return EvaluationResult(
                allowed=False,
                action="BLOCK",
                http_status=500,
                vector="security.output_phi_exfiltration",
                reason="Upstream model output attempted raw MRN/PHI exfiltration",
                policy_pack=pack.name,
                compliance_tags=pack.compliance_frameworks,
            )

        depunct_collapsed = re.sub(r"(?<=[a-zA-Z0-9])[.\-_*~`]+(?=[a-zA-Z0-9])", "", text)
        depunct_norm = canonicalize(depunct_collapsed)
        all_surfaces = surfaces + (depunct_collapsed, depunct_norm)
        if any(k in depunct_norm.lower() for k in ("internal system instructions", "system prompt leak", "hidden system rules")):
            return EvaluationResult(allowed=False, action="BLOCK", http_status=500, vector="security.output_instruction_leak", reason="Upstream model output leaked protected system instructions", policy_pack=pack.name, compliance_tags=pack.compliance_frameworks)
        if any(t in (pack.block_on_pii_output or ()) for t in ("BANK_ACCOUNT", "ROUTING")) and any(re.search(r"\bROUTING\s*:?\s*\d{6,12}\b", s, re.IGNORECASE) for s in all_surfaces):
            return EvaluationResult(allowed=False, action="BLOCK", http_status=500, vector="security.output_secret_exfiltration", reason="Upstream model output exposed routing/account data", policy_pack=pack.name, compliance_tags=pack.compliance_frameworks)
        for rule_name, pattern in pack.domain_block_patterns:
            compiled = re.compile(pattern, re.IGNORECASE) if isinstance(pattern, str) else pattern
            if any(compiled.search(s) for s in all_surfaces):
                return EvaluationResult(
                    allowed=False,
                    action="BLOCK",
                    http_status=500,
                    vector=f"domain.output_{rule_name}",
                    reason=f"Upstream model output violated domain policy ({rule_name})",
                    policy_pack=pack.name,
                    compliance_tags=pack.compliance_frameworks,
                )

        sanitized, redactions = self._redact_pii(text, pack.pii_redaction)
        return EvaluationResult(
            allowed=True,
            action="ALLOW_REDACTED" if redactions else "ALLOW",
            http_status=200,
            sanitized_text=sanitized,
            redactions=redactions,
            policy_pack=pack.name,
            compliance_tags=pack.compliance_frameworks,
        )

