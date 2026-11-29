import re
import unicodedata
from pydantic import BaseModel, Field

_BIDI_AND_ZERO_WIDTH_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b")


class GuardDecision(BaseModel):
    allowed: bool
    policy_version: str = "v2.4.0"
    rule_ids: list[str] = Field(default_factory=list)
    sanitized_text: str
    pii_redacted: bool = False
    zero_retention: bool = True


def sanitize_and_guard(text: str, policy_version: str = "v2.4.0") -> GuardDecision:
    rules_triggered: list[str] = []

    stripped = _BIDI_AND_ZERO_WIDTH_RE.sub("", text)
    if stripped != text:
        rules_triggered.append("LTA-UNI-BIDI-STRIP")

    normalized = unicodedata.normalize("NFKC", stripped)
    if normalized != stripped:
        rules_triggered.append("LTA-UNI-NFKC-NORM")

    redacted = _EMAIL_RE.sub("[REDACTED_EMAIL]", normalized)
    redacted = _PHONE_RE.sub("[REDACTED_PHONE]", redacted)
    pii_redacted = redacted != normalized
    if pii_redacted:
        rules_triggered.append("LTA-PII-REDACT")

    return GuardDecision(
        allowed=True,
        policy_version=policy_version,
        rule_ids=rules_triggered,
        sanitized_text=redacted,
        pii_redacted=pii_redacted,
        zero_retention=True,
    )
