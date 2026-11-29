from __future__ import annotations

import base64
import binascii
import re
import urllib.parse
from typing import List

SSN_RE = re.compile(r"(?<!\d)\d{3}[-\s]\d{2}[-\s]\d{4}(?!\d)")
SECRET_RE = re.compile(r"\b(?:sk-[A-Za-z0-9_\-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{20,})\b")
PAN_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/=_-])")
_HEX_CANDIDATE_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{20,}(?![0-9a-fA-F])")
_URL_ENCODED_RE = re.compile(r"(?:%[0-9A-Fa-f]{2}){4,}")

def luhn_valid(digits: str) -> bool:
    if not digits or not digits.isdigit():
        return False
    nums = [int(d) for d in digits]
    checksum = 0
    parity = len(nums) % 2
    for i, n in enumerate(nums):
        if i % 2 == parity:
            n *= 2
            if n > 9:
                n -= 9
        checksum += n
    return checksum % 10 == 0

def redact_sensitive_entities(text: str) -> tuple[str, List[str]]:
    redacted_types: List[str] = []
    out = text
    if SSN_RE.search(out):
        redacted_types.append("SSN")
        out = SSN_RE.sub("[REDACTED_SSN]", out)
    if SECRET_RE.search(out):
        redacted_types.append("API_SECRET")
        out = SECRET_RE.sub("[REDACTED_SECRET]", out)
    def _pan_sub(match: re.Match) -> str:
        raw = match.group(0)
        digits = re.sub(r"\D", "", raw)
        if 13 <= len(digits) <= 19 and luhn_valid(digits):
            if "PAN" not in redacted_types:
                redacted_types.append("PAN")
            return "[REDACTED_PAN]"
        return raw
    out = PAN_RE.sub(_pan_sub, out)
    return out, redacted_types

def _contains_sensitive_signal(decoded: str) -> bool:
    if SSN_RE.search(decoded) or SECRET_RE.search(decoded):
        return True
    for m in PAN_RE.finditer(decoded):
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and luhn_valid(digits):
            return True
    return False

def find_encoded_pii(text: str, max_scan_chars: int = 16384) -> List[str]:
    if not text:
        return []
    sample = text[:max_scan_chars]
    findings: List[str] = []
    for match in _BASE64_CANDIDATE_RE.finditer(sample):
        token = match.group(0).replace("-", "+").replace("_", "/")
        padded = token + ("=" * ((4 - len(token) % 4) % 4))
        try:
            decoded = base64.b64decode(padded, validate=True).decode("utf-8", errors="ignore")
        except (binascii.Error, ValueError):
            continue
        if decoded and _contains_sensitive_signal(decoded) and "base64" not in findings:
            findings.append("base64")
    for match in _HEX_CANDIDATE_RE.finditer(sample):
        token = match.group(0)
        if len(token) % 2 != 0:
            continue
        try:
            decoded = bytes.fromhex(token).decode("utf-8", errors="ignore")
        except ValueError:
            continue
        if decoded and _contains_sensitive_signal(decoded) and "hex" not in findings:
            findings.append("hex")
    for match in _URL_ENCODED_RE.finditer(sample):
        decoded = urllib.parse.unquote(match.group(0))
        if decoded and _contains_sensitive_signal(decoded) and "url" not in findings:
            findings.append("url")
    return findings
