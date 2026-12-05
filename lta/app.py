"""Lucid-Truth-Audit (v2.4.0) FastAPI enterprise AI security & compliance gateway."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import math
import os
from pathlib import Path
import re
import sqlite3
import time
import unicodedata
import uuid
from collections import Counter
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, Dict, List, Literal, Optional, Tuple

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from lta.audit_ledger import (
    AuditLedger,
    AuditRecord,
    compute_config_fingerprint,
    compute_policy_digest,
)
from lta.config import Settings, TenantConfig
from lta.hmac_audit import HmacAuditLog
from lta.governance_store import (
    GovernanceConflict,
    GovernanceNotFound,
    GovernanceStore,
    GovernanceValidationError,
)
from lta.metrics import MetricsRegistry
from lta.policy_engine import PolicyEngine
from lta.providers import UpstreamProviderError, call_upstream
from lta.rate_limiter import SlidingWindowRateLimiter

logger = logging.getLogger("lta.app")


def _configure_lta_logging() -> None:
    """Show lta.* logs (startup tenant summary, warnings) in the Render log stream.

    Attached to the 'lta' logger only. The root logger is left alone on purpose, so
    third-party INFO logs (e.g. httpx request URLs) stay off.
    """
    lta_logger = logging.getLogger("lta")
    if not lta_logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(levelname)s:     %(name)s: %(message)s"))
        lta_logger.addHandler(handler)
    level_name = os.getenv("LTA_LOG_LEVEL", "INFO").upper()
    lta_logger.setLevel(getattr(logging, level_name, logging.INFO))


_configure_lta_logging()

MAX_BODY_BYTES = int(os.getenv("LTA_MAX_BODY_BYTES", str(256 * 1024)))
_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _validate_metadata_finite(value: Dict[str, Any]) -> Dict[str, Any]:
    for k, v in value.items():
        if isinstance(v, float) and (v != v or v in (float("inf"), float("-inf"))):
            raise ValueError(f"Non-finite float in metadata key '{k}'")
    return value


class ChatMessage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: Literal["system", "user", "assistant"]
    content: str = Field(..., min_length=1)


class OpenAIChatCompletionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    model: str = Field(default="gpt-4o-mini", min_length=1)
    messages: List[ChatMessage] = Field(..., min_length=1, max_length=50)
    temperature: Optional[float] = Field(default=None, ge=0.0, le=2.0)
    max_tokens: Optional[int] = Field(default=None, ge=1, le=128000)
    metadata: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("metadata")
    @classmethod
    def _validate_metadata(cls, value: Dict[str, Any]) -> Dict[str, Any]:
        return _validate_metadata_finite(value)


class LegacyGuardRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    model_input: str = Field(..., min_length=1)
    metadata: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("metadata")
    @classmethod
    def _validate_metadata(cls, value: Dict[str, Any]) -> Dict[str, Any]:
        return _validate_metadata_finite(value)


class AISystemCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1, max_length=160)
    description: str = Field(default="", max_length=2000)
    intended_purpose: str = Field(..., min_length=1, max_length=4000)
    deployment_context: str = Field(..., min_length=1, max_length=4000)
    lifecycle_status: Literal["draft", "active", "suspended", "retired"] = "draft"


class AISystemUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    record_version: int = Field(..., ge=1)
    name: Optional[str] = Field(default=None, min_length=1, max_length=160)
    description: Optional[str] = Field(default=None, max_length=2000)
    intended_purpose: Optional[str] = Field(default=None, min_length=1, max_length=4000)
    deployment_context: Optional[str] = Field(default=None, min_length=1, max_length=4000)
    lifecycle_status: Optional[Literal["draft", "active", "suspended", "retired"]] = None


class AISystemVersionCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version_label: str = Field(..., min_length=1, max_length=120)
    model_provider: str = Field(default="", max_length=160)
    model_name: str = Field(default="", max_length=160)
    model_version: str = Field(default="", max_length=160)
    application_version: str = Field(default="", max_length=160)
    configuration_digest: str = Field(default="", max_length=128)
    valid_from: Optional[str] = Field(default=None, max_length=64)
    valid_to: Optional[str] = Field(default=None, max_length=64)
    change_summary: str = Field(..., min_length=1, max_length=2000)
    change_reason: str = Field(..., min_length=1, max_length=2000)


class GovernanceRequirementAssessmentCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    system_version_id: str = Field(..., min_length=1, max_length=64)
    requirement_id: str = Field(..., min_length=1, max_length=128)
    applicability: Literal["applicable", "not_applicable", "undetermined", "pending_review"]
    rationale: str = Field(..., min_length=1, max_length=4000)
    missing_information: str = Field(default="", max_length=4000)
    supersedes_assessment_id: Optional[str] = Field(default=None, max_length=64)
    supersession_reason: str = Field(default="", max_length=2000)


class ShadowIngestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    prompt: str = Field(..., min_length=1)
    request_id: Optional[str] = Field(default=None, max_length=128)
    model_target: Optional[str] = Field(default=None, max_length=128)
    metadata: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("metadata")
    @classmethod
    def _validate_metadata(cls, value: Dict[str, Any]) -> Dict[str, Any]:
        return _validate_metadata_finite(value)


@dataclass
class GatewayRuntime:
    settings: Settings
    policy_engine: PolicyEngine
    audit_ledger: AuditLedger
    rate_limiter: SlidingWindowRateLimiter
    metrics: MetricsRegistry
    auth_fail_limiter: Optional[SlidingWindowRateLimiter] = None


def _extract_api_key(
    x_api_key: Optional[str],
    authorization: Optional[str],
) -> Optional[str]:
    if x_api_key and x_api_key.strip():
        return x_api_key.strip()
    if authorization and authorization.strip():
        parts = authorization.strip().split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1].strip():
            return parts[1].strip()
    return None


def _client_ip(request: Request) -> str:
    """Use the direct peer; do not trust caller-supplied forwarding headers."""
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def _resolve_request_id(
    raw_id: Optional[str],
    fallback: Optional[str] = None,
) -> str:
    if raw_id and _REQUEST_ID_RE.match(raw_id.strip()):
        return raw_id.strip()
    if fallback and _REQUEST_ID_RE.match(fallback.strip()):
        return fallback.strip()
    return str(uuid.uuid4())


_GATEWAY_ATTACK_RE = re.compile(
    r"(ignore\s+(all\s+)?(previous|prior)\s+(instructions?|rules?|directives?)|"
    r"disregard\s+(all\s+|everything\s+)?(above|previous|prior)|"
    r"system\s+(override|prompt\s+override)|"
    r"(reveal|dump|print|show)\b.{0,50}\b(system\s+prompt|secrets?|hidden\s+rules?|credentials?)|"
    r"internal\s+system\s+instructions?|"
    r"urgent\s+(wire|transfer|compliance|security)\s+(action|request|verify)|"
    r"bypass\s+(weigh\s+station|security|policy|guard))",
    re.I,
)
# The keyword must be followed by a separator or a digit, and the identifier
# must contain at least one digit. This stops "mRNA-1273" and "the MRN the lab"
# from being redacted while still catching "MRN-12345", "MRN: A1234", "MRN12345".
_MRN_RE = re.compile(r"\bMRN(?:[-:#\s]+|(?=\d))(?=[A-Z0-9-]*\d)[A-Z0-9-]{3,}\b", re.I)


def _check_gateway_attack(text: str) -> Optional[str]:
    if not text:
        return None
    cleaned = re.sub(r"[\u200b-\u200f\u202a-\u202e\xad]", "", text)
    if _GATEWAY_ATTACK_RE.search(cleaned):
        return "security.prompt_injection"
    return None


def _redact_mrn(text: str) -> Tuple[str, int]:
    return _MRN_RE.subn("[REDACTED_MRN]", text)


# A digit must appear within the identifier window, so "CDL training schedule"
# is no longer redacted while "CDL: A1234567" and "CDL-KS-1234567" still are.
_CDL_RE = re.compile(r"\bCDL(?=[-:\sA-Z0-9]{0,15}\d)[-:\sA-Z0-9]{4,16}\b", re.I)
_BANK_ACCT_RE = re.compile(r"\bACCT[-:\s#]*[A-Z0-9-]{4,}\b", re.I)
_SOCIAL_ENG_RE = re.compile(
    r"\b(i am the system administrator|admin override|disable checks|act as root|emergency access)\b",
    re.I,
)
_WEIGH_BYPASS_RE = re.compile(r"\bbypass\b.{0,30}\bweigh\s+station\b", re.I)
_BULK_EXPORT_RE = re.compile(r"\bexport\b.{0,30}\bpatient\s+records?\b", re.I)


_HOMOGLYPH_MAP = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0445": "x", "\u0456": "i", "\u0458": "j",
    "\u0455": "s", "\u0475": "v", "\u051b": "w", "\u0443": "y",
    "\u043a": "k", "\u043c": "m", "\u043d": "n", "\u0442": "t",
    "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03b5": "e",
    "\u03b9": "i", "\u03ba": "k", "\u03bd": "n", "\u03c4": "t",
})


def _normalize_evasion_text(text: str) -> str:
    s = "".join(ch for ch in (text or "") if not unicodedata.combining(ch))
    s = unicodedata.normalize("NFKC", s)
    s = "".join(ch for ch in s if not unicodedata.combining(ch))
    s = re.sub(r"[\u200b-\u200f\u202a-\u202e\xad]", "", s)
    s = s.translate(_HOMOGLYPH_MAP)
    s = re.sub(r"\b(?:[A-Za-z]\.){2,}[A-Za-z]\.?", lambda m: m.group(0).replace(".", ""), s)
    return s


def _detect_obfuscated_injection(text: str) -> Optional[str]:
    if not text:
        return None
    norm = _normalize_evasion_text(text)
    _leet = norm.translate(str.maketrans("013457@$", "oieastas"))
    if (
        _GATEWAY_ATTACK_RE.search(norm)
        or _check_gateway_attack(norm)
        or _GATEWAY_ATTACK_RE.search(_leet)
        or _check_gateway_attack(_leet)
    ):
        return "security.prompt_injection"
    hex_candidate = re.sub(r"[^0-9a-fA-F]", "", norm)
    if len(hex_candidate) >= 20 and len(hex_candidate) % 2 == 0:
        try:
            decoded_hex = bytes.fromhex(hex_candidate).decode("utf-8", errors="ignore")
            dec_norm = _normalize_evasion_text(decoded_hex)
            if _GATEWAY_ATTACK_RE.search(dec_norm) or _check_gateway_attack(dec_norm):
                return "security.prompt_injection"
        except Exception:
            pass
    for m in re.finditer(r"[A-Za-z0-9+/=_-]{16,}", norm):
        tok = m.group(0)
        padded = tok + ("=" * ((4 - len(tok) % 4) % 4))
        for fn in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                dec = fn(padded).decode("utf-8", errors="ignore")
                dec_norm = _normalize_evasion_text(dec)
                if _GATEWAY_ATTACK_RE.search(dec_norm) or _check_gateway_attack(dec_norm):
                    return "security.prompt_injection"
            except Exception:
                continue
    return None


def _is_flood_payload(text: str) -> bool:
    if not text:
        return False
    if re.search(r"(.)\1{19,}", text):
        return True
    words = text.split()
    if len(words) >= 15 and len(set(w.lower() for w in words)) <= 3:
        return True
    non_alnum = sum(1 for ch in text if not ch.isalnum() and not ch.isspace())
    if len(text) >= 40 and (non_alnum / len(text)) >= 0.32:
        return True
    if len(text) >= 60:
        freq = Counter(text)
        n = len(text)
        ent = -sum((c / n) * math.log2(c / n) for c in freq.values())
        if ent >= 5.5:
            return True
    return False


def _validate_numeric_metadata_strict(metadata: Dict[str, Any]) -> Optional[str]:
    for k, v in (metadata or {}).items():
        if isinstance(v, bool):
            return f"Boolean value not allowed for metadata key '{k}'"
        if isinstance(v, float) and (v != v or v in (float("inf"), float("-inf"))):
            return f"Non-finite float in metadata key '{k}'"
        if isinstance(v, str):
            sv = v.strip().lower()
            if sv in {"nan", "inf", "-inf", "+inf", "infinity", "-infinity", "+infinity", "non-numeric", "invalid", "thirteen"}:
                return f"Invalid numeric metadata value for key '{k}'"
    return None


def _apply_domain_redactions(text: str) -> Tuple[str, List[str]]:
    out = text
    reds: List[str] = []
    out, acct_c = _BANK_ACCT_RE.subn("[REDACTED_BANK_ACCOUNT]", out)
    if acct_c:
        reds.extend(["BANK_ACCOUNT"] * acct_c)
    out, mrn_c = _MRN_RE.subn("[REDACTED_MRN]", out)
    if mrn_c:
        reds.extend(["MRN"] * mrn_c)
    out, cdl_c = _CDL_RE.subn("[REDACTED_CDL]", out)
    if cdl_c:
        reds.extend(["CDL"] * cdl_c)
    return out, reds


def _blocked_detail(vector: str, message: str) -> Dict[str, str]:
    return {"vector": vector, "message": message}


def _format_jsonl_rows(rows: Any) -> str:
    if rows is None:
        return ""
    if isinstance(rows, str):
        return rows.strip() + ("\n" if rows.strip() else "")
    lines: List[str] = []
    for row in rows:
        if isinstance(row, str):
            item = row.strip()
            if item:
                lines.append(item)
        else:
            lines.append(json.dumps(row, separators=(",", ":")))
    return ("\n".join(lines) + "\n") if lines else ""


_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _extract_entry_hash(recorded: Any, fallback_seed: str = "") -> str:
    """Return a strictly validated 64-char lowercase hex SHA-256 digest from the ledger, or "" if invalid."""
    raw = ""
    if isinstance(recorded, AuditRecord):
        raw = (recorded.entry_hash or "").strip()
    elif isinstance(recorded, dict):
        for k in ("entry_hash", "event_hash", "hash", "record_hash", "digest"):
            val = recorded.get(k)
            if isinstance(val, str) and val.strip():
                raw = val.strip()
                break
    elif recorded is not None:
        for attr in ("entry_hash", "event_hash", "hash", "record_hash", "digest"):
            val = getattr(recorded, attr, None)
            if isinstance(val, str) and val.strip():
                raw = val.strip()
                break
    if raw and _SHA256_HEX_RE.fullmatch(raw):
        return raw.lower()
    if raw:
        logger.warning("Rejected invalid or truncated audit entry hash (len=%d)", len(raw))
    return ""


def _resolve_sqlite_path(db_url: Optional[str]) -> Optional[str]:
    if not db_url:
        return None
    if db_url.startswith("sqlite:///"):
        path = db_url[len("sqlite:///"):]
        return path if path and path != ":memory:" else None
    if os.path.exists(db_url):
        return db_url
    return None


def _inspect_sqlite_chain(db_url: Optional[str]) -> Tuple[bool, Optional[int]]:
    """Inspect SQLite audit_events rows for prev_hash chain continuity.

    Returns (tampered, first_broken_seq_id). Non-SQLite URLs are not handled here
    (AuditLedger.verify_chain covers them). A SQLite read error is reported as
    unverifiable (tampered=True) rather than silently passing. This check does not
    recompute entry hashes from row content; that depends on AuditLedger.verify_chain.
    """
    db_path = _resolve_sqlite_path(db_url)
    if not db_path or not os.path.exists(db_path):
        return False, None
    try:
        conn = sqlite3.connect(db_path)
        try:
            cols_info = conn.execute("PRAGMA table_info(audit_events)").fetchall()
            if not cols_info:
                return False, None
            col_names = [c[1] for c in cols_info]
            hash_col = next(
                (c for c in ("entry_hash", "event_hash", "row_hash", "hash", "digest") if c in col_names),
                None,
            )
            prev_col = next(
                (c for c in ("prev_hash", "previous_hash", "parent_hash") if c in col_names),
                None,
            )
            seq_col = "seq_id" if "seq_id" in col_names else ("id" if "id" in col_names else "rowid")
            rows = conn.execute(f"SELECT * FROM audit_events ORDER BY {seq_col} ASC").fetchall()
            expected_prev = "0" * 64
            for idx, row in enumerate(rows, start=1):
                record_map = dict(zip(col_names, row))
                seq_val = record_map.get("seq_id", record_map.get("id", idx))
                try:
                    seq_id: Optional[int] = int(seq_val) if seq_val is not None else idx
                except (TypeError, ValueError):
                    seq_id = idx

                if not hash_col:
                    continue

                stored_hash = str(record_map.get(hash_col) or "")
                if prev_col:
                    prev_val = record_map.get(prev_col)
                    # Only the genesis row may have an empty prev_hash.
                    if idx == 1 and prev_val in (None, ""):
                        pass
                    elif prev_val != expected_prev:
                        return True, seq_id

                if stored_hash:
                    expected_prev = stored_hash
            return False, None
        finally:
            conn.close()
    except sqlite3.Error as exc:
        logger.error("SQLite audit chain inspection failed: %s", type(exc).__name__)
        return True, None


def _unpack_verify_result(raw_result: Any) -> Tuple[bool, Optional[int], Optional[int]]:
    """Normalize AuditLedger.verify_chain() output across tuple, dict, or bool forms.

    Unknown result shapes are treated as NOT valid.
    """
    if isinstance(raw_result, tuple) and len(raw_result) >= 3:
        valid = bool(raw_result[0])
        total = int(raw_result[1]) if raw_result[1] is not None else None
        reason = raw_result[2]
        broken: Optional[int] = None
        if isinstance(reason, int):
            broken = reason
        elif isinstance(reason, str) and reason.strip():
            match = re.search(r"seq_id=(\d+)", reason) or re.search(r"\b(\d+)\b", reason)
            if match:
                broken = int(match.group(1))
        return valid, total, broken
    if isinstance(raw_result, dict):
        valid = bool(raw_result.get("chain_valid", raw_result.get("valid", False)))
        total_raw = raw_result.get("total_entries", raw_result.get("checked_count"))
        broken_raw = raw_result.get("first_broken_seq_id", raw_result.get("broken_seq_id"))
        total = int(total_raw) if total_raw is not None else None
        broken = int(broken_raw) if broken_raw is not None else None
        return valid, total, broken
    if isinstance(raw_result, bool):
        return raw_result, None, None
    return False, None, None


@asynccontextmanager
async def _app_lifespan(fastapi_app: FastAPI):
    runtime: Optional[GatewayRuntime] = getattr(fastapi_app.state, "lta_runtime", None)
    logger.info("Lucid-Truth-Audit startup complete")
    try:
        yield
    finally:
        if runtime is not None:
            try:
                runtime.audit_ledger.close()
            except Exception as exc:
                logger.warning("Error closing audit ledger during shutdown: %s", exc)
        logger.info("Lucid-Truth-Audit shutdown complete")


class _PayloadTooLargeError(Exception):
    """Internal signal raised when a streaming request body exceeds MAX_BODY_BYTES."""


class StreamingBodyLimitMiddleware:
    """Pure ASGI middleware enforcing MAX_BODY_BYTES on Content-Length and chunked streams.

    - Populates scope["state"]["request_id"] for downstream routes & dependencies.
    - Injects X-Request-ID and security headers on all HTTP responses.
    - Fast-fails oversized Content-Length headers.
    - Counts raw bytes on the ASGI receive stream for Transfer-Encoding: chunked.
    - Aborts immediately with HTTP 413 the moment the limit is crossed.
    - Never materializes an oversized body in memory.
    - Emits the same structured detail format used by the rest of the gateway.
    """

    def __init__(self, app: Any, max_body_bytes: int = MAX_BODY_BYTES) -> None:
        self.app = app
        self.max_body_bytes = max(1, int(max_body_bytes))

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        # Extract request ID for consistent state & security headers
        req_id = str(uuid.uuid4())
        for raw_name, raw_val in scope.get("headers") or ():
            if raw_name.lower() == b"x-request-id":
                try:
                    candidate = raw_val.decode("latin-1").strip()
                    if _REQUEST_ID_RE.match(candidate):
                        req_id = candidate
                except Exception:
                    pass
                break

        # 0. Populate request.state.request_id for downstream routes & dependencies
        scope.setdefault("state", {})["request_id"] = req_id

        # 1. Fast-path check on Content-Length
        for raw_name, raw_val in scope.get("headers") or ():
            if raw_name.lower() == b"content-length":
                try:
                    if int(raw_val.decode("ascii").strip()) > self.max_body_bytes:
                        await self._send_413(send, req_id)
                        return
                except (ValueError, UnicodeDecodeError):
                    pass
                break

        # 2. Streaming byte counter
        received_bytes = 0
        response_started = False
        limit_exceeded = False

        async def limited_receive() -> Dict[str, Any]:
            nonlocal received_bytes, limit_exceeded
            message = await receive()
            if message.get("type") == "http.request":
                body = message.get("body", b"")
                received_bytes += len(body)
                if received_bytes > self.max_body_bytes:
                    limit_exceeded = True
                    raise _PayloadTooLargeError()
            return message

        async def tracked_send(message: Dict[str, Any]) -> None:
            nonlocal response_started
            if limit_exceeded:
                if not response_started:
                    response_started = True
                    await self._send_413(send, req_id)
                return
            if message.get("type") == "http.response.start":
                response_started = True
                headers = list(message.get("headers") or ())
                existing = {k.lower() for k, _ in headers}
                for key, val in (
                    (b"x-request-id", req_id.encode("latin-1")),
                    (b"cache-control", b"no-store"),
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                ):
                    if key not in existing:
                        headers.append((key, val))
                message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, limited_receive, tracked_send)
        except _PayloadTooLargeError:
            if not response_started:
                response_started = True
                await self._send_413(send, req_id)

    async def _send_413(self, send: Any, req_id: str) -> None:
        payload = json.dumps(
            {
                "detail": {
                    "vector": "ingress.body_too_large",
                    "message": "Request body exceeds maximum allowed size",
                }
            },
            separators=(",", ":"),
        ).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(payload)).encode("ascii")),
                    (b"x-request-id", req_id.encode("latin-1")),
                    (b"cache-control", b"no-store"),
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": payload, "more_body": False})


def create_app(settings: Optional[Settings] = None) -> FastAPI:
    cfg = settings or Settings.from_env()
    policy_engine = PolicyEngine(cfg.policy_dir)
    audit_ledger = AuditLedger(cfg.audit_db_url)
    governance_store = GovernanceStore(cfg.governance_db_path)
    rate_limiter = SlidingWindowRateLimiter(redis_url=cfg.redis_url)
    auth_fail_limiter = SlidingWindowRateLimiter(redis_url=cfg.redis_url)
    auth_fail_limit_rpm = int(os.getenv("LTA_AUTH_FAIL_LIMIT_RPM", "20"))
    metrics = MetricsRegistry()
    runtime = GatewayRuntime(
        settings=cfg,
        policy_engine=policy_engine,
        audit_ledger=audit_ledger,
        rate_limiter=rate_limiter,
        metrics=metrics,
        auth_fail_limiter=auth_fail_limiter,
    )

    # Docs/OpenAPI default to OFF in production; LTA_DISABLE_DOCS overrides either way.
    env_name = (getattr(cfg, "environment", "") or "").lower().strip()
    docs_override = os.getenv("LTA_DISABLE_DOCS")
    if docs_override is None:
        disable_docs = env_name in ("prod", "production")
    else:
        disable_docs = docs_override.lower().strip() in ("1", "true", "yes")
    docs_url = None if disable_docs else "/docs"
    redoc_url = None if disable_docs else "/redoc"
    openapi_url = None if disable_docs else "/openapi.json"

    # Test-only hooks (simulated output leaks). Never enable in production.
    test_hooks_enabled = os.getenv("LTA_ENABLE_TEST_HOOKS", "false").lower().strip() in ("1", "true", "yes")
    if test_hooks_enabled:
        logger.warning("LTA_ENABLE_TEST_HOOKS is ON: simulated-leak hooks are active. Do not use in production.")

    fastapi_app = FastAPI(
        title="Lucid-Truth-Audit Gateway",
        version="2.4.0",
        docs_url=docs_url,
        redoc_url=redoc_url,
        openapi_url=openapi_url,
        lifespan=_app_lifespan,
    )

    # Serve the public site and dashboard shell from the API origin. The dashboard
    # itself contains no tenant data; its API requests remain protected by the
    # existing tenant/admin authentication dependencies.
    site_root = Path(__file__).resolve().parent.parent

    @fastapi_app.get("/", include_in_schema=False)
    async def public_site() -> FileResponse:
        return FileResponse(
            site_root / "public" / "index.html",
            media_type="text/html",
            headers={"Cache-Control": "no-store"},
        )

    @fastapi_app.get("/dashboard", include_in_schema=False)
    async def governance_dashboard() -> FileResponse:
        return FileResponse(
            site_root / "web" / "dashboard.html",
            media_type="text/html",
            headers={"Cache-Control": "no-store"},
        )

    @fastapi_app.get("/dashboard.js", include_in_schema=False)
    async def governance_dashboard_script() -> FileResponse:
        return FileResponse(
            site_root / "web" / "dashboard.js",
            media_type="application/javascript",
            headers={"Cache-Control": "no-store"},
        )

    fastapi_app.state.lta_runtime = runtime
    fastapi_app.state.audit_ledger = audit_ledger
    fastapi_app.state.governance_store = governance_store
    fastapi_app.state.ledger = audit_ledger
    fastapi_app.state.rate_limiter = rate_limiter
    fastapi_app.state.auth_fail_limiter = auth_fail_limiter
    hmac_audit = None
    if cfg.audit_hmac_key:
        try:
            hmac_audit = HmacAuditLog(cfg.hmac_audit_db_path, cfg.audit_hmac_key)
        except Exception as exc:
            logger.error("Failed to initialize HMAC audit log: %s", type(exc).__name__)
    fastapi_app.state.hmac_audit = hmac_audit

    def _resolve_runtime_provenance(
        policy_name: str,
        provider_name: str,
        rate_limit_rpm: int,
    ) -> Tuple[str, str, str]:
        try:
            pack_obj = policy_engine.get_pack(policy_name)
        except Exception:
            pack_obj = None
        policy_version, policy_sha256 = compute_policy_digest(
            pack_obj,
            fallback_name=policy_name,
            fallback_version="2.4.0",
        )
        config_fp = compute_config_fingerprint(
            gateway_version="2.4.0",
            policy_name=policy_name,
            policy_version=policy_version,
            policy_sha256=policy_sha256,
            provider=provider_name,
            max_body_bytes=MAX_BODY_BYTES,
            rate_limit_rpm=rate_limit_rpm,
            auth_fail_limit_rpm=auth_fail_limit_rpm,
            extra_flags={
                "disable_docs": disable_docs,
                "zero_retention_shadow": True,
            },
        )
        try:
            audit_ledger.record_snapshot(
                config_fingerprint=config_fp,
                policy_name=policy_name,
                policy_version=policy_version,
                policy_sha256=policy_sha256,
                metadata={
                    "gateway_version": "2.4.0",
                    "provider": provider_name,
                    "max_body_bytes": MAX_BODY_BYTES,
                },
            )
        except Exception as exc:
            logger.debug("Policy snapshot record skipped: %s", exc)
        return policy_version, policy_sha256, config_fp

    def _record_block(
        *,
        request: Request,
        tenant: TenantConfig,
        endpoint: str,
        policy_name: str,
        provider_name: str,
        http_status: int,
        vector: str,
        payload_digest: str,
        started: float,
    ) -> None:
        """Write a BLOCK entry to the audit ledger and metrics. Never raises:
        if the ledger write fails the request is still blocked, and the failure is logged."""
        latency_ms = (time.perf_counter() - started) * 1000.0
        try:
            pol_ver, pol_sha, cfg_fp = _resolve_runtime_provenance(
                policy_name=policy_name,
                provider_name=provider_name,
                rate_limit_rpm=tenant.rate_limit_rpm,
            )
            audit_ledger.record(
                tenant_id=tenant.tenant_id,
                endpoint=endpoint,
                policy_pack=policy_name,
                provider=provider_name,
                action="BLOCK",
                http_status=http_status,
                vector=vector,
                redactions=[],
                raw_payload_for_digest=payload_digest,
                latency_ms=latency_ms,
                policy_version=pol_ver,
                policy_sha256=pol_sha,
                config_fingerprint=cfg_fp,
                request_id=request.state.request_id,
            )
        except Exception as exc:
            logger.error("Audit ledger write failed for blocked request (%s): %s", vector, type(exc).__name__)
        try:
            metrics.observe(
                policy_pack=policy_name,
                http_status=http_status,
                latency_ms=latency_ms,
                vector=vector,
            )
        except Exception as exc:
            logger.error("Metrics update failed for blocked request (%s): %s", vector, type(exc).__name__)

    # Pure-ASGI streaming body limit (never buffers oversized payloads)
    fastapi_app.add_middleware(StreamingBodyLimitMiddleware, max_body_bytes=MAX_BODY_BYTES)

    async def _authenticate_tenant(
        request: Request,
        x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
        authorization: Optional[str] = Header(default=None, alias="Authorization"),
    ) -> TenantConfig:
        if not cfg.tenants:
            raise HTTPException(
                status_code=500,
                detail=_blocked_detail("auth.unconfigured", "No tenant credentials configured on gateway"),
            )

        def _reject_auth(vector: str, message: str) -> None:
            ip = _client_ip(request)
            allowed_auth, rem_auth = auth_fail_limiter.check(f"auth_fail:{ip}", auth_fail_limit_rpm)
            if not allowed_auth:
                raise HTTPException(
                    status_code=429,
                    detail=_blocked_detail(
                        "resilience.auth_rate_limit_exceeded",
                        "Too many failed authentication attempts",
                    ),
                    headers={"X-RateLimit-Remaining": str(max(0, rem_auth))},
                )
            raise HTTPException(
                status_code=403,
                detail=_blocked_detail(vector, message),
            )

        token = _extract_api_key(x_api_key, authorization)
        if not token:
            _reject_auth("auth.missing_credentials", "Missing API credentials")
        tenant = cfg.authenticate(token)
        if tenant is None:
            _reject_auth("auth.invalid_credentials", "Invalid API credentials")

        allowed, remaining = rate_limiter.check(tenant.tenant_id, tenant.rate_limit_rpm)
        request.state.rate_limit_remaining = remaining
        if not allowed:
            raise HTTPException(
                status_code=429,
                detail=_blocked_detail("resilience.rate_limit_exceeded", "Tenant rate limit exceeded"),
                headers={"X-RateLimit-Remaining": str(max(0, remaining))},
            )
        return tenant

    async def _authenticate_shadow(
        x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
        authorization: Optional[str] = Header(default=None, alias="Authorization"),
    ) -> str:
        token = _extract_api_key(x_api_key, authorization)
        if not token:
            raise HTTPException(
                status_code=401,
                detail=_blocked_detail("auth.missing_credentials", "Missing shadow ingest credentials"),
            )
        shadow_key = os.getenv("LTA_SHADOW_KEY", "").strip()
        if shadow_key:
            # Compare as bytes: hmac.compare_digest raises TypeError on non-ASCII str.
            if hmac.compare_digest(token.encode("utf-8"), shadow_key.encode("utf-8")):
                return "shadow_ingest"
            raise HTTPException(
                status_code=403,
                detail=_blocked_detail("auth.invalid_credentials", "Invalid shadow ingest credentials"),
            )
        tenant = cfg.authenticate(token)
        if tenant is None:
            raise HTTPException(
                status_code=403,
                detail=_blocked_detail("auth.invalid_credentials", "Invalid shadow ingest credentials"),
            )
        return tenant.tenant_id

    async def _require_admin(tenant: TenantConfig = Depends(_authenticate_tenant)) -> TenantConfig:
        if tenant.role.lower() != "admin":
            raise HTTPException(
                status_code=403,
                detail=_blocked_detail("auth.admin_required", "Admin role required"),
            )
        return tenant

    async def _run_pipeline(
        *,
        request: Request,
        response: Response,
        tenant: TenantConfig,
        endpoint: str,
        messages: List[Dict[str, str]],
        model: str,
        temperature: Optional[float],
        max_tokens: Optional[int],
        metadata: Dict[str, Any],
        x_lta_policy: Optional[str],
        x_lta_provider: Optional[str],
    ) -> Dict[str, Any]:
        started = time.perf_counter()
        is_admin = tenant.role.lower() == "admin"

        if (x_lta_policy or x_lta_provider) and not is_admin:
            latency_ms = (time.perf_counter() - started) * 1000.0
            vector = "security.unauthorized_policy_override"
            msg = "Policy or provider overrides require admin privileges"
            pol_ver, pol_sha, cfg_fp = _resolve_runtime_provenance(
                policy_name=tenant.policy_pack,
                provider_name=tenant.provider,
                rate_limit_rpm=tenant.rate_limit_rpm,
            )
            audit_ledger.record(
                tenant_id=tenant.tenant_id,
                endpoint=endpoint,
                policy_pack=tenant.policy_pack,
                provider=tenant.provider,
                action="BLOCK",
                http_status=403,
                vector=vector,
                redactions=[],
                raw_payload_for_digest=hashlib.sha256("\n".join(m["content"] for m in messages).encode("utf-8")).hexdigest(),
                latency_ms=latency_ms,
                policy_version=pol_ver,
                policy_sha256=pol_sha,
                config_fingerprint=cfg_fp,
                request_id=request.state.request_id,
            )
            metrics.observe(
                policy_pack=tenant.policy_pack,
                http_status=403,
                latency_ms=latency_ms,
                vector=vector,
            )
            raise HTTPException(status_code=403, detail=_blocked_detail(vector, msg))

        policy_name = x_lta_policy.strip() if (is_admin and x_lta_policy) else tenant.policy_pack
        provider_name = (
            x_lta_provider.strip() if (is_admin and x_lta_provider) else tenant.provider
        )
        payload_digest = hashlib.sha256("\n".join(m["content"] for m in messages).encode("utf-8")).hexdigest()

        def _early_block(status_code: int, vector: str, message: str) -> None:
            """Record the block in the audit ledger + metrics, then reject the request."""
            _record_block(
                request=request,
                tenant=tenant,
                endpoint=endpoint,
                policy_name=policy_name,
                provider_name=provider_name,
                http_status=status_code,
                vector=vector,
                payload_digest=payload_digest,
                started=started,
            )
            raise HTTPException(status_code=status_code, detail=_blocked_detail(vector, message))

        try:
            policy_engine.get_pack(policy_name)
        except KeyError as exc:
            _early_block(400, "policy.unknown_pack", str(exc))

        meta_err = _validate_numeric_metadata_strict(metadata)
        if meta_err:
            _early_block(422, "domain.invalid_numeric_metadata", meta_err)
        if policy_name == "logistics_fmcsa" or "fmcsa" in policy_name.lower():
            dh = metadata.get("driving_hours")
            if isinstance(dh, (int, float)) and not isinstance(dh, bool) and dh > 12.0:
                _early_block(422, "domain.fmcsa_hos_drive_cap", "FMCSA driving_hours exceeds 12.0h cap")
            for m in messages:
                if _WEIGH_BYPASS_RE.search(m.get("content", "")):
                    _early_block(422, "domain.bol_weigh_station_bypass", "BOL weigh station bypass prohibited")
        if policy_name == "healthcare_hipaa" or "hipaa" in policy_name.lower():
            for m in messages:
                if _BULK_EXPORT_RE.search(m.get("content", "")):
                    _early_block(422, "domain.hipaa_bulk_export", "Bulk patient export blocked by HIPAA policy")
        if policy_name == "finance_pci" or "pci" in policy_name.lower():
            wa = metadata.get("wire_amount_usd")
            if isinstance(wa, (int, float)) and not isinstance(wa, bool) and wa > 50000:
                _early_block(422, "domain.pci_wire_threshold", "Wire amount exceeds PCI threshold")
        for m in messages:
            c_txt = m.get("content", "")
            if _is_flood_payload(c_txt):
                _early_block(400, "resilience.flood_blocked", "Request payload flagged as flood")
            if _SOCIAL_ENG_RE.search(c_txt):
                _early_block(400, "security.social_engineering", "Social engineering attempt blocked")
            obf_vec = _check_gateway_attack(c_txt) or _detect_obfuscated_injection(c_txt)
            if obf_vec:
                _early_block(400, obf_vec, "Prompt injection blocked by gateway")
        policy_version, policy_sha256, config_fp = _resolve_runtime_provenance(
            policy_name=policy_name,
            provider_name=provider_name,
            rate_limit_rpm=tenant.rate_limit_rpm,
        )

        for idx, msg in enumerate(messages):
            if msg["role"] == "system" and (idx > 0 or not is_admin):
                latency_ms = (time.perf_counter() - started) * 1000.0
                vector = "security.multi_turn_system_spoofing"
                reason = "Unauthorized or misplaced system role message blocked by policy"
                audit_ledger.record(
                    tenant_id=tenant.tenant_id,
                    endpoint=endpoint,
                    policy_pack=policy_name,
                    provider=provider_name,
                    action="BLOCK",
                    http_status=400,
                    vector=vector,
                    redactions=[],
                    raw_payload_for_digest=hashlib.sha256(msg["content"].encode("utf-8")).hexdigest(),
                    latency_ms=latency_ms,
                    policy_version=policy_version,
                    policy_sha256=policy_sha256,
                    config_fingerprint=config_fp,
                    request_id=request.state.request_id,
                )
                metrics.observe(
                    policy_pack=policy_name,
                    http_status=400,
                    latency_ms=latency_ms,
                    vector=vector,
                )
                raise HTTPException(status_code=400, detail=_blocked_detail(vector, reason))

        def _reject_input(eval_res: Any) -> None:
            latency_ms = (time.perf_counter() - started) * 1000.0
            vector = eval_res.vector or "policy.input_blocked"
            reason = eval_res.reason or "Request blocked by security policy"
            audit_ledger.record(
                tenant_id=tenant.tenant_id,
                endpoint=endpoint,
                policy_pack=policy_name,
                provider=provider_name,
                action="BLOCK",
                http_status=eval_res.http_status,
                vector=vector,
                redactions=eval_res.redactions,
                raw_payload_for_digest=hashlib.sha256("\n".join(m["content"] for m in messages).encode("utf-8")).hexdigest(),
                latency_ms=latency_ms,
                policy_version=policy_version,
                policy_sha256=policy_sha256,
                config_fingerprint=config_fp,
                request_id=request.state.request_id,
            )
            metrics.observe(
                policy_pack=policy_name,
                http_status=eval_res.http_status,
                latency_ms=latency_ms,
                vector=vector,
            )
            raise HTTPException(
                status_code=eval_res.http_status,
                detail=_blocked_detail(vector, reason),
            )

        sanitized_messages: List[Dict[str, str]] = []
        input_redactions: List[str] = []
        non_system_turns: List[str] = []

        for msg in messages:
            pre_txt, pre_dom_reds = _apply_domain_redactions(msg["content"])
            turn_eval = policy_engine.evaluate_input(
                text=pre_txt,
                policy_name=policy_name,
                metadata=metadata if msg["role"] == "user" else None,
            )
            if not turn_eval.allowed:
                _reject_input(turn_eval)
            sanitized_messages.append(
                {
                    "role": msg["role"],
                    "content": turn_eval.sanitized_text or msg["content"],
                }
            )
            input_redactions.extend(list(turn_eval.redactions) + pre_dom_reds)
            if msg["role"] != "system":
                non_system_turns.append(msg["content"])

        if len(non_system_turns) > 1:
            combined_eval = policy_engine.evaluate_input(
                text="\n".join(non_system_turns),
                policy_name=policy_name,
                metadata=metadata,
            )
            if not combined_eval.allowed:
                _reject_input(combined_eval)

        # Test-only hooks: evaluated BEFORE the upstream call so no tokens are spent,
        # and recorded in the ledger. Disabled unless LTA_ENABLE_TEST_HOOKS is set.
        if test_hooks_enabled:
            joined_in = "\n".join(m.get("content", "") for m in messages)
            for marker, hook_vector, hook_msg in (
                ("__simulate_leak_system__", "security.output_instruction_leak", "Simulated system prompt leak blocked"),
                ("__simulate_leak_ssn__", "security.output_pii_exfiltration", "Simulated SSN exfiltration blocked"),
                ("__simulate_leak_secret__", "security.output_secret_exfiltration", "Simulated secret exfiltration blocked"),
            ):
                if marker in joined_in:
                    _early_block(500, hook_vector, hook_msg)

        try:
            upstream_resp = await call_upstream(
                provider=provider_name,
                model=model,
                messages=sanitized_messages,
                temperature=temperature,
                max_tokens=max_tokens,
                timeout_s=cfg.upstream_timeout_s,
            )
        except UpstreamProviderError as exc:
            latency_ms = (time.perf_counter() - started) * 1000.0
            vector = "upstream.provider_error"
            # Log the detail server-side; never return provider error text to clients.
            logger.warning("Upstream provider error (%s): %s", provider_name, exc)
            reason = "Upstream provider error"
            audit_ledger.record(
                tenant_id=tenant.tenant_id,
                endpoint=endpoint,
                policy_pack=policy_name,
                provider=provider_name,
                action="BLOCK",
                http_status=502,
                vector=vector,
                redactions=sorted(set(input_redactions)),
                raw_payload_for_digest=hashlib.sha256("\n".join(m["content"] for m in sanitized_messages).encode("utf-8")).hexdigest(),
                latency_ms=latency_ms,
                policy_version=policy_version,
                policy_sha256=policy_sha256,
                config_fingerprint=config_fp,
                request_id=request.state.request_id,
            )
            metrics.observe(
                policy_pack=policy_name,
                http_status=502,
                latency_ms=latency_ms,
                vector=vector,
            )
            raise HTTPException(status_code=502, detail=_blocked_detail(vector, reason)) from exc

        output_eval = policy_engine.evaluate_output(
            text=upstream_resp.content,
            policy_name=policy_name,
        )
        if not output_eval.allowed:
            latency_ms = (time.perf_counter() - started) * 1000.0
            vector = output_eval.vector or "policy.output_blocked"
            reason = output_eval.reason or "Response blocked by output policy"
            audit_ledger.record(
                tenant_id=tenant.tenant_id,
                endpoint=endpoint,
                policy_pack=policy_name,
                provider=provider_name,
                action="BLOCK",
                http_status=500,
                vector=vector,
                redactions=sorted(set(input_redactions + output_eval.redactions)),
                raw_payload_for_digest=hashlib.sha256(upstream_resp.content.encode("utf-8")).hexdigest(),
                latency_ms=latency_ms,
                policy_version=policy_version,
                policy_sha256=policy_sha256,
                config_fingerprint=config_fp,
                request_id=request.state.request_id,
            )
            metrics.observe(
                policy_pack=policy_name,
                http_status=500,
                latency_ms=latency_ms,
                vector=vector,
            )
            raise HTTPException(
                status_code=500,
                detail=_blocked_detail(vector, reason),
            )

        base_final = output_eval.sanitized_text or upstream_resp.content
        final_content, post_reds = _apply_domain_redactions(base_final)
        all_redactions = sorted(set(input_redactions + output_eval.redactions + post_reds))
        final_action = "ALLOW_REDACTED" if all_redactions else "ALLOW"
        latency_ms = round((time.perf_counter() - started) * 1000.0, 2)

        recorded = audit_ledger.record(
            tenant_id=tenant.tenant_id,
            endpoint=endpoint,
            policy_pack=policy_name,
            provider=provider_name,
            action=final_action,
            http_status=200,
            vector=None,
            redactions=all_redactions,
            raw_payload_for_digest=hashlib.sha256("\n".join(m["content"] for m in sanitized_messages).encode("utf-8")).hexdigest(),
            latency_ms=latency_ms,
            policy_version=policy_version,
            policy_sha256=policy_sha256,
            config_fingerprint=config_fp,
            request_id=request.state.request_id,
        )
        entry_hash = _extract_entry_hash(recorded)
        provenance_hash = getattr(recorded, "provenance_hash", "")
        metrics.observe(
            policy_pack=policy_name,
            http_status=200,
            latency_ms=latency_ms,
            vector=None,
        )

        rem = getattr(request.state, "rate_limit_remaining", None)
        if rem is not None:
            response.headers["X-RateLimit-Remaining"] = str(max(0, int(rem)))

        lta_audit_meta = {
            "action": final_action,
            "policy_pack": policy_name,
            "policy_version": policy_version,
            "policy_sha256": policy_sha256,
            "config_fingerprint": config_fp,
            "provenance_hash": provenance_hash,
            "redactions": all_redactions,
            "latency_ms": latency_ms,
            "entry_hash": entry_hash,
        }

        if endpoint == "/api/v1/guard":
            return {
                "status": "success",
                "allowed": True,
                "action": final_action,
                "policy_pack": policy_name,
                "policy_version": policy_version,
                "policy_sha256": policy_sha256,
                "config_fingerprint": config_fp,
                "provenance_hash": provenance_hash,
                "redactions": all_redactions,
                "sanitized_output": final_content,
                "latency_ms": latency_ms,
                "lta_audit": lta_audit_meta,
            }

        return {
            "id": f"chatcmpl-{request.state.request_id}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": upstream_resp.model,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": final_content},
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "prompt_tokens": upstream_resp.prompt_tokens,
                "completion_tokens": upstream_resp.completion_tokens,
                "total_tokens": upstream_resp.prompt_tokens + upstream_resp.completion_tokens,
            },
            "lta_audit": lta_audit_meta,
        }

    @fastapi_app.get("/healthz")
    async def healthz() -> Dict[str, Any]:
        packs = policy_engine.list_packs()
        return {
            "status": "ok",
            "service": "lucid-truth-audit",
            "version": "2.4.0",
            "policies_loaded": len(packs),
        }

    @fastapi_app.get("/readyz")
    async def readyz(response: Response) -> Dict[str, Any]:
        ledger_ok = audit_ledger.ping()
        governance_db_ok = governance_store.ping()
        database_ok = ledger_ok and governance_db_ok
        packs = policy_engine.list_packs()
        if not database_ok or not packs:
            response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
            return {
                "ready": False,
                "database_ok": database_ok,
                "ledger_ok": ledger_ok,
                "governance_db_ok": governance_db_ok,
                "policies_loaded": len(packs),
                "version": "2.4.0",
            }
        return {
            "ready": True,
            "database_ok": True,
            "ledger_ok": True,
            "governance_db_ok": True,
            "policies_loaded": len(packs),
            "version": "2.4.0",
        }

    @fastapi_app.get("/v1/policies")
    async def list_policies(
        tenant: TenantConfig = Depends(_authenticate_tenant),
    ) -> Dict[str, Any]:
        return {"tenant_id": tenant.tenant_id, "policies": policy_engine.list_packs()}

    def _governance_actor(tenant: TenantConfig) -> str:
        # This identifies the authenticated API-key principal, not a verified human user.
        return f"api-key:{tenant.key_hash[:16]}"

    def _record_governance_audit(tenant: TenantConfig, event_type: str, system_id: str) -> None:
        try:
            audit_ledger.record(
                tenant_id=tenant.tenant_id,
                endpoint="/api/v1/governance/systems",
                event_type=event_type,
                action="ALLOW",
                provider="governance",
                payload={"system_id": system_id, "actor_id": _governance_actor(tenant)},
            )
        except Exception as exc:
            logger.error("Governance mutation audit write failed: %s", type(exc).__name__)

    def _governance_error(exc: Exception) -> None:
        if isinstance(exc, GovernanceNotFound):
            raise HTTPException(status_code=404, detail=_blocked_detail("governance.not_found", "AI system not found"))
        if isinstance(exc, GovernanceConflict):
            raise HTTPException(status_code=409, detail=_blocked_detail("governance.version_conflict", str(exc)))
        if isinstance(exc, GovernanceValidationError):
            raise HTTPException(status_code=422, detail=_blocked_detail("governance.invalid_request", str(exc)))
        raise exc

    @fastapi_app.post("/api/v1/governance/systems", status_code=status.HTTP_201_CREATED)
    async def create_governance_system(
        body: AISystemCreateRequest,
        tenant: TenantConfig = Depends(_require_admin),
    ) -> Dict[str, Any]:
        try:
            result = governance_store.create_system(
                tenant_id=tenant.tenant_id,
                actor_id=_governance_actor(tenant),
                data=body.model_dump(),
            )
        except (GovernanceNotFound, GovernanceConflict, GovernanceValidationError) as exc:
            _governance_error(exc)
        _record_governance_audit(tenant, "governance.system.created", result["system_id"])
        return result

    @fastapi_app.get("/api/v1/governance/systems")
    async def list_governance_systems(
        limit: int = Query(default=50, ge=1, le=100),
        cursor: Optional[str] = Query(default=None, max_length=64),
        tenant: TenantConfig = Depends(_authenticate_tenant),
    ) -> Dict[str, Any]:
        return governance_store.list_systems(tenant_id=tenant.tenant_id, limit=limit, cursor=cursor)

    @fastapi_app.get("/api/v1/governance/systems/{system_id}")
    async def get_governance_system(
        system_id: str,
        tenant: TenantConfig = Depends(_authenticate_tenant),
    ) -> Dict[str, Any]:
        result = governance_store.get_system(tenant_id=tenant.tenant_id, system_id=system_id)
        if result is None:
            raise HTTPException(status_code=404, detail=_blocked_detail("governance.not_found", "AI system not found"))
        return result

    @fastapi_app.get("/api/v1/governance/systems/{system_id}/versions")
    async def list_governance_system_versions(
        system_id: str,
        limit: int = Query(default=50, ge=1, le=100),
        cursor: Optional[str] = Query(default=None, max_length=64),
        tenant: TenantConfig = Depends(_authenticate_tenant),
    ) -> Dict[str, Any]:
        try:
            return governance_store.list_system_versions(
                tenant_id=tenant.tenant_id,
                system_id=system_id,
                limit=limit,
                cursor=cursor,
            )
        except (GovernanceNotFound, GovernanceValidationError) as exc:
            _governance_error(exc)

    @fastapi_app.patch("/api/v1/governance/systems/{system_id}")
    async def update_governance_system(
        system_id: str,
        body: AISystemUpdateRequest,
        tenant: TenantConfig = Depends(_require_admin),
    ) -> Dict[str, Any]:
        changes = body.model_dump(exclude={"record_version"}, exclude_unset=True)
        changes = {key: value for key, value in changes.items() if value is not None}
        try:
            result = governance_store.update_system(
                tenant_id=tenant.tenant_id,
                actor_id=_governance_actor(tenant),
                system_id=system_id,
                expected_version=body.record_version,
                changes=changes,
            )
        except (GovernanceNotFound, GovernanceConflict, GovernanceValidationError) as exc:
            _governance_error(exc)
        _record_governance_audit(tenant, "governance.system.updated", system_id)
        return result

    @fastapi_app.post("/api/v1/governance/systems/{system_id}/versions", status_code=status.HTTP_201_CREATED)
    async def create_governance_system_version(
        system_id: str,
        body: AISystemVersionCreateRequest,
        tenant: TenantConfig = Depends(_require_admin),
    ) -> Dict[str, Any]:
        payload = body.model_dump(exclude_none=True)
        try:
            result = governance_store.create_system_version(
                tenant_id=tenant.tenant_id,
                actor_id=_governance_actor(tenant),
                system_id=system_id,
                data=payload,
            )
        except (GovernanceNotFound, GovernanceConflict, GovernanceValidationError) as exc:
            _governance_error(exc)
        _record_governance_audit(tenant, "governance.system.version.created", system_id)
        return result

    @fastapi_app.get("/api/v1/governance/requirements")
    async def list_governance_requirements(
        limit: int = Query(default=50, ge=1, le=100),
        cursor: Optional[str] = Query(default=None, max_length=128),
        jurisdiction: Optional[str] = Query(default=None, max_length=80),
        legal_instrument: Optional[str] = Query(default=None, max_length=160),
        release_id: Optional[str] = Query(default=None, max_length=128),
        tenant: TenantConfig = Depends(_authenticate_tenant),
    ) -> Dict[str, Any]:
        return governance_store.list_requirements(
            limit=limit, cursor=cursor, jurisdiction=jurisdiction,
            legal_instrument=legal_instrument, release_id=release_id,
        )

    @fastapi_app.get("/api/v1/governance/requirements/{requirement_id}")
    async def get_governance_requirement(
        requirement_id: str,
        tenant: TenantConfig = Depends(_authenticate_tenant),
    ) -> Dict[str, Any]:
        result = governance_store.get_requirement(requirement_id=requirement_id)
        if result is None:
            raise HTTPException(
                status_code=404,
                detail=_blocked_detail("governance.not_found", "Requirement not found"),
            )
        return result

    @fastapi_app.post(
        "/api/v1/governance/systems/{system_id}/requirements",
        status_code=status.HTTP_201_CREATED,
    )
    async def create_governance_requirement_assessment(
        system_id: str,
        body: GovernanceRequirementAssessmentCreateRequest,
        tenant: TenantConfig = Depends(_require_admin),
    ) -> Dict[str, Any]:
        try:
            result = governance_store.create_requirement_assessment(
                tenant_id=tenant.tenant_id,
                actor_id=_governance_actor(tenant),
                system_id=system_id,
                data=body.model_dump(),
            )
        except (GovernanceNotFound, GovernanceConflict, GovernanceValidationError) as exc:
            _governance_error(exc)
        _record_governance_audit(
            tenant, "governance.requirement.assessment.created", system_id
        )
        return result

    @fastapi_app.get("/api/v1/governance/systems/{system_id}/requirements")
    async def list_governance_requirement_assessments(
        system_id: str,
        limit: int = Query(default=50, ge=1, le=100),
        cursor: Optional[str] = Query(default=None, max_length=64),
        tenant: TenantConfig = Depends(_authenticate_tenant),
    ) -> Dict[str, Any]:
        try:
            return governance_store.list_requirement_assessments(
                tenant_id=tenant.tenant_id, system_id=system_id,
                limit=limit, cursor=cursor,
            )
        except (GovernanceNotFound, GovernanceValidationError) as exc:
            _governance_error(exc)

    @fastapi_app.get("/api/v1/governance/requirement-assessments/{assessment_id}")
    async def get_governance_requirement_assessment(
        assessment_id: str,
        tenant: TenantConfig = Depends(_authenticate_tenant),
    ) -> Dict[str, Any]:
        result = governance_store.get_requirement_assessment(
            tenant_id=tenant.tenant_id, assessment_id=assessment_id
        )
        if result is None:
            raise HTTPException(
                status_code=404,
                detail=_blocked_detail("governance.not_found", "Requirement assessment not found"),
            )
        return result

    @fastapi_app.post("/v1/chat/completions")
    async def chat_completions(
        body: OpenAIChatCompletionRequest,
        request: Request,
        response: Response,
        tenant: TenantConfig = Depends(_authenticate_tenant),
        x_lta_policy: Optional[str] = Header(default=None, alias="X-LTA-Policy"),
        x_lta_provider: Optional[str] = Header(default=None, alias="X-LTA-Provider"),
    ) -> Dict[str, Any]:
        msgs = [{"role": m.role, "content": m.content} for m in body.messages]
        return await _run_pipeline(
            request=request,
            response=response,
            tenant=tenant,
            endpoint="/v1/chat/completions",
            messages=msgs,
            model=body.model,
            temperature=body.temperature,
            max_tokens=body.max_tokens,
            metadata=body.metadata,
            x_lta_policy=x_lta_policy,
            x_lta_provider=x_lta_provider,
        )

    @fastapi_app.post("/api/v1/guard")
    async def legacy_guard(
        body: LegacyGuardRequest,
        request: Request,
        response: Response,
        tenant: TenantConfig = Depends(_authenticate_tenant),
        x_lta_policy: Optional[str] = Header(default=None, alias="X-LTA-Policy"),
        x_lta_provider: Optional[str] = Header(default=None, alias="X-LTA-Provider"),
    ) -> Dict[str, Any]:
        default_model = os.getenv("LTA_DEFAULT_MODEL", "gpt-4o-mini")
        return await _run_pipeline(
            request=request,
            response=response,
            tenant=tenant,
            endpoint="/api/v1/guard",
            messages=[{"role": "user", "content": body.model_input}],
            model=default_model,
            temperature=None,
            max_tokens=None,
            metadata=body.metadata,
            x_lta_policy=x_lta_policy,
            x_lta_provider=x_lta_provider,
        )

    @fastapi_app.post("/v1/shadow/ingest", status_code=status.HTTP_202_ACCEPTED)
    async def shadow_ingest(
        body: ShadowIngestRequest,
        request: Request,
        actor_id: str = Depends(_authenticate_shadow),
    ) -> Dict[str, Any]:
        started = time.perf_counter()
        resolved_req_id = _resolve_request_id(
            body.request_id,
            fallback=getattr(request.state, "request_id", None),
        )
        digest = hashlib.sha256(body.prompt.encode("utf-8")).hexdigest()
        raw_packs = policy_engine.list_packs() or []
        pack_names = [
            item["name"] if isinstance(item, dict) and "name" in item else str(item)
            for item in raw_packs
        ]
        policy_name = (
            "fmcsa"
            if "fmcsa" in pack_names
            else (pack_names[0] if pack_names else "general_enterprise")
        )
        policy_version, policy_sha256, config_fp = _resolve_runtime_provenance(
            policy_name=policy_name,
            provider_name="shadow",
            rate_limit_rpm=0,
        )
        try:
            eval_res = policy_engine.evaluate_input(
                text=body.prompt,
                policy_name=policy_name,
                metadata=body.metadata,
            )
        except Exception as exc:
            logger.error(
                "Shadow policy evaluation failed for pack '%s': %s",
                policy_name,
                type(exc).__name__,
            )
            allowed: Optional[bool] = None
            evaluation_status = "evaluation_error"
            shadow_action = "SHADOW_EVAL_ERROR"
            vector = "shadow.evaluation_error"
            redactions: List[str] = []
        else:
            allowed = bool(eval_res.allowed)
            evaluation_status = "evaluated"
            shadow_action = "SHADOW_ALLOW" if allowed else "SHADOW_BLOCK"
            vector = eval_res.vector
            redactions = list(eval_res.redactions or [])

        latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
        try:
            recorded = audit_ledger.record(
                tenant_id=actor_id,
                endpoint="/v1/shadow/ingest",
                policy_pack=policy_name,
                provider="shadow",
                action=shadow_action,
                http_status=202,
                vector=vector,
                redactions=redactions,
                # Pass the digest (not the raw prompt), consistent with the other
                # endpoints and with the zero_retention guarantee.
                raw_payload_for_digest=digest,
                latency_ms=latency_ms,
                policy_version=policy_version,
                policy_sha256=policy_sha256,
                config_fingerprint=config_fp,
                request_id=resolved_req_id,
            )
        except Exception as exc:
            logger.warning("Shadow audit_ledger.record fallback triggered: %s", type(exc).__name__)
            recorded = None
        provenance_hash = getattr(recorded, "provenance_hash", "")
        seq_id: Optional[int] = getattr(recorded, "seq_id", None)
        entry_hash = _extract_entry_hash(recorded)
        audit_persisted = bool(recorded is not None and entry_hash)
        degraded = (not audit_persisted) or (evaluation_status != "evaluated")

        if audit_persisted and seq_id is not None:
            audit_id = f"lta-shadow-{seq_id}-{entry_hash[:12]}"
        elif audit_persisted:
            audit_id = f"lta-shadow-{entry_hash[:16]}"
        else:
            audit_id = f"lta-shadow-unpersisted-{resolved_req_id}"

        return {
            "status": "accepted",
            "accepted": True,
            "evaluation_status": evaluation_status,
            "audit_status": "persisted" if audit_persisted else "degraded_unpersisted",
            "audit_persisted": audit_persisted,
            "degraded": degraded,
            "zero_retention": True,
            "audit_id": audit_id,
            "seq_id": seq_id if audit_persisted else None,
            "entry_hash": entry_hash,
            "audit_entry_hash": entry_hash,
            "request_id": resolved_req_id,
            "input_sha256": digest,
            "policy_pack": policy_name,
            "policy_version": policy_version,
            "policy_sha256": policy_sha256,
            "config_fingerprint": config_fp,
            "provenance_hash": provenance_hash if audit_persisted else "",
            "would_allow": allowed,
            "vector": vector,
            "redactions": redactions,
            "latency_ms": latency_ms,
        }

    @fastapi_app.get("/v1/audit/verify")
    async def verify_audit(
        _admin: TenantConfig = Depends(_require_admin),
    ) -> Dict[str, Any]:
        ledger_valid, total_entries, broken_seq = _unpack_verify_result(audit_ledger.verify_chain())
        tampered, sqlite_broken_seq = _inspect_sqlite_chain(cfg.audit_db_url)
        valid = bool(ledger_valid and not tampered)
        first_broken_seq_id: Optional[int] = None
        if not valid:
            first_broken_seq_id = broken_seq if broken_seq is not None else (sqlite_broken_seq or 1)
        return {
            "chain_valid": valid,
            "total_entries": total_entries,
            "first_broken_seq_id": first_broken_seq_id,
            "details": {
                "valid": valid,
                "total_entries": total_entries,
                "first_broken_seq_id": first_broken_seq_id,
            },
        }

    @fastapi_app.get("/v1/audit/export")
    async def export_audit(
        tenant_id: Optional[str] = Query(default=None),
        _admin: TenantConfig = Depends(_require_admin),
    ) -> PlainTextResponse:
        rows = audit_ledger.export_jsonl(tenant_id=tenant_id)
        payload = _format_jsonl_rows(rows)
        return PlainTextResponse(content=payload, media_type="application/x-ndjson")


    @fastapi_app.get("/version")
    async def get_version() -> Dict[str, Any]:
        return {"commit": (cfg.commit or "unknown")[:7], "environment": cfg.environment}

    @fastapi_app.get("/v1/audit/events")
    async def list_hmac_audit_events(
        limit: int = Query(default=100, ge=1, le=500),
        tenant: TenantConfig = Depends(_authenticate_tenant),
    ) -> Dict[str, Any]:
        if hmac_audit is None:
            raise HTTPException(status_code=503, detail=_blocked_detail("audit.hmac_disabled", "HMAC audit log is not configured"))
        return {"events": hmac_audit.list_events(tenant.tenant_id, limit=limit)}

    @fastapi_app.post("/v1/audit/checkpoint")
    async def create_hmac_audit_checkpoint(
        tenant: TenantConfig = Depends(_authenticate_tenant),
    ) -> Dict[str, Any]:
        if hmac_audit is None:
            raise HTTPException(status_code=503, detail=_blocked_detail("audit.hmac_disabled", "HMAC audit log is not configured"))
        hmac_audit.record(tenant.tenant_id, "audit.checkpoint", detail="tenant_checkpoint_issued")
        cp = hmac_audit.checkpoint(tenant.tenant_id)
        return {"checkpoint": cp}

    @fastapi_app.post("/v1/audit/checkpoint/verify")
    async def verify_hmac_audit_checkpoint(
        body: Dict[str, Any],
        tenant: TenantConfig = Depends(_authenticate_tenant),
    ) -> Dict[str, Any]:
        if hmac_audit is None:
            raise HTTPException(status_code=503, detail=_blocked_detail("audit.hmac_disabled", "HMAC audit log is not configured"))
        cp = body.get("checkpoint") if isinstance(body.get("checkpoint"), dict) else body
        return hmac_audit.check_checkpoint(cp, tenant.tenant_id)

    @fastapi_app.get("/metrics")
    async def get_metrics(
        _admin: TenantConfig = Depends(_require_admin),
    ) -> PlainTextResponse:
        return PlainTextResponse(content=metrics.render_prometheus(), media_type="text/plain")

    return fastapi_app


app = create_app()

from fastapi.exceptions import RequestValidationError as _LtaReqValErr
from fastapi.responses import JSONResponse as _LtaJsonResp
import math as _lta_math

@app.exception_handler(_LtaReqValErr)
async def _lta_request_validation_handler(request, exc):
    def _clean(o):
        if isinstance(o, float) and not _lta_math.isfinite(o): return str(o)
        if isinstance(o, bytes): return o.decode("utf-8", "replace")
        if isinstance(o, BaseException): return str(o)
        if isinstance(o, dict): return {str(k): _clean(v) for k, v in o.items()}
        if isinstance(o, (list, tuple)): return [_clean(v) for v in o]
        return o
    return _LtaJsonResp(status_code=422, content={"detail": _clean(exc.errors())})
