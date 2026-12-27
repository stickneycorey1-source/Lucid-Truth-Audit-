"""Truvell (v2.4.3) FastAPI enterprise AI security & compliance gateway."""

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
import secrets
import sqlite3
import time
import threading
import unicodedata
import uuid
from urllib.parse import urlsplit
from collections import Counter
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, Dict, List, Literal, Optional, Tuple

import rfc8785

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse, PlainTextResponse
from starlette.concurrency import run_in_threadpool
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from lta.audit_ledger import (
    AuditLedger,
    AuditRecord,
    DuplicateEvidenceIdError,
    ReceiptReplayError,
    compute_config_fingerprint,
    compute_policy_digest,
)
from lta.config import Settings, TenantConfig
from lta.credential_hashing import hash_api_key
from lta.hmac_audit import HmacAuditLog
from lta.database import is_turso_url
from lta.metrics import MetricsRegistry
from lta.policy_engine import PolicyEngine
from lta.providers import UpstreamProviderError, call_upstream
from lta.rate_limiter import RateLimiterUnavailable, SlidingWindowRateLimiter
from lta.public_beta_sessions import RedisPublicBetaSessionStore
from lta.intake import build_intake_router
from app.signed_receipts import ReceiptError, validate_trust_bundle, verify_receipt

logger = logging.getLogger("lta.app")

LTA_VERSION = "2.4.3"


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


class SignedEvidenceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evidence_id: str = Field(..., min_length=1, max_length=128)
    claim: str = Field(..., min_length=1, max_length=4000)
    source_uri: str = Field(..., min_length=1, max_length=2000)
    source_sha256: str = Field(..., pattern=r"^[0-9a-fA-F]{64}$")
    evidence_summary: str = Field(..., min_length=1, max_length=4000)
    evidence_type: str = Field(..., min_length=1, max_length=100)
    rule_id: Optional[str] = Field(default=None, max_length=128)
    rule_version: Optional[str] = Field(default=None, max_length=64)
    rule_definition: Optional[Dict[str, Any]] = None
    evaluator_id: str = Field(..., min_length=1, max_length=128)
    evaluator_version: str = Field(..., min_length=1, max_length=64)
    evaluator_artifact_sha256: str = Field(..., pattern=r"^[0-9a-fA-F]{64}$")
    evaluation_input: Dict[str, Any]
    evaluation_output: Dict[str, Any]
    scoring_configuration: Dict[str, Any]
    signed_receipt: Dict[str, Any]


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


def _reject_duplicate_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("json_duplicate_key")
        result[key] = value
    return result


def _reject_nonstandard_json_constant(value: str) -> None:
    raise ValueError("json_nonstandard_constant")


def _strict_json_loads(raw: str) -> Any:
    return json.loads(
        raw,
        object_pairs_hook=_reject_duplicate_json_pairs,
        parse_constant=_reject_nonstandard_json_constant,
    )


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
    if not db_url or is_turso_url(db_url):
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
    logger.info("Truvell startup complete")
    try:
        yield
    finally:
        if runtime is not None:
            try:
                runtime.audit_ledger.close()
            except Exception as exc:
                logger.warning("Error closing audit ledger during shutdown: %s", exc)
        session_store = getattr(fastapi_app.state, "public_beta_session_store", None)
        if session_store is not None:
            try:
                session_store.close()
            except Exception as exc:
                logger.warning("Error closing Public beta session store: %s", exc)
        logger.info("Truvell shutdown complete")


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



def _lta_sanitize_validation_errors(raw_errors):
    def _clean_val(val):
        if isinstance(val, dict):
            return {str(k): _clean_val(v) for k, v in val.items() if k not in ("input", "ctx")}
        if isinstance(val, (list, tuple)):
            return [_clean_val(v) for v in val]
        return val

    if not isinstance(raw_errors, list):
        return _clean_val(raw_errors)
    cleaned = []
    for item in raw_errors:
        if isinstance(item, dict):
            cleaned.append({str(k): _clean_val(v) for k, v in item.items() if k not in ("input", "ctx")})
        else:
            cleaned.append(_clean_val(item))
    return cleaned

def _evidence_hmac_link(
    hmac_log: Any,
    tenant_id: str,
    entry_hash: str,
    chain_result: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Return only a verified cross-link; absence never implies HMAC coverage."""
    if hmac_log is None:
        return {"status": "unavailable", "covered": False}
    event = hmac_log.find_event(
        tenant_id, "evidence.signed_receipt.accepted", entry_hash
    )
    if event is None:
        return {"status": "missing", "covered": False}
    checkpoint = hmac_log.checkpoint_for_event(tenant_id, int(event["id"]))
    if checkpoint is None:
        return {
            "status": "checkpoint_unavailable",
            "covered": False,
            "event_id": int(event["id"]),
            "event_mac": event["mac"],
        }
    verification = hmac_log.check_checkpoint(
        checkpoint, tenant_id, chain_result=chain_result
    )
    covered = bool(
        verification.get("ok")
        and int(verification.get("verified_through", 0)) >= int(event["id"])
    )
    return {
        "status": "verified" if covered else "verification_failed",
        "covered": covered,
        "primary_entry_hash": entry_hash,
        "event_ref": event["ref"],
        "event_id": int(event["id"]),
        "event_mac": event["mac"],
        "checkpoint": checkpoint,
        "checkpoint_verification": verification,
    }


def _ensure_evidence_hmac_link(
    hmac_log: Any, tenant_id: str, entry_hash: str, audit_id: str
) -> Dict[str, Any]:
    """Idempotently create the HMAC cross-link after primary evidence commits."""
    if hmac_log is None:
        return {"status": "unavailable", "covered": False}
    event = hmac_log.record_once(
        tenant_id,
        "evidence.signed_receipt.accepted",
        entry_hash,
        detail=audit_id,
    )
    # Do not rescan the entire global HMAC chain on every evidence intake.
    # The event is durably appended, but coverage is not asserted until an
    # administrator runs reconciliation, which verifies the chain in batches.
    return {
        "status": "pending_reconciliation",
        "covered": False,
        "primary_entry_hash": entry_hash,
        "event_ref": event["ref"],
        "event_id": int(event["id"]),
        "event_mac": event["mac"],
    }


def create_app(settings: Optional[Settings] = None) -> FastAPI:
    cfg = settings or Settings.from_env()
    policy_engine = PolicyEngine(cfg.policy_dir, require_packs=True)
    # Validate the exact selector used later by request handling. Do not
    # silently skip blank names or validate a normalized value the runtime
    # will not use.
    configured_policy_packs = {
        str(tenant.policy_pack)
        for tenant in cfg.tenants.values()
    }
    missing_policy_packs = sorted(
        pack_name for pack_name in configured_policy_packs
        if pack_name not in policy_engine.packs
    )
    if missing_policy_packs:
        raise ValueError(
            "Configured tenant policy packs are missing: "
            + ", ".join(missing_policy_packs)
        )

    audit_ledger = AuditLedger(cfg.audit_db_url, auth_token=cfg.audit_db_auth_token)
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

        title="Truvell Gateway",
        version=LTA_VERSION,
        docs_url=docs_url,
        redoc_url=redoc_url,
        openapi_url=openapi_url,
        lifespan=_app_lifespan,
    )
    # Require shared sessions only when this deployment actually enables the
    # Public beta capability. The governance API and Business interface must
    # remain startable when Public beta is not configured.
    public_beta_environment = (cfg.environment or "").strip().lower()
    public_beta_enabled = any(
        isinstance(getattr(tenant, "metadata", None), dict)
        and isinstance(tenant.metadata.get("capabilities", []), list)
        and "public_beta" in tenant.metadata.get("capabilities", [])
        for tenant in cfg.tenants.values()
    )
    public_beta_session_ttl = 30 * 60
    public_beta_max_sessions = 256
    public_beta_cookie_name = "truvell_public_session"
    public_beta_allowed_origins: set[str] = set()
    for raw_origin in os.getenv("LTA_PUBLIC_BETA_ALLOWED_ORIGINS", "").split(","):
        candidate_origin = raw_origin.strip()
        if not candidate_origin:
            continue
        try:
            parsed_allowed_origin = urlsplit(candidate_origin)
            # Access .port to reject malformed numeric ports during startup.
            _ = parsed_allowed_origin.port
            valid_allowed_origin = (
                parsed_allowed_origin.scheme.lower() in {"http", "https"}
                and bool(parsed_allowed_origin.hostname)
                and parsed_allowed_origin.username is None
                and parsed_allowed_origin.password is None
                and not parsed_allowed_origin.path
                and not parsed_allowed_origin.query
                and not parsed_allowed_origin.fragment
            )
        except ValueError:
            valid_allowed_origin = False
        if not valid_allowed_origin or candidate_origin == "*":
            raise RuntimeError("LTA_PUBLIC_BETA_ALLOWED_ORIGINS contains an invalid origin")
        normalized_allowed_origin = (
            f"{parsed_allowed_origin.scheme.lower()}://{parsed_allowed_origin.netloc.lower()}"
        )
        if public_beta_environment not in {"test", "testing", "local"} and not normalized_allowed_origin.startswith("https://"):
            raise RuntimeError("Public beta allowed origins must use HTTPS outside local development")
        public_beta_allowed_origins.add(normalized_allowed_origin)
    if public_beta_enabled and not public_beta_allowed_origins:
        raise RuntimeError("Public beta requires at least one valid LTA_PUBLIC_BETA_ALLOWED_ORIGINS entry")
    fastapi_app.state.public_beta_sessions = {}
    fastapi_app.state.public_beta_session_lock = threading.RLock()
    fastapi_app.state.public_beta_session_store = None
    if public_beta_enabled and public_beta_environment not in {"test", "testing", "local"}:
        if not (cfg.redis_url or "").strip():
            raise RuntimeError(
                "Public beta requires LTA_REDIS_URL for a shared Redis-backed session store."
            )
        try:
            fastapi_app.state.public_beta_session_store = RedisPublicBetaSessionStore(
                cfg.redis_url,
                ttl_seconds=public_beta_session_ttl,
                max_sessions=public_beta_max_sessions,
                namespace=public_beta_environment,
            )
            fastapi_app.state.public_beta_session_store.ping()
        except Exception as exc:
            raise RuntimeError(
                "Public beta shared Redis session store is unavailable; startup refused."
            ) from exc

    def _public_beta_capable(tenant: TenantConfig) -> bool:
        metadata = tenant.metadata if isinstance(tenant.metadata, dict) else {}
        capabilities = metadata.get("capabilities", [])
        return isinstance(capabilities, list) and "public_beta" in capabilities

    def _public_beta_is_local_dev() -> bool:
        env_name = (cfg.environment or "").strip().lower()
        return bool(env_name) and env_name in {
            "test",
            "testing",
            "local",
        }

    def _public_beta_request_is_https(request: Request) -> bool:
        # Use the ASGI scheme established by the server's explicitly trusted
        # proxy configuration. Never make a security decision from a raw,
        # client-supplied X-Forwarded-Proto header here.
        return request.url.scheme.lower() == "https"

    def _public_beta_bootstrap_key_is_strong(value: str) -> bool:
        # Require the exact 64-character base64url form emitted by
        # secrets.token_urlsafe(48), then reject low-diversity distributions.
        if re.fullmatch(r"[A-Za-z0-9_-]{64}", value) is None:
            return False
        counts = Counter(value)
        if len(counts) < 24:
            return False
        entropy = -sum(
            (count / len(value)) * math.log2(count / len(value))
            for count in counts.values()
        )
        return entropy >= 4.5

    def _require_same_origin(request: Request) -> None:
        origin = request.headers.get("origin", "").strip()
        try:
            parsed_origin = urlsplit(origin)
            valid_syntax = (
                parsed_origin.scheme.lower() in {"http", "https"}
                and bool(parsed_origin.netloc)
                and parsed_origin.username is None
                and parsed_origin.password is None
                and not parsed_origin.path
                and not parsed_origin.query
                and not parsed_origin.fragment
            )
            normalized_origin = (
                f"{parsed_origin.scheme.lower()}://{parsed_origin.netloc.lower()}"
                if valid_syntax else ""
            )
        except ValueError:
            valid_syntax = False
            normalized_origin = ""

        if not valid_syntax or normalized_origin not in public_beta_allowed_origins:
            raise HTTPException(status_code=403, detail="Cross-origin request rejected")
        if not _public_beta_is_local_dev():
            if parsed_origin.scheme.lower() != "https" or not _public_beta_request_is_https(request):
                raise HTTPException(
                    status_code=400, detail="HTTPS is required for Public beta sessions"
                )

    def _require_https_unless_local_dev(request: Request) -> None:
        if not _public_beta_is_local_dev() and not _public_beta_request_is_https(request):
            raise HTTPException(
                status_code=400, detail="HTTPS is required for Public beta sessions"
            )

    def _public_beta_cookie_secure(request: Request) -> bool:
        # Secure is unconditional outside local development, including when
        # TLS is terminated upstream and the ASGI request scheme is HTTP.
        return request.url.scheme.lower() == "https" or not _public_beta_is_local_dev()

    async def _public_beta_session_tenant(
        request: Request,
        x_csrf_token: Optional[str] = Header(default=None, alias="X-CSRF-Token"),
    ) -> TenantConfig:
        _require_same_origin(request)
        session_id = request.cookies.get(public_beta_cookie_name, "")
        if not session_id:
            raise HTTPException(status_code=401, detail="Public beta session required")
        store = fastapi_app.state.public_beta_session_store
        if store is not None:
            try:
                session = await run_in_threadpool(store.get, session_id)
            except Exception:
                raise HTTPException(status_code=503, detail="Public beta session store unavailable") from None
        else:
            with fastapi_app.state.public_beta_session_lock:
                session = fastapi_app.state.public_beta_sessions.get(session_id)
                if isinstance(session, dict) and float(session.get("expires_at", 0)) <= time.time():
                    fastapi_app.state.public_beta_sessions.pop(session_id, None)
                    session = None
        if not isinstance(session, dict):
            raise HTTPException(status_code=401, detail="Public beta session required or expired")
        expected_csrf = session.get("csrf_token")
        if (
            not isinstance(expected_csrf, str)
            or not expected_csrf
            or not x_csrf_token
            or not hmac.compare_digest(x_csrf_token, expected_csrf)
        ):
            raise HTTPException(status_code=403, detail="CSRF validation failed")
        if store is not None:
            tenant_id = session.get("tenant_id")
            tenant = next(
                (item for item in cfg.tenants.values() if item.tenant_id == tenant_id),
                None,
            )
        else:
            tenant = session.get("tenant")
        tenant_has_scope = tenant is not None and _public_beta_capable(tenant)
        mock_only = tenant_has_scope and str(getattr(tenant, "provider", "")).strip().lower() in {"mock", "stub"}
        if not tenant_has_scope or not mock_only:
            logger.warning(
                "Public beta session rejected: tenant_scope=%s mock_only=%s",
                tenant_has_scope, mock_only,
            )
            if store is not None:
                await run_in_threadpool(store.delete, session_id)
            else:
                with fastapi_app.state.public_beta_session_lock:
                    fastapi_app.state.public_beta_sessions.pop(session_id, None)
            raise HTTPException(status_code=403, detail="Public beta session scope is invalid")
        return tenant

    from fastapi.exceptions import RequestValidationError as _InnerReqValErr
    from fastapi.responses import JSONResponse as _InnerJsonResp

    @fastapi_app.exception_handler(_InnerReqValErr)
    async def _inner_val_handler(request, exc):
        return _InnerJsonResp(
            status_code=422,
            content={"detail": _lta_sanitize_validation_errors(exc.errors())},
        )


    @fastapi_app.middleware("http")
    async def truvell_hdrs(req, call_next):
        r = await call_next(req)
        if "onrender.com" in req.headers.get("host","").lower(): r.headers["X-Robots-Tag"] = "noindex, nofollow"
        else: [r.headers.__delitem__(k) for k in list(r.headers) if k.lower()=="x-robots-tag"]
        r.headers["X-Powered-By"] = "Truvell"
        return r


    # Serve the public landing page and the browser console from the same origin
    # as the API. This keeps dashboard requests same-origin and avoids a stale,
    # separately deployed portal contract.
    public_dir = Path(__file__).resolve().parent.parent / "public"

    @fastapi_app.api_route("/", methods=["GET","HEAD"], include_in_schema=False)
    async def serve_homepage(request: Request) -> FileResponse:
        alternate = {"Link": '</index.md>; rel="alternate"; type="text/markdown"'}
        if "text/markdown" in request.headers.get("accept", "").lower():
            return FileResponse(
                public_dir / "index.md",
                media_type="text/markdown",
                headers={"Link": '<https://truvell.live//>; rel="canonical"'},
            )
        return FileResponse(public_dir / "index.html", media_type="text/html", headers=alternate)

    @fastapi_app.get("/index.md", include_in_schema=False)
    async def serve_homepage_markdown() -> FileResponse:
        return FileResponse(
            public_dir / "index.md",
            media_type="text/markdown",
            headers={"Link": '<https://truvell.live//>; rel="canonical"'},
        )

    @fastapi_app.get("/glossary", include_in_schema=False)
    async def serve_glossary() -> FileResponse:
        return FileResponse(public_dir / "glossary.html", media_type="text/html", headers={"Link": '</glossary.md>; rel="alternate"; type="text/markdown"'})

    @fastapi_app.get("/glossary.md", include_in_schema=False)
    async def serve_glossary_markdown() -> FileResponse:
        return FileResponse(public_dir / "glossary.md", media_type="text/markdown", headers={"Link": '<https://truvell.live//glossary>; rel="canonical"'})

    @fastapi_app.get("/dashboard", include_in_schema=False)
    async def serve_dashboard() -> FileResponse:
        return FileResponse(public_dir / "dashboard.html", media_type="text/html")

    @fastapi_app.get("/public", include_in_schema=False)
    async def serve_truvell_public() -> FileResponse:
        return FileResponse(
            public_dir / "truvell-public.html",
            media_type="text/html",
            headers={
                "Cache-Control": "no-store",
                "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
                "Referrer-Policy": "no-referrer",
            },
        )

    @fastapi_app.get("/truvell-public.js", include_in_schema=False)
    async def serve_truvell_public_script() -> FileResponse:
        return FileResponse(
            public_dir / "truvell-public.js",
            media_type="application/javascript",
            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
        )

    @fastapi_app.get("/simulator", include_in_schema=False)
    async def serve_business_simulator() -> FileResponse:
        return FileResponse(public_dir / "simulator.html", media_type="text/html")

    @fastapi_app.get("/simulator.js", include_in_schema=False)
    async def serve_business_simulator_script() -> FileResponse:
        return FileResponse(public_dir / "simulator.js", media_type="application/javascript")

    @fastapi_app.get("/simulator-engine.js", include_in_schema=False)
    async def serve_business_simulator_engine() -> FileResponse:
        return FileResponse(public_dir / "simulator-engine.js", media_type="application/javascript")

    @fastapi_app.get("/dashboard.js", include_in_schema=False)
    async def serve_dashboard_script() -> FileResponse:
        return FileResponse(public_dir / "dashboard.js", media_type="application/javascript")

    @fastapi_app.get("/intake.js", include_in_schema=False)
    async def serve_intake_script() -> FileResponse:
        return FileResponse(public_dir / "intake.js", media_type="application/javascript")
    # Public machine-readable project context for search engines and AI agents.
    @fastapi_app.get("/llms.txt", include_in_schema=False)
    async def serve_llms_txt() -> FileResponse:
        return FileResponse(public_dir / "llms.txt", media_type="text/plain")

    @fastapi_app.get("/llms-full.txt", include_in_schema=False)
    async def serve_llms_full_txt() -> FileResponse:
        return FileResponse(public_dir / "llms-full.txt", media_type="text/plain")

    @fastapi_app.get("/robots.txt", include_in_schema=False)
    async def serve_robots_txt() -> FileResponse:
        return FileResponse(public_dir / "robots.txt", media_type="text/plain")

    @fastapi_app.get("/sitemap.xml", include_in_schema=False)
    async def serve_sitemap_xml() -> FileResponse:
        return FileResponse(public_dir / "sitemap.xml", media_type="application/xml")

    @fastapi_app.get("/sitemap.md", include_in_schema=False)
    async def serve_sitemap_md() -> FileResponse:
        return FileResponse(public_dir / "sitemap.md", media_type="text/markdown")

    @fastapi_app.get("/AGENTS.md", include_in_schema=False)
    async def serve_agents_md() -> FileResponse:
        return FileResponse(public_dir / "AGENTS.md", media_type="text/markdown")


    fastapi_app.state.lta_runtime = runtime
    fastapi_app.state.audit_ledger = audit_ledger
    fastapi_app.state.ledger = audit_ledger
    fastapi_app.state.rate_limiter = rate_limiter
    fastapi_app.state.auth_fail_limiter = auth_fail_limiter
    hmac_configured = bool(cfg.audit_hmac_key)
    hmac_audit = None
    if hmac_configured:
        try:
            hmac_audit = HmacAuditLog(
                cfg.hmac_audit_db_path,
                cfg.audit_hmac_key,
                auth_token=cfg.hmac_audit_db_auth_token,
                verification_keys=cfg.audit_hmac_verification_keys,
            )
        except Exception as exc:
            logger.error("Failed to initialize HMAC audit log: %s", type(exc).__name__)
            if is_turso_url(cfg.hmac_audit_db_path):
                raise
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
            fallback_version=LTA_VERSION,
        )
        config_fp = compute_config_fingerprint(
            gateway_version=LTA_VERSION,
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
                    "gateway_version": LTA_VERSION,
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

        async def _reject_auth(vector: str, message: str) -> None:
            ip = _client_ip(request)
            try:
                decision = await run_in_threadpool(
                    auth_fail_limiter.check, f"auth_fail:{ip}", auth_fail_limit_rpm
                )
            except RateLimiterUnavailable:
                raise HTTPException(
                    status_code=503,
                    detail=_blocked_detail("resilience.rate_limiter_unavailable", "Rate limiting is temporarily unavailable"),
                )
            allowed_auth, rem_auth = decision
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
            await _reject_auth("auth.missing_credentials", "Missing API credentials")
        tenant = cfg.authenticate(token)
        if tenant is None:
            await _reject_auth("auth.invalid_credentials", "Invalid API credentials")

        try:
            decision = await run_in_threadpool(rate_limiter.check, tenant.tenant_id, tenant.rate_limit_rpm)
        except RateLimiterUnavailable:
            raise HTTPException(
                status_code=503,
                detail=_blocked_detail("resilience.rate_limiter_unavailable", "Rate limiting is temporarily unavailable"),
            )
        allowed, remaining = decision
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
            if cfg.api_key_pepper is None:
                raise HTTPException(
                    status_code=503,
                    detail=_blocked_detail("auth.unconfigured", "Shadow authentication is not configured"),
                )
            try:
                expected_digest = hash_api_key(shadow_key, cfg.api_key_pepper)
                presented_digest = hash_api_key(token, cfg.api_key_pepper)
            except ValueError:
                raise HTTPException(
                    status_code=503,
                    detail=_blocked_detail("auth.unconfigured", "Shadow authentication is not configured"),
                ) from None
            if hmac.compare_digest(presented_digest, expected_digest):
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

    inquiry_db_path = os.getenv("LTA_INQUIRY_DB_PATH", "").strip()
    if not inquiry_db_path:
        audit_url = str(cfg.audit_db_url or "")
        if audit_url.startswith("sqlite:///"):
            audit_path = audit_url[len("sqlite:///"):]
            if audit_path and audit_path != ":memory:":
                inquiry_db_path = str(Path(audit_path).parent / "lta_inquiries.db")
        if not inquiry_db_path:
            inquiry_db_path = "./lta_inquiries.db"
    intake_rate_limiter = SlidingWindowRateLimiter(redis_url=cfg.redis_url)
    fastapi_app.include_router(build_intake_router(inquiry_db_path, _require_admin, intake_rate_limiter))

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

        # Bind write-ahead evidence to the exact sanitized messages dispatched
        # to the provider, not the original pre-redaction request payload.
        sanitized_payload_digest = hashlib.sha256(
            json.dumps(
                sanitized_messages,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
        ).hexdigest()

        # Durable write-ahead audit marker: provider execution is forbidden
        # unless the intent to execute has first been committed to the audit ledger.
        try:
            audit_ledger.record(
                tenant_id=tenant.tenant_id,
                endpoint=endpoint,
                event_type="gateway.provider_execution",
                policy_pack=policy_name,
                provider=provider_name,
                action="EXECUTE_PENDING",
                http_status=102,
                vector="audit.provider_execution_pending",
                redactions=sorted(set(input_redactions)),
                raw_payload_for_digest=sanitized_payload_digest,
                latency_ms=round((time.perf_counter() - started) * 1000.0, 2),
                policy_version=policy_version,
                policy_sha256=policy_sha256,
                config_fingerprint=config_fp,
                request_id=request.state.request_id,
            )
        except Exception as exc:
            # Do not disclose database details or permit a provider side effect
            # when the required pre-execution audit record cannot be committed.
            logger.error(
                "Pre-execution audit write failed; provider call denied (%s)",
                type(exc).__name__,
            )
            raise HTTPException(
                status_code=503,
                detail=_blocked_detail(
                    "audit.pre_execution_unavailable",
                    "Required audit persistence is unavailable; provider execution was denied",
                ),
            ) from exc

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

    @fastapi_app.api_route("/healthz", methods=["GET","HEAD"])
    async def healthz() -> Dict[str, Any]:
        packs = policy_engine.list_packs()
        return {
            "status": "ok",
            "service": "lucid-truth-audit",
            "version": LTA_VERSION,
            "policies_loaded": len(packs),
        }

    @fastapi_app.api_route("/readyz", methods=["GET","HEAD"])
    async def readyz(response: Response) -> Dict[str, Any]:
        ledger_ok = await run_in_threadpool(audit_ledger.ping)
        hmac_configured = bool(cfg.audit_hmac_key) or is_turso_url(cfg.hmac_audit_db_path)
        hmac_audit_ok = (
            bool(hmac_audit and await run_in_threadpool(hmac_audit.ping))
            if hmac_configured
            else True
        )
        packs = policy_engine.list_packs()
        rate_limiter_shared = rate_limiter.uses_shared_backend
        try:
            rate_limiter_ok = await run_in_threadpool(rate_limiter.ping)
        except RateLimiterUnavailable:
            rate_limiter_ok = False

        ready = bool(ledger_ok and hmac_audit_ok and packs and rate_limiter_ok)
        if not ready:
            response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return {
            "ready": ready,
            "database_ok": ledger_ok,
            "ledger_ok": ledger_ok,
            "hmac_audit_ok": hmac_audit_ok,
            "rate_limiter_ok": rate_limiter_ok,
            "rate_limiter_shared": rate_limiter_shared,
            "policies_loaded": len(packs),
            "version": LTA_VERSION,
        }

    @fastapi_app.get("/v1/policies")
    async def list_policies(
        tenant: TenantConfig = Depends(_authenticate_tenant),
    ) -> Dict[str, Any]:
        # Do not disclose internal tenant identity or provider configuration.
        return {"policies": policy_engine.list_packs()}

    async def _authenticate_public_beta_bootstrap(
        request: Request,
        x_public_beta_key: Optional[str] = Header(default=None, alias="X-Public-Beta-Key"),
    ) -> TenantConfig:
        _require_same_origin(request)
        _require_https_unless_local_dev(request)
        configured_key = os.getenv("LTA_PUBLIC_BETA_BOOTSTRAP_KEY") or ""
        if not _public_beta_bootstrap_key_is_strong(configured_key):
            raise HTTPException(status_code=503, detail="Public beta bootstrap is not configured")
        candidate = (x_public_beta_key or "").strip()
        if not candidate or not hmac.compare_digest(candidate, configured_key):
            try:
                allowed, remaining = await run_in_threadpool(
                    auth_fail_limiter.check,
                    f"public_beta_bootstrap_fail:{_client_ip(request)}",
                    auth_fail_limit_rpm,
                )
            except RateLimiterUnavailable:
                raise HTTPException(status_code=503, detail="Authentication rate limiting is unavailable") from None
            if not allowed:
                raise HTTPException(status_code=429, detail="Too many failed beta access attempts", headers={"X-RateLimit-Remaining": str(max(0, remaining))})
            raise HTTPException(status_code=403, detail="Public beta access was not accepted")

        eligible = [tenant for tenant in cfg.tenants.values() if _public_beta_capable(tenant)]
        if not eligible:
            raise HTTPException(status_code=403, detail="Public beta capability is not enabled")
        if len(eligible) != 1:
            raise HTTPException(status_code=503, detail="Public beta tenant configuration is ambiguous")
        tenant = eligible[0]
        if tenant.provider.strip().lower() not in {"mock", "stub"}:
            raise HTTPException(status_code=403, detail="Public beta is restricted to the mock provider")
        try:
            allowed, remaining = await run_in_threadpool(
                rate_limiter.check,
                f"public_beta_bootstrap:{tenant.tenant_id}",
                tenant.rate_limit_rpm,
            )
        except RateLimiterUnavailable:
            raise HTTPException(status_code=503, detail="Tenant rate limiting is unavailable") from None
        request.state.rate_limit_remaining = remaining
        if not allowed:
            raise HTTPException(status_code=429, detail="Public beta rate limit exceeded", headers={"X-RateLimit-Remaining": str(max(0, remaining))})
        return tenant

    @fastapi_app.post("/api/public/session")
    async def create_public_beta_session(
        request: Request,
        response: Response,
        tenant: TenantConfig = Depends(_authenticate_public_beta_bootstrap),
    ) -> Dict[str, Any]:
        """Exchange the separate, limited bootstrap key for a scoped session."""
        # Revoke any prior browser session before issuing a replacement.
        prior_id = request.cookies.get(public_beta_cookie_name, "")
        session_id = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(32)
        store = fastapi_app.state.public_beta_session_store
        if store is not None:
            try:
                if prior_id:
                    await run_in_threadpool(store.delete, prior_id)
                created = await run_in_threadpool(
                    store.create, session_id, tenant.tenant_id, csrf_token
                )
            except Exception:
                raise HTTPException(status_code=503, detail="Public beta session store unavailable") from None
            if not created:
                raise HTTPException(status_code=503, detail="Public beta session capacity reached")
        else:
            now = time.time()
            sessions = fastapi_app.state.public_beta_sessions
            with fastapi_app.state.public_beta_session_lock:
                if prior_id:
                    sessions.pop(prior_id, None)
                for token, item in list(sessions.items()):
                    if not isinstance(item, dict) or float(item.get("expires_at", 0)) <= now:
                        sessions.pop(token, None)
                if len(sessions) >= public_beta_max_sessions:
                    raise HTTPException(status_code=503, detail="Public beta session capacity reached")
                sessions[session_id] = {
                    "tenant": tenant,
                    "csrf_token": csrf_token,
                    "expires_at": now + public_beta_session_ttl,
                }
        response.set_cookie(
            key=public_beta_cookie_name,
            value=session_id,
            max_age=public_beta_session_ttl,
            httponly=True,
            secure=_public_beta_cookie_secure(request),
            samesite="strict",
            path="/api/public",
        )
        response.headers["Cache-Control"] = "no-store"
        return {"csrf_token": csrf_token, "expires_in": public_beta_session_ttl}

    @fastapi_app.delete("/api/public/session")
    async def delete_public_beta_session(
        request: Request,
        response: Response,
        _tenant: TenantConfig = Depends(_public_beta_session_tenant),
    ) -> Dict[str, str]:
        session_id = request.cookies.get(public_beta_cookie_name, "")
        store = fastapi_app.state.public_beta_session_store
        try:
            if store is not None:
                await run_in_threadpool(store.delete, session_id)
            else:
                with fastapi_app.state.public_beta_session_lock:
                    fastapi_app.state.public_beta_sessions.pop(session_id, None)
        except Exception:
            raise HTTPException(status_code=503, detail="Public beta session store unavailable") from None
        response.delete_cookie(
            key=public_beta_cookie_name,
            path="/api/public",
            httponly=True,
            secure=_public_beta_cookie_secure(request),
            samesite="strict",
        )
        response.headers["Cache-Control"] = "no-store"
        return {"status": "disconnected"}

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

    @fastapi_app.post("/api/public/chat")
    async def truvell_public_chat(
        body: OpenAIChatCompletionRequest,
        request: Request,
        response: Response,
        tenant: TenantConfig = Depends(_public_beta_session_tenant),
    ) -> Dict[str, Any]:
        """Run Public beta requests through a scoped, cookie-backed mock session."""
        try:
            allowed, remaining = await run_in_threadpool(
                rate_limiter.check,
                f"public_beta_chat:{tenant.tenant_id}",
                tenant.rate_limit_rpm,
            )
        except RateLimiterUnavailable:
            raise HTTPException(
                status_code=503, detail="Tenant rate limiting is unavailable"
            ) from None
        request.state.rate_limit_remaining = remaining
        if not allowed:
            raise HTTPException(
                status_code=429,
                detail="Public beta rate limit exceeded",
                headers={"X-RateLimit-Remaining": str(max(0, remaining))},
            )
        if (
            body.model != "lta-public-mock"
            or len(body.messages) != 1
            or body.messages[0].role != "user"
            or len(body.messages[0].content) > 4000
        ):
            raise HTTPException(status_code=422, detail="Public beta accepts one user message up to 4,000 characters")
        msgs = [{"role": "user", "content": body.messages[0].content}]
        return await _run_pipeline(
            request=request,
            response=response,
            tenant=tenant,
            endpoint="/api/public/chat",
            messages=msgs,
            model=body.model,
            temperature=body.temperature,
            max_tokens=body.max_tokens,
            metadata=body.metadata,
            x_lta_policy=None,
            x_lta_provider=None,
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

    @fastapi_app.post("/v1/evidence", status_code=status.HTTP_201_CREATED)
    async def create_signed_evidence(
        request: Request,
        tenant: TenantConfig = Depends(_authenticate_tenant),
    ) -> Dict[str, Any]:
        try:
            raw_body = await request.body()
            if len(raw_body) > MAX_BODY_BYTES:
                raise HTTPException(status_code=413, detail="evidence_request_too_large")
            body_text = raw_body.decode("utf-8", errors="strict")
            body_data = _strict_json_loads(body_text)
            if not isinstance(body_data, dict):
                raise ValueError("evidence_request_root_invalid")
            body = SignedEvidenceRequest.model_validate(body_data)
        except HTTPException:
            raise
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, ValidationError, RecursionError) as exc:
            raise HTTPException(status_code=422, detail="invalid_evidence_request") from exc

        if body.evidence_id != body.evidence_id.strip():
            raise HTTPException(status_code=422, detail="evidence_id_must_not_contain_outer_whitespace")
        for field_name, submitted_value in (
            ("claim", body.claim),
            ("source_uri", body.source_uri),
            ("evidence_summary", body.evidence_summary),
            ("evidence_type", body.evidence_type),
        ):
            if body.evaluation_input.get(field_name) != submitted_value:
                raise HTTPException(
                    status_code=422,
                    detail=f"{field_name}_not_bound_to_evaluation_input",
                )
        if body.rule_definition is None:
            if body.rule_id is not None or body.rule_version is not None:
                raise HTTPException(status_code=422, detail="rule_metadata_requires_signed_rule_definition")
        elif (
            body.rule_id is None
            or body.rule_version is None
            or body.rule_definition.get("rule_id") != body.rule_id
            or body.rule_definition.get("rule_version") != body.rule_version
        ):
            raise HTTPException(status_code=422, detail="rule_metadata_not_bound_to_rule_definition")

        trust_raw = os.getenv("LTA_SIGNED_RECEIPT_TRUST_BUNDLE_JSON", "").strip()
        if not trust_raw:
            raise HTTPException(status_code=503, detail="signed_receipt_trust_bundle_unavailable")
        try:
            if len(trust_raw.encode("utf-8")) > 64 * 1024:
                raise ValueError("trust_bundle_too_large")
            trust_bundle = validate_trust_bundle(_strict_json_loads(trust_raw))
        except Exception as exc:
            logger.error("signed_receipt_trust_bundle_invalid")
            raise HTTPException(status_code=503, detail="signed_receipt_trust_bundle_invalid") from exc

        try:
            digest = lambda value: hashlib.sha256(rfc8785.dumps(value)).hexdigest()
            expected_binding = {
                "tenant_id": tenant.tenant_id,
                "evidence_id": body.evidence_id,
                "evaluator_id": body.evaluator_id,
                "evaluator_artifact_sha256": body.evaluator_artifact_sha256.lower(),
                "evaluation_input_sha256": digest(body.evaluation_input),
                "evaluation_output_sha256": digest(body.evaluation_output),
                "scoring_configuration_sha256": digest(body.scoring_configuration),
                "source_sha256": body.source_sha256.lower(),
                "rule_definition_sha256": (
                    digest(body.rule_definition) if body.rule_definition is not None else None
                ),
            }
            verification = verify_receipt(
                body.signed_receipt,
                trust_bundle,
                expected_binding=expected_binding,
            )
            receipt_body = body.signed_receipt["body"]
            receipt_nonce = (
                receipt_body["issuer"],
                receipt_body["key_id"],
                receipt_body["nonce"],
            )
        except ReceiptError as exc:
            raise HTTPException(status_code=422, detail="signed_receipt_rejected") from exc
        except (UnicodeEncodeError, ValueError, TypeError, KeyError, OverflowError) as exc:
            raise HTTPException(status_code=422, detail="signed_receipt_rejected") from exc
        except Exception as exc:
            logger.exception("signed_receipt_verification_unavailable")
            raise HTTPException(status_code=503, detail="signed_receipt_verification_unavailable") from exc

        verification["replay_protection"] = (
            "shared_turso_primary_ledger"
            if is_turso_url(cfg.audit_db_url)
            else "single_configured_audit_database"
        )
        record_payload = {
            "evidence_id": body.evidence_id,
            "claim": body.claim,
            "source_uri": body.source_uri,
            "source_sha256": body.source_sha256.lower(),
            "evidence_summary": body.evidence_summary,
            "evidence_type": body.evidence_type,
            "rule_id": body.rule_id,
            "rule_version": body.rule_version,
            "rule_definition": body.rule_definition,
            "evaluator_id": body.evaluator_id,
            "evaluator_version": body.evaluator_version,
            "evaluator_version_assurance": "caller_supplied_unverified",
            "evaluator_artifact_sha256": body.evaluator_artifact_sha256.lower(),
            "evaluation_input": body.evaluation_input,
            "evaluation_output": body.evaluation_output,
            "scoring_configuration": body.scoring_configuration,
            "signed_receipt": body.signed_receipt,
            "signed_receipt_verification": verification,
        }
        try:
            record = await run_in_threadpool(
                audit_ledger.record,
                tenant_id=tenant.tenant_id,
                endpoint="/v1/evidence",
                event_type="evidence.signed_receipt.accepted",
                action="ACCEPTED",
                provider="signed_evaluator",
                policy_version="signed-receipt-v1",
                payload=record_payload,
                prefix="lta-evidence",
                receipt_nonce=receipt_nonce,
                evidence_id=body.evidence_id,
            )
        except DuplicateEvidenceIdError as exc:
            raise HTTPException(status_code=409, detail="duplicate_evidence_id") from exc
        except ReceiptReplayError as exc:
            raise HTTPException(status_code=409, detail="signed_receipt_replay") from exc
        except Exception as exc:
            logger.exception("signed_evidence_persistence_unavailable")
            raise HTTPException(status_code=503, detail="signed_evidence_persistence_unavailable") from exc

        # The primary receipt is already committed. A secondary failure must
        # not invite a client retry that would collide with the consumed nonce.
        try:
            hmac_linkage = await run_in_threadpool(
                _ensure_evidence_hmac_link,
                hmac_audit,
                tenant.tenant_id,
                record.entry_hash,
                record.audit_id,
            )
        except Exception as exc:
            logger.warning(
                "signed_evidence_hmac_link_pending: %s", type(exc).__name__
            )
            hmac_linkage = {"status": "pending_reconciliation", "covered": False}

        return {
            "status": "accepted",
            "tenant_id": tenant.tenant_id,
            "evidence_id": body.evidence_id,
            "audit_id": record.audit_id,
            "seq_id": record.seq_id,
            "entry_hash": record.entry_hash,
            "signed_receipt_verification": verification,
            "hmac_linkage": hmac_linkage,
        }

    @fastapi_app.get("/v1/evidence")
    async def list_signed_evidence(
        limit: int = Query(default=100, ge=1, le=500),
        tenant: TenantConfig = Depends(_authenticate_tenant),
    ) -> Dict[str, Any]:
        events = await run_in_threadpool(
            audit_ledger.list_events,
            tenant_id=tenant.tenant_id,
            endpoint="/v1/evidence",
            event_type="evidence.signed_receipt.accepted",
            limit=limit,
        )
        return {
            "tenant_id": tenant.tenant_id,
            "records": [
                {
                    "audit_id": event["audit_id"],
                    "seq_id": event["seq_id"],
                    "created_at": event["timestamp"],
                    "entry_hash": event["entry_hash"],
                    "payload": event["payload"],
                }
                for event in events
            ],
        }

    @fastapi_app.get("/v1/evidence/verify")
    async def verify_signed_evidence_ledger(
        response: Response,
        _admin: TenantConfig = Depends(_require_admin),
    ) -> Dict[str, Any]:
        valid, checked, broken = await run_in_threadpool(audit_ledger.verify_chain)
        hmac_result = None
        if hmac_audit is not None:
            hmac_result = await run_in_threadpool(hmac_audit.verify)
        hmac_valid = (
            bool(hmac_result.get("ok"))
            if hmac_result is not None
            else (False if hmac_configured else None)
        )
        overall_ok = bool(valid and (hmac_valid is not False))
        if not overall_ok:
            response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return {
            "ok": overall_ok,
            "chain_valid": bool(valid),
            "records_checked": int(checked),
            "first_broken_record": broken,
            "primary_chain": {
                "valid": bool(valid),
                "records_checked": int(checked),
                "first_broken_record": broken,
            },
            "secondary_hmac_chain": {
                "configured": hmac_configured,
                "valid": hmac_valid,
                "records_checked": None if hmac_result is None else int(hmac_result.get("checked", 0)),
                "first_broken_record": None if hmac_result is None else hmac_result.get("broken_at"),
                "reason": ("initialization_failed" if hmac_configured and hmac_result is None else (None if hmac_result is None else hmac_result.get("reason"))),
            },
            "verification_scope": "independent_primary_and_secondary_chain_integrity",
            "claim_truth_verified": False,
        }

    @fastapi_app.get("/v1/evidence/export")
    async def export_signed_evidence(
        tenant_id: Optional[str] = Query(default=None),
        _admin: TenantConfig = Depends(_require_admin),
    ) -> PlainTextResponse:
        events = []
        before_seq_id = None
        while True:
            page = await run_in_threadpool(
                audit_ledger.list_events,
                tenant_id=tenant_id,
                endpoint="/v1/evidence",
                event_type="evidence.signed_receipt.accepted",
                limit=1000,
                before_seq_id=before_seq_id,
            )
            if not page:
                break
            events.extend(page)
            if len(page) < 1000:
                break
            next_cursor = min(int(event["seq_id"]) for event in page) - 1
            if next_cursor <= 0:
                break
            before_seq_id = next_cursor
        exported = []
        hmac_chain_result = None
        hmac_verification_unavailable = False
        if hmac_audit is not None:
            try:
                hmac_chain_result = await run_in_threadpool(hmac_audit.verify)
            except Exception as exc:
                hmac_verification_unavailable = True
                logger.warning(
                    "signed_evidence_hmac_export_chain_verification_failed: %s",
                    type(exc).__name__,
                )
        for event in events:
            item = dict(event)
            if hmac_verification_unavailable:
                item["hmac_linkage"] = {
                    "status": "verification_unavailable",
                    "covered": False,
                }
                exported.append(item)
                continue
            try:
                item["hmac_linkage"] = await run_in_threadpool(
                    _evidence_hmac_link,
                    hmac_audit,
                    str(event["tenant_id"]),
                    str(event["entry_hash"]),
                    hmac_chain_result,
                )
            except Exception as exc:
                logger.warning(
                    "signed_evidence_hmac_export_verification_failed: %s",
                    type(exc).__name__,
                )
                item["hmac_linkage"] = {
                    "status": "verification_unavailable",
                    "covered": False,
                }
            exported.append(item)
        lines = [
            json.dumps(event, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
            for event in exported
        ]
        return PlainTextResponse(content="\n".join(lines), media_type="application/x-ndjson")

    @fastapi_app.post("/v1/evidence/hmac/reconcile")
    async def reconcile_signed_evidence_hmac_links(
        tenant_id: Optional[str] = Query(default=None),
        limit: int = Query(default=500, ge=1, le=1000),
        before_seq_id: Optional[int] = Query(default=None, ge=1),
        _admin: TenantConfig = Depends(_require_admin),
    ) -> Dict[str, Any]:
        """Repair missing secondary links without changing committed primary evidence."""
        if hmac_audit is None:
            raise HTTPException(
                status_code=503,
                detail="hmac_audit_unavailable",
            )
        primary_valid, _primary_checked, primary_broken = await run_in_threadpool(
            audit_ledger.verify_chain
        )
        if not primary_valid:
            logger.error(
                "signed_evidence_reconcile_primary_chain_invalid: broken=%s",
                primary_broken,
            )
            raise HTTPException(
                status_code=503,
                detail="primary_evidence_ledger_unverified",
            )
        events = await run_in_threadpool(
            audit_ledger.list_events,
            tenant_id=tenant_id,
            endpoint="/v1/evidence",
            event_type="evidence.signed_receipt.accepted",
            limit=limit,
            before_seq_id=before_seq_id,
        )
        failed_hashes = set()
        for event in events:
            try:
                await run_in_threadpool(
                    hmac_audit.record_once,
                    str(event["tenant_id"]),
                    "evidence.signed_receipt.accepted",
                    str(event["entry_hash"]),
                    detail=str(event["audit_id"]),
                )
            except Exception as exc:
                logger.warning(
                    "signed_evidence_hmac_reconcile_write_failed: %s",
                    type(exc).__name__,
                )
                failed_hashes.add(str(event["entry_hash"]))

        # One full-chain verification is shared across the batch. Re-verifying
        # the entire prefix separately for every exported record is quadratic.
        try:
            chain_result = await run_in_threadpool(hmac_audit.verify)
        except Exception as exc:
            logger.warning(
                "signed_evidence_hmac_reconcile_chain_verification_failed: %s",
                type(exc).__name__,
            )
            next_cursor = (
                min(int(event["seq_id"]) for event in events) - 1
                if len(events) == limit
                else None
            )
            return {
                "primary_records_scanned": len(events),
                "hmac_links_verified": 0,
                "hmac_links_pending": len(events),
                "next_before_seq_id": next_cursor,
                "recovery_complete": next_cursor is None,
                "verification_unavailable": True,
                "idempotent": True,
                "claim_truth_verified": False,
            }
        linked = 0
        failed = len(failed_hashes)
        for event in events:
            if str(event["entry_hash"]) in failed_hashes:
                continue
            try:
                result = await run_in_threadpool(
                    _evidence_hmac_link,
                    hmac_audit,
                    str(event["tenant_id"]),
                    str(event["entry_hash"]),
                    chain_result,
                )
                if result.get("covered"):
                    linked += 1
                else:
                    failed += 1
            except Exception as exc:
                logger.warning(
                    "signed_evidence_hmac_reconcile_verify_failed: %s",
                    type(exc).__name__,
                )
                failed += 1
        next_cursor = (
            min(int(event["seq_id"]) for event in events) - 1
            if len(events) == limit
            else None
        )
        return {
            "primary_records_scanned": len(events),
            "hmac_links_verified": linked,
            "hmac_links_pending": failed,
            "next_before_seq_id": next_cursor,
            "recovery_complete": next_cursor is None,
            "idempotent": True,
            "claim_truth_verified": False,
        }

    @fastapi_app.get("/v1/audit/storage/diagnostics")
    async def audit_storage_diagnostics(
        response: Response,
        _admin: TenantConfig = Depends(_require_admin),
    ) -> Dict[str, Any]:
        """Admin-only, secret-free check of configured audit backends and integrity."""
        ledger_backend = "turso" if is_turso_url(cfg.audit_db_url) else (
            "sqlite" if str(cfg.audit_db_url or "").lower().startswith("sqlite:") else "unknown"
        )
        ledger_connected = await run_in_threadpool(audit_ledger.ping)
        ledger_valid = False
        ledger_entries = 0
        try:
            raw_ledger_result = await run_in_threadpool(audit_ledger.verify_chain)
            ledger_valid, ledger_entries, _ = _unpack_verify_result(raw_ledger_result)
        except Exception as exc:
            logger.warning("Audit storage diagnostic ledger verification failed: %s", type(exc).__name__)

        hmac_configured = hmac_audit is not None
        hmac_backend = (
            "turso" if is_turso_url(cfg.hmac_audit_db_path) else
            ("sqlite" if cfg.hmac_audit_db_path else "unconfigured")
        )
        hmac_connected = None
        hmac_valid = None
        hmac_entries = None
        if hmac_audit is not None:
            try:
                hmac_connected = await run_in_threadpool(hmac_audit.ping)
                hmac_result = await run_in_threadpool(hmac_audit.verify)
                hmac_valid = bool(hmac_result.get("ok"))
                hmac_entries = int(hmac_result.get("checked", 0))
            except Exception as exc:
                logger.warning("Audit storage diagnostic HMAC verification failed: %s", type(exc).__name__)
                hmac_connected = False
                hmac_valid = False
                hmac_entries = 0

        ok = bool(ledger_connected and ledger_valid and (
            not hmac_configured or (hmac_connected and hmac_valid)
        ))
        if not ok:
            response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return {
            "ok": ok,
            "ledger": {
                "backend": ledger_backend,
                "connected": bool(ledger_connected),
                "chain_valid": bool(ledger_valid),
                "entries_checked": int(ledger_entries),
            },
            "hmac": {
                "configured": hmac_configured,
                "backend": hmac_backend,
                "connected": hmac_connected,
                "chain_valid": hmac_valid,
                "entries_checked": hmac_entries,
            },
        }

    @fastapi_app.get("/v1/audit/verify")
    async def verify_audit(
        _admin: TenantConfig = Depends(_require_admin),
    ) -> Dict[str, Any]:
        raw_ledger_result = await run_in_threadpool(audit_ledger.verify_chain)
        ledger_valid, total_entries, broken_seq = _unpack_verify_result(raw_ledger_result)
        tampered, sqlite_broken_seq = await run_in_threadpool(_inspect_sqlite_chain, cfg.audit_db_url)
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
    # F-13: Strip 'input' and 'ctx' so caller prompts/PII/secrets are never echoed in 422 responses.
    sanitized_errors = []
    for err in exc.errors():
        if isinstance(err, dict):
            sanitized_errors.append(
                {str(k): _clean(v) for k, v in err.items() if k not in ("input", "ctx")}
            )
        else:
            sanitized_errors.append(_clean(err))
    return _LtaJsonResp(status_code=422, content={"detail": sanitized_errors})


@app.api_route("/", methods=["GET", "HEAD"], include_in_schema=False)
async def truvell_root():
    return {
        "service": "Truvell",
        "status": "operational",
        "docs": "/docs",
        "openapi": "/openapi.json",
        "readiness": "/readyz",
    }
