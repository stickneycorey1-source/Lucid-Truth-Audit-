from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import time
import uuid
from datetime import datetime, timezone
from typing import Final

from fastapi import APIRouter, Depends, Header, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.sanitizer import HomoglyphFinding, InputSanitizer
from lta.credential_hashing import hash_api_key, load_api_key_pepper

logger = logging.getLogger("lucid_truth_audit.shadow")

router = APIRouter(prefix="/v1/shadow", tags=["shadow-mode"])

_sanitizer: Final[InputSanitizer] = InputSanitizer(preferred_aliases=["LATIN"])

MAX_METADATA_KEYS: Final[int] = 20
MAX_METADATA_KEY_LEN: Final[int] = 64
MAX_METADATA_VAL_LEN: Final[int] = 256


def _hash_api_key(raw_key: str, pepper: bytes | None = None) -> str:
    return hash_api_key(raw_key, pepper)


def _load_tenant_key_map() -> dict[str, str]:
    raw_env = os.getenv("LTA_TENANT_KEYS", "").strip()
    if not raw_env:
        return {}
    try:
        parsed = json.loads(raw_env)
    except json.JSONDecodeError:
        logger.error("shadow.configuration_error invalid_lta_tenant_keys_json")
        return {}

    if not isinstance(parsed, dict):
        logger.error("shadow.configuration_error lta_tenant_keys_not_object")
        return {}

    try:
        pepper = load_api_key_pepper()
    except ValueError:
        logger.error("shadow.configuration_error missing_or_invalid_api_key_pepper")
        return {}

    key_map: dict[str, str] = {}
    for tenant_id, api_key in parsed.items():
        if (
            isinstance(tenant_id, str)
            and isinstance(api_key, str)
            and tenant_id.strip()
            and api_key.strip()
        ):
            key_map[_hash_api_key(api_key.strip(), pepper)] = tenant_id.strip()
    return key_map


def extract_bearer_token(authorization: str | None) -> str | None:
    if not authorization:
        return None
    parts = authorization.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    return token or None


def verify_tenant_api_key(
    authorization: str | None = Header(default=None),
) -> str:
    tenant_map = _load_tenant_key_map()
    if not tenant_map:
        logger.error("shadow.configuration_error missing_tenant_keys")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Shadow authentication is not configured.",
        )

    raw_token = extract_bearer_token(authorization)
    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or malformed Bearer token.",
        )

    try:
        presented_hash = _hash_api_key(raw_token, load_api_key_pepper())
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Shadow authentication is not configured.",
        ) from None
    matched_tenant: str | None = None
    for stored_hash, tenant_id in tenant_map.items():
        if hmac.compare_digest(presented_hash, stored_hash):
            matched_tenant = tenant_id

    if matched_tenant is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid tenant API key.",
        )

    return matched_tenant


class ShadowIngestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    prompt: str = Field(..., min_length=1, max_length=100_000)
    request_id: str | None = Field(
        default=None, max_length=128, description="Client-side correlation ID."
    )
    model_target: str | None = Field(
        default=None, max_length=128, description="Downstream LLM name (e.g., gpt-4o)."
    )
    metadata: dict[str, str] = Field(
        default_factory=dict, description="Non-PII operational tags (env, app_id)."
    )

    @field_validator("metadata")
    @classmethod
    def validate_metadata_bounds(cls, v: dict[str, str]) -> dict[str, str]:
        if len(v) > MAX_METADATA_KEYS:
            raise ValueError(f"metadata cannot exceed {MAX_METADATA_KEYS} entries")
        for key, val in v.items():
            if not key.strip() or len(key) > MAX_METADATA_KEY_LEN:
                raise ValueError(
                    f"metadata keys must be 1..{MAX_METADATA_KEY_LEN} non-blank characters"
                )
            if len(val) > MAX_METADATA_VAL_LEN:
                raise ValueError(
                    f"metadata values cannot exceed {MAX_METADATA_VAL_LEN} characters"
                )
        return v


class ShadowIngestResponse(BaseModel):
    status: str = "accepted"
    audit_id: str
    tenant_id: str
    input_sha256: str
    received_at: datetime


class ZeroRetentionAuditRecord(BaseModel):
    """
    Append-only audit record. Strictly excludes raw prompt text and sanitized text
    to guarantee zero PII retention in logs and compliance ledgers.
    """

    audit_id: str
    tenant_id: str
    request_id: str | None
    model_target: str | None
    timestamp_utc: datetime
    input_sha256: str
    sanitized_sha256: str
    input_length: int
    was_modified: bool
    stripped_cf_count: int
    stripped_cc_count: int
    bidi_override_detected: bool
    nfkc_changed: bool
    homoglyphs_detected: bool
    homoglyph_findings: list[HomoglyphFinding]
    risk_flags: list[str]
    processing_ms: float
    metadata: dict[str, str]


def write_audit_record(record: ZeroRetentionAuditRecord) -> None:
    logger.info(record.model_dump_json())


def _process_shadow_digest(
    *,
    audit_id: str,
    tenant_id: str,
    input_sha256: str,
    input_length: int,
    prompt_text: str,
    request_id: str | None,
    model_target: str | None,
    metadata: dict[str, str],
) -> ZeroRetentionAuditRecord:
    started = time.perf_counter()
    try:
        result = _sanitizer.sanitize(prompt_text)
    finally:
        prompt_text = ""

    elapsed_ms = round((time.perf_counter() - started) * 1000, 3)
    sanitized_sha256 = hashlib.sha256(
        result.sanitized_text.encode("utf-8")
    ).hexdigest()

    record = ZeroRetentionAuditRecord(
        audit_id=audit_id,
        tenant_id=tenant_id,
        request_id=request_id,
        model_target=model_target,
        timestamp_utc=datetime.now(timezone.utc),
        input_sha256=input_sha256,
        sanitized_sha256=sanitized_sha256,
        input_length=input_length,
        was_modified=result.was_modified,
        stripped_cf_count=result.stripped_cf_count,
        stripped_cc_count=result.stripped_cc_count,
        bidi_override_detected=result.bidi_override_detected,
        nfkc_changed=result.nfkc_changed,
        homoglyphs_detected=result.homoglyphs_detected,
        homoglyph_findings=result.homoglyph_findings,
        risk_flags=result.risk_flags,
        processing_ms=elapsed_ms,
        metadata=dict(metadata),
    )
    write_audit_record(record)
    return record


@router.post(
    "/ingest",
    response_model=ShadowIngestResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def shadow_ingest(
    payload: ShadowIngestRequest,
    tenant_id: str = Depends(verify_tenant_api_key),
) -> ShadowIngestResponse:
    audit_id = f"aud_{uuid.uuid4().hex}"
    raw_prompt = payload.prompt
    input_sha256 = hashlib.sha256(raw_prompt.encode("utf-8")).hexdigest()
    input_length = len(raw_prompt)

    try:
        record = _process_shadow_digest(
            audit_id=audit_id,
            tenant_id=tenant_id,
            input_sha256=input_sha256,
            input_length=input_length,
            prompt_text=raw_prompt,
            request_id=payload.request_id,
            model_target=payload.model_target,
            metadata=payload.metadata,
        )
    except Exception as exc:
        logger.error(
            "shadow.ingest_failed audit_id=%s tenant=%s error_type=%s",
            audit_id,
            tenant_id,
            type(exc).__name__,
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Shadow evaluation or audit write failed; request rejected.",
        ) from exc

    return ShadowIngestResponse(
        audit_id=record.audit_id,
        tenant_id=record.tenant_id,
        input_sha256=record.input_sha256,
        received_at=record.timestamp_utc,
    )
