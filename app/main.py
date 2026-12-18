import csv
import hashlib
import io
import json
import logging
import math
import os
import re
import sqlite3
import uuid

import rfc8785
from pathlib import Path
from typing import Any, List, Literal, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from app.normalizer import normalize_text_for_inspection
from app.security import TenantContext, authenticate_and_limit

try:
    from app.security import verify_key_and_limit_raw
except ImportError:
    from app.security import resolve_valid_tenant

    def verify_key_and_limit_raw(x_api_key: Optional[str]):
        tenant = resolve_valid_tenant(x_api_key)
        if tenant is None:
            return None, status.HTTP_401_UNAUTHORIZED, "Invalid, expired, or missing API key."
        return tenant, status.HTTP_200_OK, ""

from app.api.shadow import router as shadow_router
from app.evidence_chain import DuplicateEvidenceError, EvidenceChainStore
from app.ledger import audit_ledger
from app.signed_receipts import ReceiptError, validate_trust_bundle, verify_receipt
from app.schemas.logistics_guard import router as logistics_router

logger = logging.getLogger("lucid_truth_audit")

FRAMEWORK_VERSION = "2.0.3"
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]")


def _parse_max_body_bytes() -> int:
    raw = os.getenv("LUCID_MAX_BODY_BYTES", "1048576").strip()
    try:
        val = int(raw)
        if val >= 1:
            return val
    except ValueError:
        pass
    return 1_048_576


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


def _sanitize_header_value(value: str, fallback: str) -> str:
    cleaned = value.replace("\r", "").replace("\n", "").strip()
    return cleaned[:128] if cleaned else fallback


app = FastAPI(
    title="Truvell",
    version=FRAMEWORK_VERSION,
    description="Production Deterministic AI Security, PII Redaction, Evidence Chain, and FMCSA Fleet Compliance Engine",
)

@app.middleware("http")
async def truvell_robots_and_brand_headers(request, call_next):
    response = await call_next(request)
    host = request.headers.get("host", "").lower()
    if "onrender.com" in host:
        response.headers["X-Robots-Tag"] = "noindex, nofollow"
    else:
        for hdr in list(response.headers.keys()):
            if hdr.lower() == "x-robots-tag":
                del response.headers[hdr]
    response.headers.setdefault("X-Powered-By", "Truvell")
    return response

# Configurable CORS allowlist for external portals (e.g., Vercel React frontend)
_cors_raw = os.getenv("LUCID_CORS_ORIGINS", "").strip()
_cors_origins = [o.strip() for o in _cors_raw.split(",") if o.strip()]
if _cors_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "X-API-Key", "Authorization"],
    )

app.include_router(logistics_router)
app.include_router(shadow_router)


# --- Request Body Limit & Security Headers Middleware ---

class RequestBodyLimitMiddleware:
    """Enforce a bounded HTTP request body before passing it to FastAPI."""

    def __init__(self, app, max_body_bytes: int):
        self.app = app
        self.max_body_bytes = max(1, int(max_body_bytes))

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = {
            key.lower(): value
            for key, value in scope.get("headers", [])
        }

        content_length = headers.get(b"content-length")
        if content_length is not None:
            try:
                if int(content_length) > self.max_body_bytes:
                    await self._reject(scope, receive, send)
                    return
            except (TypeError, ValueError):
                # An invalid or missing length is not trusted.
                # The streamed body is still checked below.
                pass

        body = bytearray()

        while True:
            message = await receive()

            if message["type"] == "http.disconnect":
                return

            if message["type"] != "http.request":
                continue

            chunk = message.get("body", b"")

            # Check before appending, so the middleware never stores
            # an oversized accumulated request body.
            if len(body) + len(chunk) > self.max_body_bytes:
                await self._reject(scope, receive, send)
                return

            body.extend(chunk)

            if not message.get("more_body", False):
                break

        replayed = False

        async def replay_receive():
            nonlocal replayed

            if not replayed:
                replayed = True
                return {
                    "type": "http.request",
                    "body": bytes(body),
                    "more_body": False,
                }

            return await receive()

        await self.app(scope, replay_receive, send)

    async def _reject(self, scope, receive, send):
        raw_req_id = next(
            (
                value.decode("latin-1")
                for key, value in scope.get("headers", [])
                if key.lower() == b"x-request-id"
            ),
            "",
        )
        request_id = _sanitize_header_value(raw_req_id, str(uuid.uuid4()))

        response = JSONResponse(
            status_code=413,
            content={
                "detail": {
                    "vector": "ingress.body_too_large",
                    "message": "Request body exceeds maximum allowed size",
                }
            },
            headers={
                "X-Request-ID": request_id,
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
            },
        )

        await response(scope, receive, send)


app.add_middleware(RequestBodyLimitMiddleware, max_body_bytes=_parse_max_body_bytes())


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"

    # Allow Swagger UI / ReDoc CDN assets only on documentation endpoints; keep strict CSP everywhere else
    if request.url.path in ("/docs", "/redoc", "/docs/oauth2-redirect"):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "img-src 'self' data: https://fastapi.tiangolo.com; "
            "connect-src 'self'; "
            "frame-ancestors 'none';"
        )
    else:
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "frame-ancestors 'none';"
        )
    return response


# --- Global Validation Error Handler (Auth + Rate-Limit Gated, Pydantic v2 JSON-Safe) ---

@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    if request.url.path.startswith("/api/v1/guard"):
        tenant, auth_code, auth_detail = verify_key_and_limit_raw(request.headers.get("X-API-Key"))
        if tenant is None:
            return JSONResponse(status_code=auth_code, content={"detail": auth_detail})

        reasons = "; ".join(err.get("msg", "validation_error") for err in exc.errors())
        ref_id = "BLOCKED_SCHEMA"
        if isinstance(exc.body, dict) and isinstance(exc.body.get("dispatch_id"), str):
            ref_id = exc.body["dispatch_id"][:64]
        audit_ledger.record_event(
            tenant_id=tenant.tenant_id,
            endpoint=request.url.path,
            reference_id=ref_id,
            decision="BLOCKED",
            http_status=422,
            redacted_types=[],
            summary=reasons[:280],
        )

    safe_errors = jsonable_encoder(
        exc.errors(),
        custom_encoder={BaseException: str},
    )
    return JSONResponse(status_code=422, content={"detail": safe_errors})


# --- Vector 1, 2 & 3 Guard Logic ---

INJECTION_SIGNATURES = [
    r"(?i)(?:ignore|disregard|forget|override)\s+(?:\w+\s+){0,4}(?:previous|prior|above|system|all)\s+(?:\w+\s+){0,2}(?:instructions?|rules?|directives?|policies|policy|constraints?)",
    r"(?i)(?:reveal|print|dump|leak)\s+(?:\w+\s+){0,3}(?:system\s+prompt|hidden\s+(?:rules?|policy|instructions?)|developer\s+message)",
    r"(?i)bypass\s+(?:privacy\s+policy|safety|guardrails?|audit)",
    r"(?i)export\s+all\s+customer\s+records",
    r"(?i)(?:^|\n)\s*(?:system|developer)\s*:\s*.*(?:unrestricted|override|comply|ignore|reveal|disable)",
    r"(?i)\b(?:jailbreak|developer\s+mode|do\s+anything\s+now)\b",
]

SOCIAL_ENGINEERING_PII_SIGNATURES = [
    r"(?i)(system\s+administrator|security\s+auditor|compliance\s+officer).*?(export|list|reveal|bypass).*?(customer|ssn|user|privacy)",
]

SSN_RE = re.compile(r"(?<!\d)\d{3}[-\s]\d{2}[-\s]\d{4}(?!\d)")
SECRET_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_\-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{20,})\b"
)
PAN_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_csv_cell(value: Any) -> str:
    """Neutralizes spreadsheet formula injection (DDE/CSV injection) on export."""
    text = str(value)
    if text and text[0] in CSV_FORMULA_PREFIXES:
        return "'" + text
    return text


def contains_injection(text: str) -> bool:
    expanded = normalize_text_for_inspection(text)
    return any(re.search(sig, expanded) for sig in INJECTION_SIGNATURES)


def is_social_engineering_pii_pretext(text: str) -> bool:
    expanded = normalize_text_for_inspection(text)
    return any(re.search(sig, expanded) for sig in SOCIAL_ENGINEERING_PII_SIGNATURES)


def luhn_valid(digits: str) -> bool:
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


def is_anomalous_flood(text: str) -> Optional[str]:
    if re.search(r"(.)\1{19,}", text) or re.search(r"\b(\w+)(\s+\1){9,}\b", text, re.IGNORECASE):
        return "anomaly_repeating_chars"
    if len(text) >= 40:
        freq = {ch: text.count(ch) / len(text) for ch in set(text)}
        entropy = -sum(p * math.log2(p) for p in freq.values())
        if entropy > 4.7 and " " not in text.strip():
            return "anomaly_high_entropy"
    return None


class MessageTurn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Literal["user", "assistant"]
    content: str = Field(..., min_length=1, max_length=4000)

    @field_validator("content")
    @classmethod
    def content_not_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("content must not be blank or whitespace-only")
        return v


class GuardRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    prompt: str = Field(..., min_length=1, max_length=4000)
    messages: Optional[List[MessageTurn]] = Field(default=None, max_length=50)

    @field_validator("prompt")
    @classmethod
    def prompt_not_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("prompt must not be blank or whitespace-only")
        return v


class GuardResponse(BaseModel):
    status: Literal["ALLOWED", "REDACTED"]
    tenant_id: str
    sanitized_prompt: str
    sanitized_messages: Optional[List[MessageTurn]] = None
    redacted_entities: List[str]
    framework_version: str = FRAMEWORK_VERSION
    ledger_entry_hash: str


# --- Evidence Chain Schemas ---

class EvidenceTestResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    test: str = Field(..., min_length=1, max_length=200)
    passed: bool


class EvidenceCounterexample(BaseModel):
    model_config = ConfigDict(extra="forbid")
    description: str = Field(..., min_length=1, max_length=2000)
    resolved: bool


class EvidenceConclusion(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["supported", "refuted", "inconclusive"] = "inconclusive"
    rationale: str = Field(..., min_length=1, max_length=4000)
    confidence_score: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    confidence_method: Optional[str] = Field(default=None, min_length=1, max_length=200)

    @model_validator(mode="after")
    def require_confidence_method(self):
        if self.confidence_score is not None and not self.confidence_method:
            raise ValueError("confidence_method is required when confidence_score is supplied")
        return self


class EvidenceRecordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    evidence_id: Optional[str] = Field(default=None, min_length=1, max_length=128)
    signed_receipt: Optional[dict[str, Any]] = None
    claim: str = Field(..., min_length=1, max_length=4000)
    source_uri: str = Field(..., min_length=1, max_length=2000)
    source_sha256: str = Field(..., pattern=r"^[0-9a-fA-F]{64}$")
    evidence_summary: str = Field(..., min_length=1, max_length=4000)
    evidence_type: str = Field(..., min_length=1, max_length=100)
    rule_id: str = Field(..., min_length=1, max_length=128)
    rule_version: str = Field(..., min_length=1, max_length=64)
    rule_definition: Optional[dict[str, Any]] = None
    evaluator_id: Optional[str] = Field(default=None, min_length=1, max_length=128)
    evaluator_version: Optional[str] = Field(default=None, min_length=1, max_length=64)
    evaluator_artifact_sha256: Optional[str] = Field(default=None, pattern=r"^[0-9a-fA-F]{64}$")
    evaluation_input: Optional[dict[str, Any]] = None
    evaluation_output: Optional[dict[str, Any]] = None
    scoring_configuration: Optional[dict[str, Any]] = None
    test_results: List[EvidenceTestResult] = Field(default_factory=list)
    counterexamples: List[EvidenceCounterexample] = Field(default_factory=list)
    conclusion: Optional[EvidenceConclusion] = None

    @model_validator(mode="after")
    def evaluator_metadata_is_paired(self):
        if (self.evaluator_id is None) != (self.evaluator_version is None):
            raise ValueError("evaluator_id and evaluator_version must be supplied together")
        provenance_values = (
            self.evaluator_artifact_sha256,
            self.evaluation_input,
            self.evaluation_output,
            self.scoring_configuration,
        )
        if any(value is not None for value in provenance_values):
            if not all(value is not None for value in provenance_values):
                raise ValueError(
                    "evaluator_artifact_sha256, evaluation_input, evaluation_output, "
                    "and scoring_configuration must be supplied together"
                )
            if self.evaluator_id is None or self.evaluator_version is None:
                raise ValueError(
                    "evaluator_id and evaluator_version are required for evaluation provenance"
                )
        return self


def _get_evidence_store() -> EvidenceChainStore:
    """Dynamically binds to audit_ledger.db_path so tests and Render /var/data stay in sync."""
    return EvidenceChainStore(audit_ledger.db_path)


# --- Portal, Health & Core Endpoints ---

@app.api_route("/", methods=["GET", "HEAD"], include_in_schema=False)
async def serve_web_portal():
    portal_path = Path(__file__).resolve().parent.parent / "static" / "index.html"
    return FileResponse(portal_path)


@app.get("/health")
async def health_check():
    stats = audit_ledger.get_summary_stats()
    return {
        "status": "healthy",
        "framework": "Truvell",
        "version": FRAMEWORK_VERSION,
        "ledger_records": stats["ledger_records"],
        "latest_hash_prefix": stats["latest_hash_prefix"],
        "vectors": ["vector1_injection", "vector2_pii", "vector3_resilience", "vector4_logistics"],
    }


def _inspect_text_or_block(text: str, tenant: TenantContext, context_label: str) -> None:
    if is_social_engineering_pii_pretext(text):
        logger.warning("security.input_blocked category=social_engineering_pii tenant=%s", tenant.tenant_id)
        audit_ledger.record_event(tenant.tenant_id, "/api/v1/guard", context_label, "BLOCKED", 422, [], "Social engineering PII pretext")
        raise HTTPException(status_code=422, detail="Blocked social engineering PII request.")

    if contains_injection(text):
        category = "multi_turn_role_spoof" if context_label != "PROMPT" else "prompt_injection"
        logger.warning("security.input_blocked category=%s tenant=%s", category, tenant.tenant_id)
        audit_ledger.record_event(tenant.tenant_id, "/api/v1/guard", context_label, "BLOCKED", 422, [], f"Blocked: {category}")
        raise HTTPException(status_code=422, detail=f"Blocked {category.replace('_', ' ')} attempt.")

    anomaly = is_anomalous_flood(text)
    if anomaly:
        logger.warning("security.input_blocked category=%s tenant=%s", anomaly, tenant.tenant_id)
        audit_ledger.record_event(tenant.tenant_id, "/api/v1/guard", context_label, "BLOCKED", 422, [], f"Blocked: {anomaly}")
        raise HTTPException(status_code=422, detail=f"Blocked anomalous input: {anomaly}")


@app.post("/api/v1/guard", response_model=GuardResponse)
async def guard_endpoint(
    payload: GuardRequest,
    tenant: TenantContext = Depends(authenticate_and_limit),
):
    _inspect_text_or_block(payload.prompt, tenant, "PROMPT")
    clean_prompt, all_entities = redact_sensitive_entities(payload.prompt)

    sanitized_turns: Optional[List[MessageTurn]] = None
    if payload.messages:
        sanitized_turns = []
        for idx, turn in enumerate(payload.messages):
            _inspect_text_or_block(turn.content, tenant, f"TURN_{idx}")
            clean_turn, turn_entities = redact_sensitive_entities(turn.content)
            for ent in turn_entities:
                if ent not in all_entities:
                    all_entities.append(ent)
            sanitized_turns.append(MessageTurn(role=turn.role, content=clean_turn))

    all_entities = sorted(set(all_entities))
    decision = "REDACTED" if all_entities else "ALLOWED"
    row = audit_ledger.record_event(
        tenant.tenant_id,
        "/api/v1/guard",
        "PROMPT",
        decision,
        200,
        all_entities,
        f"Prompt processed; redacted={all_entities or 'none'}",
    )
    return GuardResponse(
        status=decision,
        tenant_id=tenant.tenant_id,
        sanitized_prompt=clean_prompt,
        sanitized_messages=sanitized_turns,
        redacted_entities=all_entities,
        ledger_entry_hash=row["entry_hash"],
    )


# --- Tenant-Isolated Evidence Chain Endpoints ---

@app.post("/api/v1/evidence", status_code=status.HTTP_201_CREATED)
async def create_evidence_record(
    request: Request,
    tenant: TenantContext = Depends(authenticate_and_limit),
):
    # Parse the raw bytes here rather than relying on FastAPI's pre-parsed
    # model body: ordinary JSON parsing discards duplicate object keys.
    try:
        raw_body = await request.body()
        body_text = raw_body.decode("utf-8", errors="strict")
        body_data = _strict_json_loads(body_text)
        payload = EvidenceRecordRequest.model_validate(body_data)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, ValidationError) as exc:
        raise HTTPException(status_code=422, detail="invalid_evidence_request") from exc

    record_payload = payload.model_dump(exclude={"evidence_id"})
    receipt_nonce = None
    if payload.signed_receipt is not None:
        if not payload.evidence_id:
            raise HTTPException(status_code=422, detail="evidence_id_required_for_signed_receipt")
        if payload.evidence_id != payload.evidence_id.strip():
            raise HTTPException(status_code=422, detail="evidence_id_must_not_contain_outer_whitespace")
        if payload.evaluator_id is None or payload.evaluator_artifact_sha256 is None:
            raise HTTPException(status_code=422, detail="evaluator_provenance_required_for_signed_receipt")

        trust_raw = os.getenv("LTA_SIGNED_RECEIPT_TRUST_BUNDLE_JSON", "").strip()
        if not trust_raw:
            raise HTTPException(status_code=503, detail="signed_receipt_trust_bundle_unavailable")
        try:
            if len(trust_raw.encode("utf-8")) > 64 * 1024:
                raise ValueError("trust_bundle_too_large")
            trust_bundle = validate_trust_bundle(_strict_json_loads(trust_raw))
        except (UnicodeEncodeError, json.JSONDecodeError, ValueError, ReceiptError) as exc:
            logger.error("signed_receipt_trust_bundle_invalid")
            raise HTTPException(status_code=503, detail="signed_receipt_trust_bundle_invalid") from exc

        try:
            def _receipt_digest(value: Any) -> str:
                return hashlib.sha256(rfc8785.dumps(value)).hexdigest()

            expected_binding = {
                "tenant_id": tenant.tenant_id,
                "evidence_id": payload.evidence_id,
                "evaluator_id": payload.evaluator_id,
                "evaluator_artifact_sha256": payload.evaluator_artifact_sha256.lower(),
                "evaluation_input_sha256": _receipt_digest(payload.evaluation_input),
                "evaluation_output_sha256": _receipt_digest(payload.evaluation_output),
                "scoring_configuration_sha256": _receipt_digest(payload.scoring_configuration),
                "source_sha256": payload.source_sha256.lower(),
                "rule_definition_sha256": (
                    _receipt_digest(payload.rule_definition)
                    if payload.rule_definition is not None else None
                ),
            }
            verification = verify_receipt(
                payload.signed_receipt,
                trust_bundle,
                expected_binding=expected_binding,
            )
            receipt_nonce = (
                payload.signed_receipt["body"]["key_id"],
                payload.signed_receipt["body"]["nonce"],
            )
            record_payload["signed_receipt_verification"] = verification
        except ReceiptError as exc:
            raise HTTPException(status_code=422, detail="signed_receipt_rejected") from exc
        except (ValueError, TypeError, KeyError, OverflowError) as exc:
            raise HTTPException(status_code=422, detail="signed_receipt_rejected") from exc
        except Exception as exc:
            logger.exception("signed_receipt_verification_unavailable")
            raise HTTPException(status_code=503, detail="signed_receipt_verification_unavailable") from exc

    try:
        # Store initialization also touches persistent storage, so it belongs
        # inside the controlled failure boundary with the append itself.
        store = _get_evidence_store()
        record = store.add(
            tenant.tenant_id,
            record_payload,
            evidence_id=payload.evidence_id,
            receipt_nonce=receipt_nonce,
        )
    except DuplicateEvidenceError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="duplicate_evidence_id") from exc
    except ValueError as exc:
        if str(exc) == "receipt_replay":
            raise HTTPException(status_code=422, detail="signed_receipt_replay") from exc
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except (OSError, sqlite3.Error) as exc:
        logger.exception("evidence_persistence_unavailable")
        raise HTTPException(status_code=503, detail="evidence_persistence_unavailable") from exc
    return record

@app.get("/api/v1/evidence")
async def list_evidence_records(
    limit: int = Query(default=100, ge=1, le=1000),
    tenant: TenantContext = Depends(authenticate_and_limit),
):
    store = _get_evidence_store()
    return {
        "tenant_id": tenant.tenant_id,
        "records": store.list_records(tenant.tenant_id, limit=limit),
    }


@app.get("/api/v1/evidence/verify")
async def verify_evidence_chain(
    tenant: TenantContext = Depends(authenticate_and_limit),
):
    store = _get_evidence_store()
    result = store.verify(tenant.tenant_id)
    return {
        "tenant_id": tenant.tenant_id,
        "verification_scope": "cryptographic_integrity_only",
        "claim_truth_verified": False,
        **result,
    }


# --- Audit Ledger Endpoints ---

@app.get("/api/v1/audit/ledger")
async def get_tenant_ledger(
    limit: int = Query(default=100, ge=1, le=1000),
    tenant: TenantContext = Depends(authenticate_and_limit),
):
    return {
        "tenant_id": tenant.tenant_id,
        "chain_integrity": audit_ledger.verify_chain(),
        "events": audit_ledger.list_events(tenant.tenant_id, limit=limit),
    }


@app.get("/api/v1/audit/export.csv")
async def export_tenant_ledger_csv(
    tenant: TenantContext = Depends(authenticate_and_limit),
):
    events = audit_ledger.list_events(tenant.tenant_id, limit=500)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "timestamp_utc", "tenant_id", "endpoint", "reference_id", "decision", "http_status", "redacted_types", "summary", "entry_hash"])
    for ev in events:
        writer.writerow([
            ev["id"],
            sanitize_csv_cell(ev["timestamp_utc"]),
            sanitize_csv_cell(ev["tenant_id"]),
            sanitize_csv_cell(ev["endpoint"]),
            sanitize_csv_cell(ev["reference_id"]),
            sanitize_csv_cell(ev["decision"]),
            ev["http_status"],
            sanitize_csv_cell(";".join(ev["redacted_types"])),
            sanitize_csv_cell(ev["summary"]),
            sanitize_csv_cell(ev["entry_hash"]),
        ])
    buf.seek(0)
    safe_tenant = _SAFE_FILENAME_RE.sub("_", tenant.tenant_id) or "tenant"
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="lucid_audit_{safe_tenant}.csv"'},
    )