from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from typing import Any

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from pydantic import BaseModel, Field

GENESIS_HASH = "0" * 64
SMOKE_REFERENCE_HASH = "5c303fae2ce8e0c4e581e09f3d1445a3e6a67f77ad4d473d94df6efc10dc580d"


# ---------------------------------------------------------------------------
# Reference SHA-256 Hash-Chained Audit Ledger
# ---------------------------------------------------------------------------
def canonical_json(data: dict[str, Any]) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_entry_hash(
    *,
    index: int,
    audit_id: str,
    prev_hash: str,
    event_type: str,
    payload: dict[str, Any],
) -> str:
    digest_input = canonical_json(
        {
            "index": index,
            "audit_id": audit_id,
            "prev_hash": prev_hash,
            "event_type": event_type,
            "payload": payload,
        }
    ).encode("utf-8")
    return hashlib.sha256(digest_input).hexdigest()


@dataclass
class LedgerEntry:
    index: int
    audit_id: str
    prev_hash: str
    event_type: str
    payload: dict[str, Any]
    entry_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "audit_id": self.audit_id,
            "prev_hash": self.prev_hash,
            "event_type": self.event_type,
            "payload": self.payload,
            "entry_hash": self.entry_hash,
        }


class HashChainedAuditLedger:
    def __init__(self, prefix: str = "lta-shadow") -> None:
        self.prefix = prefix
        self.entries: list[LedgerEntry] = []

    @property
    def latest_hash(self) -> str:
        if not self.entries:
            return GENESIS_HASH
        return self.entries[-1].entry_hash

    def append(self, event_type: str, payload: dict[str, Any]) -> LedgerEntry:
        index = len(self.entries)
        prev_hash = self.latest_hash
        suffix_digest = hashlib.sha256(
            f"{index}:{event_type}:{prev_hash}:{canonical_json(payload)}".encode("utf-8")
        ).hexdigest()[:12]
        audit_id = f"{self.prefix}-{index}-{suffix_digest}"
        entry_hash = compute_entry_hash(
            index=index,
            audit_id=audit_id,
            prev_hash=prev_hash,
            event_type=event_type,
            payload=payload,
        )
        entry = LedgerEntry(
            index=index,
            audit_id=audit_id,
            prev_hash=prev_hash,
            event_type=event_type,
            payload=payload,
            entry_hash=entry_hash,
        )
        self.entries.append(entry)
        return entry

    def verify_chain(self) -> tuple[bool, str]:
        expected_prev = GENESIS_HASH
        for expected_idx, entry in enumerate(self.entries):
            if entry.index != expected_idx:
                return False, f"out_of_order_index_at_{expected_idx}"
            if entry.prev_hash != expected_prev:
                return False, f"broken_prev_hash_at_{expected_idx}"
            recomputed = compute_entry_hash(
                index=entry.index,
                audit_id=entry.audit_id,
                prev_hash=entry.prev_hash,
                event_type=entry.event_type,
                payload=entry.payload,
            )
            if recomputed != entry.entry_hash:
                return False, f"tampered_entry_hash_at_{expected_idx}"
            expected_prev = entry.entry_hash
        return True, "OK"


# ---------------------------------------------------------------------------
# Optional Repository Adapter
# ---------------------------------------------------------------------------
real_app: FastAPI | None = None

if os.getenv("USE_REAL_APP") == "1":
    try:
        from app.main import app as imported_app  # type: ignore[import-not-found]

        real_app = imported_app
    except ImportError:
        real_app = None


class ShadowIngestBody(BaseModel):
    payload: dict[str, Any] = Field(default_factory=dict)
    event_type: str = Field(default="shadow_ingest", min_length=1)


def build_ledger_test_app(ledger: HashChainedAuditLedger) -> FastAPI:
    app = FastAPI(title="Lucid-Truth-Audit Ledger Test App")

    @app.exception_handler(HTTPException)
    async def http_exception_handler(_request: Request, exc: HTTPException) -> JSONResponse:
        if isinstance(exc.detail, dict):
            return JSONResponse(status_code=exc.status_code, content=exc.detail)
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail, "status": "error"},
        )

    @app.post("/v1/shadow/ingest", status_code=202)
    async def shadow_ingest(body: ShadowIngestBody, request: Request) -> JSONResponse:
        api_key = request.headers.get("X-API-Key")
        if not api_key:
            raise HTTPException(
                status_code=401,
                detail={"detail": "Unauthorized: missing X-API-Key", "status": "unauthorized"},
            )

        entry = ledger.append(event_type=body.event_type, payload=body.payload)
        return JSONResponse(
            status_code=202,
            content={
                "status": "accepted",
                "audit_id": entry.audit_id,
                "entry_hash": entry.entry_hash,
                "prev_hash": entry.prev_hash,
            },
        )

    @app.get("/v1/audit/verify")
    async def audit_verify() -> JSONResponse:
        valid, reason = ledger.verify_chain()
        if not valid:
            raise HTTPException(
                status_code=409,
                detail={"status": "corrupted", "reason": reason},
            )
        return JSONResponse(
            status_code=200,
            content={
                "status": "OK",
                "verified": True,
                "entry_count": len(ledger.entries),
                "latest_hash": ledger.latest_hash,
            },
        )

    return app


# ---------------------------------------------------------------------------
# Pytest Fixtures
# ---------------------------------------------------------------------------
@pytest.fixture()
def ledger() -> HashChainedAuditLedger:
    return HashChainedAuditLedger(prefix="lta-shadow")


@pytest.fixture()
def client(ledger: HashChainedAuditLedger) -> TestClient:
    target_app = real_app if real_app is not None else build_ledger_test_app(ledger)
    return TestClient(target_app)


# ---------------------------------------------------------------------------
# Hash-Chain & Integrity Unit Tests
# ---------------------------------------------------------------------------
def test_empty_ledger_verifies_ok_with_genesis_hash(ledger: HashChainedAuditLedger) -> None:
    valid, reason = ledger.verify_chain()
    assert valid is True
    assert reason == "OK"
    assert ledger.latest_hash == GENESIS_HASH


def test_appended_entries_form_valid_sha256_chain(ledger: HashChainedAuditLedger) -> None:
    e0 = ledger.append("guard_check", {"decision": "allow", "field": "model_input"})
    e1 = ledger.append("pii_redact", {"redacted": True, "tokens": 2})

    assert len(e0.entry_hash) == 64
    assert len(e1.entry_hash) == 64
    assert e1.prev_hash == e0.entry_hash
    assert ledger.latest_hash == e1.entry_hash
    assert SMOKE_REFERENCE_HASH != e1.entry_hash  # distinct synthetic chain digest

    valid, reason = ledger.verify_chain()
    assert valid is True
    assert reason == "OK"


def test_detects_tampered_payload_hash_mismatch(ledger: HashChainedAuditLedger) -> None:
    ledger.append("shadow_ingest", {"prompt": "original payload"})
    ledger.append("shadow_ingest", {"prompt": "second entry"})

    ledger.entries[0].payload["prompt"] = "tampered payload"
    valid, reason = ledger.verify_chain()

    assert valid is False
    assert reason == "tampered_entry_hash_at_0"


def test_detects_broken_prev_hash_link(ledger: HashChainedAuditLedger) -> None:
    ledger.append("shadow_ingest", {"step": 1})
    ledger.append("shadow_ingest", {"step": 2})

    ledger.entries[1].prev_hash = "f" * 64
    valid, reason = ledger.verify_chain()

    assert valid is False
    assert reason == "broken_prev_hash_at_1"


def test_detects_out_of_order_entry_index(ledger: HashChainedAuditLedger) -> None:
    ledger.append("shadow_ingest", {"step": 1})
    ledger.append("shadow_ingest", {"step": 2})

    ledger.entries[1].index = 99
    valid, reason = ledger.verify_chain()

    assert valid is False
    assert reason == "out_of_order_index_at_1"


# ---------------------------------------------------------------------------
# Endpoint Ledger & Verification Contract Tests
# ---------------------------------------------------------------------------
def test_shadow_ingest_returns_202_with_lta_shadow_audit_id(client: TestClient) -> None:
    response = client.post(
        "/v1/shadow/ingest",
        headers={"X-API-Key": "test-shadow-key"},
        json={"payload": {"route": "/api/v1/guard", "status": 200}},
    )

    assert response.status_code == 202
    data = response.json()
    assert str(data.get("audit_id", "")).startswith("lta-shadow-")
    assert len(str(data.get("entry_hash", ""))) == 64


def test_audit_verify_returns_200_ok_after_ingest(client: TestClient) -> None:
    ingest_resp = client.post(
        "/v1/shadow/ingest",
        headers={"X-API-Key": "test-shadow-key"},
        json={"payload": {"check": "smoke-parity"}},
    )
    assert ingest_resp.status_code == 202

    verify_resp = client.get("/v1/audit/verify")
    assert verify_resp.status_code == 200
    body = verify_resp.json()
    assert body.get("status") == "OK"
    assert body.get("verified") is True
    assert body.get("entry_count") == 1
    assert len(str(body.get("latest_hash", ""))) == 64


def test_audit_verify_flags_tampered_ledger_with_409(
    client: TestClient,
    ledger: HashChainedAuditLedger,
) -> None:
    client.post(
        "/v1/shadow/ingest",
        headers={"X-API-Key": "test-shadow-key"},
        json={"payload": {"record": "immutable"}},
    )
    ledger.entries[0].entry_hash = "0" * 64

    verify_resp = client.get("/v1/audit/verify")
    assert verify_resp.status_code == 409
    assert verify_resp.json().get("status") == "corrupted"