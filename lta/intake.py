"""Public commercial inquiry intake with admin-only review and bounded retention."""
from __future__ import annotations
import os, re, sqlite3, time, uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Literal
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from starlette.concurrency import run_in_threadpool
from lta.rate_limiter import RateLimiterUnavailable
from pydantic import BaseModel, ConfigDict, Field, field_validator
_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,63}$")
RETENTION_DAYS = 90

class InquirySubmission(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["pilot", "quote"]
    name: str = Field(min_length=2, max_length=120)
    email: str = Field(min_length=5, max_length=254)
    organization: str = Field(min_length=2, max_length=160)
    role: str = Field(default="", max_length=120)
    deployment: str = Field(default="", max_length=80)
    use_case: str = Field(min_length=20, max_length=2400)
    timeline: str = Field(default="", max_length=100)
    expected_outcomes: str = Field(default="", max_length=1200)
    consent: bool
    website: str = Field(default="", max_length=200)

    @field_validator("name", "organization", "role", "deployment", "use_case", "timeline", "expected_outcomes", "email")
    @classmethod
    def trim_text(cls, value: str) -> str:
        return value.strip()

    @field_validator("email")
    @classmethod
    def valid_email(cls, value: str) -> str:
        if not _EMAIL_RE.fullmatch(value):
            raise ValueError("Enter a valid email address")
        return value

    @field_validator("consent")
    @classmethod
    def require_consent(cls, value: bool) -> bool:
        if value is not True:
            raise ValueError("Consent is required to submit this inquiry")
        return value

def build_intake_router(db_path: str, admin_dependency: Any, rate_limiter: Any) -> APIRouter:
    """Build public submission and administrator-only review routes."""
    router = APIRouter()
    target = Path(db_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    database_path = str(target)

    def connect() -> sqlite3.Connection:
        conn = sqlite3.connect(database_path, timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000")
        return conn

    @contextmanager
    def db_connection():
        conn = connect()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    with db_connection() as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS commercial_inquiries (
                id TEXT PRIMARY KEY, created_at INTEGER NOT NULL,
                kind TEXT NOT NULL CHECK(kind IN ('pilot', 'quote')),
                name TEXT NOT NULL, email TEXT NOT NULL, organization TEXT NOT NULL,
                role TEXT NOT NULL, deployment TEXT NOT NULL, use_case TEXT NOT NULL,
                timeline TEXT NOT NULL, expected_outcomes TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'new'
            )
        """)
    try:
        os.chmod(database_path, 0o600)
    except OSError:
        pass

    def purge_expired(conn: sqlite3.Connection) -> None:
        cutoff = int(time.time()) - RETENTION_DAYS * 86400
        conn.execute("DELETE FROM commercial_inquiries WHERE created_at < ?", (cutoff,))

    @router.post("/v1/inquiries", status_code=status.HTTP_202_ACCEPTED)
    async def submit_inquiry(body: InquirySubmission, request: Request) -> dict[str, Any]:
        client_ip = request.client.host if request.client and request.client.host else "unknown"
        try:
            decision = await run_in_threadpool(rate_limiter.check, f"public-intake:{client_ip}", 5)
        except RateLimiterUnavailable:
            raise HTTPException(status_code=503, detail="Rate limiting is temporarily unavailable.")
        allowed, remaining = decision
        if not allowed:
            raise HTTPException(status_code=429, detail="Too many submissions. Please try again later.",
                                headers={"Retry-After": "60", "X-RateLimit-Remaining": str(max(0, remaining))})
        if body.website:
            return {"accepted": True, "message": "Your inquiry has been received."}
        inquiry_id, created_at = uuid.uuid4().hex, int(time.time())
        with db_connection() as conn:
            purge_expired(conn)
            conn.execute("""
                INSERT INTO commercial_inquiries
                (id, created_at, kind, name, email, organization, role, deployment, use_case, timeline, expected_outcomes)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (inquiry_id, created_at, body.kind, body.name, body.email, body.organization,
                  body.role, body.deployment, body.use_case, body.timeline, body.expected_outcomes))
        return {"accepted": True, "message": "Your inquiry has been received."}

    @router.get("/v1/admin/inquiries")
    async def list_inquiries(limit: int = Query(default=50, ge=1, le=100),
                             _admin: Any = Depends(admin_dependency)) -> dict[str, Any]:
        with db_connection() as conn:
            purge_expired(conn)
            rows = conn.execute("""
                SELECT id, created_at, kind, name, email, organization, role, deployment,
                       use_case, timeline, expected_outcomes, status
                FROM commercial_inquiries ORDER BY created_at DESC LIMIT ?
            """, (limit,)).fetchall()
        return {"retention_days": RETENTION_DAYS, "count": len(rows), "inquiries": [dict(row) for row in rows]}
    return router
