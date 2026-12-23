"""Tamper-evident, append-only HMAC audit log (SQLite or remote Turso) with signed tenant checkpoints."""
import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
from contextlib import closing
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

from lta.database import connect_database, is_turso_url

GENESIS = "GENESIS"
MIN_KEY_BYTES = 32
MAX_VERIFICATION_KEYS = 10
_EVENT_RE = re.compile(r"^[a-z0-9_.:-]{1,64}$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_events (
    id        INTEGER PRIMARY KEY,
    ts        TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    event     TEXT NOT NULL,
    ref       TEXT NOT NULL,
    detail    TEXT NOT NULL,
    prev_mac  TEXT NOT NULL,
    mac       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_tenant ON audit_events (tenant_id, id);
"""


def _clean(text: str, limit: int) -> str:
    return _CONTROL_RE.sub(" ", str(text))[:limit]


def _tenant_identity(tenant_id: str) -> str:
    """Reject lossy tenant normalization before writing or looking up audit events."""
    if (
        not isinstance(tenant_id, str)
        or not tenant_id
        or len(tenant_id) > 64
        or _CONTROL_RE.search(tenant_id)
    ):
        raise ValueError("tenant_id must be 1-64 characters without control characters")
    return tenant_id


class HmacAuditLog:
    def __init__(
        self, db_path: str, key: bytes, *, auth_token: Optional[str] = None,
        verification_keys: Optional[Sequence[bytes]] = None,
    ):
        if not isinstance(key, bytes) or len(key) < MIN_KEY_BYTES:
            raise ValueError(f"audit key must be at least {MIN_KEY_BYTES} bytes")
        candidates = [key, *(verification_keys or ())]
        if len(candidates) > MAX_VERIFICATION_KEYS + 1:
            raise ValueError(f"at most {MAX_VERIFICATION_KEYS} prior HMAC verification keys may be configured")
        normalized_keys: List[bytes] = []
        for candidate in candidates:
            if not isinstance(candidate, bytes) or len(candidate) < MIN_KEY_BYTES:
                raise ValueError(f"every HMAC verification key must be at least {MIN_KEY_BYTES} bytes")
            if candidate not in normalized_keys:
                normalized_keys.append(candidate)
        if db_path == ":memory:":
            raise ValueError("audit log needs a file path (connections are per call)")
        self.db_path = db_path
        self.auth_token = auth_token
        self._remote = is_turso_url(db_path)
        self._key = key
        # The primary key signs new events; configured prior keys verify history.
        self._verification_keys = tuple(normalized_keys)
        self._lock = threading.Lock()
        if not self._remote:
            parent = os.path.dirname(os.path.abspath(db_path))
            os.makedirs(parent, exist_ok=True)
        # Execute schema statements individually. The Turso serverless
        # connection implements execute(), but not sqlite3.executescript().
        with closing(self._connect()) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id        INTEGER PRIMARY KEY,
                    ts        TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    event     TEXT NOT NULL,
                    ref       TEXT NOT NULL,
                    detail    TEXT NOT NULL,
                    prev_mac  TEXT NOT NULL,
                    mac       TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_tenant "
                "ON audit_events (tenant_id, id)"
            )
        if not self._remote:
            try:
                os.chmod(db_path, 0o600)
            except OSError:
                pass

    def _connect(self) -> Any:
        conn = connect_database(
            self.db_path,
            auth_token=self.auth_token,
            timeout=5.0,
            isolation_level=None,
            check_same_thread=False,
        )
        if not self._remote:
            conn.execute("PRAGMA busy_timeout=5000")
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=FULL")
        return conn

    def ping(self) -> bool:
        try:
            with closing(self._connect()) as conn:
                conn.execute("SELECT 1 FROM audit_events LIMIT 1").fetchone()
            return True
        except Exception:
            return False

    def _mac(
        self, row_id: int, prev: str, ts: str, tenant: str,
        event: str, ref: str, detail: str, *, key: Optional[bytes] = None,
    ) -> str:
        body = json.dumps([row_id, prev, ts, tenant, event, ref, detail], separators=(",", ":"), ensure_ascii=True)
        return hmac.new(key or self._key, b"event\x00" + body.encode(), hashlib.sha256).hexdigest()

    def _sign_checkpoint(
        self, row_id: int, tenant: str, mac: str, issued_at: str, *, key: Optional[bytes] = None,
    ) -> str:
        body = json.dumps([row_id, tenant, mac, issued_at], separators=(",", ":"), ensure_ascii=True)
        return hmac.new(key or self._key, b"checkpoint\x00" + body.encode(), hashlib.sha256).hexdigest()

    def record(self, tenant_id: str, event: str, ref: str = "", detail: str = "") -> Dict[str, Any]:
        if not _EVENT_RE.match(event):
            raise ValueError("event must match [a-z0-9_.:-]{1,64}")
        tenant_id, ref, detail = _tenant_identity(tenant_id), _clean(ref, 64), _clean(detail, 300)
        ts = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                last = conn.execute("SELECT id, mac FROM audit_events ORDER BY id DESC LIMIT 1").fetchone()
                new_id = last["id"] + 1 if last else 1
                prev = last["mac"] if last else GENESIS
                mac = self._mac(new_id, prev, ts, tenant_id, event, ref, detail)
                conn.execute(
                    "INSERT INTO audit_events (id, ts, tenant_id, event, ref, detail, prev_mac, mac) VALUES (?,?,?,?,?,?,?,?)",
                    (new_id, ts, tenant_id, event, ref, detail, prev, mac),
                )
                conn.execute("COMMIT")
            except Exception:
                # The Turso serverless connection does not expose every
                # sqlite3 connection attribute (notably in_transaction).
                # Issue a best-effort SQL rollback without masking the
                # original write failure.
                try:
                    conn.execute("ROLLBACK")
                except Exception:
                    pass
                raise
        return {"id": new_id, "ts": ts, "tenant_id": tenant_id, "event": event, "ref": ref, "detail": detail, "mac": mac}

    def record_once(self, tenant_id: str, event: str, ref: str, detail: str = "") -> Dict[str, Any]:
        """Append one event per tenant/event/reference, safely retryable across instances."""
        if not _EVENT_RE.match(event):
            raise ValueError("event must match [a-z0-9_.:-]{1,64}")
        tenant_id, ref, detail = _tenant_identity(tenant_id), _clean(ref, 64), _clean(detail, 300)
        if not tenant_id or not ref:
            raise ValueError("tenant_id and ref are required")
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                existing = conn.execute(
                    "SELECT id, ts, tenant_id, event, ref, detail, mac FROM audit_events "
                    "WHERE tenant_id=? AND event=? AND ref=? ORDER BY id LIMIT 1",
                    (tenant_id, event, ref),
                ).fetchone()
                if existing is not None:
                    conn.execute("COMMIT")
                    return {**dict(existing), "created": False}
                ts = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
                last = conn.execute("SELECT id, mac FROM audit_events ORDER BY id DESC LIMIT 1").fetchone()
                new_id = last["id"] + 1 if last else 1
                prev = last["mac"] if last else GENESIS
                mac = self._mac(new_id, prev, ts, tenant_id, event, ref, detail)
                conn.execute(
                    "INSERT INTO audit_events (id, ts, tenant_id, event, ref, detail, prev_mac, mac) "
                    "VALUES (?,?,?,?,?,?,?,?)",
                    (new_id, ts, tenant_id, event, ref, detail, prev, mac),
                )
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except Exception:
                    pass
                raise
        return {"id": new_id, "ts": ts, "tenant_id": tenant_id, "event": event,
                "ref": ref, "detail": detail, "mac": mac, "created": True}

    def find_event(self, tenant_id: str, event: str, ref: str) -> Optional[Dict[str, Any]]:
        """Find the exact tenant-scoped HMAC event that cross-links a primary hash."""
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT id, ts, tenant_id, event, ref, detail, mac FROM audit_events "
                "WHERE tenant_id=? AND event=? AND ref=? ORDER BY id LIMIT 1",
                (_tenant_identity(tenant_id), event, _clean(ref, 64)),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_events(self, tenant_id: str, limit: int = 100) -> List[Dict[str, Any]]:
        limit = max(1, min(int(limit), 500))
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT id, ts, event, ref, detail, mac FROM audit_events WHERE tenant_id=? ORDER BY id DESC LIMIT ?",
                (tenant_id, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def verify(self, upto_id: Optional[int] = None, batch: int = 1000) -> Dict[str, Any]:
        checked, last_id, prev = 0, 0, GENESIS
        with closing(self._connect()) as conn:
            conn.execute("BEGIN")
            try:
                while True:
                    sql = "SELECT * FROM audit_events WHERE id>?"
                    args: list = [last_id]
                    if upto_id is not None:
                        sql += " AND id<=?"
                        args.append(upto_id)
                    rows = conn.execute(sql + " ORDER BY id LIMIT ?", (*args, batch)).fetchall()
                    if not rows:
                        break
                    for r in rows:
                        if r["id"] != last_id + 1 or r["prev_mac"] != prev:
                            conn.rollback()
                            return {"ok": False, "checked": checked, "broken_at": r["id"], "reason": "sequence_or_link"}
                        expected_matches = any(
                            hmac.compare_digest(
                                self._mac(
                                    r["id"], r["prev_mac"], r["ts"], r["tenant_id"],
                                    r["event"], r["ref"], r["detail"], key=candidate,
                                ),
                                r["mac"],
                            )
                            for candidate in self._verification_keys
                        )
                        if not expected_matches:
                            # Safe, read-only diagnostics: expose only runtime types
                            # and lengths, never event fields, key material, or MAC bytes.
                            diagnostic = {
                                "field_types": {
                                    name: type(r[name]).__name__
                                    for name in ("id", "prev_mac", "ts", "tenant_id", "event", "ref", "detail")
                                },
                                "stored_mac_type": type(r["mac"]).__name__,
                                "stored_mac_length": len(r["mac"]) if isinstance(r["mac"], (str, bytes, bytearray)) else None,
                                "expected_mac_length": hashlib.sha256().digest_size * 2,
                            }
                            conn.rollback()
                            return {"ok": False, "checked": checked, "broken_at": r["id"], "reason": "mac_mismatch", "diagnostic": diagnostic}
                        last_id, prev, checked = r["id"], r["mac"], checked + 1
                conn.commit()
            except Exception:
                try:
                    conn.rollback()
                except Exception:
                    pass
                raise
        return {"ok": True, "checked": checked, "broken_at": None, "reason": None}

    def verify_cached(self, ttl_sec: float = 30.0) -> Dict[str, Any]:
        result = self.verify()
        return result

    def checkpoint_for_event(self, tenant_id: str, event_id: int) -> Optional[Dict[str, Any]]:
        """Issue a signed checkpoint pinned to one exact event, not a later tenant tail."""
        tenant_id = _tenant_identity(tenant_id)
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT id, tenant_id, mac FROM audit_events WHERE id=?",
                (int(event_id),),
            ).fetchone()
        if row is None or row["tenant_id"] != tenant_id:
            return None
        issued_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        return {
            "id": row["id"],
            "tenant_id": tenant_id,
            "mac": row["mac"],
            "issued_at": issued_at,
            "sig": self._sign_checkpoint(row["id"], tenant_id, row["mac"], issued_at),
        }

    def checkpoint(self, tenant_id: str) -> Optional[Dict[str, Any]]:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT id, mac FROM audit_events WHERE tenant_id=? ORDER BY id DESC LIMIT 1", (tenant_id,)
            ).fetchone()
        if row is None:
            return None
        issued_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        return {
            "id": row["id"], "tenant_id": tenant_id, "mac": row["mac"], "issued_at": issued_at,
            "sig": self._sign_checkpoint(row["id"], tenant_id, row["mac"], issued_at),
        }

    def check_checkpoint(
        self,
        cp: Dict[str, Any],
        tenant_id: str,
        *,
        chain_result: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        def result(ok: bool, reason: Optional[str], **extra):
            return {"ok": ok, "reason": reason, **extra}

        try:
            row_id, cp_tenant, mac, issued_at, sig = int(cp["id"]), str(cp["tenant_id"]), str(cp["mac"]), str(cp["issued_at"]), str(cp["sig"])
        except (KeyError, TypeError, ValueError):
            return result(False, "malformed_checkpoint")
        if cp_tenant != tenant_id:
            return result(False, "tenant_mismatch")
        signature_matches = any(
            hmac.compare_digest(
                self._sign_checkpoint(row_id, cp_tenant, mac, issued_at, key=candidate),
                sig,
            )
            for candidate in self._verification_keys
        )
        if not signature_matches:
            return result(False, "bad_signature")
        chain = chain_result if chain_result is not None else self.verify(upto_id=row_id)
        if not chain.get("ok"):
            return result(False, "chain_broken", broken_at=chain.get("broken_at"))
        if int(chain.get("checked", 0)) < row_id:
            return result(False, "chain_incomplete", verified_through=int(chain.get("checked", 0)))
        # A batch verification result can predate a concurrent or unauthorized
        # database edit. Re-authenticate the current event row before allowing
        # its checkpoint to cover a reference; the event MAC binds every field,
        # including ref, prev_mac, and detail.
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT id, ts, tenant_id, event, ref, detail, prev_mac, mac "
                "FROM audit_events WHERE id=?",
                (row_id,),
            ).fetchone()
        if row is None:
            return result(False, "event_missing")
        if row["tenant_id"] != tenant_id or not hmac.compare_digest(row["mac"], mac):
            return result(False, "event_changed")
        event_mac_matches = any(
            hmac.compare_digest(
                self._mac(
                    row["id"], row["prev_mac"], row["ts"], row["tenant_id"],
                    row["event"], row["ref"], row["detail"], key=candidate,
                ),
                row["mac"],
            )
            for candidate in self._verification_keys
        )
        if not event_mac_matches:
            return result(False, "event_changed")
        return result(True, None, verified_through=row_id)
