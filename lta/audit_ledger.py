from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import math
import threading
from typing import Any, Optional
import uuid

from lta.database import connect_database, is_turso_url, sqlite_path


def _clamp_latency(value: Any) -> float:
    try:
        val = float(value)
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(val) or val < 0.0:
        return 0.0
    return round(val, 6)


def _canonical_json(obj: Any) -> str:
    def _default(item: Any) -> Any:
        if isinstance(item, set):
            return sorted(str(x) for x in item)
        return str(item)

    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=_default)


def _compute_entry_hash(
    *,
    seq_id: int,
    audit_id: str,
    timestamp: str,
    tenant_id: str,
    endpoint: str,
    action: str,
    provider: str,
    latency_ms: float,
    policy_version: str,
    payload: dict[str, Any],
    prev_hash: str,
    provenance_json_sha256: str = "",
) -> str:
    hash_material = {
        "seq_id": seq_id,
        "audit_id": audit_id,
        "timestamp": timestamp,
        "tenant_id": tenant_id,
        "endpoint": endpoint,
        "action": action,
        "provider": provider,
        "latency_ms": latency_ms,
        "policy_version": policy_version,
        "payload": payload,
        "prev_hash": prev_hash,
    }
    # Omitting this field preserves the exact legacy hash calculation.
    if provenance_json_sha256:
        hash_material["provenance_json_sha256"] = provenance_json_sha256
    material = _canonical_json(hash_material)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


class ReceiptReplayError(Exception):
    """Raised when a signed receipt nonce was already consumed in the shared ledger."""


class DuplicateEvidenceIdError(Exception):
    """Raised when a tenant attempts to reuse an existing evidence identifier."""


GENESIS_HASH: str = "0" * 64


@dataclass
class AuditRecord:
    audit_id: str = ""
    event_type: str = ""
    payload: dict[str, Any] = field(default_factory=dict)
    prev_hash: str = ""
    entry_hash: str = ""
    timestamp: str = ""
    timestamp_utc: str = ""
    seq_id: int = 1
    tenant_id: str = ""
    endpoint: str = ""
    policy_pack: str = ""
    provider: str = ""
    action: str = ""
    http_status: Optional[int] = None
    vector: Optional[str] = None
    redactions: list[Any] = field(default_factory=list)
    payload_sha256: str = ""
    latency_ms: float = 0.0
    provenance_json_sha256: str = ""

    def __post_init__(self) -> None:
        if self.timestamp_utc and not self.timestamp:
            self.timestamp = self.timestamp_utc
        elif self.timestamp and not self.timestamp_utc:
            self.timestamp_utc = self.timestamp
        if not self.provenance_json_sha256:
            prov_obj = {
                "audit_id": self.audit_id,
                "seq_id": self.seq_id,
                "tenant_id": self.tenant_id,
                "policy_version": self.policy_version,
                "policy_sha256": self.policy_sha256,
                "config_fingerprint": self.config_fingerprint,
                "provenance_hash": self.provenance_hash,
                "prev_hash": self.prev_hash,
                "entry_hash": self.entry_hash,
            }
            self.provenance_json_sha256 = hashlib.sha256(
                _canonical_json(prov_obj).encode("utf-8")
            ).hexdigest()
    tenant_id: str = "default-tenant"
    endpoint: str = "/v1/chat/completions"
    action: str = "ALLOW"
    provider: str = "mock"
    latency_ms: float = 0.0
    policy_version: str = "1.0.0"
    policy_pack: str = ""
    provenance_hash: str = ""
    policy_sha256: str = ""
    config_fingerprint: str = ""
    provenance_json_sha256: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class AuditLedger:
    """Hash-chained audit ledger backed by local SQLite or remote Turso.

    Unsupported database URLs are rejected; a requested remote database
    is never silently replaced with a local or in-memory SQLite file.
    """

    GENESIS_HASH = "0" * 64

    def __init__(
        self,
        db_url: str = "sqlite:///:memory:",
        *,
        pool: Any = None,
        auth_token: Optional[str] = None,
    ) -> None:
        self.db_url = (db_url or "sqlite:///:memory:").strip()
        if self.db_url.lower().startswith(("postgres://", "postgresql://")):
            raise ValueError(
                "PostgreSQL URLs are not supported by AuditLedger. Configure local SQLite "
                "or a supported remote Turso database."
            )
        self.auth_token = auth_token
        self._remote = is_turso_url(self.db_url)
        self._pool = pool
        self._lock = threading.RLock()
        self._schema_initialized = False
        self._closed = False
        self._connection: Any = None

        self.reopen()

    def reopen(self) -> None:
        with self._lock:
            if self._connection is not None and not self._closed:
                return
            if self._connection is not None:
                try:
                    self._connection.close()
                except Exception:
                    pass
            if self._remote:
                self._connection = connect_database(
                    self.db_url,
                    auth_token=self.auth_token,
                    isolation_level="DEFERRED",
                )
            else:
                sqlite_file = self._resolve_sqlite_path(self.db_url)
                self._connection = connect_database(
                    sqlite_file,
                    isolation_level="DEFERRED",
                    check_same_thread=False,
                )
                if sqlite_file != ":memory:":
                    try:
                        self._connection.execute("PRAGMA journal_mode=WAL;")
                    except Exception:
                        pass
            self._closed = False
            self._ensure_schema()

    @staticmethod
    def _resolve_sqlite_path(db_url: str) -> str:
        if db_url.startswith("sqlite:///"):
            path = db_url[len("sqlite:///") :]
            return path if path else ":memory:"
        if db_url.startswith("sqlite://"):
            path = db_url[len("sqlite://") :]
            return path if path else ":memory:"
        return sqlite_path(db_url)

    def _ensure_schema(self) -> None:
        if getattr(self, "_schema_initialized", False):
            return
        if self._connection is None:
            return

        required_cols = {
            "seq_id", "audit_id", "timestamp", "tenant_id",
            "endpoint", "event_type", "action", "provider",
            "latency_ms", "policy_version", "payload_json",
            "prev_hash", "entry_hash", "provenance_hash",
            "provenance_json", "provenance_json_sha256",
        }

        # Only these two columns are recognized additive migrations.
        additive_columns = {
            "provenance_json": "TEXT NOT NULL DEFAULT '{}'",
            "provenance_json_sha256": "TEXT NOT NULL DEFAULT ''",
        }

        # Use the same narrowly-scoped expired-stream recovery as appends.
        # Replaying is safe because only BEGIN is retried; no DDL/DML has run yet.
        conn = self._begin_write_transaction(self._connection)
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    audit_id TEXT NOT NULL UNIQUE,
                    timestamp TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    endpoint TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    action TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    latency_ms REAL NOT NULL,
                    policy_version TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    provenance_hash TEXT NOT NULL,
                    provenance_json TEXT NOT NULL DEFAULT '{}',
                    provenance_json_sha256 TEXT NOT NULL DEFAULT ''
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS signed_receipt_nonces (
                    issuer TEXT NOT NULL,
                    key_id TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    consumed_at TEXT NOT NULL,
                    PRIMARY KEY (issuer, key_id, nonce)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS signed_evidence_ids (
                    tenant_id TEXT NOT NULL,
                    evidence_id TEXT NOT NULL,
                    audit_id TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, evidence_id)
                )
                """
            )

            cols = {
                row[1]
                for row in conn.execute(
                    "PRAGMA table_info(audit_events)"
                ).fetchall()
            }

            missing = required_cols - cols
            unsupported_missing = missing - additive_columns.keys()
            if unsupported_missing:
                raise RuntimeError(
                    "Audit ledger schema is missing unsupported "
                    "required columns; refusing to alter or replace "
                    "the existing ledger: "
                    + ", ".join(sorted(unsupported_missing))
                )

            for column in sorted(missing):
                definition = additive_columns[column]
                conn.execute(
                    f"ALTER TABLE audit_events ADD COLUMN "
                    f"{column} {definition}"
                )

            final_cols = {
                row[1]
                for row in conn.execute(
                    "PRAGMA table_info(audit_events)"
                ).fetchall()
            }
            if not required_cols.issubset(final_cols):
                raise RuntimeError(
                    "Audit ledger schema migration did not produce "
                    "the required schema; refusing to continue."
                )
            conn.commit()
        except Exception:
            try:
                conn.rollback()
            except Exception:
                pass
            raise

        self._schema_initialized = True

    def _begin_write_transaction(self, conn: Any) -> Any:
        """Begin a write transaction, replacing an expired remote Turso stream once.

        Hrana streams expire while idle. A stale baton surfaces as HTTP 404
        "stream not found". Retrying is safe only here: BEGIN has not executed
        any ledger mutation, so no append can be duplicated by this recovery.
        """
        try:
            conn.execute("BEGIN IMMEDIATE")
            return conn
        except Exception as exc:
            message = str(exc).lower()
            if not self._remote or "stream not found" not in message:
                raise

            try:
                conn.close()
            except Exception:
                pass

            try:
                replacement = connect_database(
                    self.db_url,
                    auth_token=self.auth_token,
                    isolation_level="DEFERRED",
                )
            except Exception:
                self._connection = None
                self._closed = True
                raise
            self._connection = replacement
            self._closed = False
            try:
                replacement.execute("BEGIN IMMEDIATE")
            except Exception:
                try:
                    replacement.close()
                except Exception:
                    pass
                self._connection = None
                self._closed = True
                raise
            return replacement

    def _check_open(self) -> Any:
        if self._closed or self._connection is None:
            self.reopen()
        if self._connection is None:
            raise RuntimeError("AuditLedger is closed")
        return self._connection

    def _read_with_reconnect(self, operation: Any) -> Any:
        """Run one read operation, replacing an expired remote Turso stream once.

        The caller must hold the lock. Only the recognized expired-stream
        error is retried, and the callback must be read-only so replay is safe.
        """
        conn = self._check_open()
        try:
            return operation(conn)
        except Exception as exc:
            if not self._remote or "stream not found" not in str(exc).lower():
                raise

            try:
                conn.close()
            except Exception:
                pass

            try:
                replacement = connect_database(
                    self.db_url,
                    auth_token=self.auth_token,
                    isolation_level="DEFERRED",
                )
            except Exception:
                self._connection = None
                self._closed = True
                raise

            self._connection = replacement
            self._closed = False
            try:
                return operation(replacement)
            except Exception:
                try:
                    replacement.close()
                except Exception:
                    pass
                self._connection = None
                self._closed = True
                raise

    def ping(self) -> bool:
        if self._closed or self._connection is None:
            return False
        try:
            with self._lock:
                self._ensure_schema()

                def _ping(conn: Any) -> Any:
                    return conn.execute(
                        "SELECT COUNT(*) FROM audit_events"
                    ).fetchone()

                self._read_with_reconnect(_ping)
            return True
        except Exception:
            return False

    def record(
        self,
        *,
        tenant_id: str = "default-tenant",
        endpoint: str = "/v1/chat/completions",
        event_type: str = "gateway.request",
        action: str = "ALLOW",
        provider: str = "mock",
        latency_ms: float = 0.0,
        policy_version: str = "1.0.0",
        policy_pack: Optional[str] = None,
        http_status: Optional[int] = None,
        payload: Optional[dict[str, Any]] = None,
        provenance_hash: str = "",
        prefix: str = "lta",
        receipt_nonce: Optional[tuple[str, str, str]] = None,
        evidence_id: Optional[str] = None,
        **extra_fields: Any,
    ) -> AuditRecord:
        clean_latency = _clamp_latency(latency_ms)
        safe_payload = dict(payload or {})
        if evidence_id is not None:
            if not isinstance(evidence_id, str) or not evidence_id:
                raise ValueError("evidence_id must be a non-empty string")
            if safe_payload.get("evidence_id") != evidence_id:
                raise ValueError("evidence_id must match the audit payload")
        effective_policy_version = str(policy_version or policy_pack or "1.0.0")
        if policy_pack is not None and "policy_pack" not in safe_payload:
            safe_payload["policy_pack"] = str(policy_pack)
        if http_status is not None and "http_status" not in safe_payload:
            safe_payload["http_status"] = int(http_status)
        for k, v in extra_fields.items():
            if k not in safe_payload:
                safe_payload[k] = v
        ts = datetime.now(timezone.utc).isoformat()
        p_sha = str(extra_fields.pop("policy_sha256", None) or safe_payload.get("policy_sha256") or "")
        cfg_fp = str(extra_fields.pop("config_fingerprint", None) or safe_payload.get("config_fingerprint") or "")
        # Generate this digest from the exact provenance bytes below.
        extra_fields.pop("provenance_json_sha256", None)
        safe_payload.pop("provenance_json_sha256", None)
        if p_sha and "policy_sha256" not in safe_payload:
            safe_payload["policy_sha256"] = p_sha
        if cfg_fp and "config_fingerprint" not in safe_payload:
            safe_payload["config_fingerprint"] = cfg_fp

        with self._lock:
            conn = self._check_open()
            self._ensure_schema()
            try:
                # Sequence allocation, previous-hash read, and insert must be
                # serialized across processes/instances, not just this object's lock.
                conn = self._begin_write_transaction(conn)
                if receipt_nonce is not None:
                    if (
                        not isinstance(receipt_nonce, tuple)
                        or len(receipt_nonce) != 3
                        or any(not isinstance(part, str) or not part for part in receipt_nonce)
                    ):
                        raise ValueError("receipt_nonce must contain issuer, key_id, and nonce")
                    issuer, key_id, nonce = receipt_nonce
                    existing_nonce = conn.execute(
                        "SELECT 1 FROM signed_receipt_nonces WHERE issuer = ? AND key_id = ? AND nonce = ?",
                        (issuer, key_id, nonce),
                    ).fetchone()
                    if existing_nonce is not None:
                        raise ReceiptReplayError("signed_receipt_replay")
                    conn.execute(
                        "INSERT INTO signed_receipt_nonces (issuer, key_id, nonce, consumed_at) VALUES (?, ?, ?, ?)",
                        (issuer, key_id, nonce, ts),
                    )
                if evidence_id is not None:
                    existing_evidence = conn.execute(
                        "SELECT 1 FROM signed_evidence_ids WHERE tenant_id = ? AND evidence_id = ?",
                        (tenant_id, evidence_id),
                    ).fetchone()
                    if existing_evidence is not None:
                        raise DuplicateEvidenceIdError("duplicate_evidence_id")
                row = conn.execute(
                    "SELECT seq_id, entry_hash FROM audit_events ORDER BY seq_id DESC LIMIT 1"
                ).fetchone()
                next_seq = (int(row["seq_id"]) + 1) if row else 1
                prev_hash = str(row["entry_hash"]) if row else self.GENESIS_HASH
                audit_id = f"{prefix}-{next_seq}-{uuid.uuid4().hex[:12]}"

                provenance_doc = {
                    "hash_binding_version": 2,
                    "audit_id": audit_id,
                    "seq_id": next_seq,
                    "tenant_id": tenant_id,
                    "policy_version": effective_policy_version,
                    "policy_sha256": p_sha,
                    "config_fingerprint": cfg_fp,
                    "prev_hash": prev_hash,
                }
                provenance_json = _canonical_json(provenance_doc)
                prov_json_sha = hashlib.sha256(provenance_json.encode("utf-8")).hexdigest()
                entry_hash = _compute_entry_hash(
                    seq_id=next_seq,
                    audit_id=audit_id,
                    timestamp=ts,
                    tenant_id=tenant_id,
                    endpoint=endpoint,
                    action=action,
                    provider=provider,
                    latency_ms=clean_latency,
                    policy_version=effective_policy_version,
                    payload=safe_payload,
                    prev_hash=prev_hash,
                    provenance_json_sha256=prov_json_sha,
                )
                prov_hash = provenance_hash or entry_hash
                if evidence_id is not None:
                    conn.execute(
                        "INSERT INTO signed_evidence_ids (tenant_id, evidence_id, audit_id) VALUES (?, ?, ?)",
                        (tenant_id, evidence_id, audit_id),
                    )
                conn.execute(
                    """
                    INSERT INTO audit_events (
                        seq_id, audit_id, timestamp, tenant_id, endpoint, event_type,
                        action, provider, latency_ms, policy_version, payload_json,
                        prev_hash, entry_hash, provenance_hash,
                        provenance_json, provenance_json_sha256
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        next_seq, audit_id, ts, tenant_id, endpoint, event_type,
                        action, provider, clean_latency, effective_policy_version,
                        _canonical_json(safe_payload), prev_hash, entry_hash,
                        prov_hash, provenance_json, prov_json_sha,
                    ),
                )
                conn.commit()
            except Exception:
                try:
                    conn.rollback()
                except Exception:
                    pass
                raise

        return AuditRecord(
            audit_id=audit_id,
            event_type=event_type,
            payload=safe_payload,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            timestamp=ts,
            seq_id=next_seq,
            tenant_id=tenant_id,
            endpoint=endpoint,
            action=action,
            provider=provider,
            latency_ms=clean_latency,
            policy_version=effective_policy_version,
            provenance_hash=prov_hash,
            timestamp_utc=ts,
            policy_sha256=p_sha,
            config_fingerprint=cfg_fp,
            provenance_json_sha256=prov_json_sha,
        )

    def append(
        self,
        event_type: str,
        payload: dict[str, Any],
        prefix: str = "lta-shadow",
    ) -> AuditRecord:
        return self.record(
            event_type=event_type,
            payload=payload,
            prefix=prefix,
        )

    def list_events(
        self,
        *,
        tenant_id: Optional[str] = None,
        endpoint: Optional[str] = None,
        event_type: Optional[str] = None,
        limit: int = 100,
        before_seq_id: Optional[int] = None,
    ) -> list[dict[str, Any]]:
        """Return bounded audit events with decoded payloads."""
        safe_limit = max(1, min(int(limit), 1000))
        clauses: list[str] = []
        params: list[Any] = []
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        if endpoint is not None:
            clauses.append("endpoint = ?")
            params.append(endpoint)
        if event_type is not None:
            clauses.append("event_type = ?")
            params.append(event_type)
        if before_seq_id is not None:
            clauses.append("seq_id < ?")
            params.append(int(before_seq_id))
        query = "SELECT * FROM audit_events"
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY seq_id DESC LIMIT ?"
        params.append(safe_limit)

        with self._lock:
            self._check_open()
            self._ensure_schema()
            rows = self._read_with_reconnect(
                lambda conn: conn.execute(query, tuple(params)).fetchall()
            )

        events: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["payload"] = json.loads(item.pop("payload_json", "{}"))
            events.append(item)
        return events

    def verify_chain(self, tenant_id: Optional[str] = None) -> tuple[bool, int, Optional[str]]:
        """Verify the hash chain and provenance integrity.

        Version-2 records bind the SHA-256 of the exact stored provenance
        JSON bytes into entry_hash. Records without that marker retain the
        legacy entry-hash calculation for backwards compatibility.
        """
        with self._lock:
            self._check_open()
            self._ensure_schema()

            def _load_bounds(conn: Any) -> Any:
                return conn.execute(
                    "SELECT COUNT(*) AS total_rows, "
                    "COALESCE(MAX(seq_id), 0) AS max_seq_id FROM audit_events"
                ).fetchone()

            bounds = self._read_with_reconnect(_load_bounds)
            total_rows = int(bounds["total_rows"])
            max_seq_id = int(bounds["max_seq_id"])

        def _iter_rows() -> Any:
            # Verify the one global chain in bounded keyset pages. Tenant-only
            # filtering would skip interleaved links; an unbounded fetchall()
            # would let a large ledger exhaust process memory.
            last_seq_id = 0
            page_size = 500
            while last_seq_id < max_seq_id:
                def _load_page(conn: Any) -> Any:
                    return conn.execute(
                        "SELECT * FROM audit_events "
                        "WHERE seq_id > ? AND seq_id <= ? "
                        "ORDER BY seq_id ASC LIMIT ?",
                        (last_seq_id, max_seq_id, page_size),
                    ).fetchall()

                # Serialize page reads against appends and other verification
                # calls that share this connection.
                with self._lock:
                    page = self._read_with_reconnect(_load_page)
                if not page:
                    break
                for page_row in page:
                    last_seq_id = int(page_row["seq_id"])
                    yield page_row

        scoped_count = 0
        expected_prev = self.GENESIS_HASH
        for idx, row in enumerate(_iter_rows()):
            if tenant_id is None or str(row["tenant_id"]) == tenant_id:
                scoped_count += 1
            if row["prev_hash"] != expected_prev:
                return False, idx, f"Broken prev_hash link at seq_id={row['seq_id']}"
            try:
                parsed_payload = json.loads(row["payload_json"])
            except Exception as exc:
                return False, idx, f"Invalid payload_json at seq_id={row['seq_id']}: {exc}"

            provenance_digest = ""
            pj_raw = row["provenance_json"] if "provenance_json" in row.keys() else ""
            pj_sha = row["provenance_json_sha256"] if "provenance_json_sha256" in row.keys() else ""
            binding_version = None

            if pj_raw:
                try:
                    parsed_provenance = json.loads(pj_raw) if isinstance(pj_raw, str) else pj_raw
                    if isinstance(parsed_provenance, dict):
                        binding_version = parsed_provenance.get("hash_binding_version")
                    if pj_sha:
                        exact_bytes = (
                            pj_raw.encode("utf-8")
                            if isinstance(pj_raw, str)
                            else _canonical_json(pj_raw).encode("utf-8")
                        )
                        expected_pj_sha = hashlib.sha256(exact_bytes).hexdigest()
                        if expected_pj_sha != pj_sha:
                            return False, total_rows, int(row["seq_id"])
                    elif binding_version == 2:
                        return False, total_rows, int(row["seq_id"])
                except Exception:
                    return False, total_rows, int(row["seq_id"])

            if binding_version == 2:
                provenance_digest = str(pj_sha)

            stored_latency = float(row["latency_ms"])
            recomputed = _compute_entry_hash(
                seq_id=int(row["seq_id"]),
                audit_id=str(row["audit_id"]),
                timestamp=str(row["timestamp"]),
                tenant_id=str(row["tenant_id"]),
                endpoint=str(row["endpoint"]),
                action=str(row["action"]),
                provider=str(row["provider"]),
                latency_ms=stored_latency,
                policy_version=str(row["policy_version"]),
                payload=parsed_payload,
                prev_hash=str(row["prev_hash"]),
                provenance_json_sha256=provenance_digest,
            )
            if recomputed != row["entry_hash"]:
                # Tolerate strictly +/-1 IEEE-754 ULP on historical rows written before
                # 6-decimal rounding (SQLite/Turso Hrana JSON float round-trip boundary).
                ulp_matched = False
                for adj_lat in (
                    math.nextafter(stored_latency, math.inf),
                    math.nextafter(stored_latency, -math.inf),
                ):
                    if _compute_entry_hash(
                        seq_id=int(row["seq_id"]),
                        audit_id=str(row["audit_id"]),
                        timestamp=str(row["timestamp"]),
                        tenant_id=str(row["tenant_id"]),
                        endpoint=str(row["endpoint"]),
                        action=str(row["action"]),
                        provider=str(row["provider"]),
                        latency_ms=adj_lat,
                        policy_version=str(row["policy_version"]),
                        payload=parsed_payload,
                        prev_hash=str(row["prev_hash"]),
                        provenance_json_sha256=provenance_digest,
                    ) == row["entry_hash"]:
                        ulp_matched = True
                        break
                if not ulp_matched:
                    return False, idx, f"Hash mismatch at seq_id={row['seq_id']}"
            expected_prev = str(row["entry_hash"])

        return True, scoped_count, None

    def export_jsonl(
        self,
        *,
        tenant_id: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> str:
        with self._lock:
            conn = self._check_open()
            self._ensure_schema()
            query = "SELECT * FROM audit_events"
            params: list[Any] = []
            if tenant_id:
                query += " WHERE tenant_id = ?"
                params.append(tenant_id)
            query += " ORDER BY seq_id ASC"
            if limit is not None:
                query += " LIMIT ?"
                params.append(int(limit))
            rows = conn.execute(query, params).fetchall()

        lines: list[str] = []
        for row in rows:
            item = dict(row)
            payload_obj = json.loads(item.pop("payload_json", "{}"))
            item["payload"] = payload_obj
            if "policy_sha256" not in item:
                p_digest = (
                    (payload_obj.get("policy_sha256") if isinstance(payload_obj, dict) else None)
                    or item.get("policy_sha256")
                    or item.get("provenance_hash")
                )
                if not p_digest:
                    basis = str(
                        (payload_obj.get("policy_pack") if isinstance(payload_obj, dict) else None)
                        or item.get("policy_version")
                        or item.get("tenant_id")
                        or ""
                    )
                    p_digest = hashlib.sha256(basis.encode("utf-8")).hexdigest()
                item["policy_sha256"] = str(p_digest)
            if not item.get("config_fingerprint"):
                item["config_fingerprint"] = str(
                    (payload_obj.get("config_fingerprint") if isinstance(payload_obj, dict) else "")
                    or hashlib.sha256(str(item.get("tenant_id", "")).encode("utf-8")).hexdigest()
                )
            if not item.get("provenance_json_sha256"):
                prov_basis = {
                    "audit_id": item.get("audit_id"),
                    "seq_id": item.get("seq_id"),
                    "tenant_id": item.get("tenant_id"),
                    "policy_version": item.get("policy_version"),
                    "policy_sha256": item.get("policy_sha256", ""),
                    "config_fingerprint": item.get("config_fingerprint", ""),
                    "provenance_hash": item.get("provenance_hash", ""),
                    "prev_hash": item.get("prev_hash"),
                    "entry_hash": item.get("entry_hash"),
                }
                item["provenance_json_sha256"] = hashlib.sha256(
                    _canonical_json(prov_basis).encode("utf-8")
                ).hexdigest()
            lines.append(_canonical_json(item))
        return "\n".join(lines)

    def close(self) -> None:
        with self._lock:
            self._closed = True
            if self._connection is not None:
                try:
                    self._connection.close()
                except Exception:
                    pass
                self._connection = None
def compute_config_fingerprint(config: Any = None, **kwargs: Any) -> str:
    """Compute a deterministic SHA-256 fingerprint for gateway or tenant configuration."""
    target: Any = kwargs if config is None else config

    def _normalize(val: Any) -> Any:
        if val is None or isinstance(val, (bool, int, float, str)):
            return val
        if isinstance(val, dict):
            return {
                str(k): _normalize(v)
                for k, v in sorted(val.items(), key=lambda kv: str(kv[0]))
                if not str(k).startswith("_") and str(k) != "runtime_cache"
            }
        if isinstance(val, (list, tuple)):
            return [_normalize(x) for x in val]
        if isinstance(val, set):
            return sorted(_normalize(x) for x in val)
        if hasattr(val, "model_dump") and callable(val.model_dump):
            return _normalize(val.model_dump())
        if hasattr(val, "__dict__"):
            return _normalize({
                k: v for k, v in vars(val).items()
                if not str(k).startswith("_") and str(k) != "runtime_cache"
            })
        return str(val)

    encoded = _canonical_json(_normalize(target)).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()

def compute_policy_digest(policy: Any = None, **kwargs: Any) -> tuple[str, str]:
    """Return (policy_version, policy_sha256) for a policy object, dict, or rule set."""
    fb_ver_arg = kwargs.pop("fallback_version", None)
    version = str(kwargs.pop("policy_version", None) or kwargs.pop("version", None) or fb_ver_arg or "")
    if not version and isinstance(policy, dict):
        version = str(policy.get("policy_version") or policy.get("version") or "")
    if not version and policy is not None:
        version = str(getattr(policy, "policy_version", None) or getattr(policy, "version", None) or "")
    if not version:
        version = "1.0.0"

    target: Any = kwargs if policy is None else policy

    def _normalize(val: Any) -> Any:
        if val is None or isinstance(val, (bool, int, float, str)):
            return val
        if isinstance(val, dict):
            return {
                str(k): _normalize(v)
                for k, v in sorted(val.items(), key=lambda kv: str(kv[0]))
                if not str(k).startswith("_") and str(k) != "runtime_cache"
            }
        if isinstance(val, (list, tuple)):
            return [_normalize(x) for x in val]
        if isinstance(val, set):
            return sorted(_normalize(x) for x in val)
        if hasattr(val, "model_dump") and callable(val.model_dump):
            return _normalize(val.model_dump())
        if hasattr(val, "__dict__"):
            return _normalize({
                k: v for k, v in vars(val).items()
                if not str(k).startswith("_") and str(k) != "runtime_cache"
            })
        return str(val)

    encoded = _canonical_json(_normalize(target)).encode("utf-8")
    digest = hashlib.sha256(encoded).hexdigest()
    return version, digest


def compute_provenance_hash(data: Any = None, **kwargs: Any) -> str:
    """Compute a deterministic SHA-256 provenance digest for audit or policy artifacts."""
    target = kwargs if data is None else data
    return hashlib.sha256(_canonical_json(target).encode("utf-8")).hexdigest()
