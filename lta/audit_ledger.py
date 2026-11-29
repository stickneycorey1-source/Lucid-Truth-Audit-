from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import math
import sqlite3
import threading
from typing import Any, Optional
import uuid


def _clamp_latency(value: Any) -> float:
    try:
        val = float(value)
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(val) or val < 0.0:
        return 0.0
    return val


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
) -> str:
    material = _canonical_json(
        {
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
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


@dataclass
class AuditRecord:
    audit_id: str
    event_type: str
    payload: dict[str, Any]
    prev_hash: str
    entry_hash: str
    timestamp: str
    seq_id: int = 1
    tenant_id: str = "default-tenant"
    endpoint: str = "/v1/chat/completions"
    action: str = "ALLOW"
    provider: str = "mock"
    latency_ms: float = 0.0
    policy_version: str = "1.0.0"
    provenance_hash: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class AuditLedger:
    """Hash-chained audit ledger backed by SQLite (with Postgres URL fallback to in-memory SQLite)."""

    GENESIS_HASH = "0" * 64

    def __init__(self, db_url: str = "sqlite:///:memory:", *, pool: Any = None) -> None:
        self.db_url = (db_url or "sqlite:///:memory:").strip()
        self._pool = pool
        self._lock = threading.Lock()
        self._closed = False
        self._connection: Optional[sqlite3.Connection] = None

        self.reopen()

    def reopen(self) -> None:
        with self._lock:
            if self._connection is not None and not self._closed:
                return
            if self._connection is not None:
                try:
                    self._connection.close()
                except sqlite3.Error:
                    pass
            sqlite_path = self._resolve_sqlite_path(self.db_url)
            self._connection = sqlite3.connect(sqlite_path, check_same_thread=False)
            self._connection.row_factory = sqlite3.Row
            if sqlite_path != ":memory:":
                try:
                    self._connection.execute("PRAGMA journal_mode=WAL;")
                except sqlite3.Error:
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
        if db_url.startswith(("postgres://", "postgresql://")):
            return ":memory:"
        return db_url

    def _ensure_schema(self) -> None:
        if self._connection is None:
            return
        with self._connection:
            self._connection.execute(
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
                    provenance_hash TEXT NOT NULL
                )
                """
            )

    def _check_open(self) -> sqlite3.Connection:
        if self._closed or self._connection is None:
            self.reopen()
        if self._connection is None:
            raise RuntimeError("AuditLedger is closed")
        return self._connection

    def ping(self) -> bool:
        if self._closed or self._connection is None:
            return False
        try:
            with self._lock:
                self._ensure_schema()
                cur = self._connection.execute("SELECT COUNT(*) FROM audit_events")
                cur.fetchone()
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
        **extra_fields: Any,
    ) -> AuditRecord:
        clean_latency = _clamp_latency(latency_ms)
        safe_payload = dict(payload or {})
        effective_policy_version = str(policy_pack or policy_version or "1.0.0")
        if policy_pack is not None and "policy_pack" not in safe_payload:
            safe_payload["policy_pack"] = str(policy_pack)
        if http_status is not None and "http_status" not in safe_payload:
            safe_payload["http_status"] = int(http_status)
        for k, v in extra_fields.items():
            if k not in safe_payload:
                safe_payload[k] = v
        ts = datetime.now(timezone.utc).isoformat()

        with self._lock:
            conn = self._check_open()
            self._ensure_schema()
            try:
                row = conn.execute(
                    "SELECT seq_id, entry_hash FROM audit_events ORDER BY seq_id DESC LIMIT 1"
                ).fetchone()
                next_seq = (int(row["seq_id"]) + 1) if row else 1
                prev_hash = str(row["entry_hash"]) if row else self.GENESIS_HASH
                audit_id = f"{prefix}-{next_seq}-{uuid.uuid4().hex[:12]}"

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
                )
                prov_hash = provenance_hash or entry_hash

                with conn:
                    conn.execute(
                        """
                        INSERT INTO audit_events (
                            seq_id, audit_id, timestamp, tenant_id, endpoint, event_type,
                            action, provider, latency_ms, policy_version, payload_json,
                            prev_hash, entry_hash, provenance_hash
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            next_seq,
                            audit_id,
                            ts,
                            tenant_id,
                            endpoint,
                            event_type,
                            action,
                            provider,
                            clean_latency,
                            effective_policy_version,
                            _canonical_json(safe_payload),
                            prev_hash,
                            entry_hash,
                            prov_hash,
                        ),
                    )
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

    def verify_chain(self, tenant_id: Optional[str] = None) -> tuple[bool, int, Optional[str]]:
        """Verify cryptographic hash chain integrity; returns (valid, checked_count, error_reason)."""
        with self._lock:
            conn = self._check_open()
            self._ensure_schema()
            if tenant_id:
                rows = conn.execute(
                    "SELECT * FROM audit_events WHERE tenant_id = ? ORDER BY seq_id ASC",
                    (tenant_id,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM audit_events ORDER BY seq_id ASC").fetchall()

        expected_prev = self.GENESIS_HASH
        for idx, row in enumerate(rows):
            if tenant_id is None and row["prev_hash"] != expected_prev:
                return False, idx, f"Broken prev_hash link at seq_id={row['seq_id']}"
            try:
                parsed_payload = json.loads(row["payload_json"])
            except Exception as exc:
                return False, idx, f"Invalid payload_json at seq_id={row['seq_id']}: {exc}"

            recomputed = _compute_entry_hash(
                seq_id=int(row["seq_id"]),
                audit_id=str(row["audit_id"]),
                timestamp=str(row["timestamp"]),
                tenant_id=str(row["tenant_id"]),
                endpoint=str(row["endpoint"]),
                action=str(row["action"]),
                provider=str(row["provider"]),
                latency_ms=float(row["latency_ms"]),
                policy_version=str(row["policy_version"]),
                payload=parsed_payload,
                prev_hash=str(row["prev_hash"]),
            )
            if recomputed != row["entry_hash"]:
                return False, idx, f"Hash mismatch at seq_id={row['seq_id']}"
            expected_prev = str(row["entry_hash"])

        return True, len(rows), None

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
            item["payload"] = json.loads(item.pop("payload_json", "{}"))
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
            return {str(k): _normalize(v) for k, v in sorted(val.items(), key=lambda kv: str(kv[0]))}
        if isinstance(val, (list, tuple)):
            return [_normalize(x) for x in val]
        if isinstance(val, set):
            return sorted(_normalize(x) for x in val)
        if hasattr(val, "model_dump") and callable(val.model_dump):
            return _normalize(val.model_dump())
        if hasattr(val, "__dict__"):
            return _normalize(vars(val))
        return str(val)

    encoded = _canonical_json(_normalize(target)).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()

def compute_policy_digest(policy: Any = None, **kwargs: Any) -> tuple[str, str]:
    """Return (policy_version, policy_sha256) for a policy object, dict, or rule set."""
    version = str(kwargs.pop("policy_version", None) or kwargs.pop("version", None) or "")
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
            return {str(k): _normalize(v) for k, v in sorted(val.items(), key=lambda kv: str(kv[0]))}
        if isinstance(val, (list, tuple)):
            return [_normalize(x) for x in val]
        if isinstance(val, set):
            return sorted(_normalize(x) for x in val)
        if hasattr(val, "model_dump") and callable(val.model_dump):
            return _normalize(val.model_dump())
        if hasattr(val, "__dict__"):
            return _normalize(vars(val))
        return str(val)

    encoded = _canonical_json(_normalize(target)).encode("utf-8")
    digest = hashlib.sha256(encoded).hexdigest()
    return version, digest
