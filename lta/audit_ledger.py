from __future__ import annotations
import hashlib
import json
from dataclasses import dataclass
from typing import Any

GENESIS_HASH = "0" * 64


def _canon(data: dict[str, Any]) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_policy_digest(
    payload: Any,
    fallback_name: str = "default",
    fallback_version: str = "2.4.0",
) -> str | tuple[str, str]:
    raw = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True, default=str)
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    if isinstance(payload, dict):
        ver = str(payload.get("version") or fallback_version)
        return ver, digest
    if fallback_name or fallback_version != "2.4.0":
        return fallback_version, digest
    return digest


def compute_config_fingerprint(payload: Any = None, **kwargs: Any) -> str:
    data = payload if payload is not None else kwargs
    raw = data if isinstance(data, str) else json.dumps(data, sort_keys=True, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass
class AuditRecord:
    index: int
    audit_id: str
    prev_hash: str
    event_type: str
    payload: dict[str, Any]
    entry_hash: str


class AuditLedger:
    def __init__(self, db_url: str = "sqlite:///:memory:") -> None:
        self.db_url = db_url
        self.records: list[AuditRecord] = []

    def ping(self) -> bool:
        return True

    def close(self) -> None:
        pass

    @property
    def latest_hash(self) -> str:
        return self.records[-1].entry_hash if self.records else GENESIS_HASH

    def append(self, event_type: str, payload: dict[str, Any], prefix: str = "lta-shadow") -> AuditRecord:
        idx = len(self.records)
        prev = self.latest_hash
        aid = f"{prefix}-{idx}-{hashlib.sha256(f'{idx}:{prev}:{_canon(payload)}'.encode()).hexdigest()[:12]}"
        ehash = hashlib.sha256(
            _canon({"index": idx, "audit_id": aid, "prev_hash": prev, "event_type": event_type, "payload": payload}).encode()
        ).hexdigest()
        rec = AuditRecord(idx, aid, prev, event_type, payload, ehash)
        self.records.append(rec)
        return rec

    def record(self, **kwargs: Any) -> AuditRecord:
        event_type = str(kwargs.get("event_type") or kwargs.get("action") or "audit_event")
        payload = dict(kwargs)
        return self.append(event_type=event_type, payload=payload)

    def export_jsonl(self, tenant_id: str | None = None) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for r in self.records:
            if tenant_id is not None and r.payload.get("tenant_id") != tenant_id:
                continue
            out.append({"index": r.index, "audit_id": r.audit_id, "prev_hash": r.prev_hash, "event_type": r.event_type, "payload": r.payload, "entry_hash": r.entry_hash})
        return out

    def verify_chain(self) -> tuple[bool, str]:
        prev = GENESIS_HASH
        for i, r in enumerate(self.records):
            if r.index != i:
                return False, f"out_of_order_index_at_{i}"
            if r.prev_hash != prev:
                return False, f"broken_prev_hash_at_{i}"
            check = hashlib.sha256(
                _canon({"index": r.index, "audit_id": r.audit_id, "prev_hash": r.prev_hash, "event_type": r.event_type, "payload": r.payload}).encode()
            ).hexdigest()
            if check != r.entry_hash:
                return False, f"tampered_entry_hash_at_{i}"
            prev = r.entry_hash
        return True, "OK"

import hashlib as _hashlib
import json as _json
from typing import Any as _Any


def _safe_latency(latency: object, *, default: float = 0.0) -> float:
    """Return a non-negative finite float latency value."""
    try:
        val = float(latency)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return float(default)
    if val != val or val in (float("inf"), float("-inf")):
        return float(default)
    return max(0.0, val)


def compute_provenance_hash(
    payload: _Any,
    *,
    parent_hash: str = "",
    metadata: dict[str, _Any] | None = None,
) -> str:
    """Compute a deterministic SHA-256 provenance digest over canonicalized data."""
    envelope = {
        "parent_hash": parent_hash or "",
        "metadata": metadata or {},
        "payload": payload,
    }
    canonical = _json.dumps(
        envelope,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )
    return _hashlib.sha256(canonical.encode("utf-8")).hexdigest()
