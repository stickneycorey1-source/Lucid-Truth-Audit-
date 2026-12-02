from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from typing import Any


def canonicalize_payload(payload: Any) -> str:
    """Serialize any payload into deterministic canonical JSON."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def compute_provenance_hash(
    payload: Any,
    *,
    parent_hash: str = "",
    metadata: dict[str, Any] | None = None,
) -> str:
    """Compute a SHA-256 provenance digest linking payload, metadata, and parent hash."""
    record = {
        "parent_hash": parent_hash or "",
        "metadata": metadata or {},
        "payload_canonical": canonicalize_payload(payload),
    }
    encoded = canonicalize_payload(record).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True)
class ProvenanceEntry:
    """Immutable provenance record for an audited artifact or decision."""

    artifact_id: str
    digest: str
    parent_hash: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ProvenanceSnapshot:
    """Immutable point-in-time snapshot of policy, runtime, and execution provenance."""

    snapshot_id: str
    captured_at_utc: str
    policy_name: str
    policy_version: str
    policy_sha256: str
    provider: str
    normalizer_version: str
    sanitizer_version: str
    config_fingerprint: str
    snapshot_hash: str
    extra: dict[str, Any] = field(default_factory=dict)


def build_provenance_snapshot(
    *,
    snapshot_id: str,
    policy_name: str = "default",
    policy_version: str = "2.4.0",
    policy_sha256: str = "0" * 64,
    provider: str = "mock",
    normalizer_version: str = "1.0.0",
    sanitizer_version: str = "1.0.0",
    config: Any = None,
    extra: dict[str, Any] | None = None,
    captured_at_utc: str | None = None,
) -> ProvenanceSnapshot:
    ts = captured_at_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    cfg_fp = compute_config_fingerprint(config if config is not None else {
        "policy_name": policy_name,
        "policy_version": policy_version,
        "policy_sha256": policy_sha256,
        "provider": provider,
        "normalizer_version": normalizer_version,
        "sanitizer_version": sanitizer_version,
    })
    extra_copy = dict(extra or {})
    snap_hash = compute_provenance_hash(
        {
            "snapshot_id": snapshot_id,
            "captured_at_utc": ts,
            "policy_name": policy_name,
            "policy_version": policy_version,
            "policy_sha256": policy_sha256,
            "provider": provider,
            "normalizer_version": normalizer_version,
            "sanitizer_version": sanitizer_version,
            "config_fingerprint": cfg_fp,
        },
        parent_hash=policy_sha256,
        metadata=extra_copy,
    )
    return ProvenanceSnapshot(
        snapshot_id=snapshot_id,
        captured_at_utc=ts,
        policy_name=policy_name,
        policy_version=policy_version,
        policy_sha256=policy_sha256,
        provider=provider,
        normalizer_version=normalizer_version,
        sanitizer_version=sanitizer_version,
        config_fingerprint=cfg_fp,
        snapshot_hash=snap_hash,
        extra=extra_copy,
    )


class ProvenanceChain:
    """Append-only chain of provenance entries with hash verification."""

    def __init__(self) -> None:
        self._entries: list[ProvenanceEntry] = []

    @property
    def entries(self) -> list[ProvenanceEntry]:
        return list(self._entries)

    def append(
        self,
        artifact_id: str,
        payload: Any,
        *,
        metadata: dict[str, Any] | None = None,
    ) -> ProvenanceEntry:
        parent = self._entries[-1].digest if self._entries else ""
        meta_copy = dict(metadata or {})
        digest = compute_provenance_hash(payload, parent_hash=parent, metadata=meta_copy)
        entry = ProvenanceEntry(
            artifact_id=artifact_id,
            digest=digest,
            parent_hash=parent,
            metadata=meta_copy,
        )
        self._entries.append(entry)
        return entry

    def verify(self) -> bool:
        expected_parent = ""
        for entry in self._entries:
            if entry.parent_hash != expected_parent:
                return False
            expected_parent = entry.digest
        return True


def compute_config_fingerprint(config: Any = None, **kwargs: Any) -> str:
    """Compute a deterministic SHA-256 fingerprint for gateway configuration."""
    target = kwargs if config is None else config
    canonical = json.dumps(target, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
