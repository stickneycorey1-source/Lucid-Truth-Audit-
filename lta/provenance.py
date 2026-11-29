from __future__ import annotations

from dataclasses import dataclass, field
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
        digest = compute_provenance_hash(payload, parent_hash=parent, metadata=metadata)
        entry = ProvenanceEntry(
            artifact_id=artifact_id,
            digest=digest,
            parent_hash=parent,
            metadata=dict(metadata or {}),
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
    import hashlib, json
    target = kwargs if config is None else config
    canonical = json.dumps(target, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
