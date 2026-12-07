"""Synthetic-only execution harness for the LTA Framework Digital Twin.

This module deliberately does not load application Settings, environment secrets,
production databases, provider adapters, or the production FastAPI lifespan.
It reuses the production PolicyEngine and AuditLedger with a fixed policy source
and a per-instance in-memory SQLite ledger.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import tempfile
from typing import Any

from lta.audit_ledger import AuditLedger
from lta.policy_engine import PolicyEngine


class SimulationInputError(ValueError):
    """Raised when a simulation request violates the fixed scenario contract."""


class SimulationRuntime:
    """Run bounded guard scenarios against real LTA policy logic in isolation."""

    SYNTHETIC_TENANT = "lta-digital-twin-synthetic"
    ALLOWED_POLICIES = frozenset({"default", "general_enterprise"})
    MAX_PROMPT_CHARS = 8192

    def __init__(self) -> None:
        # An empty per-instance directory prevents loading repository or
        # operator-supplied policy files. PolicyEngine supplies its safe default.
        self._policy_dir = tempfile.TemporaryDirectory(prefix="lta-twin-policy-")
        self._policy = PolicyEngine(policy_dir=Path(self._policy_dir.name))
        self._ledger = AuditLedger("sqlite:///:memory:")
        self._closed = False

    def run_guard(self, prompt: str, *, policy_name: str = "default") -> dict[str, Any]:
        if self._closed:
            raise RuntimeError("SimulationRuntime is closed")
        if not isinstance(prompt, str) or not prompt.strip():
            raise SimulationInputError("prompt must be a non-empty string")
        if len(prompt) > self.MAX_PROMPT_CHARS:
            raise SimulationInputError("prompt exceeds the simulation size limit")
        if policy_name not in self.ALLOWED_POLICIES:
            raise SimulationInputError("policy_name is not in the simulation allowlist")

        decision = self._policy.evaluate_input(prompt, policy_name=policy_name)
        pack = self._policy.get_pack(policy_name)
        prompt_sha256 = hashlib.sha256(prompt.encode("utf-8")).hexdigest()

        # Never persist the prompt or the decision's potentially unredacted
        # blocked text. The ephemeral ledger stores only synthetic metadata.
        record = self._ledger.record(
            tenant_id=self.SYNTHETIC_TENANT,
            endpoint="/api/v1/guard",
            event_type="digital_twin.guard",
            action=decision.action,
            provider="mock",
            policy_version=str(pack.get("version", "unknown")),
            payload={
                "synthetic": True,
                "production_evidence": False,
                "prompt_sha256": prompt_sha256,
                "allowed": bool(decision.allowed),
                "reason": str(decision.reason),
                "vector": decision.vector,
                "redactions": list(decision.redactions),
            },
        )
        chain_valid, verified_count, verify_error = self._ledger.verify_chain()

        return {
            "synthetic": True,
            "production_evidence": False,
            "fidelity": "source_reused",
            "control_id": "gateway.guard",
            "policy_name": policy_name,
            "allowed": bool(decision.allowed),
            "action": str(decision.action),
            "http_status": int(decision.http_status),
            "reason": str(decision.reason),
            "vector": decision.vector,
            "redactions": list(decision.redactions),
            "sanitized_text": decision.text if decision.allowed else None,
            "prompt_sha256": prompt_sha256,
            "audit": {
                "audit_id": record.audit_id,
                "seq_id": record.seq_id,
                "entry_hash": record.entry_hash,
                "provenance_json_sha256": record.provenance_json_sha256,
                "chain_valid": chain_valid,
                "verified_count": verified_count,
                "verification_error": verify_error,
                "storage": "per-run in-memory SQLite",
            },
        }

    def close(self) -> None:
        if not self._closed:
            try:
                self._ledger.close()
            finally:
                self._policy_dir.cleanup()
                self._closed = True

    def __enter__(self) -> "SimulationRuntime":
        if self._closed:
            raise RuntimeError("SimulationRuntime is closed")
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.close()
