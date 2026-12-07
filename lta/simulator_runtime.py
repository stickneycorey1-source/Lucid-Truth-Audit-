"""Synthetic-only execution harness for the LTA Framework Digital Twin.

The runtime copies a fixed allowlist of repository policy packs into an isolated
temporary directory, reuses the production PolicyEngine and AuditLedger, and
keeps all generated audit records in a per-instance in-memory SQLite database.
It never loads deployment settings or secrets and never calls a provider.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import math
from pathlib import Path
import shutil
import tempfile
from typing import Any, Sequence

from pydantic import ValidationError

from lta.schemas import (
    LegacyGuardRequest,
    OpenAIChatCompletionRequest,
    ShadowIngestRequest,
)

from lta.audit_ledger import AuditLedger
from lta.config import Settings, TenantConfig, hash_api_key, role_allows
from lta.policy_engine import PolicyEngine
from lta.rate_limiter import SlidingWindowRateLimiter


class SimulationInputError(ValueError):
    """Raised when a simulation request violates the fixed scenario contract."""


class SimulationRuntime:
    """Run bounded input and output policy scenarios against real LTA logic."""

    SYNTHETIC_TENANT = "lta-digital-twin-synthetic"
    POLICY_FILES = {
        "general_enterprise": "general_enterprise.yaml",
        "finance_pci": "finance_pci.yaml",
        "healthcare_hipaa": "healthcare_hipaa.yaml",
        "logistics_fmcsa": "logistics_fmcsa.yaml",
    }
    ALLOWED_POLICIES = frozenset(POLICY_FILES)
    ALLOWED_PII_TYPES = frozenset(
        {"SSN", "API_SECRET", "MRN", "BANK_ACCOUNT", "ROUTING"}
    )
    MAX_PROMPT_CHARS = 8192
    SIMULATED_API_KEY_PEPPER = b"lta-digital-twin-synthetic-pepper-v1-32bytes"
    SIMULATED_CREDENTIALS = {
        "client": "synthetic-client-token-only-for-lta-tests",
        "admin": "synthetic-admin-token-only-for-lta-tests",
    }

    def __init__(self) -> None:
        self._policy_dir = tempfile.TemporaryDirectory(prefix="lta-twin-policy-")
        self._closed = False
        try:
            source_dir = Path(__file__).resolve().parents[1] / "policy_packs"
            self._policy_pack_digests: dict[str, str] = {}
            for policy_name, filename in self.POLICY_FILES.items():
                source = source_dir / filename
                if not source.is_file():
                    raise RuntimeError(f"Required simulation policy pack is missing: {filename}")
                raw_pack = source.read_bytes()
                self._policy_pack_digests[policy_name] = hashlib.sha256(raw_pack).hexdigest()
                shutil.copyfile(source, Path(self._policy_dir.name) / filename)

            self._policy = PolicyEngine(policy_dir=Path(self._policy_dir.name))
            missing = self.ALLOWED_POLICIES.difference(self._policy.list_packs())
            if missing:
                raise RuntimeError("Simulation policy packs failed to load: " + ", ".join(sorted(missing)))
            self._ledger = AuditLedger("sqlite:///:memory:")
            synthetic_tenants = {}
            for role, token in self.SIMULATED_CREDENTIALS.items():
                key_hash = hash_api_key(token, self.SIMULATED_API_KEY_PEPPER)
                synthetic_tenants[key_hash] = TenantConfig(
                    tenant_id="lta-simulated-" + role,
                    key_hash=key_hash,
                    role=role,
                    provider="mock",
                )
            self._identity_settings = Settings(
                environment="simulation",
                default_provider="mock",
                tenants=synthetic_tenants,
                api_key_pepper=self.SIMULATED_API_KEY_PEPPER,
            )
        except Exception:
            self._policy_dir.cleanup()
            self._closed = True
            raise

    def _validate_request(self, text: str, policy_name: str) -> None:
        if self._closed:
            raise RuntimeError("SimulationRuntime is closed")
        if not isinstance(text, str) or not text.strip():
            raise SimulationInputError("text must be a non-empty string")
        if len(text) > self.MAX_PROMPT_CHARS:
            raise SimulationInputError("text exceeds the simulation size limit")
        if policy_name not in self.ALLOWED_POLICIES:
            raise SimulationInputError("policy_name is not in the simulation allowlist")

    def _record_decision(
        self,
        *,
        text: str,
        policy_name: str,
        control_id: str,
        event_type: str,
        decision: Any,
    ) -> dict[str, Any]:
        pack = self._policy.get_pack(policy_name)
        policy_pack_sha256 = self._policy_pack_digests[policy_name]
        content_sha256 = hashlib.sha256(text.encode("utf-8")).hexdigest()
        record = self._ledger.record(
            tenant_id=self.SYNTHETIC_TENANT,
            endpoint="/digital-twin/" + control_id,
            event_type=event_type,
            action=decision.action,
            provider="mock",
            policy_version=str(pack.get("version", "unknown")),
            payload={
                "synthetic": True,
                "production_evidence": False,
                "content_sha256": content_sha256,
                "allowed": bool(decision.allowed),
                "reason": str(decision.reason),
                "vector": decision.vector,
                "redactions": list(decision.redactions),
                "policy_name": policy_name,
                "policy_pack_sha256": policy_pack_sha256,
            },
        )
        chain_valid, verified_count, verify_error = self._ledger.verify_chain()
        return {
            "synthetic": True,
            "production_evidence": False,
            "fidelity": "source_reused",
            "control_id": control_id,
            "policy_name": policy_name,
            "policy_version": str(pack.get("version", "unknown")),
            "policy_pack_sha256": policy_pack_sha256,
            "allowed": bool(decision.allowed),
            "action": str(decision.action),
            "http_status": int(decision.http_status),
            "reason": str(decision.reason),
            "vector": decision.vector,
            "redactions": list(decision.redactions),
            "sanitized_text": (
                getattr(decision, "sanitized_text", None)
                if decision.allowed
                else None
            ),
            "content_sha256": content_sha256,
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

    def run_rate_limit(
        self,
        request_count: int,
        *,
        limit: int = 3,
        window_seconds: float = 60.0,
        interval_seconds: float = 0.0,
        principal: str = "client",
    ) -> dict[str, Any]:
        """Run a deterministic sliding-window scenario with the production limiter."""
        if self._closed:
            raise RuntimeError("SimulationRuntime is closed")
        if isinstance(request_count, bool) or not isinstance(request_count, int) or not 1 <= request_count <= 500:
            raise SimulationInputError("request_count must be an integer between 1 and 500")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise SimulationInputError("limit must be an integer between 1 and 100")
        if isinstance(window_seconds, bool) or not isinstance(window_seconds, (int, float)):
            raise SimulationInputError("window_seconds must be a finite positive number")
        if isinstance(interval_seconds, bool) or not isinstance(interval_seconds, (int, float)):
            raise SimulationInputError("interval_seconds must be a finite non-negative number")
        try:
            window_value = float(window_seconds)
            interval_value = float(interval_seconds)
        except (OverflowError, ValueError):
            raise SimulationInputError("rate-limit timing values must be finite") from None
        if not math.isfinite(window_value) or not 0 < window_value <= 3600:
            raise SimulationInputError("window_seconds must be greater than 0 and at most 3600")
        if not math.isfinite(interval_value) or not 0 <= interval_value <= 3600:
            raise SimulationInputError("interval_seconds must be between 0 and 3600")
        if not isinstance(principal, str) or principal not in self.SIMULATED_CREDENTIALS:
            raise SimulationInputError("principal must be client or admin")

        tenant = self._identity_settings.authenticate(self.SIMULATED_CREDENTIALS[principal])
        if tenant is None:
            raise RuntimeError("Synthetic rate-limit principal could not be resolved")

        clock_state = [0.0]
        limiter = SlidingWindowRateLimiter(
            max_requests=limit,
            window_seconds=window_value,
            max_keys=4,
            prune_interval_seconds=window_value,
            redis_url=None,
            clock=lambda: clock_state[0],
        )
        # Match the production dependency's bucket key exactly: tenant_id.
        scope_key = tenant.tenant_id
        outcomes = []
        for _ in range(request_count):
            decision = limiter.check(key=scope_key, limit=limit)
            outcomes.append({
                "allowed": decision.allowed,
                "remaining": decision.remaining,
                "retry_after_seconds": decision.retry_after_seconds,
            })
            clock_state[0] += interval_value

        allowed_count = sum(1 for item in outcomes if item["allowed"])
        blocked_count = request_count - allowed_count
        final = outcomes[-1]
        scope_sha256 = hashlib.sha256(scope_key.encode("utf-8")).hexdigest()
        record = self._ledger.record(
            tenant_id=self.SYNTHETIC_TENANT,
            endpoint="/digital-twin/rate-limit",
            event_type="digital_twin.rate_limit",
            action="RATE_LIMIT" if blocked_count else "ALLOW",
            provider="mock",
            policy_version="sliding-window-v1",
            payload={
                "synthetic": True,
                "production_evidence": False,
                "scope_sha256": scope_sha256,
                "principal": principal,
                "request_count": request_count,
                "limit": limit,
                "window_seconds": window_value,
                "interval_seconds": interval_value,
                "allowed_count": allowed_count,
                "blocked_count": blocked_count,
            },
        )
        chain_valid, verified_count, verify_error = self._ledger.verify_chain()
        return {
            "synthetic": True,
            "production_evidence": False,
            "fidelity": "source_reused",
            "control_id": "resilience.rate_limit",
            "principal": principal,
            "request_count": request_count,
            "limit": limit,
            "window_seconds": window_value,
            "interval_seconds": interval_value,
            "allowed_count": allowed_count,
            "blocked_count": blocked_count,
            "http_status": 429 if blocked_count else 200,
            "remaining": final["remaining"],
            "retry_after_seconds": final["retry_after_seconds"],
            "outcomes": outcomes,
            "scope_sha256": scope_sha256,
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

    def run_authentication(
        self,
        api_key: str | None,
        *,
        required_role: str | None = None,
    ) -> dict[str, Any]:
        """Exercise production hashed-key lookup and the shared production role gate."""
        if self._closed:
            raise RuntimeError("SimulationRuntime is closed")
        if api_key is not None and not isinstance(api_key, str):
            raise SimulationInputError("api_key must be a string or None")
        if api_key is not None and len(api_key) > 512:
            raise SimulationInputError("api_key exceeds the simulation size limit")
        if required_role is not None:
            if not isinstance(required_role, str) or required_role.strip().lower() not in {"client", "admin"}:
                raise SimulationInputError("required_role must be client, admin, or None")

        token = api_key.strip() if isinstance(api_key, str) else ""
        credential_sha256 = hash_api_key(token) if token else None
        tenant = self._identity_settings.authenticate(token)
        authenticated = tenant is not None
        authorized = bool(
            authenticated
            and (
                required_role is None
                or role_allows(tenant, required_role)
            )
        )

        if not token:
            status_code, reason, vector = 401, "missing_credentials", "auth.missing_credentials"
        elif not authenticated:
            status_code, reason, vector = 401, "invalid_credentials", "auth.invalid_credentials"
        elif not authorized:
            status_code, reason, vector = 403, "role_required", "auth.admin_required"
        else:
            status_code, reason, vector = 200, "authenticated", None

        record = self._ledger.record(
            tenant_id=self.SYNTHETIC_TENANT,
            endpoint="/digital-twin/identity",
            event_type="digital_twin.identity_auth",
            action="ALLOW" if authorized else "BLOCK",
            provider="mock",
            policy_version="identity-v1",
            payload={
                "synthetic": True,
                "production_evidence": False,
                "credential_sha256": credential_sha256,
                "authenticated": authenticated,
                "authorized": authorized,
                "tenant_id": tenant.tenant_id if tenant else None,
                "role": tenant.role if tenant else None,
                "required_role": required_role,
                "reason": reason,
            },
        )
        chain_valid, verified_count, verify_error = self._ledger.verify_chain()
        return {
            "synthetic": True,
            "production_evidence": False,
            "fidelity": "source_reused",
            "control_id": "identity.api_key_rbac",
            "authenticated": authenticated,
            "authorized": authorized,
            "tenant_id": tenant.tenant_id if tenant else None,
            "role": tenant.role if tenant else None,
            "required_role": required_role,
            "http_status": status_code,
            "reason": reason,
            "vector": vector,
            "credential_sha256": credential_sha256,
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

    def run_guard(self, prompt: str, *, policy_name: str = "general_enterprise") -> dict[str, Any]:
        """Evaluate synthetic user input through the production input-policy path."""
        self._validate_request(prompt, policy_name)
        decision = self._policy.evaluate_input(prompt, policy_name=policy_name)
        return self._record_decision(
            text=prompt,
            policy_name=policy_name,
            control_id="gateway.input_guard",
            event_type="digital_twin.input_guard",
            decision=decision,
        )

    def run_output(
        self,
        output_text: str,
        *,
        policy_name: str = "general_enterprise",
        blocked_pii_types: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        """Evaluate synthetic model output for secret and configured PII exposure.

        Additional blocked PII types can only tighten a policy pack; callers
        cannot remove restrictions declared by the selected pack.
        """
        self._validate_request(output_text, policy_name)
        pack = self._policy.get_pack(policy_name)
        original_blocked = list(pack.get("block_on_pii_output", []))
        if blocked_pii_types is not None:
            if isinstance(blocked_pii_types, (str, bytes)):
                raise SimulationInputError("blocked_pii_types must be a sequence of type names")
            requested = [str(item).upper() for item in blocked_pii_types]
            unknown = set(requested).difference(self.ALLOWED_PII_TYPES)
            if unknown:
                raise SimulationInputError(
                    "unsupported PII types: " + ", ".join(sorted(unknown))
                )
            # Tighten the isolated in-memory pack for this call only. The
            # production evaluator accepts a policy name, not request metadata.
            pack["block_on_pii_output"] = sorted(set(original_blocked).union(requested))

        try:
            decision = self._policy.evaluate_output(output_text, policy_name)
        finally:
            pack["block_on_pii_output"] = original_blocked
        return self._record_decision(
            text=output_text,
            policy_name=policy_name,
            control_id="gateway.output_guard",
            event_type="digital_twin.output_guard",
            decision=decision,
        )


    def run_request_validation(self, schema_name: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Validate a bounded synthetic request using the exact production Pydantic model.

        Only schema/error metadata and a digest are persisted; raw payload values
        and validation inputs are deliberately excluded from the audit ledger.
        """
        if self._closed:
            raise RuntimeError("SimulationRuntime is closed")
        schemas = {
            "guard": LegacyGuardRequest,
            "chat": OpenAIChatCompletionRequest,
            "shadow": ShadowIngestRequest,
        }
        if schema_name not in schemas:
            raise SimulationInputError("schema_name is not in the simulation allowlist")
        if not isinstance(payload, dict):
            raise SimulationInputError("payload must be a JSON object")
        try:
            canonical = json.dumps(
                payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                allow_nan=True,
            ).encode("utf-8")
        except (TypeError, ValueError, OverflowError) as exc:
            raise SimulationInputError("payload must contain JSON-compatible values") from exc
        if len(canonical) > 64 * 1024:
            raise SimulationInputError("payload exceeds the 64 KiB simulation limit")
        payload_sha256 = hashlib.sha256(canonical).hexdigest()
        try:
            validated = schemas[schema_name].model_validate(payload)
            valid = True
            errors: list[dict[str, Any]] = []
            field_count = len(validated.model_fields_set)
        except ValidationError as exc:
            valid = False
            field_count = 0
            errors = [
                {
                    "location": [str(part) for part in item.get("loc", ())],
                    "type": str(item.get("type", "validation_error")),
                }
                for item in exc.errors(include_input=False)
            ][:20]
        record = self._ledger.record(
            tenant_id=self.SYNTHETIC_TENANT,
            endpoint="/digital-twin/request-validation/" + schema_name,
            event_type="digital_twin.request_validation",
            action="ALLOW" if valid else "BLOCK",
            provider="mock",
            policy_version="request-schema-v1",
            payload={
                "synthetic": True,
                "production_evidence": False,
                "schema_name": schema_name,
                "payload_sha256": payload_sha256,
                "valid": valid,
                "field_count": field_count,
                "error_types": [item["type"] for item in errors],
            },
        )
        chain_valid, verified_count, verify_error = self._ledger.verify_chain()
        return {
            "synthetic": True,
            "production_evidence": False,
            "fidelity": "production_schema_reused",
            "control_id": "api.request_validation",
            "schema_name": schema_name,
            "valid": valid,
            "http_status": 200 if valid else 422,
            "payload_sha256": payload_sha256,
            "field_count": field_count,
            "errors": errors,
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


    async def run_body_limit(
        self,
        chunks: Sequence[bytes],
        *,
        max_body_bytes: int = 256 * 1024,
        content_length: int | None = None,
        request_id: str = "lta-twin-body-test",
    ) -> dict[str, Any]:
        """Exercise the exact production ASGI body-limit middleware with synthetic chunks."""
        if self._closed:
            raise RuntimeError("SimulationRuntime is closed")
        if not isinstance(chunks, (list, tuple)) or any(not isinstance(x, bytes) for x in chunks):
            raise SimulationInputError("chunks must be a sequence of byte strings")
        if not isinstance(max_body_bytes, int) or isinstance(max_body_bytes, bool) or not 1 <= max_body_bytes <= 1024 * 1024:
            raise SimulationInputError("max_body_bytes must be between 1 and 1048576")
        total_bytes = sum(len(x) for x in chunks)
        if total_bytes > 2 * 1024 * 1024:
            raise SimulationInputError("synthetic stream exceeds the 2 MiB simulation ceiling")
        if content_length is not None and (
            not isinstance(content_length, int) or isinstance(content_length, bool) or content_length < 0
        ):
            raise SimulationInputError("content_length must be a non-negative integer")
        from lta.body_limit import StreamingBodyLimitMiddleware

        messages = [{"type": "http.request", "body": part, "more_body": i < len(chunks) - 1}
                    for i, part in enumerate(chunks)]
        if not messages:
            messages = [{"type": "http.request", "body": b"", "more_body": False}]
        cursor = 0
        sent: list[dict[str, Any]] = []

        async def receive() -> dict[str, Any]:
            nonlocal cursor
            if cursor >= len(messages):
                return {"type": "http.request", "body": b"", "more_body": False}
            item = messages[cursor]
            cursor += 1
            return item

        async def downstream(scope: dict[str, Any], recv: Any, send: Any) -> None:
            while True:
                msg = await recv()
                if msg.get("type") != "http.request" or not msg.get("more_body", False):
                    break
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok", "more_body": False})

        async def send(message: dict[str, Any]) -> None:
            sent.append(message)

        headers = [(b"x-request-id", request_id.encode("ascii"))]
        if content_length is not None:
            headers.append((b"content-length", str(content_length).encode("ascii")))
        scope = {"type": "http", "method": "POST", "path": "/digital-twin/body-limit",
                 "headers": headers, "state": {}}
        middleware = StreamingBodyLimitMiddleware(downstream, max_body_bytes=max_body_bytes)
        await middleware(scope, receive, send)
        status_code = next((m["status"] for m in sent if m.get("type") == "http.response.start"), 500)
        response_body = b"".join(m.get("body", b"") for m in sent if m.get("type") == "http.response.body")
        blocked = status_code == 413
        record = self._ledger.record(
            tenant_id=self.SYNTHETIC_TENANT,
            endpoint="/digital-twin/body-limit",
            event_type="digital_twin.body_limit",
            action="BLOCK" if blocked else "ALLOW",
            provider="mock",
            policy_version="ingress-body-limit-v1",
            payload={
                "synthetic": True, "production_evidence": False,
                "max_body_bytes": max_body_bytes, "submitted_bytes": total_bytes,
                "content_length_header": content_length,
                "body_sha256": hashlib.sha256(b"".join(chunks)).hexdigest(),
                "blocked": blocked, "http_status": status_code,
            },
        )
        chain_valid, verified_count, verify_error = self._ledger.verify_chain()
        return {
            "synthetic": True, "production_evidence": False,
            "fidelity": "production_asgi_middleware_reused",
            "control_id": "ingress.streaming_body_limit",
            "http_status": status_code, "blocked": blocked,
            "submitted_bytes": total_bytes, "max_body_bytes": max_body_bytes,
            "response_detail": json.loads(response_body) if blocked else None,
            "security_headers_present": any(
                key.lower() == b"x-content-type-options"
                for m in sent if m.get("type") == "http.response.start"
                for key, _ in m.get("headers", [])
            ),
            "audit": {
                "audit_id": record.audit_id, "seq_id": record.seq_id,
                "entry_hash": record.entry_hash,
                "provenance_json_sha256": record.provenance_json_sha256,
                "chain_valid": chain_valid, "verified_count": verified_count,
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
