from pathlib import Path

from fastapi.testclient import TestClient

from lta.app import create_app
from lta.config import Settings, TenantConfig


def _client(tmp_path: Path) -> TestClient:
    settings = Settings(
        policy_dir=str(Path(__file__).resolve().parents[1] / "policy_packs"),
        audit_db_url=f"sqlite:///{tmp_path / 'ledger.db'}",
        hmac_audit_db_path=str(tmp_path / "hmac.db"),
        audit_hmac_key=b"x" * 32,
        tenants={
            "admin-diagnostic-key": TenantConfig(
                tenant_id="diagnostic-admin",
                api_key="admin-diagnostic-key",
                role="admin",
            ),
            "client-diagnostic-key": TenantConfig(
                tenant_id="diagnostic-client",
                api_key="client-diagnostic-key",
                role="client",
            ),
        },
    )
    return TestClient(create_app(settings))


def test_storage_diagnostics_requires_admin(tmp_path: Path):
    with _client(tmp_path) as client:
        assert client.get("/v1/audit/storage/diagnostics").status_code == 403
        response = client.get(
            "/v1/audit/storage/diagnostics",
            headers={"X-API-Key": "client-diagnostic-key"},
        )
        assert response.status_code == 403


def test_storage_diagnostics_reports_backend_and_integrity_without_secrets(tmp_path: Path):
    with _client(tmp_path) as client:
        client.app.state.lta_runtime.audit_ledger.record(
            tenant_id="diagnostic-admin",
            event_type="diagnostics.test",
            action="ALLOW",
            payload={"source": "unit-test"},
        )
        client.app.state.hmac_audit.record(
            "diagnostic-admin",
            "diagnostics.test",
            detail="unit-test",
        )

        response = client.get(
            "/v1/audit/storage/diagnostics",
            headers={"X-API-Key": "admin-diagnostic-key"},
        )

        assert response.status_code == 200
        body = response.json()
        assert body["ok"] is True
        assert body["ledger"] == {
            "backend": "sqlite",
            "connected": True,
            "chain_valid": True,
            "entries_checked": 1,
        }
        assert body["hmac"] == {
            "configured": True,
            "backend": "sqlite",
            "connected": True,
            "chain_valid": True,
            "entries_checked": 1,
        }
        rendered = response.text.lower()
        assert "auth_token" not in rendered
        assert "admin-diagnostic-key" not in rendered
