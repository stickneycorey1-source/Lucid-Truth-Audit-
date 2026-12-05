from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from lta.app import create_app
from lta.config import Settings, TenantConfig


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("LTA_INQUIRY_DB_PATH", str(tmp_path / "inquiries.db"))
    settings = Settings(
        policy_dir=str(Path(__file__).resolve().parents[1] / "policy_packs"),
        audit_db_url=f"sqlite:///{tmp_path / 'audit.db'}",
        tenants={
            "admin-test-key": TenantConfig(tenant_id="admin-test", api_key="admin-test-key", role="admin"),
            "client-test-key": TenantConfig(tenant_id="client-test", api_key="client-test-key", role="client"),
        },
    )
    with TestClient(create_app(settings)) as test_client:
        yield test_client


def payload(**overrides):
    data = {
        "kind": "pilot",
        "name": "Alex Example",
        "email": "alex@example.com",
        "organization": "Example Systems",
        "role": "Engineering",
        "deployment": "Self-hosted",
        "use_case": "Evaluate LTA controls around one internal AI assistant application.",
        "timeline": "Q1 2027",
        "expected_outcomes": "Document control behavior and integration effort.",
        "consent": True,
        "website": "",
    }
    data.update(overrides)
    return data


def test_public_inquiry_is_stored_and_admin_only(client: TestClient):
    response = client.post("/v1/inquiries", json=payload())
    assert response.status_code == 202
    assert response.json()["accepted"] is True

    assert client.get("/v1/admin/inquiries").status_code == 403
    assert client.get("/v1/admin/inquiries", headers={"X-API-Key": "client-test-key"}).status_code == 403

    admin = client.get("/v1/admin/inquiries", headers={"X-API-Key": "admin-test-key"})
    assert admin.status_code == 200
    result = admin.json()
    assert result["count"] == 1
    assert result["retention_days"] == 90
    assert result["inquiries"][0]["email"] == "alex@example.com"


def test_invalid_email_and_missing_consent_are_rejected(client: TestClient):
    assert client.post("/v1/inquiries", json=payload(email="not-an-email")).status_code == 422
    assert client.post("/v1/inquiries", json=payload(consent=False)).status_code == 422


def test_honeypot_submission_is_not_persisted(client: TestClient):
    response = client.post("/v1/inquiries", json=payload(website="spam"))
    assert response.status_code == 202
    admin = client.get("/v1/admin/inquiries", headers={"X-API-Key": "admin-test-key"})
    assert admin.json()["count"] == 0
