from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_dockerfile_uses_expected_entrypoint_and_healthcheck():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")

    assert "FROM python:3.11-slim" in dockerfile
    assert "HEALTHCHECK" in dockerfile
    assert "uvicorn" in dockerfile


def test_render_config_matches_free_python_runtime_without_local_disk():
    config = yaml.safe_load(
        (ROOT / "render.yaml").read_text(encoding="utf-8")
    )
    service = config["services"][0]

    assert service["runtime"] == "python"
    assert service["plan"] == "free"
    assert service["healthCheckPath"] == "/healthz"
    assert "disk" not in service

    env_keys = {item["key"] for item in service["envVars"]}
    assert "LTA_AUDIT_DB_URL" in env_keys
    assert "LTA_AUDIT_DB_AUTH_TOKEN" in env_keys
    assert "LTA_HMAC_AUDIT_DB_URL" in env_keys
    assert "LTA_HMAC_AUDIT_DB_AUTH_TOKEN" in env_keys


def test_compose_config_uses_persistent_sqlite_storage():
    config = yaml.safe_load(
        (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    )

    assert set(config["services"]) == {"lta-gateway"}

    gateway = config["services"]["lta-gateway"]
    assert gateway["environment"]["LTA_AUDIT_DB_URL"] == (
        "sqlite:////var/data/lta_audit_ledger.db"
    )
    assert "lta_audit_data:/var/data" in gateway["volumes"]
    assert "lta_audit_data" in config["volumes"]
    assert "depends_on" not in gateway


def test_ci_runs_complete_validation_suite():
    ci = (
        ROOT / ".github" / "workflows" / "ci.yml"
    ).read_text(encoding="utf-8")

    assert "--cov-fail-under=60" in ci
    assert "pip_audit" in ci
    assert "docker build" in ci
