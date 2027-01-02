"""Local-only staging-mode server used by the authenticated Playwright workflow."""

from __future__ import annotations

import os
from pathlib import Path

import uvicorn

from lta.app import create_app
from lta.config import HASH_VERSION, Settings, TenantConfig, hash_api_key


def build_app():
    redis_url = os.environ["LTA_REDIS_URL"]
    bootstrap_key = os.environ["LTA_PUBLIC_BETA_BOOTSTRAP_KEY"]
    allowed_origin = os.environ["LTA_PUBLIC_BETA_ALLOWED_ORIGINS"]

    pepper = os.urandom(32)
    gateway_key = os.urandom(32).hex()
    digest = hash_api_key(gateway_key, pepper)
    tenant = TenantConfig(
        tenant_id="truvell-public-beta-e2e",
        key_hash=digest,
        key_hash_version=HASH_VERSION,
        role="client",
        policy_pack="general_enterprise",
        provider="mock",
        upstream_model="lta-public-mock",
        rate_limit_rpm=60,
        metadata={"capabilities": ["public_beta"]},
    )
    audit_path = Path(os.getenv("TRUVELL_E2E_AUDIT_DB", "/tmp/truvell-public-beta-e2e.db"))
    settings = Settings(
        policy_dir="policy_packs",
        audit_db_url=f"sqlite:///{audit_path}",
        redis_url=redis_url,
        environment="staging",
        default_provider="mock",
        tenants={digest: tenant},
        api_key_pepper=pepper,
    )
    os.environ["LTA_PUBLIC_BETA_BOOTSTRAP_KEY"] = bootstrap_key
    os.environ["LTA_PUBLIC_BETA_ALLOWED_ORIGINS"] = allowed_origin
    return create_app(settings)


if __name__ == "__main__":
    app = build_app()
    uvicorn.run(
        app,
        host="127.0.0.1",
        port=8443,
        ssl_certfile=os.environ["TRUVELL_TLS_CERT"],
        ssl_keyfile=os.environ["TRUVELL_TLS_KEY"],
        log_level="warning",
    )
