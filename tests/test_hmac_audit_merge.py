import os
import pytest
from fastapi.testclient import TestClient
from lta.app import create_app
from lta.config import Settings, TenantConfig, hash_api_key


def test_merged_hmac_checkpoints_and_gemini_model_default(tmp_path):
    raw_key = "test-merged-key-1234567890abcdef"
    hmac_key = b"x" * 32
    cfg = Settings(
        policy_dir="./policy_packs",
        audit_db_url=f"sqlite:///{tmp_path / 'ledger.db'}",
        hmac_audit_db_path=str(tmp_path / "hmac.db"),
        audit_hmac_key=hmac_key,
        tenants={
            hash_api_key(raw_key): TenantConfig(
                tenant_id="acme-tenant",
                key_hash=hash_api_key(raw_key),
                role="admin",
                provider="gemini",
                upstream_model="gpt-4o-mini",
            )
        },
    )
    # Gemini model auto-normalizes from gpt-4o-mini to gemini-2.5-flash
    assert next(iter(cfg.tenants.values())).upstream_model == "gemini-2.5-flash"

    client = TestClient(create_app(cfg))
    headers = {"X-API-Key": raw_key}

    cp_resp = client.post("/v1/audit/checkpoint", headers=headers)
    assert cp_resp.status_code == 200
    cp = cp_resp.json()["checkpoint"]
    assert cp["tenant_id"] == "acme-tenant"

    ver_resp = client.post("/v1/audit/checkpoint/verify", json={"checkpoint": cp}, headers=headers)
    assert ver_resp.status_code == 200
    assert ver_resp.json()["ok"] is True

    # Tampered checkpoint fails verification
    bad_cp = {**cp, "mac": "0" * 64}
    bad_resp = client.post("/v1/audit/checkpoint/verify", json={"checkpoint": bad_cp}, headers=headers)
    assert bad_resp.status_code == 200
    assert bad_resp.json()["ok"] is False


def test_verify_cached_sees_events_written_by_another_instance(tmp_path):
    from lta.hmac_audit import HmacAuditLog

    db_path = str(tmp_path / "shared_hmac.db")
    key = b"x" * 32

    first = HmacAuditLog(db_path, key)
    first.record("tenant-a", "audit.created")
    assert first.verify_cached()["checked"] == 1

    second = HmacAuditLog(db_path, key)
    second.record("tenant-a", "audit.created")

    result = first.verify_cached()
    assert result == {
        "ok": True,
        "checked": 2,
        "broken_at": None,
        "reason": None,
    }


def test_hmac_key_rotation_verifies_legacy_events_and_checkpoints(tmp_path):
    from lta.hmac_audit import HmacAuditLog

    db_path = str(tmp_path / "rotated-hmac.db")
    old_key = b"o" * 40
    current_key = b"n" * 40

    legacy_log = HmacAuditLog(db_path, old_key)
    legacy_log.record("tenant-rotation", "audit.before_rotation", ref="old")
    legacy_checkpoint = legacy_log.checkpoint("tenant-rotation")
    assert legacy_checkpoint is not None

    wrong_key_log = HmacAuditLog(db_path, b"w" * 40, verification_keys=[b"x" * 40])
    assert wrong_key_log.verify()["reason"] == "mac_mismatch"
    assert wrong_key_log.check_checkpoint(legacy_checkpoint, "tenant-rotation")["reason"] == "bad_signature"

    rotated_log = HmacAuditLog(db_path, current_key, verification_keys=[old_key])
    assert rotated_log.verify()["ok"] is True
    assert rotated_log.check_checkpoint(legacy_checkpoint, "tenant-rotation")["ok"] is True

    rotated_log.record("tenant-rotation", "audit.after_rotation", ref="new")
    assert rotated_log.verify() == {
        "ok": True, "checked": 2, "broken_at": None, "reason": None,
    }
    new_checkpoint = rotated_log.checkpoint("tenant-rotation")
    assert new_checkpoint is not None
    assert rotated_log.check_checkpoint(new_checkpoint, "tenant-rotation")["ok"] is True


def test_hmac_verification_keyring_rejects_short_keys(tmp_path):
    from lta.hmac_audit import HmacAuditLog

    with pytest.raises(ValueError, match="verification key"):
        HmacAuditLog(str(tmp_path / "short-key.db"), b"n" * 32, verification_keys=[b"short"])



def test_evidence_hmac_link_is_idempotent_and_checkpoint_pinned(tmp_path):
    from lta.hmac_audit import HmacAuditLog

    log = HmacAuditLog(str(tmp_path / "evidence-link.db"), b"e" * 40)
    entry_hash = "a" * 64
    first = log.record_once(
        "tenant-evidence",
        "evidence.signed_receipt.accepted",
        entry_hash,
        detail="lta-evidence-1",
    )
    retry = log.record_once(
        "tenant-evidence",
        "evidence.signed_receipt.accepted",
        entry_hash,
        detail="lta-evidence-1",
    )

    assert first["created"] is True
    assert retry["created"] is False
    assert retry["id"] == first["id"]
    assert retry["mac"] == first["mac"]

    found = log.find_event(
        "tenant-evidence",
        "evidence.signed_receipt.accepted",
        entry_hash,
    )
    assert found is not None
    assert found["id"] == first["id"]
    assert found["mac"] == first["mac"]

    checkpoint = log.checkpoint_for_event("tenant-evidence", first["id"])
    assert checkpoint is not None
    assert checkpoint["id"] == first["id"]
    verified = log.check_checkpoint(checkpoint, "tenant-evidence")
    assert verified["ok"] is True
    assert verified["verified_through"] == first["id"]



def test_evidence_hmac_record_once_is_serialized_across_instances(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    from lta.hmac_audit import HmacAuditLog

    path = str(tmp_path / "shared-evidence-link.db")
    first = HmacAuditLog(path, b"f" * 40)
    second = HmacAuditLog(path, b"f" * 40)
    barrier = Barrier(2)

    def append(log):
        barrier.wait(timeout=5)
        return log.record_once(
            "tenant-concurrent",
            "evidence.signed_receipt.accepted",
            "b" * 64,
            detail="audit-record",
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(append, [first, second]))

    assert sorted(item["created"] for item in results) == [False, True]
    assert results[0]["id"] == results[1]["id"]
    assert results[0]["mac"] == results[1]["mac"]
    assert first.verify()["checked"] == 1



def test_hmac_tenant_identity_rejects_lossy_values_before_write(tmp_path):
    from lta.hmac_audit import HmacAuditLog

    log = HmacAuditLog(str(tmp_path / "tenant-identity.db"), b"t" * 40)
    invalid_tenants = [
        "x" * 65,
        "tenant-a\n",
        "tenant-a\x00suffix",
    ]
    for tenant_id in invalid_tenants:
        with pytest.raises(ValueError, match="tenant_id"):
            log.record_once(
                tenant_id,
                "evidence.signed_receipt.accepted",
                "a" * 64,
            )
        with pytest.raises(ValueError, match="tenant_id"):
            log.record(tenant_id, "audit.created")

    assert log.verify()["checked"] == 0


def test_checkpoint_for_event_rejects_invalid_tenant_identity(tmp_path):
    from lta.hmac_audit import HmacAuditLog

    log = HmacAuditLog(str(tmp_path / "checkpoint-tenant-identity.db"), b"c" * 40)
    event = log.record_once(
        "tenant-valid",
        "evidence.signed_receipt.accepted",
        "c" * 64,
    )

    for tenant_id in ("x" * 65, "tenant-valid\\n", "tenant-valid\\x00suffix", "", None):
        with pytest.raises(ValueError, match="tenant_id"):
            log.checkpoint_for_event(tenant_id, event["id"])

    assert log.verify()["checked"] == 1


def test_hmac_find_event_uses_exact_tenant_identity(tmp_path):
    from lta.hmac_audit import HmacAuditLog

    log = HmacAuditLog(str(tmp_path / "tenant-lookup.db"), b"u" * 40)
    created = log.record_once(
        "tenant-a",
        "evidence.signed_receipt.accepted",
        "b" * 64,
    )

    assert log.find_event(
        "tenant-a",
        "evidence.signed_receipt.accepted",
        "b" * 64,
    )["id"] == created["id"]
    with pytest.raises(ValueError, match="tenant_id"):
        log.find_event(
            "tenant-a\n",
            "evidence.signed_receipt.accepted",
            "b" * 64,
        )


def test_checkpoint_rejects_event_reference_mutated_after_batch_verification(tmp_path):
    import sqlite3
    from lta.hmac_audit import HmacAuditLog

    db_path = str(tmp_path / "mutated-checkpoint.db")
    log = HmacAuditLog(db_path, b"m" * 40)
    event = log.record_once(
        "tenant-checkpoint",
        "evidence.signed_receipt.accepted",
        "a" * 64,
        detail="primary-audit-record",
    )
    checkpoint = log.checkpoint_for_event("tenant-checkpoint", event["id"])
    assert checkpoint is not None

    # Simulate a database writer changing the reference without the HMAC key.
    previously_verified_chain = log.verify()
    assert previously_verified_chain["ok"] is True
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "UPDATE audit_events SET ref=? WHERE id=?",
            ("b" * 64, event["id"]),
        )

    # A stale batch result must not let the modified reference inherit coverage.
    stale_result = log.check_checkpoint(
        checkpoint, "tenant-checkpoint", chain_result=previously_verified_chain
    )
    assert stale_result["ok"] is False
    assert stale_result["reason"] == "event_changed"

    # A fresh verification independently detects the broken event MAC.
    fresh_result = log.check_checkpoint(checkpoint, "tenant-checkpoint")
    assert fresh_result["ok"] is False
    assert fresh_result["reason"] == "chain_broken"
