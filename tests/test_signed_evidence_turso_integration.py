"""Opt-in integration tests for shared replay protection on a dedicated Turso test DB.

Set all three environment variables only in CI/local test secrets for a disposable
non-production Turso database. These tests append uniquely named rows and never
delete or reset the database.
"""
from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import uuid
from urllib.parse import urlparse

import pytest

from lta.audit_ledger import AuditLedger, DuplicateEvidenceIdError, ReceiptReplayError
from lta.database import is_turso_url


def _test_database_config():
    url = (os.getenv("LTA_TEST_TURSO_AUDIT_DB_URL") or "").strip()
    token = (os.getenv("LTA_TEST_TURSO_AUDIT_DB_AUTH_TOKEN") or "").strip()
    label = (os.getenv("LTA_TEST_TURSO_DATABASE_LABEL") or "").strip()
    confirmed = os.getenv("LTA_TEST_TURSO_NONPROD_CONFIRM") == "YES"
    configured = bool(url or token or label)
    if not configured:
        pytest.skip("dedicated non-production Turso test database is not configured")
    if not (url and token and label and confirmed):
        pytest.fail("Turso integration configuration is incomplete; set URL, token, nonprod label, and explicit confirmation")
    if not is_turso_url(url):
        pytest.fail("Turso integration URL must use the supported libsql:// or turso:// scheme")
    hostname = (urlparse(url).hostname or "").lower()
    database_name = hostname.split(".", 1)[0]
    if not hostname.endswith(".turso.io") or not database_name.startswith("nonprod-"):
        pytest.fail("Turso integration URL host must identify a nonprod-* database on turso.io")
    if not label.lower().startswith("nonprod-"):
        pytest.fail("LTA_TEST_TURSO_DATABASE_LABEL must begin with 'nonprod-'")
    return url, token, label


@pytest.fixture
def turso_ledgers():
    url, token, label = _test_database_config()
    first = AuditLedger(url, auth_token=token)
    second = AuditLedger(url, auth_token=token)
    try:
        assert first.ping() and second.ping()
        yield first, second, label
    finally:
        first.close()
        second.close()


def _record(ledger, tenant, evidence_id, nonce):
    return ledger.record(
        tenant_id=tenant,
        endpoint="/v1/evidence",
        event_type="evidence.signed_receipt.accepted",
        action="ACCEPTED",
        provider="turso-integration-test",
        payload={"evidence_id": evidence_id},
        receipt_nonce=nonce,
        evidence_id=evidence_id,
        prefix="turso-replay-test",
    )


def test_turso_two_connections_accept_exactly_one_concurrent_nonce(turso_ledgers):
    first, second, label = turso_ledgers
    suffix = uuid.uuid4().hex
    tenant = f"{label}-concurrency-{suffix}"
    nonce = ("turso-integration-issuer", "test-key", str(uuid.uuid4()))
    barrier = Barrier(2)

    def submit(ledger, evidence_id):
        barrier.wait(timeout=10)
        try:
            _record(ledger, tenant, evidence_id, nonce)
            return "accepted"
        except ReceiptReplayError:
            return "replay"

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(
            lambda args: submit(*args),
            [(first, f"evidence-a-{suffix}"), (second, f"evidence-b-{suffix}")],
        ))

    assert sorted(results) == ["accepted", "replay"]
    assert first.verify_chain()[0] is True
    assert second.verify_chain()[0] is True


def test_turso_evidence_id_is_tenant_scoped_across_connections(turso_ledgers):
    first, second, label = turso_ledgers
    suffix = uuid.uuid4().hex
    tenant_a = f"{label}-tenant-a-{suffix}"
    evidence_id = f"shared-evidence-{suffix}"

    _record(first, tenant_a, evidence_id, ("issuer", "key", str(uuid.uuid4())))
    with pytest.raises(DuplicateEvidenceIdError, match="duplicate_evidence_id"):
        _record(second, tenant_a, evidence_id, ("issuer", "key", str(uuid.uuid4())))

    other_tenant = f"{label}-tenant-b-{suffix}"
    accepted = _record(
        second, other_tenant, evidence_id, ("issuer", "key", str(uuid.uuid4()))
    )
    assert accepted.tenant_id == other_tenant


def test_turso_failed_append_rolls_back_nonce_and_evidence_reservations(
    turso_ledgers,
):
    first, second, label = turso_ledgers
    suffix = uuid.uuid4().hex
    tenant = f"{label}-rollback-{suffix}"
    evidence_id = f"rollback-evidence-{suffix}"
    nonce = ("issuer", "rollback-key", str(uuid.uuid4()))

    class FailAuditInsert:
        """Fail after both reservations have been written, before ledger commit."""

        def __init__(self, connection):
            self.connection = connection

        def execute(self, statement, *args, **kwargs):
            if "INSERT INTO audit_events" in statement:
                raise RuntimeError("forced_turso_append_failure")
            return self.connection.execute(statement, *args, **kwargs)

        def __getattr__(self, name):
            return getattr(self.connection, name)

    original_connection = first._connection
    first._connection = FailAuditInsert(original_connection)
    try:
        with pytest.raises(RuntimeError, match="forced_turso_append_failure"):
            _record(first, tenant, evidence_id, nonce)
    finally:
        first._connection = original_connection

    # The failed transaction must release both the nonce and evidence ID so
    # a separate connection can successfully submit the exact same values.
    accepted = _record(second, tenant, evidence_id, nonce)
    assert accepted.tenant_id == tenant
    assert first.verify_chain()[0] is True
    assert second.verify_chain()[0] is True

def test_turso_replay_state_survives_connection_recreation(turso_ledgers):
    first, second, label = turso_ledgers
    suffix = uuid.uuid4().hex
    tenant = f"{label}-reconnect-{suffix}"
    evidence_id = f"reconnect-evidence-{suffix}"
    nonce = ("issuer", "reconnect-key", str(uuid.uuid4()))

    _record(first, tenant, evidence_id, nonce)
    second.close()
    second.reopen()

    with pytest.raises(ReceiptReplayError, match="signed_receipt_replay"):
        _record(second, tenant, f"other-evidence-{suffix}", nonce)
    assert second.verify_chain()[0] is True
