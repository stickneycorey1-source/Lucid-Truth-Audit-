from __future__ import annotations

import pytest

import lta.audit_ledger as audit_ledger_module
from lta.audit_ledger import AuditLedger, DuplicateEvidenceIdError, ReceiptReplayError


def _database_url(path) -> str:
    return f"sqlite:///{path}"


def test_receipt_nonce_replay_is_shared_across_ledger_instances(tmp_path) -> None:
    database_url = _database_url(tmp_path / "shared-receipts.sqlite")
    first_worker = AuditLedger(database_url)
    second_worker = AuditLedger(database_url)
    nonce = ("trusted-issuer", "evaluator-key-1", "00000000-0000-4000-8000-000000000001")

    accepted = first_worker.record(
        tenant_id="tenant-a",
        endpoint="/v1/evidence",
        event_type="evidence.signed_receipt.accepted",
        payload={"evidence_id": "evidence-1"},
        receipt_nonce=nonce,
    )
    assert accepted.seq_id == 1

    with pytest.raises(ReceiptReplayError, match="signed_receipt_replay"):
        second_worker.record(
            tenant_id="tenant-a",
            endpoint="/v1/evidence",
            event_type="evidence.signed_receipt.accepted",
            payload={"evidence_id": "evidence-2"},
            receipt_nonce=nonce,
        )

    assert second_worker.verify_chain()[0] is True
    records = second_worker.list_events(
        tenant_id="tenant-a",
        endpoint="/v1/evidence",
        event_type="evidence.signed_receipt.accepted",
    )
    assert len(records) == 1
    assert records[0]["payload"]["evidence_id"] == "evidence-1"


def test_failed_audit_append_rolls_back_receipt_nonce(tmp_path, monkeypatch) -> None:
    database_url = _database_url(tmp_path / "receipt-rollback.sqlite")
    ledger = AuditLedger(database_url)
    nonce = ("trusted-issuer", "evaluator-key-2", "00000000-0000-4000-8000-000000000002")
    original_hash = audit_ledger_module._compute_entry_hash

    def fail_hash(**_kwargs):
        raise RuntimeError("forced_hash_failure")

    monkeypatch.setattr(audit_ledger_module, "_compute_entry_hash", fail_hash)
    with pytest.raises(RuntimeError, match="forced_hash_failure"):
        ledger.record(
            tenant_id="tenant-a",
            endpoint="/v1/evidence",
            event_type="evidence.signed_receipt.accepted",
            payload={"evidence_id": "evidence-failed"},
            receipt_nonce=nonce,
        )

    monkeypatch.setattr(audit_ledger_module, "_compute_entry_hash", original_hash)
    accepted = ledger.record(
        tenant_id="tenant-a",
        endpoint="/v1/evidence",
        event_type="evidence.signed_receipt.accepted",
        payload={"evidence_id": "evidence-retried"},
        receipt_nonce=nonce,
    )
    assert accepted.seq_id == 1
    assert ledger.verify_chain()[0] is True



def test_duplicate_evidence_id_is_tenant_scoped_and_rolls_back_nonce(tmp_path) -> None:
    ledger = AuditLedger(_database_url(tmp_path / "evidence-ids.sqlite"))
    first_nonce = ("trusted-issuer", "evaluator-key", "00000000-0000-4000-8000-000000000011")
    second_nonce = ("trusted-issuer", "evaluator-key", "00000000-0000-4000-8000-000000000012")

    ledger.record(
        tenant_id="tenant-a",
        endpoint="/v1/evidence",
        event_type="evidence.signed_receipt.accepted",
        payload={"evidence_id": "shared-id"},
        evidence_id="shared-id",
        receipt_nonce=first_nonce,
    )
    with pytest.raises(DuplicateEvidenceIdError, match="duplicate_evidence_id"):
        ledger.record(
            tenant_id="tenant-a",
            endpoint="/v1/evidence",
            event_type="evidence.signed_receipt.accepted",
            payload={"evidence_id": "shared-id"},
            evidence_id="shared-id",
            receipt_nonce=second_nonce,
        )

    # The rejected append must not consume the second nonce.
    accepted = ledger.record(
        tenant_id="tenant-a",
        endpoint="/v1/evidence",
        event_type="evidence.signed_receipt.accepted",
        payload={"evidence_id": "another-id"},
        evidence_id="another-id",
        receipt_nonce=second_nonce,
    )
    assert accepted.seq_id == 2

    # The same evidence identifier is valid in a different tenant namespace.
    other_tenant = ledger.record(
        tenant_id="tenant-b",
        endpoint="/v1/evidence",
        event_type="evidence.signed_receipt.accepted",
        payload={"evidence_id": "shared-id"},
        evidence_id="shared-id",
        receipt_nonce=("trusted-issuer", "evaluator-key", "00000000-0000-4000-8000-000000000013"),
    )
    assert other_tenant.seq_id == 3
    assert ledger.verify_chain()[0] is True


def test_audit_ledger_list_events_supports_backward_pagination(tmp_path) -> None:
    ledger = AuditLedger(_database_url(tmp_path / "evidence-pagination.sqlite"))
    for index in range(3):
        ledger.record(
            tenant_id="tenant-a",
            endpoint="/v1/evidence",
            event_type="evidence.signed_receipt.accepted",
            payload={"evidence_id": f"evidence-{index}"},
        )

    newest = ledger.list_events(
        tenant_id="tenant-a",
        endpoint="/v1/evidence",
        event_type="evidence.signed_receipt.accepted",
        limit=2,
    )
    assert [row["seq_id"] for row in newest] == [3, 2]

    older = ledger.list_events(
        tenant_id="tenant-a",
        endpoint="/v1/evidence",
        event_type="evidence.signed_receipt.accepted",
        limit=2,
        before_seq_id=min(row["seq_id"] for row in newest),
    )
    assert [row["seq_id"] for row in older] == [1]
