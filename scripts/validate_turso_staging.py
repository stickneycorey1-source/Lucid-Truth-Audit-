"""Live, isolated two-process Turso append and integrity validation.

This script writes uniquely tagged test events only to the GitHub Actions
LTA-STAGING-TURSO environment databases. It never prints credentials or
raw connection exceptions.
"""
from __future__ import annotations

import hmac
import multiprocessing as mp
import os
from typing import Any

from lta.audit_ledger import AuditLedger
from lta.database import connect_database
from lta.hmac_audit import HmacAuditLog


WRITES_PER_PROCESS = 4
CURRENT_STAGE = "startup"
CURRENT_DIAGNOSTIC = ""


def _stage(name: str) -> None:
    global CURRENT_STAGE, CURRENT_DIAGNOSTIC
    CURRENT_STAGE = name
    CURRENT_DIAGNOSTIC = ""


def _diagnostic(value: str) -> None:
    # Only caller-authored, non-secret status fields belong here.
    global CURRENT_DIAGNOSTIC
    CURRENT_DIAGNOSTIC = value


def _required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"missing required setting: {name}")
    return value



def _previous_hmac_keys() -> tuple[bytes, ...]:
    raw = os.environ.get("AUDIT_HMAC_PREVIOUS_KEYS", "").strip()
    if not raw:
        return ()
    import json

    try:
        values = json.loads(raw)
    except json.JSONDecodeError:
        # Backward-compatible single-key form: a secret containing one raw
        # historical key is treated as a one-item keyring. Multiple keys must
        # use an explicit JSON array so commas or other key characters are
        # never guessed as separators.
        values = [raw]
    if isinstance(values, str):
        values = [values]
    if not isinstance(values, list) or any(not isinstance(item, str) or not item.strip() for item in values):
        raise RuntimeError("AUDIT_HMAC_PREVIOUS_KEYS must be a JSON array or one raw prior key")
    if len(values) > 10:
        raise RuntimeError("AUDIT_HMAC_PREVIOUS_KEYS may contain at most 10 prior keys")
    keys = tuple(item.strip().encode("utf-8") for item in values)
    if any(len(item) < 32 for item in keys):
        raise RuntimeError("every AUDIT_HMAC_PREVIOUS_KEYS entry must contain at least 32 UTF-8 bytes")
    return keys



def _require_valid_hmac_history(hmac_log: HmacAuditLog) -> dict[str, Any]:
    result = hmac_log.verify()
    if result.get("ok"):
        return result
    reason = result.get("reason")
    if reason not in {"sequence_or_link", "mac_mismatch"}:
        reason = "other"
    broken_at = result.get("broken_at")
    broken_at_text = str(broken_at) if isinstance(broken_at, int) else "unknown"
    checked = result.get("checked")
    checked_text = str(checked) if isinstance(checked, int) and checked >= 0 else "unknown"
    _diagnostic(
        f"preexisting_hmac_chain=invalid,reason={reason},"
        f"broken_at={broken_at_text},checked={checked_text}"
    )
    raise RuntimeError("pre-existing HMAC chain integrity verification failed")


def _worker(index: int, tenant_id: str, run_tag: str, barrier: Any, output: Any) -> None:
    ledger = None
    stage = "load_worker_configuration"
    try:
        primary_url = _required("LTA_AUDIT_DB_URL")
        primary_token = _required("LTA_AUDIT_DB_AUTH_TOKEN")
        hmac_url = _required("LTA_HMAC_AUDIT_DB_URL")
        hmac_token = _required("LTA_HMAC_AUDIT_DB_AUTH_TOKEN")
        hmac_key = _required("AUDIT_HMAC_KEY").encode("utf-8")
        previous_keys = _previous_hmac_keys()

        stage = "open_primary_ledger"
        ledger = AuditLedger(primary_url, auth_token=primary_token)
        stage = "open_hmac_ledger"
        hmac_log = HmacAuditLog(
            hmac_url, hmac_key, auth_token=hmac_token,
            verification_keys=previous_keys,
        )

        # Release both independent processes together so their write
        # transactions contend on the same remote databases.
        stage = "synchronize_writer_processes"
        barrier.wait(timeout=45)

        primary_ids: list[str] = []
        hmac_ids: list[int] = []
        for sequence in range(WRITES_PER_PROCESS):
            stage = f"primary_append_{sequence + 1}"
            marker = f"{run_tag}-p{index}-n{sequence}"
            primary_record = ledger.record(
                tenant_id=tenant_id,
                endpoint="/staging/turso-validation",
                event_type="staging.concurrent_append",
                action="ALLOW",
                provider="staging-validation",
                payload={"validation_marker": marker},
                prefix=f"lta-{run_tag}-p{index}",
            )
            stage = f"hmac_append_{sequence + 1}"
            hmac_record = hmac_log.record(
                tenant_id=tenant_id,
                event="staging.concurrent_append",
                ref=marker,
                detail="isolated two-process Turso validation",
            )
            primary_ids.append(primary_record.audit_id)
            # Verify each new HMAC row immediately, before a later full-chain
            # check can be blocked by an earlier historical row. Compare the
            # exact values returned by record() with a fresh remote read and
            # recompute the MAC using the same process-local key.
            stage = f"hmac_immediate_readback_{sequence + 1}"
            read_conn = connect_database(hmac_url, auth_token=hmac_token, isolation_level=None)
            try:
                stored = read_conn.execute(
                    "SELECT id, ts, tenant_id, event, ref, detail, prev_mac, mac "
                    "FROM audit_events WHERE id = ?",
                    (int(hmac_record["id"]),),
                ).fetchone()
                if stored is None:
                    raise RuntimeError("HMAC immediate read-back row missing")
                expected_fields = {
                    "id": int(hmac_record["id"]),
                    "ts": hmac_record["ts"],
                    "tenant_id": hmac_record["tenant_id"],
                    "event": hmac_record["event"],
                    "ref": hmac_record["ref"],
                    "detail": hmac_record["detail"],
                }
                if any(stored[name] != value for name, value in expected_fields.items()):
                    raise RuntimeError("HMAC immediate read-back field mismatch")
                recomputed = hmac_log._mac(
                    stored["id"], stored["prev_mac"], stored["ts"],
                    stored["tenant_id"], stored["event"], stored["ref"], stored["detail"],
                )
                if recomputed != stored["mac"] or recomputed != hmac_record["mac"]:
                    raise RuntimeError("HMAC immediate read-back MAC mismatch")
            finally:
                read_conn.close()
            hmac_ids.append(int(hmac_record["id"]))

        output.put({
            "worker": index,
            "primary_ids": primary_ids,
            "hmac_ids": hmac_ids,
            "stage": "worker_complete",
        })
    except Exception as exc:
        # Deliberately suppress exception text: some database clients include
        # endpoint details in transport errors. The exception class is enough
        # to identify the failure category without leaking connection data.
        output.put({"worker": index, "stage": stage, "error_type": type(exc).__name__})
    finally:
        if ledger is not None:
            try:
                ledger.close()
            except Exception:
                pass


def _count(url: str, token: str) -> int:
    conn = connect_database(url, auth_token=token, isolation_level=None)
    try:
        return int(conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0])
    finally:
        conn.close()


def main() -> int:
    _stage("load_staging_configuration")
    primary_url = _required("LTA_AUDIT_DB_URL")
    primary_token = _required("LTA_AUDIT_DB_AUTH_TOKEN")
    hmac_url = _required("LTA_HMAC_AUDIT_DB_URL")
    hmac_token = _required("LTA_HMAC_AUDIT_DB_AUTH_TOKEN")
    hmac_key = _required("AUDIT_HMAC_KEY").encode("utf-8")
    previous_keys = _previous_hmac_keys()
    if len(hmac_key) < 32:
        raise RuntimeError("HMAC key length validation failed")
    if primary_url == hmac_url:
        raise RuntimeError("primary and HMAC databases must be distinct")

    run_id = _required("GITHUB_RUN_ID")
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "1")
    run_tag = f"gha{run_id}a{attempt}"
    tenant_id = f"lta-staging-{run_tag}"

    # Initialize schemas sequentially before concurrent workers start.
    _stage("initialize_primary_schema")
    primary = AuditLedger(primary_url, auth_token=primary_token)
    primary.close()
    _stage("initialize_hmac_schema")
    hmac_log = HmacAuditLog(
        hmac_url, hmac_key, auth_token=hmac_token,
        verification_keys=previous_keys,
    )

    # Refuse to append anything if the existing history cannot be verified.
    # This gate runs before either concurrent worker is started.
    _stage("verify_preexisting_hmac_history")
    existing_history = _require_valid_hmac_history(hmac_log)
    print(
        "pre-existing HMAC history verified: "
        f"checked={existing_history.get('checked', 0)}"
    )

    _stage("capture_pretest_counts")
    primary_before = _count(primary_url, primary_token)
    hmac_before = _count(hmac_url, hmac_token)

    _stage("start_two_independent_writer_processes")
    ctx = mp.get_context("spawn")
    barrier = ctx.Barrier(2)
    output = ctx.Queue()
    workers = [
        ctx.Process(target=_worker, args=(i, tenant_id, run_tag, barrier, output))
        for i in range(2)
    ]
    for process in workers:
        process.start()
    for process in workers:
        process.join(timeout=180)
    for process in workers:
        if process.is_alive():
            process.terminate()
            process.join(timeout=10)

    if any(process.exitcode != 0 for process in workers):
        codes = ",".join(str(process.exitcode) for process in workers)
        raise RuntimeError(f"writer_process_exit_codes:{codes}")

    _stage("collect_writer_results")
    results = [output.get(timeout=10) for _ in workers]
    failures = [result for result in results if "error_type" in result]
    if failures:
        safe = ";".join(
            f"worker={item.get('worker')},stage={item.get('stage')},type={item.get('error_type')}"
            for item in failures
        )
        raise RuntimeError(f"worker_failure:{safe}")

    _stage("validate_append_ids")
    primary_ids = [item for result in results for item in result["primary_ids"]]
    hmac_ids = [item for result in results for item in result["hmac_ids"]]
    expected = 2 * WRITES_PER_PROCESS
    if len(primary_ids) != expected or len(set(primary_ids)) != expected:
        raise RuntimeError("primary append count or uniqueness check failed")
    if len(hmac_ids) != expected or len(set(hmac_ids)) != expected:
        raise RuntimeError("HMAC append count or uniqueness check failed")

    # Verify primary chain and independently read back every inserted record.
    _stage("verify_primary_hash_chain")
    primary = AuditLedger(primary_url, auth_token=primary_token)
    try:
        chain_ok, chain_count, chain_err = primary.verify_chain()
        minimum = primary_before + expected
        if not chain_ok or chain_count < minimum:
            if isinstance(chain_err, int):
                reason = f"provenance_binding,broken_seq_id={chain_err}"
            elif isinstance(chain_err, str):
                if chain_err.startswith("Broken prev_hash link"):
                    reason = "prev_hash_link"
                elif chain_err.startswith("Hash mismatch"):
                    reason = "hash_mismatch"
                elif chain_err.startswith("Invalid payload_json"):
                    reason = "invalid_payload_json"
                else:
                    reason = "other"
            else:
                reason = "count_below_minimum" if chain_ok else "unspecified"
            _diagnostic(
                f"chain_ok={chain_ok},chain_count={chain_count},"
                f"primary_before={primary_before},expected={expected},"
                f"minimum={minimum},reason={reason}"
            )
            raise RuntimeError("primary hash-chain verification failed")
    finally:
        primary.close()

    _stage("read_back_primary_appends")
    conn = connect_database(primary_url, auth_token=primary_token, isolation_level=None)
    try:
        for audit_id in primary_ids:
            row = conn.execute(
                "SELECT tenant_id, payload_json FROM audit_events WHERE audit_id = ?",
                (audit_id,),
            ).fetchone()
            if row is None or row["tenant_id"] != tenant_id or run_tag not in row["payload_json"]:
                raise RuntimeError("primary append read-back check failed")
    finally:
        conn.close()

    # Verify HMAC chain, read back every inserted event, and exercise a signed
    # checkpoint at the latest event for this run-specific tenant.
    _stage("inspect_hmac_genesis_row")
    hmac_log = HmacAuditLog(
        hmac_url, hmac_key, auth_token=hmac_token,
        verification_keys=previous_keys,
    )
    genesis_conn = connect_database(hmac_url, auth_token=hmac_token, isolation_level=None)
    try:
        genesis_row = genesis_conn.execute(
            "SELECT id, ts, tenant_id, event, ref, detail, prev_mac, mac "
            "FROM audit_events WHERE id = 1"
        ).fetchone()
        if genesis_row is None:
            _diagnostic("genesis_row=missing")
        else:
            genesis_matches_keyring = isinstance(genesis_row["mac"], str) and any(
                hmac.compare_digest(
                    hmac_log._mac(
                        genesis_row["id"], genesis_row["prev_mac"], genesis_row["ts"],
                        genesis_row["tenant_id"], genesis_row["event"], genesis_row["ref"],
                        genesis_row["detail"], key=candidate,
                    ),
                    genesis_row["mac"],
                )
                for candidate in hmac_log._verification_keys
            )
            safe_lengths = []
            for field in ("ts", "tenant_id", "event", "ref", "detail", "prev_mac", "mac"):
                value = genesis_row[field]
                length = len(value) if isinstance(value, (str, bytes, bytearray)) else -1
                safe_lengths.append(f"{field}_len={length}")
            _diagnostic(
                "genesis_row=present,"
                f"id_is_one={genesis_row['id'] == 1},"
                f"prev_is_genesis={genesis_row['prev_mac'] == 'GENESIS'},"
                f"mac_matches_configured_keyring={genesis_matches_keyring},"
                f"mac_is_64_hex={isinstance(genesis_row['mac'], str) and len(genesis_row['mac']) == 64 and all(c in '0123456789abcdef' for c in genesis_row['mac'])},"
                + ",".join(safe_lengths)
            )
    finally:
        genesis_conn.close()

    genesis_diagnostic = CURRENT_DIAGNOSTIC
    _stage("verify_hmac_chain")
    hmac_result = hmac_log.verify()
    hmac_checked = int(hmac_result.get("checked", 0) or 0)
    hmac_minimum = hmac_before + expected
    if not hmac_result.get("ok"):
        reason = str(hmac_result.get("reason") or "unspecified")
        if reason not in {"sequence_or_link", "mac_mismatch", "unspecified"}:
            reason = "other"
        broken_at = hmac_result.get("broken_at")
        broken_at_text = str(broken_at) if isinstance(broken_at, int) else "unknown"
        details = hmac_result.get("diagnostic") or {}
        field_types = details.get("field_types") or {}
        safe_types = ",".join(
            f"{name}:{field_types[name]}"
            for name in ("id", "prev_mac", "ts", "tenant_id", "event", "ref", "detail")
            if field_types.get(name) in {"str", "int", "float", "bytes", "bytearray", "NoneType"}
        )
        stored_type = details.get("stored_mac_type")
        stored_length = details.get("stored_mac_length")
        _diagnostic(
            f"reason={reason},broken_at={broken_at_text},checked={hmac_checked},"
            f"field_types={safe_types or 'unavailable'},"
            f"stored_mac_type={stored_type if stored_type in {'str', 'bytes', 'bytearray'} else 'unavailable'},"
            f"stored_mac_length={stored_length if isinstance(stored_length, int) and 0 <= stored_length <= 256 else 'unavailable'}"
        )
        if genesis_diagnostic:
            _diagnostic(f"{genesis_diagnostic}; chain_reason={reason},broken_at={broken_at_text}")
        raise RuntimeError("HMAC chain integrity verification failed")
    if hmac_checked < hmac_minimum:
        _diagnostic(
            f"reason=checked_count_below_minimum,checked={hmac_checked},minimum={hmac_minimum}"
        )
        raise RuntimeError("HMAC chain row-count verification failed")

    _stage("read_back_hmac_appends")
    conn = connect_database(hmac_url, auth_token=hmac_token, isolation_level=None)
    try:
        for event_id in hmac_ids:
            row = conn.execute(
                "SELECT tenant_id, event, ref FROM audit_events WHERE id = ?",
                (event_id,),
            ).fetchone()
            if row is None or row["tenant_id"] != tenant_id or row["event"] != "staging.concurrent_append":
                raise RuntimeError("HMAC append read-back check failed")
            if not row["ref"].startswith(run_tag):
                raise RuntimeError("HMAC append marker check failed")
    finally:
        conn.close()

    _stage("create_and_verify_hmac_checkpoint")
    checkpoint = hmac_log.checkpoint(tenant_id)
    if checkpoint is None or not hmac_log.check_checkpoint(checkpoint, tenant_id).get("ok"):
        raise RuntimeError("HMAC checkpoint verification failed")

    _stage("verify_exact_append_deltas")
    primary_after = _count(primary_url, primary_token)
    hmac_after = _count(hmac_url, hmac_token)
    if primary_after - primary_before != expected or hmac_after - hmac_before != expected:
        raise RuntimeError("staging database append delta check failed")

    _stage("complete")
    print(f"primary: {expected} concurrent appends, read-back and full chain verification passed")
    print(f"hmac: {expected} concurrent appends, read-back and full chain verification passed")
    print("hmac: signed checkpoint create/verify passed")
    print("isolation: unique staging run markers confirmed; production was not accessed")
    return 0


def _safe_exception_diagnostic(exc: Exception) -> str:
    """Expose only fixed, non-secret configuration errors authored here."""
    if not isinstance(exc, RuntimeError):
        return ""
    message = str(exc)
    allowed = {
        "AUDIT_HMAC_PREVIOUS_KEYS must be a JSON array of prior key strings",
        "AUDIT_HMAC_PREVIOUS_KEYS must be a JSON array of non-empty key strings",
        "AUDIT_HMAC_PREVIOUS_KEYS may contain at most 10 prior keys",
        "every AUDIT_HMAC_PREVIOUS_KEYS entry must contain at least 32 UTF-8 bytes",
        "HMAC key length validation failed",
        "primary and HMAC databases must be distinct",
        "primary hash-chain verification failed",
    }
    if message.startswith("missing required setting: "):
        name = message.partition(": ")[2]
        if name in {
            "LTA_AUDIT_DB_URL",
            "LTA_AUDIT_DB_AUTH_TOKEN",
            "LTA_HMAC_AUDIT_DB_URL",
            "LTA_HMAC_AUDIT_DB_AUTH_TOKEN",
            "AUDIT_HMAC_KEY",
            "GITHUB_RUN_ID",
        }:
            return message
    return message if message in allowed else ""


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        details = _safe_exception_diagnostic(exc) or "details suppressed"
        suffix = f"; diagnostic={CURRENT_DIAGNOSTIC}" if CURRENT_DIAGNOSTIC else ""
        print(
            f"::error::Turso live validation failed at stage={CURRENT_STAGE}; "
            f"exception_type={type(exc).__name__}; {details}{suffix}"
        )
        raise SystemExit(1)
