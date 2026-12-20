from __future__ import annotations

import sqlite3
import sys
from types import SimpleNamespace

import pytest

from lta.database import connect_database, is_turso_url, sqlite_path
from lta.config import Settings


class _FakeConnection:
    def __init__(self):
        self.row_factory = None
        self.closed = False

    def close(self):
        self.closed = True


class _FakeRow:
    pass


def test_turso_url_detection_and_sqlite_url_resolution(tmp_path):
    assert is_turso_url("libsql://ledger.example.turso.io")
    assert is_turso_url("turso://ledger.example.turso.io")
    assert not is_turso_url("sqlite:///ledger.db")
    assert sqlite_path("sqlite:///ledger.db") == "ledger.db"
    assert sqlite_path("sqlite:///:memory:") == ":memory:"
    assert sqlite_path(str(tmp_path / "ledger.db")) == str(tmp_path / "ledger.db")
    with pytest.raises(ValueError, match="Unsupported audit database URL scheme"):
        sqlite_path("postgresql://db.example/ledger")


def test_remote_turso_requires_auth_token_and_never_falls_back_to_file(tmp_path):
    remote_url = "libsql://no-file-should-be-created.example.turso.io"
    with pytest.raises(ValueError, match="database-scoped auth token"):
        connect_database(remote_url)
    assert not (tmp_path / remote_url).exists()


def test_remote_turso_connection_uses_serverless_driver(monkeypatch):
    fake = _FakeConnection()
    captured = {}

    def connect(url, *, auth_token, isolation_level):
        captured.update(url=url, auth_token=auth_token, isolation_level=isolation_level)
        return fake

    monkeypatch.setitem(
        sys.modules,
        "turso_serverless",
        SimpleNamespace(connect=connect, Row=_FakeRow),
    )
    conn = connect_database(
        "libsql://audit.example.turso.io",
        auth_token="unit-test-token",
        isolation_level=None,
    )
    assert conn is fake
    assert conn.row_factory is not _FakeRow
    assert captured == {
        "url": "libsql://audit.example.turso.io",
        "auth_token": "unit-test-token",
        "isolation_level": None,
    }

    class _Cursor:
        description = [
            ("seq_id", None, None, None, None, None, None),
            ("entry_hash", None, None, None, None, None, None),
        ]

    row = conn.row_factory(_Cursor(), (9, "a" * 64))
    assert row["seq_id"] == 9
    assert row[0] == 9
    assert row["entry_hash"] == "a" * 64
    assert dict(row) == {"seq_id": 9, "entry_hash": "a" * 64}


def test_local_sqlite_connection_remains_supported(tmp_path):
    path = tmp_path / "local.db"
    conn = connect_database(str(path))
    try:
        conn.execute("CREATE TABLE sample (id INTEGER PRIMARY KEY)")
        conn.execute("INSERT INTO sample DEFAULT VALUES")
        conn.commit()
        assert conn.execute("SELECT COUNT(*) FROM sample").fetchone()[0] == 1
        assert conn.row_factory is sqlite3.Row
    finally:
        conn.close()


def test_settings_require_distinct_remote_database_tokens():
    with pytest.raises(ValueError, match="LTA_AUDIT_DB_AUTH_TOKEN"):
        Settings(audit_db_url="libsql://primary.example.turso.io")

    with pytest.raises(ValueError, match="LTA_HMAC_AUDIT_DB_AUTH_TOKEN"):
        Settings(
            hmac_audit_db_path="libsql://hmac.example.turso.io",
            hmac_audit_db_auth_token=None,
            audit_hmac_key=b"k" * 32,
        )

    with pytest.raises(ValueError, match="AUDIT_HMAC_KEY"):
        Settings(
            hmac_audit_db_path="libsql://hmac.example.turso.io",
            hmac_audit_db_auth_token="unit-test-token",
        )


def test_settings_hide_database_tokens_from_repr():
    cfg = Settings(
        audit_db_url="libsql://primary.example.turso.io",
        audit_db_auth_token="primary-test-token",
        hmac_audit_db_path="libsql://hmac.example.turso.io",
        hmac_audit_db_auth_token="hmac-test-token",
        audit_hmac_key=b"k" * 32,
    )
    rendered = repr(cfg)
    assert "primary-test-token" not in rendered
    assert "hmac-test-token" not in rendered
    assert "audit_db_auth_token" not in rendered
    assert "hmac_audit_db_auth_token" not in rendered


def test_two_ledger_instances_serialize_concurrent_hash_chain_appends(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    from lta.audit_ledger import AuditLedger

    database_file = tmp_path / "shared-ledger.db"
    first = AuditLedger(f"sqlite:///{database_file}")
    second = AuditLedger(f"sqlite:///{database_file}")
    ledgers = [first, second]
    try:
        def append(index: int):
            return ledgers[index % 2].record(
                tenant_id="concurrency-test",
                event_type="test.concurrent_append",
                action="ALLOW",
                payload={"index": index},
            )

        with ThreadPoolExecutor(max_workers=8) as executor:
            records = list(executor.map(append, range(48)))
        assert len({record.seq_id for record in records}) == 48
        valid, count, reason = first.verify_chain()
        assert valid is True
        assert count == 48
        assert reason is None
    finally:
        first.close()
        second.close()


def test_from_env_reads_two_distinct_turso_urls_and_tokens(monkeypatch):
    monkeypatch.setenv("LTA_AUDIT_DB_URL", "libsql://primary.example.turso.io")
    monkeypatch.setenv("LTA_AUDIT_DB_AUTH_TOKEN", "primary-token-value")
    monkeypatch.setenv("LTA_HMAC_AUDIT_DB_URL", "libsql://hmac.example.turso.io")
    monkeypatch.setenv("LTA_HMAC_AUDIT_DB_AUTH_TOKEN", "hmac-token-value")
    monkeypatch.setenv("AUDIT_HMAC_KEY", "h" * 40)
    monkeypatch.setenv("AUDIT_DB_PATH", "/stale/legacy/path.db")

    cfg = Settings.from_env()

    assert cfg.audit_db_url == "libsql://primary.example.turso.io"
    assert cfg.audit_db_auth_token == "primary-token-value"
    assert cfg.hmac_audit_db_path == "libsql://hmac.example.turso.io"
    assert cfg.hmac_audit_db_auth_token == "hmac-token-value"
    assert cfg.audit_hmac_key == b"h" * 40


def test_remote_hmac_store_uses_separate_token_and_skips_filesystem(monkeypatch, tmp_path):
    import lta.hmac_audit as hmac_module

    class _Cursor:
        def fetchone(self):
            return (1,)

    class _RemoteConnection:
        def __init__(self):
            self.statements = []
            self.closed = False

        def execute(self, sql, parameters=()):
            self.statements.append(" ".join(sql.split()))
            return _Cursor()

        def close(self):
            self.closed = True

    remote_conn = _RemoteConnection()
    calls = []

    def fake_connect(url, **kwargs):
        calls.append((url, kwargs))
        return remote_conn

    monkeypatch.setattr(hmac_module, "connect_database", fake_connect)
    remote_url = "libsql://hmac.example.turso.io"
    log = hmac_module.HmacAuditLog(remote_url, b"h" * 32, auth_token="hmac-db-token")

    assert log._remote is True
    assert any(statement.startswith("CREATE TABLE IF NOT EXISTS audit_events") for statement in remote_conn.statements)
    assert any(statement.startswith("CREATE INDEX IF NOT EXISTS idx_audit_tenant") for statement in remote_conn.statements)
    assert calls[0][0] == remote_url
    assert calls[0][1]["auth_token"] == "hmac-db-token"
    assert log.ping() is True
    assert calls[1][0] == remote_url


def test_two_hmac_instances_serialize_concurrent_appends(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    from lta.hmac_audit import HmacAuditLog

    database_file = tmp_path / "shared-hmac.db"
    key = b"h" * 32
    first = HmacAuditLog(str(database_file), key)
    second = HmacAuditLog(str(database_file), key)
    logs = [first, second]

    def append(index: int):
        return logs[index % 2].record("concurrency-test", "audit.concurrent", ref=str(index))

    with ThreadPoolExecutor(max_workers=8) as executor:
        records = list(executor.map(append, range(48)))
    assert len({record["id"] for record in records}) == 48
    assert first.verify() == {
        "ok": True,
        "checked": 48,
        "broken_at": None,
        "reason": None,
    }
    assert first.verify() == {
        "ok": True,
        "checked": 48,
        "broken_at": None,
        "reason": None,
    }



def test_from_env_accepts_turso_alias_environment_names(monkeypatch):
    monkeypatch.setenv("TURSO_DATABASE_URL", "libsql://primary-alias.example.turso.io")
    monkeypatch.setenv("TURSO_AUTH_TOKEN", "primary-alias-token")
    monkeypatch.setenv("TURSO_HMAC_DATABASE_URL", "libsql://hmac-alias.example.turso.io")
    monkeypatch.setenv("TURSO_HMAC_AUTH_TOKEN", "hmac-alias-token")
    monkeypatch.setenv("AUDIT_HMAC_KEY", "h" * 40)
    monkeypatch.delenv("LTA_AUDIT_DB_URL", raising=False)
    monkeypatch.delenv("LTA_AUDIT_DB_AUTH_TOKEN", raising=False)
    monkeypatch.delenv("LTA_HMAC_AUDIT_DB_URL", raising=False)
    monkeypatch.delenv("LTA_HMAC_AUDIT_DB_AUTH_TOKEN", raising=False)

    cfg = Settings.from_env()

    assert cfg.audit_db_url == "libsql://primary-alias.example.turso.io"
    assert cfg.audit_db_auth_token == "primary-alias-token"
    assert cfg.hmac_audit_db_path == "libsql://hmac-alias.example.turso.io"
    assert cfg.hmac_audit_db_auth_token == "hmac-alias-token"


def test_ledger_reconnects_once_when_turso_stream_has_expired(monkeypatch):
    import threading

    import lta.audit_ledger as ledger_module

    class StaleConnection:
        closed = False

        def execute(self, sql, *args):
            if sql == "BEGIN IMMEDIATE":
                raise RuntimeError("HTTP status 404: stream not found")

        def close(self):
            self.closed = True

    class FreshConnection:
        def __init__(self):
            self.statements = []
            self.closed = False

        def execute(self, sql, *args):
            self.statements.append(sql)

        def close(self):
            self.closed = True

    stale = StaleConnection()
    fresh = FreshConnection()
    connect_calls = []

    def reconnect(url, *, auth_token, isolation_level):
        connect_calls.append((url, auth_token, isolation_level))
        return fresh

    monkeypatch.setattr(ledger_module, "connect_database", reconnect)

    ledger = ledger_module.AuditLedger.__new__(ledger_module.AuditLedger)
    ledger.db_url = "libsql://primary.example.turso.io"
    ledger.auth_token = "test-token"
    ledger._remote = True
    ledger._connection = stale
    ledger._closed = False
    ledger._lock = threading.Lock()
    ledger._schema_initialized = True

    active = ledger._begin_write_transaction(stale)

    assert active is fresh
    assert stale.closed is True
    assert fresh.statements == ["BEGIN IMMEDIATE"]
    assert connect_calls == [
        ("libsql://primary.example.turso.io", "test-token", "DEFERRED")
    ]
    assert ledger._connection is fresh
    assert ledger._closed is False


def test_ledger_does_not_reconnect_for_unrelated_turso_errors(monkeypatch):
    import lta.audit_ledger as ledger_module

    class BrokenConnection:
        def execute(self, sql, *args):
            raise RuntimeError("HTTP status 401: unauthorized")

    ledger = ledger_module.AuditLedger.__new__(ledger_module.AuditLedger)
    ledger._remote = True

    with pytest.raises(RuntimeError, match="unauthorized"):
        ledger._begin_write_transaction(BrokenConnection())



def test_ledger_ping_reconnects_once_for_expired_turso_read(monkeypatch):
    import threading
    import lta.audit_ledger as ledger_module

    class StaleConnection:
        closed = False

        def execute(self, sql, *args):
            raise RuntimeError("HTTP status 404: stream not found")

        def close(self):
            self.closed = True

    class FreshCursor:
        def fetchone(self):
            return (0,)

    class FreshConnection:
        closed = False

        def execute(self, sql, *args):
            assert sql == "SELECT COUNT(*) FROM audit_events"
            return FreshCursor()

        def close(self):
            self.closed = True

    stale, fresh = StaleConnection(), FreshConnection()
    calls = []

    def reconnect(url, *, auth_token, isolation_level):
        calls.append((url, auth_token, isolation_level))
        return fresh

    monkeypatch.setattr(ledger_module, "connect_database", reconnect)
    ledger = ledger_module.AuditLedger.__new__(ledger_module.AuditLedger)
    ledger.db_url = "libsql://primary.example.turso.io"
    ledger.auth_token = "test-token"
    ledger._remote = True
    ledger._connection = stale
    ledger._closed = False
    ledger._lock = threading.Lock()
    ledger._schema_initialized = True

    assert ledger.ping() is True
    assert stale.closed is True
    assert ledger._connection is fresh
    assert calls == [("libsql://primary.example.turso.io", "test-token", "DEFERRED")]


def test_ledger_verify_chain_reconnects_once_for_expired_turso_read(monkeypatch):
    import threading
    import lta.audit_ledger as ledger_module

    class StaleConnection:
        closed = False

        def execute(self, sql, *args):
            raise RuntimeError("HTTP status 404: stream not found")

        def close(self):
            self.closed = True

    class FreshCursor:
        def fetchone(self):
            return {"total_rows": 0, "max_seq_id": 0}

    class FreshConnection:
        closed = False

        def __init__(self):
            self.statements = []

        def execute(self, sql, *args):
            self.statements.append(" ".join(sql.split()))
            assert sql == (
                "SELECT COUNT(*) AS total_rows, "
                "COALESCE(MAX(seq_id), 0) AS max_seq_id FROM audit_events"
            )
            return FreshCursor()

        def close(self):
            self.closed = True

    stale, fresh = StaleConnection(), FreshConnection()
    calls = []

    def reconnect(url, *, auth_token, isolation_level):
        calls.append((url, auth_token, isolation_level))
        return fresh

    monkeypatch.setattr(ledger_module, "connect_database", reconnect)
    ledger = ledger_module.AuditLedger.__new__(ledger_module.AuditLedger)
    ledger.db_url = "libsql://primary.example.turso.io"
    ledger.auth_token = "test-token"
    ledger._remote = True
    ledger._connection = stale
    ledger._closed = False
    ledger._lock = threading.Lock()
    ledger._schema_initialized = True

    assert ledger.verify_chain() == (True, 0, None)
    assert stale.closed is True
    assert ledger._connection is fresh
    assert fresh.statements == [
        "SELECT COUNT(*) AS total_rows, COALESCE(MAX(seq_id), 0) AS max_seq_id FROM audit_events"
    ]
    assert calls == [("libsql://primary.example.turso.io", "test-token", "DEFERRED")]


def test_ledger_read_does_not_reconnect_for_unrelated_turso_error(monkeypatch):
    import threading
    import lta.audit_ledger as ledger_module

    class BrokenConnection:
        def execute(self, sql, *args):
            raise RuntimeError("HTTP status 401: unauthorized")

    ledger = ledger_module.AuditLedger.__new__(ledger_module.AuditLedger)
    ledger.db_url = "libsql://primary.example.turso.io"
    ledger.auth_token = "test-token"
    ledger._remote = True
    ledger._connection = BrokenConnection()
    ledger._closed = False
    ledger._lock = threading.Lock()
    ledger._schema_initialized = True

    def unexpected_reconnect(*args, **kwargs):
        pytest.fail("unrelated read error must not trigger reconnection")

    monkeypatch.setattr(ledger_module, "connect_database", unexpected_reconnect)
    assert ledger.ping() is False



def test_ledger_read_fails_closed_when_turso_reconnection_fails(monkeypatch):
    import threading
    import lta.audit_ledger as ledger_module

    class StaleConnection:
        closed = False

        def execute(self, sql, *args):
            raise RuntimeError("HTTP status 404: stream not found")

        def close(self):
            self.closed = True

    stale = StaleConnection()
    ledger = ledger_module.AuditLedger.__new__(ledger_module.AuditLedger)
    ledger.db_url = "libsql://primary.example.turso.io"
    ledger.auth_token = "test-token"
    ledger._remote = True
    ledger._connection = stale
    ledger._closed = False
    ledger._lock = threading.Lock()
    ledger._schema_initialized = True

    def failed_reconnect(*args, **kwargs):
        raise RuntimeError("temporary Turso connection failure")

    monkeypatch.setattr(ledger_module, "connect_database", failed_reconnect)
    assert ledger.ping() is False
    assert stale.closed is True
    assert ledger._connection is None
    assert ledger._closed is True

def test_ledger_schema_initialization_uses_expired_stream_safe_begin(monkeypatch):
    import threading
    import lta.audit_ledger as ledger_module

    required = {
        "seq_id", "audit_id", "timestamp", "tenant_id", "endpoint",
        "event_type", "action", "provider", "latency_ms",
        "policy_version", "payload_json", "prev_hash", "entry_hash",
        "provenance_hash", "provenance_json", "provenance_json_sha256",
    }

    class _Cursor:
        def fetchall(self):
            return [(index, name) for index, name in enumerate(sorted(required))]

    class _Connection:
        def __init__(self):
            self.statements = []
            self.committed = False
            self.rolled_back = False

        def execute(self, sql, *args):
            self.statements.append(" ".join(sql.split()))
            if "PRAGMA table_info" in sql:
                return _Cursor()
            return _Cursor()

        def commit(self):
            self.committed = True

        def rollback(self):
            self.rolled_back = True

    conn = _Connection()
    ledger = ledger_module.AuditLedger.__new__(ledger_module.AuditLedger)
    ledger._connection = conn
    ledger._schema_initialized = False
    ledger._remote = True
    ledger._closed = False
    ledger._lock = threading.Lock()

    begin_calls = []

    def safe_begin(active):
        begin_calls.append(active)
        active.execute("BEGIN IMMEDIATE")
        return active

    monkeypatch.setattr(ledger, "_begin_write_transaction", safe_begin)
    ledger._ensure_schema()

    assert begin_calls == [conn]
    assert conn.statements[0] == "BEGIN IMMEDIATE"
    assert conn.committed is True
    assert conn.rolled_back is False
    assert ledger._schema_initialized is True

def test_ledger_write_reconnect_failure_marks_ledger_unavailable(monkeypatch):
    import lta.audit_ledger as ledger_module

    class _StaleConnection:
        closed = False

        def execute(self, sql, *args):
            raise RuntimeError("HTTP status 404: stream not found")

        def close(self):
            self.closed = True

    stale = _StaleConnection()
    ledger = ledger_module.AuditLedger.__new__(ledger_module.AuditLedger)
    ledger.db_url = "libsql://primary.example.turso.io"
    ledger.auth_token = "test-token"
    ledger._remote = True
    ledger._connection = stale
    ledger._closed = False

    def failed_reconnect(*args, **kwargs):
        raise RuntimeError("temporary Turso connection failure")

    monkeypatch.setattr(ledger_module, "connect_database", failed_reconnect)

    with pytest.raises(RuntimeError, match="temporary Turso connection failure"):
        ledger._begin_write_transaction(stale)

    assert stale.closed is True
    assert ledger._connection is None
    assert ledger._closed is True


def test_from_env_loads_hmac_previous_keyring(monkeypatch):
    import json

    monkeypatch.setenv("AUDIT_HMAC_KEY", "n" * 40)
    monkeypatch.setenv("AUDIT_HMAC_PREVIOUS_KEYS", json.dumps(["o" * 40, "p" * 40]))
    cfg = Settings.from_env()
    assert cfg.audit_hmac_key == b"n" * 40
    assert cfg.audit_hmac_verification_keys == (b"o" * 40, b"p" * 40)
    assert "o" * 40 not in repr(cfg)


def test_from_env_rejects_malformed_hmac_previous_keyring(monkeypatch):
    monkeypatch.setenv("AUDIT_HMAC_PREVIOUS_KEYS", "not-json")
    with pytest.raises(ValueError, match="AUDIT_HMAC_PREVIOUS_KEYS"):
        Settings.from_env()


def test_staging_validator_fails_closed_on_invalid_existing_hmac_history():
    from scripts.validate_turso_staging import _require_valid_hmac_history

    class InvalidHistory:
        def verify(self):
            return {
                "ok": False,
                "checked": 0,
                "broken_at": 1,
                "reason": "mac_mismatch",
            }

    with pytest.raises(RuntimeError, match="pre-existing HMAC chain"):
        _require_valid_hmac_history(InvalidHistory())
