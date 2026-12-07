from __future__ import annotations

import sqlite3
import sys
import types

import pytest

from lta.database import connect_database, is_remote_database_url


class FakeRemoteConnection:
    def __init__(self) -> None:
        self.row_factory = None


def test_remote_turso_connection_uses_serverless_driver_and_named_rows(monkeypatch):
    calls = []
    fake_connection = FakeRemoteConnection()

    def fake_connect(url, *, auth_token, isolation_level):
        calls.append((url, auth_token, isolation_level))
        return fake_connection

    monkeypatch.setitem(
        sys.modules,
        "turso_serverless",
        types.SimpleNamespace(connect=fake_connect),
    )

    url = "libsql://audit-example.aws-us-east-2.turso.io"
    conn = connect_database(url, auth_token="test-token", isolation_level=None)

    assert conn is fake_connection
    assert calls == [(url, "test-token", None)]
    assert conn.row_factory is not None

    class Cursor:
        description = [("seq_id", None, None, None, None, None, None), ("entry_hash", None, None, None, None, None, None)]

    row = conn.row_factory(Cursor(), (7, "a" * 64))
    assert row["seq_id"] == 7
    assert row[0] == 7
    assert row["entry_hash"] == "a" * 64
    assert dict(row) == {"seq_id": 7, "entry_hash": "a" * 64}


def test_remote_turso_connection_fails_closed_without_token():
    with pytest.raises(ValueError, match="Turso auth token is required"):
        connect_database("libsql://audit-example.turso.io")


def test_remote_url_detection_is_explicit():
    assert is_remote_database_url("libsql://audit-example.turso.io")
    assert is_remote_database_url("turso://audit-example.turso.io")
    assert is_remote_database_url("https://audit-example.turso.io")
    assert not is_remote_database_url("sqlite:///./audit.db")
    assert not is_remote_database_url("http://audit-example.turso.io")


def test_sqlite_url_still_uses_standard_sqlite(tmp_path):
    path = tmp_path / "audit.db"
    conn = connect_database(f"sqlite:///{path}")
    try:
        conn.execute("CREATE TABLE sample (id INTEGER PRIMARY KEY, value TEXT)")
        conn.execute("INSERT INTO sample(value) VALUES (?)", ("local",))
        row = conn.execute("SELECT id, value FROM sample").fetchone()
        assert isinstance(conn, sqlite3.Connection)
        assert row["value"] == "local"
    finally:
        conn.close()


def test_settings_prefers_separate_turso_databases_and_tokens(monkeypatch):
    from lta.config import Settings

    monkeypatch.setenv("LTA_AUDIT_DB_URL", "sqlite:///./legacy.db")
    monkeypatch.setenv("AUDIT_DB_PATH", "./legacy-hmac.db")
    monkeypatch.setenv("TURSO_DATABASE_URL", "libsql://primary.turso.io")
    monkeypatch.setenv("TURSO_AUTH_TOKEN", "primary-test-token")
    monkeypatch.setenv("TURSO_HMAC_DATABASE_URL", "libsql://hmac.turso.io")
    monkeypatch.setenv("TURSO_HMAC_AUTH_TOKEN", "hmac-test-token")
    monkeypatch.delenv("LTA_TENANTS_JSON", raising=False)
    monkeypatch.delenv("LTA_API_KEY", raising=False)
    monkeypatch.delenv("LTA_DEFAULT_API_KEY", raising=False)
    monkeypatch.delenv("LTA_SHADOW_KEY", raising=False)
    monkeypatch.delenv("LTA_TEST_API_KEY", raising=False)
    monkeypatch.delenv("API_KEYS", raising=False)

    settings = Settings.from_env()

    assert settings.audit_db_url == "libsql://primary.turso.io"
    assert settings.audit_db_auth_token == "primary-test-token"
    assert settings.hmac_audit_db_path == "libsql://hmac.turso.io"
    assert settings.hmac_audit_auth_token == "hmac-test-token"
    assert "primary-test-token" not in repr(settings)
    assert "hmac-test-token" not in repr(settings)
