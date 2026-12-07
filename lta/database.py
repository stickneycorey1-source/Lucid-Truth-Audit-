"""Database connection factory for local SQLite and remote Turso Cloud.

Remote Turso connections use the official DB-API 2.0 serverless driver.
The helper deliberately does not fall back to local SQLite when a remote
URL or credential is invalid.
"""
from __future__ import annotations

import sqlite3
from typing import Any, Sequence


_REMOTE_SCHEMES = ("libsql://", "turso://", "https://")


def is_remote_database_url(value: str | None) -> bool:
    return isinstance(value, str) and value.lower().startswith(_REMOTE_SCHEMES)


class _NamedRow(dict):
    """Mapping row with sqlite3.Row-compatible integer and named indexing."""

    def __init__(self, cursor: Any, values: Sequence[Any]) -> None:
        names = [column[0] for column in (cursor.description or ())]
        self._values = tuple(values)
        super().__init__(zip(names, self._values))

    def __getitem__(self, key: Any) -> Any:
        if isinstance(key, int):
            return self._values[key]
        return super().__getitem__(key)


def connect_database(
    target: str,
    *,
    auth_token: str | None = None,
    timeout: float = 5.0,
    isolation_level: str | None = None,
) -> Any:
    """Open SQLite locally or Turso Cloud remotely.

    Remote credentials are mandatory. Remote connections use explicit
    transaction control so callers can bracket read-modify-write sequences
    with BEGIN IMMEDIATE / COMMIT.
    """
    if is_remote_database_url(target):
        if not isinstance(auth_token, str) or not auth_token.strip():
            raise ValueError("A Turso auth token is required for the configured remote database")
        try:
            import turso_serverless
        except ImportError as exc:
            raise RuntimeError(
                "Remote Turso storage requires the turso-serverless package"
            ) from exc
        conn = turso_serverless.connect(
            target,
            auth_token=auth_token.strip(),
            isolation_level=isolation_level,
        )
        conn.row_factory = _NamedRow
        return conn

    sqlite_target = target
    if target.startswith("sqlite:///"):
        sqlite_target = target[len("sqlite:///"):]
    elif target.startswith("sqlite://"):
        sqlite_target = target[len("sqlite://"):]
    conn = sqlite3.connect(
        sqlite_target,
        timeout=timeout,
        isolation_level=isolation_level,
        check_same_thread=False,
    )
    conn.row_factory = sqlite3.Row
    return conn
