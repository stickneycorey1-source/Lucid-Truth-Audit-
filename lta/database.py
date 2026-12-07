"""Database connection factory for local SQLite and remote Turso SQL-over-HTTP."""
from __future__ import annotations

import sqlite3
from typing import Any, Optional, Sequence


TURSO_URL_PREFIXES = ("libsql://", "turso://")


def is_turso_url(database_url: Optional[str]) -> bool:
    return isinstance(database_url, str) and database_url.strip().lower().startswith(TURSO_URL_PREFIXES)


class _NamedRow(dict):
    """Mapping row compatible with sqlite3.Row indexing and dict(row)."""

    def __init__(self, cursor: Any, values: Sequence[Any]) -> None:
        names = [column[0] for column in (cursor.description or ())]
        self._values = tuple(values)
        super().__init__(zip(names, self._values))

    def __getitem__(self, key: Any) -> Any:
        if isinstance(key, int):
            return self._values[key]
        return super().__getitem__(key)


def sqlite_path(database_url: str) -> str:
    """Resolve an explicitly local SQLite URL/path; reject unknown URL schemes."""
    value = (database_url or "").strip()
    if value.startswith("sqlite:///"):
        path = value[len("sqlite:///") :]
        return path or ":memory:"
    if value.startswith("sqlite://"):
        path = value[len("sqlite://") :]
        return path or ":memory:"
    if "://" in value:
        raise ValueError(
            "Unsupported audit database URL scheme. Use sqlite:/// for local SQLite "
            "or libsql:// / turso:// for a remote Turso database."
        )
    return value or ":memory:"


def connect_database(
    database_url: str,
    *,
    auth_token: Optional[str] = None,
    timeout: float = 5.0,
    isolation_level: Optional[str] = "DEFERRED",
    check_same_thread: bool = False,
) -> Any:
    """Connect to a local SQLite file or a remote Turso database.

    Remote URLs are never treated as local filenames. The remote driver is
    deliberately imported only when a Turso URL is configured.
    """
    value = (database_url or "").strip()
    if is_turso_url(value):
        if not isinstance(auth_token, str) or not auth_token.strip():
            raise ValueError("A database-scoped auth token is required for remote Turso storage")
        try:
            import turso_serverless
        except ImportError as exc:  # pragma: no cover - dependency packaging failure
            raise RuntimeError(
                "Remote Turso storage requires the pinned turso-serverless driver"
            ) from exc
        normalized_url = value
        if value.lower().startswith("libsql://"):
            normalized_url = "libsql://" + value[len("libsql://"):]
        elif value.lower().startswith("turso://"):
            normalized_url = "turso://" + value[len("turso://"):]
        connection = turso_serverless.connect(
            normalized_url,
            auth_token=auth_token.strip(),
            isolation_level=isolation_level,
        )
        connection.row_factory = _NamedRow
        return connection

    connection = sqlite3.connect(
        sqlite_path(value),
        timeout=timeout,
        isolation_level=isolation_level,
        check_same_thread=check_same_thread,
    )
    connection.row_factory = sqlite3.Row
    return connection
