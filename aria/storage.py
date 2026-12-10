"""Aria's memory: notes, renames and conversation history.

Everything is keyed by the file's SHA-256 rather than its path, so findings
follow the file. Rename it, move it to another drive, re-download it - Aria
still knows what you worked out last time. Two different files that happen to
share a name stay separate.

SQLite, one file, no server. A new connection is opened per operation rather
than shared: the web front-end serves several requests at once, and SQLite
connections are not safe to pass between threads.
"""

from __future__ import annotations

import datetime as _dt
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from aria.config import settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS files (
    sha256      TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    path        TEXT,
    size        INTEGER,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256      TEXT NOT NULL,
    text        TEXT NOT NULL,
    address     TEXT,
    created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS notes_by_file ON notes(sha256);

-- One rename per address: renaming the same address again replaces it,
-- which is what "I changed my mind about this function" means.
CREATE TABLE IF NOT EXISTS renames (
    sha256      TEXT NOT NULL,
    address     TEXT NOT NULL,
    new_name    TEXT NOT NULL,
    old_name    TEXT,
    reason      TEXT,
    created_at  TEXT NOT NULL,
    PRIMARY KEY (sha256, address)
);

CREATE TABLE IF NOT EXISTS messages (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256      TEXT NOT NULL,
    role        TEXT NOT NULL,
    content     TEXT NOT NULL,
    created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS messages_by_file ON messages(sha256);
"""


def default_db_path() -> Path:
    """Where Aria keeps its database."""
    return settings.project_root / "aria.sqlite"


def _now() -> str:
    return _dt.datetime.now(_dt.UTC).isoformat(timespec="seconds")


class Storage:
    """Aria's notes, renames and history for every file it has seen."""

    def __init__(self, path: str | Path | None = None) -> None:
        # ":memory:" is useful in tests; everything else is a real file.
        self.path = Path(path) if path is not None else default_db_path()
        self._memory_connection: sqlite3.Connection | None = None
        if str(self.path) == ":memory:":
            # An in-memory database vanishes when its connection closes, so
            # this one has to be kept open for the object's lifetime.
            self._memory_connection = sqlite3.connect(":memory:", check_same_thread=False)
            self._memory_connection.row_factory = sqlite3.Row
        self._create_schema()

    @contextmanager
    def _connect(self):
        if self._memory_connection is not None:
            yield self._memory_connection
            self._memory_connection.commit()
            return

        self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        try:
            # Write-ahead logging lets a reader and a writer coexist, which
            # the web front-end needs.
            connection.execute("PRAGMA journal_mode=WAL")
            yield connection
            connection.commit()
        finally:
            connection.close()

    def _create_schema(self) -> None:
        with self._connect() as connection:
            connection.executescript(SCHEMA)

    # ----- files ----------------------------------------------------------
    def remember_file(
        self, sha256: str, name: str, path: str | None = None, size: int | None = None
    ) -> None:
        """Record that Aria has seen this file, keeping the first-seen date."""
        now = _now()
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO files (sha256, name, path, size, first_seen, last_seen)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(sha256) DO UPDATE SET
                    last_seen = excluded.last_seen,
                    name      = excluded.name,
                    path      = excluded.path
                """,
                (sha256, name, path, size, now, now),
            )

    def known_files(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM files ORDER BY last_seen DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(row) for row in rows]

    # ----- notes ----------------------------------------------------------
    def save_note(self, sha256: str, text: str, address: str | None = None) -> int:
        """Store a finding. Returns the note's id."""
        if not text.strip():
            raise ValueError("A note cannot be empty.")
        with self._connect() as connection:
            cursor = connection.execute(
                "INSERT INTO notes (sha256, text, address, created_at) VALUES (?, ?, ?, ?)",
                (sha256, text.strip(), address, _now()),
            )
            return int(cursor.lastrowid)

    def read_notes(self, sha256: str, limit: int = 100) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM notes WHERE sha256 = ? ORDER BY id ASC LIMIT ?",
                (sha256, limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def delete_note(self, sha256: str, note_id: int) -> bool:
        with self._connect() as connection:
            cursor = connection.execute(
                "DELETE FROM notes WHERE sha256 = ? AND id = ?", (sha256, note_id)
            )
            return cursor.rowcount > 0

    # ----- renames --------------------------------------------------------
    def save_rename(
        self,
        sha256: str,
        address: str,
        new_name: str,
        old_name: str | None = None,
        reason: str | None = None,
    ) -> None:
        """Name a function. Renaming the same address again replaces it."""
        if not new_name.strip():
            raise ValueError("A name cannot be empty.")
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO renames (sha256, address, new_name, old_name, reason, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(sha256, address) DO UPDATE SET
                    new_name   = excluded.new_name,
                    reason     = excluded.reason,
                    created_at = excluded.created_at
                """,
                (sha256, address, new_name.strip(), old_name, reason, _now()),
            )

    def read_renames(self, sha256: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM renames WHERE sha256 = ? ORDER BY address ASC", (sha256,)
            ).fetchall()
        return [dict(row) for row in rows]

    def name_for(self, sha256: str, address: str) -> str | None:
        """The name given to an address, if any."""
        with self._connect() as connection:
            row = connection.execute(
                "SELECT new_name FROM renames WHERE sha256 = ? AND address = ?",
                (sha256, address),
            ).fetchone()
        return row["new_name"] if row else None

    # ----- conversation ---------------------------------------------------
    def save_message(self, sha256: str, role: str, content: str) -> None:
        if role not in ("user", "assistant"):
            raise ValueError(f"role must be 'user' or 'assistant', got {role!r}")
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO messages (sha256, role, content, created_at) VALUES (?, ?, ?, ?)",
                (sha256, role, content, _now()),
            )

    def load_history(self, sha256: str, limit: int = 40) -> list[dict[str, str]]:
        """The last few turns, oldest first, ready to send to the model."""
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT role, content FROM messages WHERE sha256 = ? "
                "ORDER BY id DESC LIMIT ?",
                (sha256, limit),
            ).fetchall()
        # Fetched newest-first to honour the limit, then flipped back.
        return [{"role": row["role"], "content": row["content"]} for row in reversed(rows)]

    def clear_history(self, sha256: str) -> int:
        with self._connect() as connection:
            cursor = connection.execute("DELETE FROM messages WHERE sha256 = ?", (sha256,))
            return cursor.rowcount

    # ----- summary --------------------------------------------------------
    def summary(self, sha256: str) -> dict[str, int]:
        """How much Aria remembers about a file."""
        with self._connect() as connection:
            def count(table: str) -> int:
                return int(
                    connection.execute(
                        f"SELECT COUNT(*) AS n FROM {table} WHERE sha256 = ?", (sha256,)
                    ).fetchone()["n"]
                )

            return {
                "notes": count("notes"),
                "renames": count("renames"),
                "messages": count("messages"),
            }


# One shared instance for the application. Tests build their own.
_default: Storage | None = None


def get_storage() -> Storage:
    """The application-wide database, created on first use."""
    global _default
    if _default is None:
        _default = Storage()
    return _default


def set_storage(storage: Storage | None) -> None:
    """Replace the shared database. For tests, and for a custom location."""
    global _default
    _default = storage
