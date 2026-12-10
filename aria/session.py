"""The file Aria is currently looking at.

Claude's tools need to know which file the conversation is about. Passing the
full path as an argument on every single call would waste tokens and invite
Claude to invent paths, so the active file is held here instead and the tools
default to it.

A ContextVar is used rather than a module global so that the web front-end can
serve several analyses at once without them seeing each other's file.
"""

from __future__ import annotations

import hashlib
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class Session:
    """One file under analysis, and what has been learnt about it so far."""

    path: Path
    sha256: str
    # Tool calls made during this session, for the "what did Aria do" trail.
    tool_calls: list[dict[str, Any]] = field(default_factory=list)

    @classmethod
    def open(cls, path: str | Path) -> Session:
        """Start a session for a file, hashing it so findings can be keyed."""
        target = Path(path).expanduser().resolve()
        if not target.is_file():
            raise FileNotFoundError(f"No such file: {target}")

        digest = hashlib.sha256()
        with target.open("rb") as handle:
            while chunk := handle.read(1024 * 1024):
                digest.update(chunk)

        return cls(path=target, sha256=digest.hexdigest())

    def record(self, tool: str, arguments: dict[str, Any]) -> None:
        """Note that Claude called a tool, for display and for the report."""
        self.tool_calls.append({"tool": tool, "arguments": arguments})


# The session the current task is working in. None outside a session.
_active: ContextVar[Session | None] = ContextVar("aria_active_session", default=None)


def set_active(session: Session | None):
    """Make ``session`` the active one. Returns a token for ``reset``."""
    return _active.set(session)


def reset_active(token) -> None:
    """Undo a ``set_active``."""
    _active.reset(token)


def get_active() -> Session | None:
    """The session in force, or None."""
    return _active.get()


class NoActiveSession(RuntimeError):
    """A tool was called with no file to work on."""


def active_path() -> Path:
    """The file under analysis. Raises if there is no session."""
    session = get_active()
    if session is None:
        raise NoActiveSession(
            "No file is open. Aria's tools need a file to work on."
        )
    return session.path
