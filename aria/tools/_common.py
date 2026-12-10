"""Small helpers shared by Aria's tools."""

from __future__ import annotations

from pathlib import Path
from typing import Any

# Nothing Aria opens is ever executed, but refusing to even read something
# absurdly large keeps accidents cheap.
MAX_READ_BYTES = 512 * 1024 * 1024  # 512 MB


def error(message: str, **extra: Any) -> dict[str, Any]:
    """Build the standard error result.

    Tools return this instead of raising, so Claude gets something it can read
    and act on.
    """
    return {"error": message, **extra}


def resolve_target(path: str | Path) -> tuple[Path | None, dict[str, Any] | None]:
    """Validate a path the user or Claude gave us.

    Returns ``(path, None)`` when it is a readable file, or ``(None, error)``
    when it is not.
    """
    try:
        target = Path(path).expanduser()
    except (OSError, ValueError) as exc:
        return None, error(f"Not a usable path: {path!r} ({exc})")

    if not target.exists():
        return None, error(f"No such file: {target}")
    if target.is_dir():
        return None, error(f"That is a folder, not a file: {target}")
    if not target.is_file():
        return None, error(f"Not a regular file: {target}")

    try:
        size = target.stat().st_size
    except OSError as exc:
        return None, error(f"Could not read {target}: {exc}")

    if size == 0:
        return None, error(f"File is empty: {target}")
    if size > MAX_READ_BYTES:
        return None, error(
            f"File is larger than Aria's {MAX_READ_BYTES // (1024 * 1024)} MB limit: "
            f"{target} is {size} bytes"
        )

    return target, None


def truncate(items: list[Any], limit: int, what: str) -> tuple[list[Any], bool, str | None]:
    """Cap a list and build the note that tells Claude more exists."""
    if len(items) <= limit:
        return items, False, None
    note = (
        f"Truncated: showing the first {limit} of {len(items)} {what}. "
        f"Ask for more, or narrow the search with a filter."
    )
    return items[:limit], True, note


def human_size(num_bytes: int) -> str:
    """Format a byte count for people (e.g. '1.4 MB')."""
    size = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            if unit == "B":
                return f"{int(size)} B"
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GB"
