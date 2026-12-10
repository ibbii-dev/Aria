"""Extract printable strings from any file.

Strings are the cheapest big win in reverse engineering: error messages, file
paths, registry keys, URLs and - in a crackme - sometimes the password itself.

Aria extracts both encodings that matter on Windows:

* ASCII / UTF-8: runs of printable single bytes.
* UTF-16LE: runs of ``printable byte, 0x00`` pairs, which is how most Windows
  APIs store text. A naive ASCII-only scan misses these completely.

Every string comes back with its file offset, so Aria can cite where it found
something and cross-reference it later with Ghidra.
"""

from __future__ import annotations

import bisect
import re
from pathlib import Path
from typing import Any

from aria.config import settings
from aria.tools._common import error, resolve_target

# Printable ASCII, plus tab. Newlines are excluded so one string stays one line.
_ASCII_RUN = rb"[\x20-\x7e\t]{%d,}"
# UTF-16LE: a printable byte followed by a zero byte, repeated.
_UTF16_RUN = rb"(?:[\x20-\x7e\t]\x00){%d,}"
# Any run of two or more printable bytes, used to spot ASCII strings that a
# UTF-16 match has accidentally eaten into. See _trim_ascii_tail.
_ASCII_ANY = re.compile(rb"[\x20-\x7e\t]{2,}")


def _ascii_spans(data: bytes) -> tuple[list[int], list[tuple[int, int]]]:
    """Every run of printable ASCII in the file, as (starts, spans)."""
    spans = [(match.start(), match.end()) for match in _ASCII_ANY.finditer(data)]
    return [start for start, _ in spans], spans


def _starts_inside_ascii_run(
    offset: int, starts: list[int], spans: list[tuple[int, int]]
) -> bool:
    """True if ``offset`` falls inside an ASCII run that began earlier."""
    index = bisect.bisect_right(starts, offset) - 1
    if index < 0:
        return False
    start, end = spans[index]
    return start < offset < end


def _trim_ascii_tail(
    start: int,
    raw: bytes,
    min_len: int,
    starts: list[int],
    spans: list[tuple[int, int]],
) -> tuple[int, bytes]:
    """Drop leading wide characters that are really the tail of an ASCII string.

    A NUL-terminated ASCII string sitting immediately before wide text looks
    like part of it: the final letter of "...fixture.log" plus its terminating
    NUL is a perfectly good UTF-16LE 'g'. Scanners that ignore this report
    "gWideStringMarker" instead of "WideStringMarker".

    So if the match begins inside an ASCII run that started earlier, shave off
    one wide character at a time - but never so far that the string drops below
    ``min_len``, since then the overlap is probably genuine.
    """
    while _starts_inside_ascii_run(start, starts, spans) and len(raw) >= 2 * (min_len + 1):
        start += 2
        raw = raw[2:]
    return start, raw

# Patterns worth pointing out when they show up in a string.
_CATEGORIES: list[tuple[str, re.Pattern[str]]] = [
    ("url", re.compile(r"https?://|ftp://", re.I)),
    # Drive-letter paths like C:\Windows, and UNC paths like \\server\share.
    ("windows_path", re.compile(r"[A-Za-z]:\\|\\\\[A-Za-z0-9_.-]+\\")),
    ("registry_key", re.compile(r"HKEY_|SOFTWARE\\|CurrentVersion", re.I)),
    ("dll_or_exe", re.compile(r"\.(?:dll|exe|sys|ocx)\b", re.I)),
    ("ip_address", re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")),
    ("email", re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")),
    ("format_string", re.compile(r"%[-+ #0]*\d*(?:\.\d+)?[sdifuxXpcl]")),
    ("sql", re.compile(r"\b(?:SELECT|INSERT INTO|UPDATE|DELETE FROM)\b")),
    ("base64_like", re.compile(r"^[A-Za-z0-9+/]{24,}={0,2}$")),
    (
        "password_related",
        re.compile(r"passw|licen[cs]e|serial|activat|registr\w*\s*key|unlock|trial", re.I),
    ),
]


def _categorise(text: str) -> list[str]:
    """Label a string with any interesting patterns it matches."""
    return [name for name, pattern in _CATEGORIES if pattern.search(text)]


def find_strings(
    path: str | Path,
    min_len: int = 4,
    filter: str | None = None,
    limit: int | None = None,
    encoding: str = "both",
) -> dict[str, Any]:
    """Printable strings with their file offsets.

    Args:
        path: the file to read.
        min_len: shortest run of characters to count as a string (default 4).
        filter: if given, keep only strings containing this text
            (case-insensitive). Use it to search for "password", ".dll", "http"
            and so on instead of pulling back thousands of strings.
        limit: maximum strings to return. Defaults to Aria's configured cap.
        encoding: "ascii", "utf16" or "both" (default).

    Returns a dict with the strings, each as
    ``{"offset": "0x...", "encoding": "ascii"|"utf-16le", "text": ..., "tags": [...]}``.
    """
    target, failure = resolve_target(path)
    if failure is not None:
        return failure

    if min_len < 2:
        return error("min_len must be at least 2")
    if encoding not in ("ascii", "utf16", "both"):
        return error("encoding must be 'ascii', 'utf16' or 'both'")

    cap = settings.max_strings if limit is None else max(1, int(limit))

    try:
        data = target.read_bytes()
    except OSError as exc:
        return error(f"Could not read {target}: {exc}")

    found: list[dict[str, Any]] = []

    if encoding in ("ascii", "both"):
        for match in re.finditer(_ASCII_RUN % min_len, data):
            found.append(
                {
                    "offset": match.start(),
                    "encoding": "ascii",
                    "text": match.group().decode("ascii", errors="replace"),
                }
            )

    if encoding in ("utf16", "both"):
        starts, spans = _ascii_spans(data)
        for match in re.finditer(_UTF16_RUN % min_len, data):
            offset, raw = _trim_ascii_tail(
                match.start(), match.group(), min_len, starts, spans
            )
            found.append(
                {
                    "offset": offset,
                    "encoding": "utf-16le",
                    "text": raw.decode("utf-16-le", errors="replace"),
                }
            )

    # Sort by where they live in the file, so offsets read in order.
    found.sort(key=lambda item: item["offset"])

    total_found = len(found)

    # Apply the user's filter before the cap, so a filtered search is not
    # starved by thousands of unrelated strings at the start of the file.
    if filter:
        needle = filter.lower()
        found = [item for item in found if needle in item["text"].lower()]
    matched = len(found)

    truncated = matched > cap
    kept = found[:cap]

    for item in kept:
        item["tags"] = _categorise(item["text"])
        item["offset"] = hex(item["offset"])

    result: dict[str, Any] = {
        "path": str(target),
        "name": target.name,
        "min_len": min_len,
        "filter": filter,
        "encoding": encoding,
        "total_found": total_found,
        "matched": matched,
        "returned": len(kept),
        "strings": kept,
        "truncated": truncated,
    }
    if truncated:
        result["truncated_note"] = (
            f"Truncated: showing {len(kept)} of {matched} matching strings. "
            f"Raise limit, or narrow it with a filter."
        )
    if filter and matched == 0:
        result["note"] = (
            f"No strings contained {filter!r}. The file has {total_found} strings "
            f"of at least {min_len} characters in total. The text may be "
            f"encrypted, compressed or built up at run time."
        )
    return result
