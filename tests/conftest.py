"""Shared pytest fixtures.

The test binaries are built once per test session rather than committed, so
there are no binaries in git and no C compiler is needed. See
``tests/fixtures/build_fixtures.py``.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

# Set by pytest_sessionfinish, used by pytest_unconfigure below.
_exit_status = 0


def pytest_sessionfinish(session, exitstatus):
    global _exit_status
    _exit_status = int(exitstatus)


def pytest_unconfigure(config):
    """Make sure a test run that used Ghidra actually ends.

    JPype starts the JVM with non-daemon threads, so once any test has
    touched Ghidra the pytest process never exits on its own. It lingers in
    the background still holding the Ghidra project lock, which then makes
    the *next* run fail with "Unable to lock project" - a confusing failure
    with no obvious cause.

    This runs after pytest has printed its summary, so nothing is lost.
    """
    from aria.tools import ghidra_tools

    if not ghidra_tools.jvm_running():
        return

    ghidra_tools.close()
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(_exit_status)

FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures"
sys.path.insert(0, str(FIXTURE_DIR))

import build_fixtures  # noqa: E402  (needs the path above)


@pytest.fixture(autouse=True)
def isolated_storage(tmp_path):
    """Point Aria's database at a throwaway file for every test.

    Without this, running the suite would write notes and renames into the
    real aria.sqlite in the project root.
    """
    from aria.storage import Storage, set_storage

    set_storage(Storage(tmp_path / "aria-test.sqlite"))
    yield
    set_storage(None)


@pytest.fixture(scope="session")
def fixture_binaries() -> dict[str, Path]:
    """Build pwcheck.exe and tinylib.dll, returning their paths."""
    return build_fixtures.build_all(FIXTURE_DIR)


@pytest.fixture(scope="session")
def pwcheck_exe(fixture_binaries) -> Path:
    """The 64-bit console .exe with a password-check function."""
    return fixture_binaries["exe"]


@pytest.fixture(scope="session")
def tinylib_dll(fixture_binaries) -> Path:
    """The 64-bit DLL that exports two named functions."""
    return fixture_binaries["dll"]


@pytest.fixture(scope="session")
def notepad_exe() -> Path:
    """A real system binary, skipped when it is not present.

    Useful as a reality check: a hand-built fixture can be wrong in the same
    way as the code that reads it, but notepad.exe cannot.
    """
    candidate = Path(r"C:\Windows\System32\notepad.exe")
    if not candidate.is_file():
        pytest.skip("notepad.exe is not available on this machine")
    return candidate


@pytest.fixture
def text_file(tmp_path) -> Path:
    """A plain text file - something that is deliberately not a binary."""
    path = tmp_path / "notes.txt"
    path.write_text(
        "Aria test notes.\nThis file is not an executable.\n" * 4,
        encoding="utf-8",
    )
    return path
