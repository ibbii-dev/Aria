"""Tests for aria.tools.ghidra_tools.

These are slow: Ghidra starts a JVM and analyses the binary. The analysis is
cached per file, so the cost falls on the first test only.

Every test that needs Ghidra skips when it is not installed, so the suite
stays green on a machine without it. Run just these with:

    pytest -m ghidra
"""

from __future__ import annotations

import pytest

from aria.tools import ghidra_tools

needs_ghidra = pytest.mark.skipif(
    not ghidra_tools.is_available(),
    reason="Ghidra is not installed or ARIA_GHIDRA_PATH is not set",
)

pytestmark = pytest.mark.ghidra


class TestAvailability:
    """These run with or without Ghidra."""

    def test_is_available_does_not_raise(self):
        assert isinstance(ghidra_tools.is_available(), bool)

    def test_the_install_help_names_the_jdk_requirement(self):
        # Ghidra fails obscurely on an old JDK, so the message must say which.
        assert str(ghidra_tools.REQUIRED_JDK) in ghidra_tools.INSTALL_HELP
        assert "ARIA_GHIDRA_PATH" in ghidra_tools.INSTALL_HELP

    def test_the_project_cache_is_not_a_dot_directory(self):
        """Ghidra rejects any path element beginning with a dot."""
        for part in ghidra_tools.project_dir().parts:
            assert not part.startswith("."), (
                "Ghidra refuses paths containing a dot-directory"
            )

    def test_tools_return_an_error_when_the_file_is_missing(self, tmp_path):
        for call in (
            lambda: ghidra_tools.list_functions(tmp_path / "nope.exe"),
            lambda: ghidra_tools.decompile_function(tmp_path / "nope.exe", "main"),
            lambda: ghidra_tools.get_xrefs(tmp_path / "nope.exe", "0x1000"),
        ):
            result = call()
            assert "error" in result


@needs_ghidra
class TestListFunctions:
    def test_it_finds_the_fixture_functions(self, pwcheck_exe):
        result = ghidra_tools.list_functions(pwcheck_exe)
        assert "error" not in result, result.get("error")
        assert result["function_count"] >= 1

        addresses = {item["address"] for item in result["functions"]}
        # The entry point is always recognised as a function.
        assert "0x140001000" in addresses

    def test_results_are_largest_first(self, pwcheck_exe):
        sizes = [item["size"] for item in ghidra_tools.list_functions(pwcheck_exe)["functions"]]
        assert sizes == sorted(sizes, reverse=True)

    def test_filtering_by_name(self, pwcheck_exe):
        everything = ghidra_tools.list_functions(pwcheck_exe)
        name = everything["functions"][0]["name"]
        filtered = ghidra_tools.list_functions(pwcheck_exe, filter=name[:4])
        assert filtered["function_count"] >= 1
        assert all(name[:4].lower() in item["name"].lower() for item in filtered["functions"])

    def test_a_filter_matching_nothing_is_empty_not_an_error(self, pwcheck_exe):
        result = ghidra_tools.list_functions(pwcheck_exe, filter="zzz_no_such_name")
        assert "error" not in result
        assert result["function_count"] == 0

    def test_aria_names_are_surfaced(self, pwcheck_exe):
        """A name Aria saved earlier should appear beside Ghidra's."""
        from aria.session import Session
        from aria.storage import get_storage

        session = Session.open(pwcheck_exe)
        get_storage().save_rename(
            session.sha256, "0x140001000", "the_entry_point", reason="test"
        )

        result = ghidra_tools.list_functions(pwcheck_exe)
        entry = next(
            item for item in result["functions"] if item["address"] == "0x140001000"
        )
        assert entry["aria_name"] == "the_entry_point"


@needs_ghidra
class TestDecompile:
    def test_the_entry_point_decompiles_to_readable_c(self, pwcheck_exe):
        result = ghidra_tools.decompile_function(pwcheck_exe, "0x140001000")
        assert "error" not in result, result.get("error")

        code = result["code"]
        # The fixture calls printf with a prompt, then compares a password.
        assert "printf" in code
        assert "Enter password" in code
        assert result["line_count"] > 3

    def test_both_the_branches_are_visible(self, pwcheck_exe):
        code = ghidra_tools.decompile_function(pwcheck_exe, "0x140001000")["code"]
        assert "Access granted" in code
        assert "Access denied" in code

    def test_an_address_inside_a_function_works(self, pwcheck_exe):
        """You rarely know the exact entry point; an address inside must do."""
        inside = ghidra_tools.decompile_function(pwcheck_exe, "0x140001004")
        assert "error" not in inside
        assert inside["address"] == "0x140001000"

    def test_an_unknown_name_is_a_readable_error(self, pwcheck_exe):
        result = ghidra_tools.decompile_function(pwcheck_exe, "no_such_function")
        assert "error" in result
        assert "list_functions" in result["error"]

    def test_long_output_is_truncated_with_a_note(self, pwcheck_exe, monkeypatch):
        from aria.config import settings

        monkeypatch.setattr(settings, "max_decompile_lines", 3)
        result = ghidra_tools.decompile_function(pwcheck_exe, "0x140001000")

        assert result["truncated"] is True
        assert "truncated_note" in result
        # The full function is longer than the cap...
        assert result["line_count"] > 3
        # ...and what came back honours it. Not an exact equality: a trailing
        # blank line does not survive a join/splitlines round-trip, so the
        # count can legitimately come back one short.
        assert len(result["code"].splitlines()) <= 3


@needs_ghidra
class TestXrefs:
    def test_the_password_check_is_referenced_by_main(self, pwcheck_exe):
        # main calls check_password at 0x14000105e.
        result = ghidra_tools.get_xrefs(pwcheck_exe, "0x14000105e")
        assert "error" not in result, result.get("error")
        assert result["reference_count"] >= 1
        sources = {item["from"] for item in result["references"]}
        assert any(source.startswith("0x1400010") for source in sources)

    def test_an_unreferenced_address_says_so(self, pwcheck_exe):
        result = ghidra_tools.get_xrefs(pwcheck_exe, "0x140001001")
        assert "error" not in result
        if result["reference_count"] == 0:
            assert "note" in result

    def test_a_bad_address_is_an_error(self, pwcheck_exe):
        result = ghidra_tools.get_xrefs(pwcheck_exe, "not-an-address")
        assert "error" in result


@needs_ghidra
class TestProcessExits:
    """A CLI that has used Ghidra must actually end.

    JPype starts the JVM with non-daemon threads, so without an explicit
    exit the command prints its answer and then hangs forever. This has to
    run the CLI as a real subprocess: an in-process test cannot tell the
    difference between "finished" and "finished but will never exit".
    """

    def test_the_cli_exits_after_using_ghidra(self, tinylib_dll):
        import subprocess
        import sys

        # Deliberately the DLL, not the .exe the other tests use: a Ghidra
        # project can only be open in one process at a time, and this test
        # process is holding the .exe's.
        ghidra_tools.close()

        completed = subprocess.run(
            [
                sys.executable, "-m", "aria.cli",
                "functions", str(tinylib_dll), "-n", "3",
            ],
            capture_output=True,
            # Not text=True: that decodes with the Windows locale encoding
            # (cp1252), which cannot represent the box-drawing characters
            # rich emits, and the capture then fails and yields None.
            encoding="utf-8",
            errors="replace",
            # Generous: a cold analysis takes tens of seconds. A hang is
            # infinite, so anything finite proves the point.
            timeout=300,
        )
        assert completed.returncode == 0, completed.stderr[-2000:]
        assert "Functions" in completed.stdout


@needs_ghidra
class TestCaching:
    def test_a_second_call_reuses_the_analysis(self, pwcheck_exe):
        """The first open is slow; the rest must not be."""
        import time

        ghidra_tools.list_functions(pwcheck_exe)  # warm

        started = time.time()
        ghidra_tools.list_functions(pwcheck_exe)
        elapsed = time.time() - started

        # Re-analysing would take tens of seconds; reusing takes well under one.
        assert elapsed < 5.0, f"second call took {elapsed:.1f}s - caching is not working"
