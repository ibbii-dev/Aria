"""Tests for how the CLI renders data that came out of a binary.

Rich treats square brackets as markup. Everything Aria displays - operands,
strings, symbol names, file paths - comes from a file, and a file can contain
anything. Unescaped, `lea rdx, [rip + 0xfb1]` loses its operand, and a string
like "[bold red]" would silently restyle the terminal.
"""

from __future__ import annotations

import pytest
from typer.testing import CliRunner

from aria.cli import app, safe

# A wide terminal, so assertions test escaping rather than where rich chose
# to wrap a column.
runner = CliRunner(env={"COLUMNS": "200"})


class TestSafe:
    def test_square_brackets_survive(self):
        assert safe("[rip + 0xfb1]") == r"\[rip + 0xfb1]"

    def test_markup_is_neutralised(self):
        # Escaped, not stripped: the text is preserved but the opening
        # bracket is backslashed so rich renders it literally.
        assert safe("[bold red]danger") == r"\[bold red]danger"

    def test_none_and_numbers_are_handled(self):
        assert safe(None) == ""
        assert safe(42) == "42"


class TestDisasmCommand:
    def test_operands_are_not_swallowed(self, pwcheck_exe):
        """The bug that prompted this file: the operand simply vanished."""
        result = runner.invoke(
            app, ["disasm", str(pwcheck_exe), "0x14000105e", "-n", "4"]
        )
        assert result.exit_code == 0
        assert "rip + 0xfb1" in result.output
        assert "byte ptr" in result.output
        assert "rcx + rax" in result.output

    def test_references_are_shown(self, pwcheck_exe):
        result = runner.invoke(
            app, ["disasm", str(pwcheck_exe), "0x14000105e", "-n", "1"]
        )
        assert "s3cr3t_p4ssw0rd" in result.output

    def test_it_defaults_to_the_entry_point(self, pwcheck_exe):
        result = runner.invoke(app, ["disasm", str(pwcheck_exe), "-n", "2"])
        assert result.exit_code == 0
        assert "0x140001000" in result.output
        assert "entry point" in result.output

    def test_a_bad_address_exits_nonzero(self, pwcheck_exe):
        result = runner.invoke(app, ["disasm", str(pwcheck_exe), "nonsense"])
        assert result.exit_code == 1

    def test_a_non_pe_file_fails_cleanly(self, text_file):
        result = runner.invoke(app, ["disasm", str(text_file), "0x1000"])
        assert result.exit_code == 1
        assert "Error" in result.output


class TestInfoCommand:
    def test_strings_with_brackets_are_shown_literally(self, tmp_path):
        """A binary containing markup must not be able to restyle the output."""
        sample = tmp_path / "markup.bin"
        sample.write_bytes(b"\x00[bold red]NOT-A-TAG[/bold red]\x00")
        result = runner.invoke(app, ["info", str(sample), "--strings", "5"])
        assert result.exit_code == 0
        assert "NOT-A-TAG" in result.output
        # Shown as text, not interpreted away.
        assert "bold red" in result.output

    def test_it_runs_on_the_fixture(self, pwcheck_exe):
        result = runner.invoke(app, ["info", str(pwcheck_exe), "--strings", "5"])
        assert result.exit_code == 0
        assert "pwcheck.exe" in result.output
        assert "kernel32.dll" in result.output

    def test_missing_file_exits_nonzero(self, tmp_path):
        result = runner.invoke(app, ["info", str(tmp_path / "nope.exe")])
        assert result.exit_code == 1


class TestNotesCommand:
    def test_an_unexamined_file_says_so(self, pwcheck_exe):
        result = runner.invoke(app, ["notes", str(pwcheck_exe)])
        assert result.exit_code == 0
        assert "Nothing remembered" in result.output

    def test_saved_notes_are_listed(self, pwcheck_exe):
        from aria.session import Session
        from aria.storage import get_storage

        session = Session.open(pwcheck_exe)
        get_storage().save_note(session.sha256, "a finding [with brackets]", "0x1000")

        result = runner.invoke(app, ["notes", str(pwcheck_exe)])
        assert result.exit_code == 0
        assert "with brackets" in result.output


class TestVersionCommand:
    def test_it_reports_the_model_and_effort(self):
        result = runner.invoke(app, ["version"])
        assert result.exit_code == 0
        assert "claude-opus-5-5" in result.output
