"""Tests for aria.tools.disasm.

The fixture is hand-assembled, so the exact instructions at the entry point
are known. That makes these tests unusually strong: they check real decoded
machine code against bytes we chose on purpose.
"""

from __future__ import annotations

import pytest

from aria.tools.disasm import disassemble, parse_address


class TestParseAddress:
    def test_hex_with_prefix(self):
        assert parse_address("0x140001060") == 0x140001060

    def test_hex_without_prefix_is_still_hex(self):
        # Reading this as decimal would point at a completely different place.
        assert parse_address("140001060") == 0x140001060

    def test_integers_pass_through(self):
        assert parse_address(0x1000) == 0x1000

    def test_case_and_underscores(self):
        assert parse_address("0X140001060") == 0x140001060
        assert parse_address("0x1400_0106_0") == 0x140001060

    def test_rubbish_returns_none(self):
        for value in ("", "   ", "the entry point", "0xZZZ"):
            assert parse_address(value) is None


class TestErrors:
    def test_missing_file(self, tmp_path):
        assert "error" in disassemble(tmp_path / "nope.exe", "0x1000")

    def test_bad_address(self, pwcheck_exe):
        result = disassemble(pwcheck_exe, "not-an-address")
        assert "error" in result
        assert "address" in result["error"]

    def test_address_outside_the_image(self, pwcheck_exe):
        result = disassemble(pwcheck_exe, "0x7fffffff0000")
        assert "error" in result
        assert "not inside any section" in result["error"]

    def test_non_pe_file(self, text_file):
        result = disassemble(text_file, "0x1000")
        assert "error" in result
        assert "PE" in result["error"]


class TestEntryPoint:
    """The fixture's entry point was assembled by hand; decode it back."""

    def test_the_first_instructions_are_the_ones_we_assembled(self, pwcheck_exe):
        result = disassemble(pwcheck_exe, "0x140001000", count=4)
        assert "error" not in result
        instructions = result["instructions"]

        # sub rsp, 0x28  -  the standard stack frame setup
        assert instructions[0]["mnemonic"] == "sub"
        assert "rsp" in instructions[0]["operands"]
        assert instructions[0]["bytes"] == "48 83 ec 28"

        # lea rcx, [rip + ...]  -  loading the prompt string
        assert instructions[1]["mnemonic"] == "lea"
        assert "rcx" in instructions[1]["operands"]

        # call qword ptr [rip + ...]  -  the printf import
        assert instructions[2]["mnemonic"] == "call"

    def test_addresses_advance_by_the_instruction_length(self, pwcheck_exe):
        result = disassemble(pwcheck_exe, "0x140001000", count=6)
        for current, following in zip(
            result["instructions"], result["instructions"][1:]
        ):
            length = len(current["bytes"].split())
            assert int(following["address"], 16) == int(current["address"], 16) + length

    def test_both_va_and_rva_reach_the_same_code(self, pwcheck_exe):
        by_va = disassemble(pwcheck_exe, "0x140001000", count=3)
        by_rva = disassemble(pwcheck_exe, "0x1000", count=3)
        assert by_va["interpreted_as"] == "VA"
        assert by_rva["interpreted_as"] == "RVA"
        assert by_va["instructions"] == by_rva["instructions"]

    def test_architecture_is_detected(self, pwcheck_exe):
        assert disassemble(pwcheck_exe, "0x1000", count=1)["architecture"] == "x86-64"


class TestPasswordCheck:
    """The comparison loop is the interesting part of the fixture."""

    def _find_check(self, pwcheck_exe):
        # The check follows main; scan forward for the byte-compare loop.
        result = disassemble(pwcheck_exe, "0x140001000", count=120)
        return result["instructions"]

    def test_the_comparison_loop_is_present(self, pwcheck_exe):
        instructions = self._find_check(pwcheck_exe)
        mnemonics = [item["mnemonic"] for item in instructions]
        # A byte-by-byte string comparison: load, load, compare, branch.
        assert "cmp" in mnemonics
        assert "test" in mnemonics
        assert any(name in mnemonics for name in ("jne", "jnz"))
        assert any(name in mnemonics for name in ("je", "jz"))

    def test_it_reaches_a_return(self, pwcheck_exe):
        assert "ret" in [item["mnemonic"] for item in self._find_check(pwcheck_exe)]


class TestReferenceResolution:
    """`lea rcx, [rip + 0xff5]` is useless until you know what it points at."""

    def _by_address(self, pwcheck_exe, start, count):
        result = disassemble(pwcheck_exe, start, count=count)
        return {item["address"]: item for item in result["instructions"]}

    def test_a_string_reference_is_resolved(self, pwcheck_exe):
        found = self._by_address(pwcheck_exe, "0x140001000", 4)
        lea = found["0x140001004"]
        assert lea["reference"]["string"] == "Enter password: "
        assert "Enter password" in lea["reference"]["summary"]

    def test_an_import_call_is_named(self, pwcheck_exe):
        found = self._by_address(pwcheck_exe, "0x140001000", 4)
        call = found["0x14000100b"]
        assert call["reference"]["import"] == "msvcrt.dll!printf"
        assert "calls msvcrt.dll!printf" == call["reference"]["summary"]

    def test_the_password_is_surfaced(self, pwcheck_exe):
        """The whole point of a crackme, in one line of output."""
        found = self._by_address(pwcheck_exe, "0x14000105e", 1)
        assert found["0x14000105e"]["reference"]["string"] == "s3cr3t_p4ssw0rd"

    def test_strings_containing_newlines_are_kept(self, pwcheck_exe):
        # "Access granted.\n" must not be discarded for ending in a newline.
        found = self._by_address(pwcheck_exe, "0x140001035", 1)
        assert found["0x140001035"]["reference"]["string"] == "Access granted.\\n"

    def test_control_characters_are_escaped(self, pwcheck_exe):
        found = self._by_address(pwcheck_exe, "0x140001044", 1)
        shown = found["0x140001044"]["reference"]["string"]
        # Escaped, so a string can never break the line it is shown on.
        assert "\n" not in shown
        assert shown.endswith("\\n")

    def test_a_reference_to_plain_data_still_gives_the_address(self, pwcheck_exe):
        # The input buffer is zeroed, so there is no string to report.
        found = self._by_address(pwcheck_exe, "0x140001018", 1)
        reference = found["0x140001018"]["reference"]
        assert "string" not in reference
        assert reference["target"].startswith("0x")

    def test_instructions_without_rip_operands_have_no_reference(self, pwcheck_exe):
        found = self._by_address(pwcheck_exe, "0x140001000", 1)
        assert "reference" not in found["0x140001000"]  # sub rsp, 0x28

    def test_exitprocess_is_identified(self, pwcheck_exe):
        found = self._by_address(pwcheck_exe, "0x140001053", 1)
        assert found["0x140001053"]["reference"]["import"] == "kernel32.dll!ExitProcess"


class TestOutputShape:
    def test_instructions_carry_address_bytes_and_operands(self, pwcheck_exe):
        instruction = disassemble(pwcheck_exe, "0x1000", count=1)["instructions"][0]
        assert instruction["address"].startswith("0x")
        assert instruction["rva"] == "0x1000"
        assert all(len(part) == 2 for part in instruction["bytes"].split())
        assert instruction["mnemonic"]

    def test_common_instructions_are_explained(self, pwcheck_exe):
        result = disassemble(pwcheck_exe, "0x140001000", count=30)
        notes = {
            item["mnemonic"]: item["note"]
            for item in result["instructions"]
            if item["note"]
        }
        assert "call" in notes
        assert "calls a function" in notes["call"]

    def test_count_is_capped_and_flagged(self, pwcheck_exe):
        result = disassemble(pwcheck_exe, "0x1000", count=3)
        assert result["count"] == 3
        assert result["truncated"] is True
        assert "truncated_note" in result
        assert "0x" in result["truncated_note"]

    def test_an_absurd_count_is_clamped_not_rejected(self, pwcheck_exe):
        result = disassemble(pwcheck_exe, "0x1000", count=10_000)
        assert "error" not in result
        assert result["count"] <= 200


class TestRealBinary:
    def test_notepad_entry_point_disassembles(self, notepad_exe):
        from aria.tools.pe_tools import pe_headers

        entry = pe_headers(notepad_exe)["entry_point_va"]
        result = disassemble(notepad_exe, entry, count=10)
        assert "error" not in result
        assert result["count"] == 10
        assert result["start_address"] == entry
