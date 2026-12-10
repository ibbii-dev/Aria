"""Tests for aria.tools.pe_tools."""

from __future__ import annotations

import pytest

from aria.tools.pe_tools import list_exports, list_imports, pe_headers


class TestErrors:
    def test_missing_file(self, tmp_path):
        for tool in (pe_headers, list_imports, list_exports):
            result = tool(tmp_path / "nope.exe")
            assert "error" in result

    def test_not_a_pe(self, text_file):
        for tool in (pe_headers, list_imports, list_exports):
            result = tool(text_file)
            assert "error" in result
            assert "PE" in result["error"]

    def test_errors_do_not_raise(self, tmp_path):
        truncated = tmp_path / "half.exe"
        truncated.write_bytes(b"MZ" + b"\x00" * 10)
        for tool in (pe_headers, list_imports, list_exports):
            result = tool(truncated)
            assert isinstance(result, dict)
            assert "error" in result


class TestPeHeaders:
    def test_basic_fields(self, pwcheck_exe):
        result = pe_headers(pwcheck_exe)
        assert "error" not in result
        assert result["is_64bit"] is True
        assert result["is_dll"] is False
        assert result["machine"] == "0x8664"
        assert result["subsystem"] == "Windows console"
        assert result["image_base"] == "0x140000000"

    def test_compile_time_is_the_fixture_timestamp(self, pwcheck_exe):
        result = pe_headers(pwcheck_exe)
        assert result["compile_timestamp"] == 1700000000
        assert result["compile_time"].startswith("2023-11-14")
        assert result["compile_time"].endswith("UTC")
        # A plausible past date needs no caveat.
        assert result["compile_time_note"] is None

    def test_future_timestamp_is_flagged_as_not_a_date(self, tmp_path, pwcheck_exe):
        """Reproducible builds put a hash in TimeDateStamp, not a time.

        Modern Microsoft binaries routinely claim future dates. Aria must not
        report one as a build date.
        """
        import struct

        data = bytearray(pwcheck_exe.read_bytes())
        pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
        # TimeDateStamp sits 8 bytes into the COFF header.
        struct.pack_into("<I", data, pe_offset + 8, 0xF0000000)
        forged = tmp_path / "future.exe"
        forged.write_bytes(bytes(data))

        result = pe_headers(forged)
        assert result["compile_time_note"] is not None
        assert "future" in result["compile_time_note"]
        assert "fingerprint" in result["compile_time_note"]

    def test_zero_timestamp_is_flagged(self, tmp_path, pwcheck_exe):
        import struct

        data = bytearray(pwcheck_exe.read_bytes())
        pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
        struct.pack_into("<I", data, pe_offset + 8, 0)
        stripped = tmp_path / "zero.exe"
        stripped.write_bytes(bytes(data))

        result = pe_headers(stripped)
        assert "stripped" in result["compile_time_note"]

    def test_entry_point_is_both_rva_and_va(self, pwcheck_exe):
        result = pe_headers(pwcheck_exe)
        rva = int(result["entry_point_rva"], 16)
        va = int(result["entry_point_va"], 16)
        assert va == 0x140000000 + rva
        # The fixture's code starts at RVA 0x1000.
        assert rva >= 0x1000

    def test_sections(self, pwcheck_exe):
        result = pe_headers(pwcheck_exe)
        assert result["section_count"] == 2
        names = [section["name"] for section in result["sections"]]
        assert names == [".text", ".rdata"]

        text = result["sections"][0]
        assert text["executable"] is True
        assert text["writable"] is False
        assert 0.0 <= text["entropy"] <= 8.0
        assert text["virtual_address"] == "0x140001000"

        rdata = result["sections"][1]
        assert rdata["executable"] is False
        assert rdata["readable"] is True

    def test_dll_characteristics_are_named(self, pwcheck_exe):
        result = pe_headers(pwcheck_exe)
        joined = " ".join(result["dll_characteristics"])
        assert "NX_COMPAT" in joined
        assert "DYNAMIC_BASE" in joined

    def test_dll_is_flagged(self, tinylib_dll):
        result = pe_headers(tinylib_dll)
        assert result["is_dll"] is True
        assert result["section_count"] == 3

    def test_real_binary(self, notepad_exe):
        result = pe_headers(notepad_exe)
        assert "error" not in result
        assert result["is_64bit"] is True
        assert result["section_count"] > 1
        assert result["subsystem"].startswith("Windows")


class TestListImports:
    def test_groups_by_dll(self, pwcheck_exe):
        result = list_imports(pwcheck_exe)
        assert "error" not in result
        assert result["dll_count"] == 2
        by_dll = {group["dll"].lower(): group for group in result["imports"]}
        assert set(by_dll) == {"kernel32.dll", "msvcrt.dll"}
        assert by_dll["kernel32.dll"]["function_count"] == 4
        assert by_dll["msvcrt.dll"]["function_count"] == 3

    def test_function_names_and_addresses(self, pwcheck_exe):
        result = list_imports(pwcheck_exe)
        by_dll = {group["dll"].lower(): group for group in result["imports"]}
        names = {fn["name"] for fn in by_dll["kernel32.dll"]["functions"]}
        assert {"ExitProcess", "GetStdHandle", "ReadFile", "WriteFile"} == names
        for function in by_dll["kernel32.dll"]["functions"]:
            # Every IAT slot has a real address.
            assert function["address"].startswith("0x")

    def test_total_count(self, pwcheck_exe):
        result = list_imports(pwcheck_exe)
        assert result["function_count"] == 7
        assert result["truncated"] is False

    def test_capabilities_are_summarised(self, pwcheck_exe):
        result = list_imports(pwcheck_exe)
        capabilities = " | ".join(result["capabilities"])
        # strcmp and scanf are the two that matter for a password check.
        assert "password" in capabilities
        assert "input" in capabilities
        assert "file access" in capabilities

    def test_interesting_imports_are_annotated(self, pwcheck_exe):
        result = list_imports(pwcheck_exe)
        notes = {
            fn["name"]: fn["note"]
            for group in result["imports"]
            for fn in group["functions"]
        }
        assert notes["strcmp"] is not None
        assert "password" in notes["strcmp"]
        assert notes["WriteFile"] == "file access"

    def test_truncation_respects_the_cap(self, pwcheck_exe, monkeypatch):
        from aria.config import settings

        monkeypatch.setattr(settings, "max_imports", 3)
        result = list_imports(pwcheck_exe)
        assert result["truncated"] is True
        assert "truncated_note" in result
        # The real total is still reported, even though fewer are listed.
        assert result["function_count"] == 7
        listed = sum(len(group["functions"]) for group in result["imports"])
        assert listed == 3

    def test_real_binary(self, notepad_exe):
        result = list_imports(notepad_exe)
        assert "error" not in result
        assert result["dll_count"] > 0
        assert result["function_count"] > 0


class TestListExports:
    def test_dll_exports(self, tinylib_dll):
        result = list_exports(tinylib_dll)
        assert "error" not in result
        assert result["export_count"] == 2
        names = sorted(export["name"] for export in result["exports"])
        assert names == ["aria_check_password", "aria_entry"]

    def test_export_addresses(self, tinylib_dll):
        result = list_exports(tinylib_dll)
        for export in result["exports"]:
            assert export["rva"].startswith("0x")
            assert int(export["address"], 16) == 0x140000000 + int(export["rva"], 16)
            assert export["ordinal"] >= 1

    def test_dll_records_its_own_name(self, tinylib_dll):
        result = list_exports(tinylib_dll)
        assert result["dll_name"] == "tinylib.dll"

    def test_exe_has_no_exports(self, pwcheck_exe):
        result = list_exports(pwcheck_exe)
        assert "error" not in result
        assert result["export_count"] == 0
        assert result["exports"] == []
        assert "Normal for an .exe" in result["note"]
