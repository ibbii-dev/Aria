"""Tests for the fixture builder itself.

If these fail, every other test's assumptions are wrong, so check here first.
"""

from __future__ import annotations

import struct

import pytest

pefile = pytest.importorskip("pefile")

from build_fixtures import IMAGE_BASE, MARKER, PASSWORD, TIMESTAMP  # noqa: E402


def test_exe_is_a_valid_pe64(pwcheck_exe):
    pe = pefile.PE(str(pwcheck_exe))
    try:
        assert pe.DOS_HEADER.e_magic == 0x5A4D          # "MZ"
        assert pe.NT_HEADERS.Signature == 0x4550        # "PE\0\0"
        assert pe.OPTIONAL_HEADER.Magic == 0x20B        # PE32+
        assert pe.FILE_HEADER.Machine == 0x8664         # x86-64
        assert pe.OPTIONAL_HEADER.ImageBase == IMAGE_BASE
        assert pe.FILE_HEADER.TimeDateStamp == TIMESTAMP
        # An .exe, not a DLL.
        assert not pe.FILE_HEADER.Characteristics & 0x2000
    finally:
        pe.close()


def test_exe_has_the_expected_sections(pwcheck_exe):
    pe = pefile.PE(str(pwcheck_exe))
    try:
        names = [s.Name.rstrip(b"\x00").decode() for s in pe.sections]
        assert names == [".text", ".rdata"]
        text = pe.sections[0]
        # The entry point must land inside .text.
        entry = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        assert text.VirtualAddress <= entry < text.VirtualAddress + text.Misc_VirtualSize
        # .text must be executable, .rdata must not be.
        assert text.Characteristics & 0x20000000
        assert not pe.sections[1].Characteristics & 0x20000000
    finally:
        pe.close()


def test_exe_imports_parse(pwcheck_exe):
    pe = pefile.PE(str(pwcheck_exe))
    try:
        pe.parse_data_directories()
        found = {}
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode().lower()
            found[dll] = {imp.name.decode() for imp in entry.imports if imp.name}
        assert "kernel32.dll" in found
        assert "msvcrt.dll" in found
        assert "ExitProcess" in found["kernel32.dll"]
        assert "WriteFile" in found["kernel32.dll"]
        assert {"printf", "scanf", "strcmp"} <= found["msvcrt.dll"]
    finally:
        pe.close()


def test_exe_contains_the_password_and_marker(pwcheck_exe):
    data = pwcheck_exe.read_bytes()
    assert PASSWORD in data
    assert MARKER in data
    # The UTF-16 string is stored as wide characters, not ASCII.
    assert "WideStringMarker".encode("utf-16-le") in data
    assert b"WideStringMarker" not in data


def test_dll_is_a_dll_and_exports_two_names(tinylib_dll):
    pe = pefile.PE(str(tinylib_dll))
    try:
        assert pe.FILE_HEADER.Characteristics & 0x2000  # IMAGE_FILE_DLL
        pe.parse_data_directories()
        names = sorted(
            symbol.name.decode() for symbol in pe.DIRECTORY_ENTRY_EXPORT.symbols
        )
        assert names == ["aria_check_password", "aria_entry"]
        # Export names must be sorted in the file, for the loader's binary search.
        in_file_order = [
            symbol.name.decode() for symbol in pe.DIRECTORY_ENTRY_EXPORT.symbols
        ]
        assert in_file_order == sorted(in_file_order)
        # Every export must point into .text.
        text = pe.sections[0]
        for symbol in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            assert (
                text.VirtualAddress
                <= symbol.address
                < text.VirtualAddress + text.Misc_VirtualSize
            )
    finally:
        pe.close()


def test_rip_relative_fixups_point_at_real_data(pwcheck_exe):
    """The `lea rcx, [prompt]` at the entry point must resolve to the prompt.

    This is the one piece of the builder that arithmetic could get subtly
    wrong, so it is checked directly: decode the displacement by hand and
    confirm it lands on the expected string.
    """
    pe = pefile.PE(str(pwcheck_exe))
    try:
        entry_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        code = pe.get_data(entry_rva, 32)
        # sub rsp, 0x28
        assert code[:4] == b"\x48\x83\xec\x28"
        # lea rcx, [rip + disp32]
        assert code[4:7] == b"\x48\x8d\x0d"
        displacement = struct.unpack("<i", code[7:11])[0]
        target_rva = entry_rva + 11 + displacement
        assert pe.get_data(target_rva, 16).startswith(b"Enter password: ")
    finally:
        pe.close()
