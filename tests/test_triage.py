"""Tests for aria.tools.triage."""

from __future__ import annotations

import hashlib
from collections import Counter

import pytest

from aria.tools.triage import describe_entropy, file_info, shannon_entropy


class TestShannonEntropy:
    def test_empty_is_zero(self):
        assert shannon_entropy(Counter()) == 0.0

    def test_single_byte_value_is_zero(self):
        # 1000 copies of one byte carry no information per byte.
        assert shannon_entropy(Counter({0x41: 1000})) == 0.0

    def test_all_256_values_equally_is_eight(self):
        # A perfectly uniform distribution over 256 values is exactly 8 bits.
        assert shannon_entropy(Counter({value: 10 for value in range(256)})) == 8.0

    def test_two_values_equally_is_one(self):
        assert shannon_entropy(Counter({0: 50, 1: 50})) == 1.0

    def test_descriptions_cover_the_range(self):
        assert "one byte value" in describe_entropy(0.0)
        assert "low" in describe_entropy(3.0)
        assert "typical" in describe_entropy(5.5)
        assert "packed" in describe_entropy(7.9)

    def test_mid_range_description_depends_on_the_file_type(self):
        """5 bits/byte is unremarkable for a program and for prose alike.

        Calling a Markdown file "typical for a compiled program" would be a
        finding Aria then repeats back as fact.
        """
        assert "compiled program" in describe_entropy(5.0, is_executable=True)
        assert "compiled program" not in describe_entropy(5.0, is_executable=False)
        assert "text" in describe_entropy(5.0, is_executable=False)

    def test_extremes_read_the_same_either_way(self):
        # Only the ambiguous middle band depends on the file type.
        for value in (0.5, 3.0, 7.0, 7.9):
            assert describe_entropy(value, is_executable=True) == describe_entropy(
                value, is_executable=False
            )


class TestFileInfoErrors:
    def test_missing_file(self, tmp_path):
        result = file_info(tmp_path / "nope.exe")
        assert "error" in result
        assert "No such file" in result["error"]

    def test_directory(self, tmp_path):
        result = file_info(tmp_path)
        assert "error" in result
        assert "folder" in result["error"]

    def test_empty_file(self, tmp_path):
        empty = tmp_path / "empty.bin"
        empty.write_bytes(b"")
        result = file_info(empty)
        assert "error" in result
        assert "empty" in result["error"]

    def test_errors_do_not_raise(self, tmp_path):
        # The contract is that tools return errors, never raise them.
        for candidate in [tmp_path / "a.exe", tmp_path, ""]:
            result = file_info(candidate)
            assert isinstance(result, dict)
            assert "error" in result


class TestFileInfoOnFixtureExe:
    def test_identifies_pe64(self, pwcheck_exe):
        result = file_info(pwcheck_exe)
        assert "error" not in result
        assert result["format"] == "PE32+"
        assert result["bits"] == 64
        assert result["architecture"] == "x86-64 (AMD64)"
        assert result["endianness"] == "little"
        assert result["is_executable_format"] is True

    def test_hashes_match_hashlib(self, pwcheck_exe):
        data = pwcheck_exe.read_bytes()
        result = file_info(pwcheck_exe)
        assert result["md5"] == hashlib.md5(data).hexdigest()
        assert result["sha256"] == hashlib.sha256(data).hexdigest()

    def test_size_and_name(self, pwcheck_exe):
        result = file_info(pwcheck_exe)
        assert result["size_bytes"] == pwcheck_exe.stat().st_size
        assert result["name"] == "pwcheck.exe"
        assert result["size_human"].endswith(("B", "KB", "MB"))

    def test_entropy_is_in_range(self, pwcheck_exe):
        result = file_info(pwcheck_exe)
        assert 0.0 <= result["entropy"] <= 8.0
        assert result["entropy_note"]

    def test_dll_is_detected_as_pe64_too(self, tinylib_dll):
        result = file_info(tinylib_dll)
        assert result["format"] == "PE32+"
        assert result["bits"] == 64


class TestFileInfoOnOtherFormats:
    def test_plain_text_is_not_an_executable(self, text_file):
        result = file_info(text_file)
        assert "error" not in result
        assert result["format"] == "unknown"
        assert result["is_executable_format"] is False
        # Text is low entropy.
        assert result["entropy"] < 5.0
        # ...and must not be described in terms of compiled programs.
        assert "compiled program" not in result["entropy_note"]

    def test_synthetic_elf64(self, tmp_path):
        # Hand-build just enough of an ELF header to be identified.
        header = bytearray(b"\x00" * 64)
        header[0:4] = b"\x7fELF"
        header[4] = 2       # 64-bit
        header[5] = 1       # little endian
        header[18:20] = (0x3E).to_bytes(2, "little")  # x86-64
        path = tmp_path / "prog.so"
        path.write_bytes(bytes(header) + b"payload" * 20)

        result = file_info(path)
        assert result["format"] == "ELF"
        assert result["bits"] == 64
        assert result["architecture"] == "x86-64"
        assert result["is_executable_format"] is True

    def test_synthetic_macho64(self, tmp_path):
        path = tmp_path / "prog.macho"
        path.write_bytes(b"\xcf\xfa\xed\xfe" + b"\x00" * 100)
        result = file_info(path)
        assert result["format"] == "Mach-O"
        assert result["bits"] == 64

    def test_zip_is_called_out(self, tmp_path):
        path = tmp_path / "bundle.apk"
        path.write_bytes(b"PK\x03\x04" + b"\x00" * 50)
        result = file_info(path)
        assert result["format"] == "ZIP archive"
        assert result["is_executable_format"] is False

    def test_dos_exe_without_pe_header(self, tmp_path):
        header = bytearray(b"\x00" * 64)
        header[0:2] = b"MZ"
        header[0x3C:0x40] = (0x40).to_bytes(4, "little")  # points at junk
        path = tmp_path / "old.exe"
        path.write_bytes(bytes(header) + b"not a pe header")
        result = file_info(path)
        assert result["format"] == "DOS/MZ"
        assert "no PE header" in result["format_detail"]


class TestFileInfoOnRealBinary:
    def test_notepad(self, notepad_exe):
        result = file_info(notepad_exe)
        assert "error" not in result
        assert result["format"] == "PE32+"
        assert result["bits"] == 64
        assert result["architecture"] in ("x86-64 (AMD64)", "ARM64 (AArch64)")
        assert len(result["sha256"]) == 64
