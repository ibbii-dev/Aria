"""Tests for aria.tools.strings_tool."""

from __future__ import annotations

import pytest

from aria.tools.strings_tool import find_strings


def texts(result) -> list[str]:
    return [item["text"] for item in result["strings"]]


class TestErrors:
    def test_missing_file(self, tmp_path):
        result = find_strings(tmp_path / "nope.bin")
        assert "error" in result

    def test_bad_min_len(self, pwcheck_exe):
        result = find_strings(pwcheck_exe, min_len=1)
        assert "error" in result
        assert "min_len" in result["error"]

    def test_bad_encoding(self, pwcheck_exe):
        result = find_strings(pwcheck_exe, encoding="ebcdic")
        assert "error" in result


class TestAsciiStrings:
    def test_finds_plain_strings(self, tmp_path):
        path = tmp_path / "sample.bin"
        path.write_bytes(b"\x00\x01Hello Aria\x00\xff\xfeshort\x00")
        result = find_strings(path, min_len=5)
        assert "Hello Aria" in texts(result)
        assert "short" in texts(result)

    def test_min_len_filters_short_runs(self, tmp_path):
        path = tmp_path / "sample.bin"
        path.write_bytes(b"abc\x00defghijkl\x00")
        result = find_strings(path, min_len=5)
        found = texts(result)
        assert "defghijkl" in found
        assert "abc" not in found

    def test_offsets_are_correct_hex(self, tmp_path):
        path = tmp_path / "sample.bin"
        payload = b"\x00\x00\x00\x00PASSWORD_HERE\x00"
        path.write_bytes(payload)
        result = find_strings(path, min_len=4)
        entry = next(item for item in result["strings"] if "PASSWORD" in item["text"])
        assert entry["offset"] == "0x4"
        assert payload[int(entry["offset"], 16):].startswith(b"PASSWORD_HERE")

    def test_results_are_sorted_by_offset(self, pwcheck_exe):
        result = find_strings(pwcheck_exe, min_len=4, limit=500)
        offsets = [int(item["offset"], 16) for item in result["strings"]]
        assert offsets == sorted(offsets)


class TestUtf16Strings:
    def test_finds_wide_strings(self, tmp_path):
        path = tmp_path / "wide.bin"
        path.write_bytes(b"\x00\x00" + "WideHello".encode("utf-16-le") + b"\x00\x00")
        result = find_strings(path, min_len=5)
        assert "WideHello" in texts(result)
        entry = next(item for item in result["strings"] if item["text"] == "WideHello")
        assert entry["encoding"] == "utf-16le"

    def test_fixture_wide_marker(self, pwcheck_exe):
        result = find_strings(pwcheck_exe, filter="WideStringMarker")
        found = [item for item in result["strings"] if item["text"] == "WideStringMarker"]
        assert found, "the UTF-16 marker should be found"
        assert found[0]["encoding"] == "utf-16le"

    def test_ascii_tail_is_not_eaten_by_the_wide_scan(self, tmp_path):
        """A C-string's last letter plus its NUL looks like one wide character.

        Without the trim, scanning this file reports "gWideHello" - the "g"
        being the end of "fixture.log", not part of the wide string at all.
        """
        path = tmp_path / "adjacent.bin"
        path.write_bytes(
            b"C:\\temp\\fixture.log\x00" + "WideHello".encode("utf-16-le") + b"\x00\x00"
        )
        result = find_strings(path, min_len=5)
        found = texts(result)
        assert "WideHello" in found
        assert "gWideHello" not in found
        # The ASCII string either side of it is still reported in full.
        assert "C:\\temp\\fixture.log" in found

    def test_offset_moves_with_the_trim(self, tmp_path):
        path = tmp_path / "adjacent.bin"
        payload = b"abc.log\x00" + "WideHello".encode("utf-16-le")
        path.write_bytes(payload)
        result = find_strings(path, min_len=5)
        entry = next(item for item in result["strings"] if item["text"] == "WideHello")
        # The offset must point at the real start of the wide text, not one
        # character earlier, or citing it back to the user would be wrong.
        assert int(entry["offset"], 16) == len(b"abc.log\x00")

    def test_encoding_can_be_restricted(self, pwcheck_exe):
        ascii_only = find_strings(pwcheck_exe, encoding="ascii", limit=500)
        assert all(item["encoding"] == "ascii" for item in ascii_only["strings"])

        wide_only = find_strings(pwcheck_exe, encoding="utf16", limit=500)
        assert all(item["encoding"] == "utf-16le" for item in wide_only["strings"])
        # "WideStringMarker" exists only as wide text.
        assert "WideStringMarker" in texts(wide_only)
        assert "WideStringMarker" not in texts(ascii_only)


class TestFixtureStrings:
    def test_finds_the_password(self, pwcheck_exe):
        result = find_strings(pwcheck_exe, filter="s3cr3t")
        assert "s3cr3t_p4ssw0rd" in texts(result)

    def test_finds_the_prompt_and_messages(self, pwcheck_exe):
        result = find_strings(pwcheck_exe, min_len=4, limit=500)
        found = texts(result)
        assert "Enter password: " in found
        assert any("Access granted" in text for text in found)
        assert any("Access denied" in text for text in found)

    def test_marker_is_present(self, pwcheck_exe):
        result = find_strings(pwcheck_exe, filter="ARIA_FIXTURE")
        assert "ARIA_FIXTURE_v1" in texts(result)


class TestFiltering:
    def test_filter_is_case_insensitive(self, pwcheck_exe):
        lower = find_strings(pwcheck_exe, filter="access")
        upper = find_strings(pwcheck_exe, filter="ACCESS")
        assert texts(lower) == texts(upper)
        assert len(texts(lower)) >= 2

    def test_filter_reports_the_unfiltered_total(self, pwcheck_exe):
        result = find_strings(pwcheck_exe, filter="s3cr3t")
        assert result["matched"] == len(result["strings"])
        assert result["total_found"] > result["matched"]

    def test_no_matches_explains_itself(self, pwcheck_exe):
        result = find_strings(pwcheck_exe, filter="this_string_is_not_in_the_file")
        assert result["matched"] == 0
        assert result["strings"] == []
        assert "note" in result
        assert "encrypted" in result["note"]


class TestTagging:
    def test_tags_urls_and_paths(self, pwcheck_exe):
        result = find_strings(pwcheck_exe, min_len=4, limit=500)
        tags_by_text = {item["text"]: item["tags"] for item in result["strings"]}

        url = next(text for text in tags_by_text if text.startswith("https://"))
        assert "url" in tags_by_text[url]

        path = next(text for text in tags_by_text if text.startswith("C:\\"))
        assert "windows_path" in tags_by_text[path]

        regkey = next(text for text in tags_by_text if text.startswith("SOFTWARE\\"))
        assert "registry_key" in tags_by_text[regkey]

    def test_tags_password_related_text(self, pwcheck_exe):
        result = find_strings(pwcheck_exe, filter="password")
        tagged = [
            item for item in result["strings"] if "password_related" in item["tags"]
        ]
        assert tagged, "the prompt mentions a password and should be tagged"

    def test_tags_format_strings(self, pwcheck_exe):
        result = find_strings(pwcheck_exe, min_len=4, limit=500)
        formats = [
            item for item in result["strings"] if "format_string" in item["tags"]
        ]
        assert formats, "the fixture contains a printf-style format string"


class TestTruncation:
    def test_limit_truncates_and_says_so(self, pwcheck_exe):
        result = find_strings(pwcheck_exe, min_len=4, limit=2)
        assert result["returned"] == 2
        assert result["truncated"] is True
        assert "truncated_note" in result
        assert result["matched"] > 2

    def test_default_cap_comes_from_settings(self, pwcheck_exe, monkeypatch):
        from aria.config import settings

        monkeypatch.setattr(settings, "max_strings", 3)
        result = find_strings(pwcheck_exe, min_len=4)
        assert result["returned"] == 3
        assert result["truncated"] is True

    def test_not_truncated_when_under_the_cap(self, tmp_path):
        path = tmp_path / "tiny.bin"
        path.write_bytes(b"OnlyOneString\x00")
        result = find_strings(path, min_len=4)
        assert result["truncated"] is False
        assert "truncated_note" not in result


class TestRealBinary:
    def test_notepad_has_strings(self, notepad_exe):
        result = find_strings(notepad_exe, min_len=6, limit=50)
        assert "error" not in result
        assert result["returned"] > 0
        assert result["total_found"] > 50
