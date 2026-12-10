"""Tests for the Claude-facing tool wrappers.

These need no credentials: the wrappers are ordinary functions, and what
matters is that they build correct schemas, honour the open session, return
compact JSON, and never raise at Claude.
"""

from __future__ import annotations

import json

import pytest

from aria.session import NoActiveSession, Session, reset_active, set_active
from aria.tools import claude_tools


@pytest.fixture
def open_session(pwcheck_exe):
    """Open a session on the fixture .exe for the duration of a test."""
    session = Session.open(pwcheck_exe)
    token = set_active(session)
    try:
        yield session
    finally:
        reset_active(token)


def call(tool, **kwargs):
    """Invoke a @beta_tool-wrapped function and parse its JSON result."""
    function = getattr(tool, "_function", None) or getattr(tool, "function", None) or tool
    raw = function(**kwargs)
    assert isinstance(raw, str), "tools must return a string for Claude"
    return json.loads(raw)


class TestSchemas:
    def test_every_tool_is_registered(self):
        names = {
            getattr(tool, "name", None) or tool.__name__
            for tool in claude_tools.CLAUDE_TOOLS
        }
        assert names == {
            "file_info",
            "pe_headers",
            "list_imports",
            "list_exports",
            "find_strings",
            "disassemble",
            "list_functions",
            "decompile_function",
            "get_xrefs",
            "read_notes",
            "save_note",
            "rename_function",
        }

    def test_tool_order_is_stable(self):
        """Tools render before everything else in the cached prefix.

        Reordering them would invalidate the prompt cache on every call, so
        the order is pinned deliberately.
        """
        names = [
            getattr(tool, "name", None) or tool.__name__
            for tool in claude_tools.CLAUDE_TOOLS
        ]
        assert names == [
            "file_info",
            "pe_headers",
            "list_imports",
            "list_exports",
            "find_strings",
            "disassemble",
            "list_functions",
            "decompile_function",
            "get_xrefs",
            "read_notes",
            "save_note",
            "rename_function",
        ]

    def test_tools_carry_a_description_for_claude(self):
        for tool in claude_tools.CLAUDE_TOOLS:
            description = getattr(tool, "description", None)
            if description is None:  # fall back to the docstring
                function = getattr(tool, "_function", tool)
                description = function.__doc__
            assert description and len(description.strip()) > 40, (
                f"{tool} needs a description - it is the only instruction "
                "Claude gets about when to use it"
            )


class TestSessionBinding:
    def test_path_defaults_to_the_open_file(self, open_session):
        result = call(claude_tools.file_info)
        assert result["name"] == "pwcheck.exe"
        assert result["format"] == "PE32+"

    def test_explicit_path_wins(self, open_session, tinylib_dll):
        result = call(claude_tools.file_info, path=str(tinylib_dll))
        assert result["name"] == "tinylib.dll"

    def test_without_a_session_it_raises_clearly(self, pwcheck_exe):
        # No session open: the wrapper has no file to fall back to.
        with pytest.raises(NoActiveSession):
            call(claude_tools.file_info)

    def test_calls_are_recorded_on_the_session(self, open_session):
        call(claude_tools.file_info)
        call(claude_tools.list_imports)
        assert [entry["tool"] for entry in open_session.tool_calls] == [
            "file_info",
            "list_imports",
        ]


class TestResults:
    def test_results_are_compact_json(self, open_session):
        function = getattr(claude_tools.file_info, "_function", claude_tools.file_info)
        raw = function()
        # No wasted whitespace between keys and values - it is billed per
        # token. Compare against a compact re-serialisation rather than
        # searching for ", ", which legitimately occurs inside string values.
        assert raw == json.dumps(
            json.loads(raw), separators=(",", ":"), default=str
        )
        assert len(raw) < len(json.dumps(json.loads(raw)))

    def test_errors_come_back_as_data_not_exceptions(self, open_session, tmp_path):
        result = call(claude_tools.file_info, path=str(tmp_path / "missing.exe"))
        assert "error" in result
        assert "No such file" in result["error"]

    def test_non_pe_errors_are_readable(self, open_session, text_file):
        result = call(claude_tools.list_imports, path=str(text_file))
        assert "error" in result
        assert "PE" in result["error"]

    def test_imports_include_capabilities(self, open_session):
        result = call(claude_tools.list_imports)
        assert result["dll_count"] == 2
        assert any("password" in item for item in result["capabilities"])

    def test_headers_carry_the_compile_time_caveat_field(self, open_session):
        result = call(claude_tools.pe_headers)
        assert "compile_time_note" in result

    def test_strings_filter_is_passed_through(self, open_session):
        result = call(claude_tools.find_strings, filter="s3cr3t")
        assert result["matched"] == 1
        assert result["strings"][0]["text"] == "s3cr3t_p4ssw0rd"

    def test_strings_limit_zero_uses_the_default_cap(self, open_session):
        from aria.config import settings

        result = call(claude_tools.find_strings, limit=0)
        assert result["returned"] <= settings.max_strings

    def test_exports_on_an_exe_is_not_an_error(self, open_session):
        result = call(claude_tools.list_exports)
        assert "error" not in result
        assert result["export_count"] == 0


class TestDescribeCall:
    def test_known_tools_get_a_friendly_label(self):
        assert claude_tools.describe_call("list_imports") == "reading the imports"
        assert claude_tools.describe_call("file_info") == "identifying the file"

    def test_a_filtered_string_search_names_the_filter(self):
        label = claude_tools.describe_call("find_strings", {"filter": "password"})
        assert 'password' in label

    def test_unknown_tool_falls_back_to_its_name(self):
        # Deliberately a name no tool will ever have: the previous example
        # here was "decompile_function", which later became a real tool and
        # broke this test.
        assert claude_tools.describe_call("not_a_real_tool_xyz") == "not_a_real_tool_xyz"

    def test_every_registered_tool_has_a_friendly_label(self):
        """A missing label shows a raw function name in the UI."""
        for tool in claude_tools.CLAUDE_TOOLS:
            name = getattr(tool, "name", None) or tool.__name__
            assert name in claude_tools.TOOL_LABELS, f"{name} has no display label"
