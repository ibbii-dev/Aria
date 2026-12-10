"""Tests for the memory tools Claude calls: save_note, read_notes, rename_function.

The behaviour that matters is the one the plan names: closing and reopening
Aria on the same file must remember earlier findings.
"""

from __future__ import annotations

import json

import pytest

from aria.session import NoActiveSession, Session, reset_active, set_active
from aria.storage import Storage, get_storage, set_storage
from aria.tools import claude_tools


def call(tool, **kwargs):
    function = getattr(tool, "_function", None) or getattr(tool, "function", None) or tool
    raw = function(**kwargs)
    assert isinstance(raw, str)
    return json.loads(raw)


@pytest.fixture
def open_session(pwcheck_exe):
    session = Session.open(pwcheck_exe)
    token = set_active(session)
    try:
        yield session
    finally:
        reset_active(token)


class TestSaveNote:
    def test_a_note_is_stored_against_the_file(self, open_session):
        result = call(
            claude_tools.save_note,
            text="Compares input with a fixed string byte by byte.",
            address="0x140001060",
        )
        assert result["saved"] is True

        notes = get_storage().read_notes(open_session.sha256)
        assert len(notes) == 1
        assert notes[0]["address"] == "0x140001060"

    def test_the_file_itself_is_remembered(self, open_session):
        call(claude_tools.save_note, text="something")
        known = {item["sha256"] for item in get_storage().known_files()}
        assert open_session.sha256 in known

    def test_an_empty_note_is_an_error_not_a_crash(self, open_session):
        result = call(claude_tools.save_note, text="   ")
        assert "error" in result

    def test_no_session_is_refused_clearly(self):
        with pytest.raises(NoActiveSession):
            call(claude_tools.save_note, text="orphan")


class TestReadNotes:
    def test_a_new_file_has_nothing(self, open_session):
        result = call(claude_tools.read_notes)
        assert result["notes"] == []
        assert result["note_count"] == 0

    def test_notes_and_renames_come_back_together(self, open_session):
        call(claude_tools.save_note, text="checks a password")
        call(claude_tools.rename_function, address="0x140001060", new_name="check_password")
        result = call(claude_tools.read_notes)
        assert result["note_count"] == 1
        assert result["renames"][0]["new_name"] == "check_password"

    def test_one_file_cannot_see_anothers_notes(self, open_session, tinylib_dll):
        call(claude_tools.save_note, text="about the exe")

        other = Session.open(tinylib_dll)
        token = set_active(other)
        try:
            assert call(claude_tools.read_notes)["note_count"] == 0
        finally:
            reset_active(token)


class TestRenameFunction:
    def test_a_rename_is_stored(self, open_session):
        result = call(
            claude_tools.rename_function,
            address="0x140001060",
            new_name="check_password",
            reason="byte-by-byte comparison against a fixed string",
        )
        assert result["renamed"] is True
        assert get_storage().name_for(open_session.sha256, "0x140001060") == "check_password"

    def test_renaming_twice_reports_what_it_replaced(self, open_session):
        call(claude_tools.rename_function, address="0x1", new_name="maybe_check")
        result = call(claude_tools.rename_function, address="0x1", new_name="check_password")
        assert result["replaced"] == "maybe_check"
        assert len(get_storage().read_renames(open_session.sha256)) == 1

    def test_an_empty_name_is_an_error_not_a_crash(self, open_session):
        result = call(claude_tools.rename_function, address="0x1", new_name="  ")
        assert "error" in result

    def test_the_display_label_names_the_change(self):
        label = claude_tools.describe_call(
            "rename_function", {"address": "0x140001060", "new_name": "check_password"}
        )
        assert "0x140001060" in label
        assert "check_password" in label


class TestAcrossSessions:
    """Phase 4's acceptance criterion, in a test."""

    def test_reopening_the_file_remembers_earlier_findings(self, pwcheck_exe, tmp_path):
        database = tmp_path / "persist.sqlite"

        # --- first run ---
        set_storage(Storage(database))
        session = Session.open(pwcheck_exe)
        token = set_active(session)
        try:
            call(claude_tools.save_note, text="password at 0x140002016", address="0x140002016")
            call(
                claude_tools.rename_function,
                address="0x140001060",
                new_name="check_password",
                reason="strcmp-style loop",
            )
        finally:
            reset_active(token)

        # --- Aria closes, and later starts again ---
        set_storage(Storage(database))
        session_again = Session.open(pwcheck_exe)
        token = set_active(session_again)
        try:
            recalled = call(claude_tools.read_notes)
        finally:
            reset_active(token)

        assert recalled["note_count"] == 1
        assert recalled["notes"][0]["address"] == "0x140002016"
        assert recalled["renames"][0]["new_name"] == "check_password"
        assert recalled["renames"][0]["reason"] == "strcmp-style loop"

    def test_a_moved_or_renamed_file_keeps_its_findings(self, pwcheck_exe, tmp_path):
        """Findings are keyed by SHA-256, so the path is free to change."""
        import shutil

        database = tmp_path / "persist.sqlite"
        set_storage(Storage(database))

        session = Session.open(pwcheck_exe)
        token = set_active(session)
        try:
            call(claude_tools.save_note, text="this is the crackme")
        finally:
            reset_active(token)

        # Same bytes, different name and folder.
        moved = tmp_path / "somewhere-else" / "renamed.exe"
        moved.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(pwcheck_exe, moved)

        moved_session = Session.open(moved)
        token = set_active(moved_session)
        try:
            recalled = call(claude_tools.read_notes)
        finally:
            reset_active(token)

        assert moved_session.sha256 == session.sha256
        assert recalled["note_count"] == 1
        assert recalled["notes"][0]["text"] == "this is the crackme"
