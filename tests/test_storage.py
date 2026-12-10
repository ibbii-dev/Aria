"""Tests for aria.storage.

The point of this layer is that findings survive. So the important tests are
the ones that close the database and reopen it.
"""

from __future__ import annotations

import pytest

from aria.storage import Storage

SHA_A = "a" * 64
SHA_B = "b" * 64


@pytest.fixture
def store(tmp_path):
    """A real file-backed database, so reopening can be tested."""
    return Storage(tmp_path / "test.sqlite")


class TestSchema:
    def test_a_new_database_is_usable_immediately(self, tmp_path):
        store = Storage(tmp_path / "fresh.sqlite")
        assert store.read_notes(SHA_A) == []
        assert store.summary(SHA_A) == {"notes": 0, "renames": 0, "messages": 0}

    def test_opening_an_existing_database_does_not_wipe_it(self, tmp_path):
        path = tmp_path / "again.sqlite"
        Storage(path).save_note(SHA_A, "first finding")
        assert len(Storage(path).read_notes(SHA_A)) == 1

    def test_in_memory_databases_work_for_tests(self):
        store = Storage(":memory:")
        store.save_note(SHA_A, "ephemeral")
        assert len(store.read_notes(SHA_A)) == 1


class TestNotes:
    def test_save_and_read(self, store):
        store.save_note(SHA_A, "Checks a password at 0x140001060", "0x140001060")
        notes = store.read_notes(SHA_A)
        assert len(notes) == 1
        assert notes[0]["text"] == "Checks a password at 0x140001060"
        assert notes[0]["address"] == "0x140001060"
        assert notes[0]["created_at"]

    def test_notes_come_back_in_the_order_written(self, store):
        for index in range(5):
            store.save_note(SHA_A, f"finding {index}")
        assert [note["text"] for note in store.read_notes(SHA_A)] == [
            f"finding {index}" for index in range(5)
        ]

    def test_notes_are_scoped_to_one_file(self, store):
        store.save_note(SHA_A, "about A")
        store.save_note(SHA_B, "about B")
        assert len(store.read_notes(SHA_A)) == 1
        assert store.read_notes(SHA_A)[0]["text"] == "about A"

    def test_empty_notes_are_refused(self, store):
        with pytest.raises(ValueError):
            store.save_note(SHA_A, "   ")

    def test_text_is_trimmed(self, store):
        store.save_note(SHA_A, "  padded  ")
        assert store.read_notes(SHA_A)[0]["text"] == "padded"

    def test_delete(self, store):
        note_id = store.save_note(SHA_A, "temporary")
        assert store.delete_note(SHA_A, note_id) is True
        assert store.read_notes(SHA_A) == []

    def test_deleting_another_files_note_does_nothing(self, store):
        note_id = store.save_note(SHA_A, "mine")
        assert store.delete_note(SHA_B, note_id) is False
        assert len(store.read_notes(SHA_A)) == 1


class TestRenames:
    def test_save_and_read(self, store):
        store.save_rename(SHA_A, "0x140001060", "check_password", reason="byte compare")
        renames = store.read_renames(SHA_A)
        assert len(renames) == 1
        assert renames[0]["new_name"] == "check_password"
        assert renames[0]["reason"] == "byte compare"

    def test_renaming_the_same_address_replaces_it(self, store):
        store.save_rename(SHA_A, "0x140001060", "maybe_check")
        store.save_rename(SHA_A, "0x140001060", "check_password", reason="confirmed")
        renames = store.read_renames(SHA_A)
        # Changing your mind must not leave two names on one address.
        assert len(renames) == 1
        assert renames[0]["new_name"] == "check_password"
        assert renames[0]["reason"] == "confirmed"

    def test_name_for_an_address(self, store):
        store.save_rename(SHA_A, "0x140001060", "check_password")
        assert store.name_for(SHA_A, "0x140001060") == "check_password"
        assert store.name_for(SHA_A, "0x140009999") is None
        assert store.name_for(SHA_B, "0x140001060") is None

    def test_empty_names_are_refused(self, store):
        with pytest.raises(ValueError):
            store.save_rename(SHA_A, "0x1", "  ")


class TestHistory:
    def test_messages_round_trip_in_order(self, store):
        store.save_message(SHA_A, "user", "what is it?")
        store.save_message(SHA_A, "assistant", "a password checker")
        assert store.load_history(SHA_A) == [
            {"role": "user", "content": "what is it?"},
            {"role": "assistant", "content": "a password checker"},
        ]

    def test_the_limit_keeps_the_most_recent_turns(self, store):
        for index in range(10):
            store.save_message(SHA_A, "user", f"question {index}")
        recent = store.load_history(SHA_A, limit=3)
        # Oldest-first, but only the last three - dropping the newest would
        # make the model answer a stale question.
        assert [item["content"] for item in recent] == [
            "question 7", "question 8", "question 9"
        ]

    def test_a_bad_role_is_refused(self, store):
        with pytest.raises(ValueError):
            store.save_message(SHA_A, "system", "nope")

    def test_clearing(self, store):
        store.save_message(SHA_A, "user", "hello")
        assert store.clear_history(SHA_A) == 1
        assert store.load_history(SHA_A) == []


class TestFiles:
    def test_remembering_a_file_keeps_the_first_seen_date(self, store):
        store.remember_file(SHA_A, "pwcheck.exe", "D:/a/pwcheck.exe", 1536)
        first = store.known_files()[0]["first_seen"]
        store.remember_file(SHA_A, "renamed.exe", "D:/b/renamed.exe", 1536)
        again = store.known_files()[0]
        assert again["first_seen"] == first
        # The newest name and location win; the history does not.
        assert again["name"] == "renamed.exe"

    def test_known_files_lists_what_aria_has_seen(self, store):
        store.remember_file(SHA_A, "one.exe")
        store.remember_file(SHA_B, "two.exe")
        assert {item["name"] for item in store.known_files()} == {"one.exe", "two.exe"}


class TestPersistence:
    """The whole point: findings must outlive the process."""

    def test_everything_survives_a_reopen(self, tmp_path):
        path = tmp_path / "persist.sqlite"

        first = Storage(path)
        first.remember_file(SHA_A, "pwcheck.exe")
        first.save_note(SHA_A, "password compared byte by byte", "0x140001060")
        first.save_rename(SHA_A, "0x140001060", "check_password", reason="strcmp loop")
        first.save_message(SHA_A, "user", "what does it do?")
        first.save_message(SHA_A, "assistant", "it checks a password")
        del first

        # A completely separate connection, as a later `aria chat` would be.
        reopened = Storage(path)
        assert reopened.summary(SHA_A) == {"notes": 1, "renames": 1, "messages": 2}
        assert reopened.read_notes(SHA_A)[0]["address"] == "0x140001060"
        assert reopened.name_for(SHA_A, "0x140001060") == "check_password"
        assert len(reopened.load_history(SHA_A)) == 2

    def test_findings_follow_the_hash_not_the_path(self, tmp_path):
        """Renaming or moving a file must not lose what you learnt about it."""
        path = tmp_path / "persist.sqlite"
        store = Storage(path)
        store.remember_file(SHA_A, "crackme.exe", "D:/downloads/crackme.exe")
        store.save_note(SHA_A, "the key is checked locally")

        # Same bytes, new name and location.
        store.remember_file(SHA_A, "renamed.exe", "E:/samples/renamed.exe")
        assert len(store.read_notes(SHA_A)) == 1
