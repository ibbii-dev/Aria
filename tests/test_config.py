"""Tests for aria.config."""

from __future__ import annotations

import os

import pytest

from aria.config import Settings, _clear_blank_credentials


class TestBlankCredentials:
    """A blank credential variable must not shadow an `ant auth login` profile.

    The SDK checks ANTHROPIC_API_KEY first and an empty string still counts as
    set, so a bare `ANTHROPIC_API_KEY=` line in .env breaks the browser
    sign-in with a confusing authentication error.
    """

    def test_empty_api_key_is_removed(self, monkeypatch):
        monkeypatch.setenv("ANTHROPIC_API_KEY", "")
        _clear_blank_credentials()
        assert "ANTHROPIC_API_KEY" not in os.environ

    def test_whitespace_only_key_is_removed(self, monkeypatch):
        monkeypatch.setenv("ANTHROPIC_API_KEY", "   ")
        _clear_blank_credentials()
        assert "ANTHROPIC_API_KEY" not in os.environ

    def test_empty_auth_token_is_removed(self, monkeypatch):
        monkeypatch.setenv("ANTHROPIC_AUTH_TOKEN", "")
        _clear_blank_credentials()
        assert "ANTHROPIC_AUTH_TOKEN" not in os.environ

    def test_a_real_key_is_left_alone(self, monkeypatch):
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-not-a-real-key")
        _clear_blank_credentials()
        assert os.environ["ANTHROPIC_API_KEY"] == "sk-ant-not-a-real-key"

    def test_absent_variables_are_fine(self, monkeypatch):
        monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
        monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
        _clear_blank_credentials()  # must not raise


class TestSettings:
    def test_defaults(self, monkeypatch):
        for name in ("ARIA_MODEL", "ARIA_EFFORT", "ARIA_MAX_TOKENS"):
            monkeypatch.delenv(name, raising=False)
        settings = Settings()
        assert settings.model == "claude-opus-5-5"
        assert settings.effort == "high"

    def test_effort_is_validated(self, monkeypatch):
        monkeypatch.setenv("ARIA_EFFORT", "extreme")
        with pytest.raises(ValueError, match="ARIA_EFFORT"):
            Settings()

    def test_a_bad_integer_falls_back_rather_than_crashing(self, monkeypatch):
        # A typo in .env should not stop Aria starting.
        monkeypatch.setenv("ARIA_MAX_STRINGS", "lots")
        assert Settings().max_strings == 200

    def test_credentials_hint_reads_the_environment(self, monkeypatch):
        monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
        monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
        assert Settings().has_credentials_hint() is False

        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-x")
        assert Settings().has_credentials_hint() is True
