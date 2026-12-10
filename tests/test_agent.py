"""Tests for the agent loop, against a stubbed client.

No credentials and no network. These prove Aria's own plumbing is right:
that tool calls are reported, usage is accumulated across iterations, refusals
are detected, the iteration cap closes the runner, and API errors are
translated into messages a user can act on.

They cannot prove Claude behaves well - that needs real credentials.
"""

from __future__ import annotations

import anthropic
import pytest

from aria.agent import AriaApiError, AriaAuthError, run_agent
from aria.session import Session, reset_active, set_active
from fakes import (
    FakeClient,
    FakeMessage,
    FakeStopDetails,
    FakeTextBlock,
    FakeToolUseBlock,
    FakeUsage,
    RaisingClient,
    text_message,
    tool_message,
)


@pytest.fixture
def open_session(pwcheck_exe):
    session = Session.open(pwcheck_exe)
    token = set_active(session)
    try:
        yield session
    finally:
        reset_active(token)


class TestBasicRun:
    def test_returns_the_text(self, open_session):
        client = FakeClient([text_message("It is a password checker.")])
        result = run_agent("what is it?", client=client)
        assert result.text == "It is a password checker."
        assert result.refused is False
        assert result.iterations == 1

    def test_text_is_streamed_to_the_callback(self, open_session):
        seen = []
        client = FakeClient([text_message("Hello."), text_message(" More.")])
        run_agent("go", client=client, on_text=seen.append)
        assert seen == ["Hello.", " More."]

    def test_usage_accumulates_across_iterations(self, open_session):
        client = FakeClient(
            [
                FakeMessage(
                    content=[FakeTextBlock("one")], usage=FakeUsage(100, 20)
                ),
                FakeMessage(
                    content=[FakeTextBlock("two")], usage=FakeUsage(150, 30)
                ),
            ]
        )
        result = run_agent("go", client=client)
        # The whole loop costs money, not just the final turn.
        assert result.input_tokens == 250
        assert result.output_tokens == 50


class TestToolCalls:
    def test_tool_calls_are_reported(self, open_session):
        client = FakeClient(
            [
                tool_message("file_info", {}, id="t1"),
                tool_message("list_imports", {}, id="t2"),
                text_message("Done."),
            ]
        )
        seen = []
        result = run_agent("go", client=client, on_tool=lambda n, a: seen.append(n))
        assert seen == ["file_info", "list_imports"]
        assert [call["tool"] for call in result.tool_calls] == [
            "file_info",
            "list_imports",
        ]

    def test_the_tools_actually_run(self, open_session):
        """The fake runner calls the real wrappers, as the SDK's would."""
        client = FakeClient([tool_message("file_info", {}), text_message("Done.")])
        run_agent("go", client=client)
        results = client.beta.messages.runner.tool_results
        assert len(results) == 1
        name, payload = results[0]
        assert name == "file_info"
        assert "pwcheck.exe" in payload

    def test_a_repeated_tool_id_is_only_reported_once(self, open_session):
        duplicate = FakeToolUseBlock(name="file_info", input={}, id="same")
        client = FakeClient(
            [
                FakeMessage(content=[duplicate], stop_reason="tool_use"),
                FakeMessage(content=[duplicate], stop_reason="tool_use"),
                text_message("Done."),
            ]
        )
        seen = []
        run_agent("go", client=client, on_tool=lambda n, a: seen.append(n))
        assert seen == ["file_info"]

    def test_tools_are_passed_to_the_runner(self, open_session):
        client = FakeClient([text_message("ok")])
        run_agent("go", client=client)
        from aria.tools.claude_tools import CLAUDE_TOOLS

        kwargs = client.beta.messages.last_kwargs
        # Compared against the list itself, so adding a tool cannot leave
        # this test quietly asserting a stale number.
        assert len(kwargs["tools"]) == len(CLAUDE_TOOLS)

    def test_request_settings_match_the_plan(self, open_session):
        client = FakeClient([text_message("ok")])
        run_agent("go", client=client)
        kwargs = client.beta.messages.last_kwargs
        assert kwargs["model"] == "claude-opus-5-5"
        assert kwargs["thinking"] == {"type": "adaptive"}
        assert kwargs["output_config"]["effort"] == "high"
        # Refusal fallbacks are on: RE questions can trip the cyber classifier.
        assert kwargs["fallbacks"] == "default"
        assert "server-side-fallback-2026-07-01" in kwargs["betas"]


class TestHistory:
    def test_history_is_sent_before_the_new_question(self, open_session):
        client = FakeClient([text_message("ok")])
        history = [
            {"role": "user", "content": "first"},
            {"role": "assistant", "content": "answer"},
        ]
        run_agent("second", client=client, history=history)
        messages = client.beta.messages.last_kwargs["messages"]
        assert [m["content"] for m in messages] == ["first", "answer", "second"]

    def test_the_callers_history_list_is_not_mutated(self, open_session):
        client = FakeClient([text_message("ok")])
        history = [{"role": "user", "content": "first"}]
        run_agent("second", client=client, history=history)
        assert len(history) == 1


class TestRefusals:
    def test_a_refusal_is_detected_and_explained(self, open_session):
        client = FakeClient(
            [
                FakeMessage(
                    content=[],
                    stop_reason="refusal",
                    stop_details=FakeStopDetails(
                        category="cyber", explanation="declined by a classifier"
                    ),
                )
            ]
        )
        result = run_agent("go", client=client)
        assert result.refused is True
        assert result.refusal_category == "cyber"
        # The user gets a polite explanation, not a crash or an empty answer.
        assert "cyber" in result.display_text
        assert "could not answer" in result.display_text

    def test_missing_stop_details_does_not_crash(self, open_session):
        client = FakeClient([FakeMessage(content=[], stop_reason="refusal")])
        result = run_agent("go", client=client)
        assert result.refused is True
        assert result.refusal_category is None
        assert result.display_text  # still says something useful


class TestIterationLimit:
    def test_the_loop_stops_and_closes_the_runner(self, open_session):
        # More tool calls than the cap allows.
        script = [tool_message("file_info", {}, id=f"t{i}") for i in range(10)]
        client = FakeClient(script)
        result = run_agent("go", client=client, max_iterations=3)
        assert result.hit_iteration_limit is True
        assert result.iterations == 3
        # Breaking out leaves a call pending unless the runner is closed.
        assert client.beta.messages.runner.closed is True

    def test_a_normal_run_does_not_flag_the_limit(self, open_session):
        client = FakeClient([text_message("ok")])
        result = run_agent("go", client=client, max_iterations=3)
        assert result.hit_iteration_limit is False


class TestErrorTranslation:
    def _response(self, status: int):
        import httpx2

        request = httpx2.Request("POST", "https://api.anthropic.com/v1/messages")
        return httpx2.Response(status, request=request)

    def test_authentication_error_explains_how_to_sign_in(self, open_session):
        error = anthropic.AuthenticationError(
            "bad key", response=self._response(401), body=None
        )
        with pytest.raises(AriaAuthError) as caught:
            run_agent("go", client=RaisingClient(error))
        assert "ant auth login" in str(caught.value)

    def test_connection_error_is_readable(self, open_session):
        error = anthropic.APIConnectionError(request=None)
        with pytest.raises(AriaApiError) as caught:
            run_agent("go", client=RaisingClient(error))
        assert "internet connection" in str(caught.value)

    def test_no_credits_is_not_reported_as_a_bad_request(self, open_session):
        """A credit problem arrives as a 400 but needs a completely different fix.

        Signing in again or switching to a key would fail identically, so the
        message must not send the user down that path.
        """
        error = anthropic.BadRequestError(
            "Your credit balance is too low to access the Anthropic API.",
            response=self._response(400),
            body=None,
        )
        with pytest.raises(AriaApiError) as caught:
            run_agent("go", client=RaisingClient(error))
        text = str(caught.value)
        assert "no credits" in text
        assert "do not sign in again" in text.lower()
        assert "platform.claude.com/settings/billing" in text

    def test_an_ordinary_bad_request_still_says_so(self, open_session):
        error = anthropic.BadRequestError(
            "messages: must not be empty", response=self._response(400), body=None
        )
        with pytest.raises(AriaApiError) as caught:
            run_agent("go", client=RaisingClient(error))
        assert "must not be empty" in str(caught.value)
        assert "credits" not in str(caught.value)

    def test_not_found_names_the_model_setting(self, open_session):
        error = anthropic.NotFoundError(
            "no model", response=self._response(404), body=None
        )
        with pytest.raises(AriaApiError) as caught:
            run_agent("go", client=RaisingClient(error))
        assert "ARIA_MODEL" in str(caught.value)


class TestSessionLifecycle:
    def test_session_hashes_the_file(self, pwcheck_exe):
        from aria.tools.triage import file_info

        session = Session.open(pwcheck_exe)
        assert session.sha256 == file_info(pwcheck_exe)["sha256"]

    def test_opening_a_missing_file_raises(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            Session.open(tmp_path / "nope.exe")
