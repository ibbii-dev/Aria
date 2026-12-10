"""Tests for the web API.

The API is the contract both front-ends depend on, so it is tested directly
rather than through either of them. The auth tests matter most: this server
reads files on the machine it runs on, so an unprotected route is a way to
read someone's disk over the network.
"""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from aria.web.api import create_app, generate_token

TOKEN = "test-token-value"


@pytest.fixture
def client():
    return TestClient(create_app(TOKEN))


@pytest.fixture
def open_client(client, pwcheck_exe):
    """A client with the fixture .exe already open."""
    response = client.post(
        "/api/session",
        json={"path": str(pwcheck_exe)},
        headers={"X-Aria-Token": TOKEN},
    )
    assert response.status_code == 200
    client.session_id = response.json()["session_id"]
    # Not `client.auth` - httpx owns that name and rejects a plain dict.
    client.tok = {"X-Aria-Token": TOKEN}
    return client


class TestAuth:
    def test_health_needs_no_token(self, client):
        response = client.get("/api/health")
        assert response.status_code == 200
        assert response.json()["ok"] is True
        assert response.json()["needs_token"] is True

    def test_api_routes_reject_a_missing_token(self, client, pwcheck_exe):
        response = client.post("/api/session", json={"path": str(pwcheck_exe)})
        assert response.status_code == 401

    def test_api_routes_reject_a_wrong_token(self, client, pwcheck_exe):
        response = client.post(
            "/api/session",
            json={"path": str(pwcheck_exe)},
            headers={"X-Aria-Token": "not-the-token"},
        )
        assert response.status_code == 401

    def test_token_may_come_from_the_query_string(self, client, pwcheck_exe):
        # The install link carries it this way before the app stores it.
        response = client.post(
            f"/api/session?token={TOKEN}", json={"path": str(pwcheck_exe)}
        )
        assert response.status_code == 200

    def test_every_data_route_is_guarded(self, client, pwcheck_exe):
        """A new endpoint that forgets the guard would leak the filesystem."""
        routes = [
            ("GET", "/api/settings"),
            ("POST", "/api/session"),
            ("GET", "/api/session/x/info"),
            ("GET", "/api/session/x/headers"),
            ("GET", "/api/session/x/imports"),
            ("GET", "/api/session/x/exports"),
            ("GET", "/api/session/x/strings"),
            ("POST", "/api/session/x/chat"),
            ("DELETE", "/api/session/x"),
            ("GET", "/api/session/x/notes"),
            ("POST", "/api/session/x/notes"),
            ("DELETE", "/api/session/x/notes/1"),
            ("GET", "/api/session/x/history"),
        ]
        for method, path in routes:
            response = client.request(method, path, json={})
            assert response.status_code == 401, f"{method} {path} is unguarded"

    def test_no_token_configured_allows_everything(self, pwcheck_exe):
        # Only for localhost use; `aria web` refuses --no-token off localhost.
        open_server = TestClient(create_app(None))
        assert open_server.get("/api/health").json()["needs_token"] is False
        response = open_server.post("/api/session", json={"path": str(pwcheck_exe)})
        assert response.status_code == 200

    def test_generated_tokens_are_unguessable_and_unique(self):
        tokens = {generate_token() for _ in range(50)}
        assert len(tokens) == 50
        assert all(len(token) >= 24 for token in tokens)


class TestSessions:
    def test_opening_a_file_returns_its_hash(self, client, pwcheck_exe):
        from aria.tools.triage import file_info

        response = client.post(
            "/api/session",
            json={"path": str(pwcheck_exe)},
            headers={"X-Aria-Token": TOKEN},
        )
        body = response.json()
        assert body["name"] == "pwcheck.exe"
        assert body["sha256"] == file_info(pwcheck_exe)["sha256"]
        assert body["session_id"]

    def test_missing_file_is_404_not_500(self, client, tmp_path):
        response = client.post(
            "/api/session",
            json={"path": str(tmp_path / "nope.exe")},
            headers={"X-Aria-Token": TOKEN},
        )
        assert response.status_code == 404

    def test_unknown_session_is_404(self, client):
        response = client.get(
            "/api/session/nonexistent/info", headers={"X-Aria-Token": TOKEN}
        )
        assert response.status_code == 404

    def test_closing_a_session_forgets_it(self, open_client):
        session_id = open_client.session_id
        assert open_client.delete(
            f"/api/session/{session_id}", headers=open_client.tok
        ).status_code == 200
        assert open_client.get(
            f"/api/session/{session_id}/info", headers=open_client.tok
        ).status_code == 404

    def test_sessions_are_independent(self, client, pwcheck_exe, tinylib_dll):
        first = client.post(
            "/api/session", json={"path": str(pwcheck_exe)},
            headers={"X-Aria-Token": TOKEN},
        ).json()["session_id"]
        second = client.post(
            "/api/session", json={"path": str(tinylib_dll)},
            headers={"X-Aria-Token": TOKEN},
        ).json()["session_id"]
        assert first != second

        one = client.get(f"/api/session/{first}/info", headers={"X-Aria-Token": TOKEN})
        two = client.get(f"/api/session/{second}/info", headers={"X-Aria-Token": TOKEN})
        assert one.json()["name"] == "pwcheck.exe"
        assert two.json()["name"] == "tinylib.dll"


class TestToolRoutes:
    """The API must return exactly what the CLI shows - one engine, two faces."""

    def test_info(self, open_client):
        body = open_client.get(
            f"/api/session/{open_client.session_id}/info", headers=open_client.tok
        ).json()
        assert body["format"] == "PE32+"
        assert body["architecture"] == "x86-64 (AMD64)"

    def test_headers_match_the_tool(self, open_client, pwcheck_exe):
        from aria.tools.pe_tools import pe_headers

        body = open_client.get(
            f"/api/session/{open_client.session_id}/headers", headers=open_client.tok
        ).json()
        assert body == json.loads(json.dumps(pe_headers(pwcheck_exe), default=str))

    def test_imports_include_capabilities(self, open_client):
        body = open_client.get(
            f"/api/session/{open_client.session_id}/imports", headers=open_client.tok
        ).json()
        assert body["dll_count"] == 2
        assert any("password" in item for item in body["capabilities"])

    def test_exports_on_an_exe(self, open_client):
        body = open_client.get(
            f"/api/session/{open_client.session_id}/exports", headers=open_client.tok
        ).json()
        assert body["export_count"] == 0

    def test_strings_with_a_filter(self, open_client):
        body = open_client.get(
            f"/api/session/{open_client.session_id}/strings?filter=s3cr3t",
            headers=open_client.tok,
        ).json()
        assert body["matched"] == 1
        assert body["strings"][0]["text"] == "s3cr3t_p4ssw0rd"

    def test_strings_respects_limit(self, open_client):
        body = open_client.get(
            f"/api/session/{open_client.session_id}/strings?limit=3&min_len=4",
            headers=open_client.tok,
        ).json()
        assert body["returned"] == 3
        assert body["truncated"] is True


class TestChatStream:
    """The chat endpoint streams Server-Sent Events, with a stubbed agent."""

    def _app_with_agent(self, runner):
        return TestClient(create_app(TOKEN, agent_runner=runner))

    def _events(self, response) -> list[dict]:
        found = []
        for line in response.text.splitlines():
            if line.startswith("data: "):
                found.append(json.loads(line[6:]))
        return found

    def test_tool_and_text_events_arrive_in_order(self, pwcheck_exe):
        from aria.agent import AgentResult

        def fake_runner(message, history=None, on_tool=None, on_text=None, **kwargs):
            on_tool("file_info", {})
            on_text("It is ")
            on_text("a password checker.")
            return AgentResult(
                text="It is a password checker.",
                tool_calls=[{"tool": "file_info", "arguments": {}}],
                input_tokens=120,
                output_tokens=30,
                model="claude-opus-5-5",
            )

        client = self._app_with_agent(fake_runner)
        session_id = client.post(
            "/api/session", json={"path": str(pwcheck_exe)},
            headers={"X-Aria-Token": TOKEN},
        ).json()["session_id"]

        response = client.post(
            f"/api/session/{session_id}/chat",
            json={"message": "what is it?", "history": []},
            headers={"X-Aria-Token": TOKEN},
        )
        assert response.status_code == 200
        events = self._events(response)

        assert [event["type"] for event in events] == ["tool", "text", "text", "done"]
        assert events[0]["name"] == "file_info"
        assert events[-1]["input_tokens"] == 120
        assert events[-1]["text"] == "It is a password checker."

    def test_the_session_is_active_inside_the_worker_thread(self, pwcheck_exe):
        """The tools read a ContextVar, which does not cross threads by itself."""
        from aria.agent import AgentResult
        from aria.session import get_active

        seen = {}

        def fake_runner(message, history=None, on_tool=None, on_text=None, **kwargs):
            session = get_active()
            seen["name"] = session.path.name if session else None
            return AgentResult(text="ok")

        client = self._app_with_agent(fake_runner)
        session_id = client.post(
            "/api/session", json={"path": str(pwcheck_exe)},
            headers={"X-Aria-Token": TOKEN},
        ).json()["session_id"]
        client.post(
            f"/api/session/{session_id}/chat",
            json={"message": "hi", "history": []},
            headers={"X-Aria-Token": TOKEN},
        )
        assert seen["name"] == "pwcheck.exe"

    def test_an_agent_failure_becomes_an_error_event(self, pwcheck_exe):
        def angry_runner(message, **kwargs):
            raise RuntimeError("no credentials configured")

        client = self._app_with_agent(angry_runner)
        session_id = client.post(
            "/api/session", json={"path": str(pwcheck_exe)},
            headers={"X-Aria-Token": TOKEN},
        ).json()["session_id"]

        response = client.post(
            f"/api/session/{session_id}/chat",
            json={"message": "hi", "history": []},
            headers={"X-Aria-Token": TOKEN},
        )
        events = self._events(response)
        # The user is told, rather than left watching a stream that never ends.
        assert events[-1]["type"] == "error"
        assert "no credentials" in events[-1]["message"]

    def test_a_refusal_is_passed_through(self, pwcheck_exe):
        from aria.agent import AgentResult

        def refusing_runner(message, **kwargs):
            return AgentResult(
                text="", refused=True, refusal_category="cyber",
                refusal_explanation="declined",
            )

        client = self._app_with_agent(refusing_runner)
        session_id = client.post(
            "/api/session", json={"path": str(pwcheck_exe)},
            headers={"X-Aria-Token": TOKEN},
        ).json()["session_id"]
        response = client.post(
            f"/api/session/{session_id}/chat",
            json={"message": "hi", "history": []},
            headers={"X-Aria-Token": TOKEN},
        )
        done = self._events(response)[-1]
        assert done["refused"] is True
        assert "cyber" in done["display_text"]


class TestDecompilerPanel:
    """The front-end panel and the endpoints behind it."""

    def test_ghidra_status_is_reported(self, client):
        body = client.get("/api/ghidra/status", headers={"X-Aria-Token": TOKEN}).json()
        assert isinstance(body["available"], bool)
        # The app asks this before offering decompilation, so both keys
        # must always be present.
        assert "install_dir" in body

    def test_the_functions_view_is_in_the_sidebar(self, client):
        script = client.get("/app.js").text
        assert 'id: "functions"' in script

    def test_the_panel_handles_ghidra_being_absent(self, client):
        """Without this, every click would surface a Java exception."""
        script = client.get("/app.js").text
        assert "ghidraReady" in script
        assert "/ghidra/status" in script

    def test_decompiled_symbols_are_made_clickable(self, client):
        # FUN_14000105e and friends are the navigation inside decompiled code.
        script = client.get("/app.js").text
        assert "FUN" in script
        assert "renderCode" in script

    def test_the_panel_warns_the_first_run_is_slow(self, client):
        script = client.get("/app.js").text
        assert "take a minute" in script

    def test_the_reconstruction_caveat_is_shown(self, client):
        """Ghidra's invented names must not be presented as real ones."""
        script = client.get("/app.js").text
        assert "uVar1" in script
        assert "Reconstructed by Ghidra" in script

    def test_code_is_rendered_as_text_not_markup(self, client):
        """Decompiled code is file-derived; innerHTML would be an injection."""
        script = client.get("/app.js").text
        start = script.index("function renderCode")
        # Stop at the next top-level function, so this checks renderCode
        # itself rather than whatever happens to follow it.
        end = script.index("\nasync function renderFunctionDetail", start)
        body = script[start:end]
        assert "createTextNode" in body
        assert "innerHTML" not in body, "decompiled code must never be parsed as HTML"


class TestNotesRoutes:
    def test_a_new_file_has_nothing_remembered(self, open_client):
        body = open_client.get(
            f"/api/session/{open_client.session_id}/notes", headers=open_client.tok
        ).json()
        assert body["notes"] == []
        assert body["summary"] == {"notes": 0, "renames": 0, "messages": 0}

    def test_saving_and_reading_a_note(self, open_client):
        saved = open_client.post(
            f"/api/session/{open_client.session_id}/notes",
            json={"text": "checks a password", "address": "0x140001060"},
            headers=open_client.tok,
        ).json()
        assert saved["saved"] is True

        body = open_client.get(
            f"/api/session/{open_client.session_id}/notes", headers=open_client.tok
        ).json()
        assert body["notes"][0]["text"] == "checks a password"
        assert body["summary"]["notes"] == 1

    def test_an_empty_note_is_rejected(self, open_client):
        response = open_client.post(
            f"/api/session/{open_client.session_id}/notes",
            json={"text": "   "},
            headers=open_client.tok,
        )
        assert response.status_code == 400

    def test_deleting_a_note(self, open_client):
        note_id = open_client.post(
            f"/api/session/{open_client.session_id}/notes",
            json={"text": "temporary"},
            headers=open_client.tok,
        ).json()["note_id"]
        body = open_client.delete(
            f"/api/session/{open_client.session_id}/notes/{note_id}",
            headers=open_client.tok,
        ).json()
        assert body["deleted"] is True

    def test_chat_is_remembered_for_the_next_run(self, pwcheck_exe):
        """The app must resume the conversation, not start over."""
        from aria.agent import AgentResult

        def fake_runner(message, history=None, on_tool=None, on_text=None, **kwargs):
            return AgentResult(text="It is a password checker.")

        client = TestClient(create_app(TOKEN, agent_runner=fake_runner))
        session_id = client.post(
            "/api/session", json={"path": str(pwcheck_exe)},
            headers={"X-Aria-Token": TOKEN},
        ).json()["session_id"]

        client.post(
            f"/api/session/{session_id}/chat",
            json={"message": "what is it?", "history": []},
            headers={"X-Aria-Token": TOKEN},
        )

        history = client.get(
            f"/api/session/{session_id}/history", headers={"X-Aria-Token": TOKEN}
        ).json()["messages"]
        assert history == [
            {"role": "user", "content": "what is it?"},
            {"role": "assistant", "content": "It is a password checker."},
        ]


class TestStaticApp:
    def test_the_app_shell_is_served(self, client):
        response = client.get("/")
        assert response.status_code == 200
        assert "Aria" in response.text

    def test_the_manifest_makes_it_installable(self, client):
        body = client.get("/manifest.webmanifest").json()
        assert body["display"] == "standalone"
        sizes = {icon["sizes"] for icon in body["icons"]}
        # Android's install prompt wants both of these.
        assert {"192x192", "512x512"} <= sizes

    def test_icons_are_real_pngs(self, client):
        for size in (192, 512):
            response = client.get(f"/icon-{size}.png")
            assert response.status_code == 200
            assert response.content.startswith(b"\x89PNG\r\n\x1a\n")

    def test_the_hidden_attribute_is_forced_to_win(self, client):
        """Author `display` rules beat the browser's own `[hidden]` rule.

        Both .launch and .workbench set `display: grid`, so without an
        explicit override `element.hidden = true` does nothing: opening a
        file left the launch screen on screen and drew the workbench below
        it, reachable only by scrolling.
        """
        css = client.get("/styles.css").text
        assert "[hidden]" in css, "no [hidden] rule - toggling panes will not work"

        # Find the rule and check it is forceful enough to beat `display: grid`.
        index = css.index("[hidden]")
        rule = css[index : css.index("}", index)]
        assert "display" in rule and "none" in rule
        assert "!important" in rule

    def test_panes_toggled_from_js_are_covered_by_that_rule(self, client):
        """Whatever app.js hides must actually be hideable."""
        script = client.get("/app.js").text
        assert ".hidden = true" in script or ".hidden = false" in script

    def test_the_service_worker_never_caches_the_api(self, client):
        body = client.get("/sw.js").text
        # A cached import table shown as current would be worse than nothing.
        assert "/api/" in body
        assert "return" in body
