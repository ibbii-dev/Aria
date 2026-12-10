"""The HTTP API behind both front-ends.

Security, because this matters more than it looks: this server opens files on
the machine it runs on and hands their contents back over HTTP. If it were
reachable and unauthenticated, anything on your network could read your disk
through it. So:

* it binds to 127.0.0.1 unless you pass --host explicitly;
* every /api/ route requires a token, generated fresh each run;
* the static files need no token, because they are a shell with no data in
  them - the app asks for the token and keeps it in localStorage.

Serving a phone on your LAN means passing --host 0.0.0.0, and then the token
is the only thing between your files and the network. `aria web` says so.
"""

from __future__ import annotations

import json
import queue
import secrets
import threading
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from aria import __version__
from aria.config import settings
from aria.session import Session, reset_active, set_active
from aria.storage import get_storage
from aria.tools import file_info, find_strings, list_exports, list_imports, pe_headers
from aria.tools.disasm import disassemble

STATIC_DIR = Path(__file__).resolve().parent / "static"

# How long a chat stream waits for the next event before giving up, in seconds.
STREAM_TIMEOUT = 300.0


class OpenRequest(BaseModel):
    path: str = Field(..., description="Absolute path of the file to analyse.")


class ChatRequest(BaseModel):
    message: str
    history: list[dict[str, Any]] = Field(default_factory=list)


class NoteRequest(BaseModel):
    text: str
    address: str | None = None


class SessionStore:
    """The files currently open, keyed by an opaque id.

    Kept in memory: closing the server forgets everything. Persisting findings
    across runs is Phase 4's job.
    """

    def __init__(self) -> None:
        self._sessions: dict[str, Session] = {}
        self._lock = threading.Lock()

    def open(self, path: str) -> tuple[str, Session]:
        session = Session.open(path)
        session_id = secrets.token_urlsafe(12)
        with self._lock:
            self._sessions[session_id] = session
        return session_id, session

    def get(self, session_id: str) -> Session:
        with self._lock:
            session = self._sessions.get(session_id)
        if session is None:
            raise HTTPException(404, "No such session. Open the file again.")
        return session

    def close(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)

    def __len__(self) -> int:
        return len(self._sessions)


def create_app(token: str | None = None, *, agent_runner=None) -> FastAPI:
    """Build the API.

    Args:
        token: the shared secret. None disables the check, which is only
            sensible in tests.
        agent_runner: override for the agent function, so tests can run the
            chat endpoint without credentials.
    """
    app = FastAPI(title="Aria", version=__version__, docs_url=None, redoc_url=None)
    store = SessionStore()
    app.state.token = token
    app.state.sessions = store
    app.state.agent_runner = agent_runner

    def require_token(
        request: Request, token_param: str | None = Query(None, alias="token")
    ) -> None:
        """Check the shared secret on every API call."""
        expected = request.app.state.token
        if expected is None:
            return
        supplied = request.headers.get("x-aria-token") or token_param
        # Constant-time compare: a timing oracle on a local token is unlikely
        # to matter, but it costs nothing to not have one.
        if not supplied or not secrets.compare_digest(supplied, expected):
            raise HTTPException(401, "Missing or invalid token.")

    guarded = [Depends(require_token)]

    # ----- meta -------------------------------------------------------------
    @app.get("/api/health")
    def health() -> dict[str, Any]:
        """Unauthenticated, so a client can check the server is up."""
        return {"ok": True, "version": __version__, "needs_token": app.state.token is not None}

    @app.get("/api/settings", dependencies=guarded)
    def read_settings() -> dict[str, Any]:
        return {
            "model": settings.model,
            "effort": settings.effort,
            "max_strings": settings.max_strings,
            "ghidra_configured": settings.ghidra_path is not None,
        }

    # ----- sessions ---------------------------------------------------------
    @app.post("/api/session", dependencies=guarded)
    def open_session(body: OpenRequest) -> dict[str, Any]:
        try:
            session_id, session = store.open(body.path)
        except FileNotFoundError as exc:
            raise HTTPException(404, str(exc)) from exc
        except OSError as exc:
            raise HTTPException(400, f"Could not open that file: {exc}") from exc

        return {
            "session_id": session_id,
            "name": session.path.name,
            "path": str(session.path),
            "sha256": session.sha256,
        }

    @app.delete("/api/session/{session_id}", dependencies=guarded)
    def close_session(session_id: str) -> dict[str, bool]:
        store.close(session_id)
        return {"ok": True}

    # ----- tools ------------------------------------------------------------
    # Each returns exactly what the CLI shows, so the two cannot disagree.
    @app.get("/api/session/{session_id}/info", dependencies=guarded)
    def session_info(session_id: str) -> dict[str, Any]:
        return file_info(store.get(session_id).path)

    @app.get("/api/session/{session_id}/headers", dependencies=guarded)
    def session_headers(session_id: str) -> dict[str, Any]:
        return pe_headers(store.get(session_id).path)

    @app.get("/api/session/{session_id}/imports", dependencies=guarded)
    def session_imports(session_id: str) -> dict[str, Any]:
        return list_imports(store.get(session_id).path)

    @app.get("/api/session/{session_id}/exports", dependencies=guarded)
    def session_exports(session_id: str) -> dict[str, Any]:
        return list_exports(store.get(session_id).path)

    @app.get("/api/session/{session_id}/strings", dependencies=guarded)
    def session_strings(
        session_id: str,
        min_len: int = 5,
        filter: str | None = None,
        limit: int | None = None,
        encoding: str = "both",
    ) -> dict[str, Any]:
        return find_strings(
            store.get(session_id).path,
            min_len=min_len,
            filter=filter,
            limit=limit,
            encoding=encoding,
        )

    @app.get("/api/session/{session_id}/disasm", dependencies=guarded)
    def session_disasm(
        session_id: str, address: str, count: int = 40
    ) -> dict[str, Any]:
        return disassemble(store.get(session_id).path, address, count=count)

    # ----- Ghidra -----------------------------------------------------------
    # These can take a minute on a file Ghidra has not analysed before.
    @app.get("/api/ghidra/status", dependencies=guarded)
    def ghidra_status() -> dict[str, Any]:
        from aria.tools import ghidra_tools

        install = ghidra_tools.ghidra_path()
        return {
            "available": ghidra_tools.is_available(),
            "install_dir": str(install) if install else None,
        }

    @app.get("/api/session/{session_id}/functions", dependencies=guarded)
    def session_functions(
        session_id: str, filter: str | None = None, limit: int | None = None
    ) -> dict[str, Any]:
        from aria.tools import ghidra_tools

        return ghidra_tools.list_functions(
            store.get(session_id).path, filter=filter, limit=limit
        )

    @app.get("/api/session/{session_id}/decompile", dependencies=guarded)
    def session_decompile(session_id: str, function: str) -> dict[str, Any]:
        from aria.tools import ghidra_tools

        return ghidra_tools.decompile_function(store.get(session_id).path, function)

    @app.get("/api/session/{session_id}/xrefs", dependencies=guarded)
    def session_xrefs(session_id: str, address: str) -> dict[str, Any]:
        from aria.tools import ghidra_tools

        return ghidra_tools.get_xrefs(store.get(session_id).path, address)

    # ----- memory -----------------------------------------------------------
    @app.get("/api/session/{session_id}/notes", dependencies=guarded)
    def session_notes(session_id: str) -> dict[str, Any]:
        """Everything Aria remembers about this file, from earlier runs too."""
        session = store.get(session_id)
        storage = get_storage()
        return {
            "sha256": session.sha256,
            "notes": storage.read_notes(session.sha256),
            "renames": storage.read_renames(session.sha256),
            "summary": storage.summary(session.sha256),
        }

    @app.post("/api/session/{session_id}/notes", dependencies=guarded)
    def add_note(session_id: str, body: NoteRequest) -> dict[str, Any]:
        session = store.get(session_id)
        storage = get_storage()
        storage.remember_file(session.sha256, session.path.name, str(session.path))
        try:
            note_id = storage.save_note(session.sha256, body.text, body.address or None)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"saved": True, "note_id": note_id}

    @app.delete("/api/session/{session_id}/notes/{note_id}", dependencies=guarded)
    def remove_note(session_id: str, note_id: int) -> dict[str, bool]:
        session = store.get(session_id)
        return {"deleted": get_storage().delete_note(session.sha256, note_id)}

    @app.get("/api/session/{session_id}/history", dependencies=guarded)
    def session_history(session_id: str) -> dict[str, Any]:
        """The saved conversation, so the app resumes where it left off."""
        session = store.get(session_id)
        return {"messages": get_storage().load_history(session.sha256)}

    # ----- chat -------------------------------------------------------------
    @app.post("/api/session/{session_id}/chat", dependencies=guarded)
    def chat(session_id: str, body: ChatRequest) -> StreamingResponse:
        """Ask Aria something, streamed back as Server-Sent Events.

        The agent loop is synchronous and can block for a while, so it runs on
        a worker thread and pushes events onto a queue that this generator
        drains. Without that, the browser would sit on a blank screen for the
        whole run instead of seeing "reading the imports..." as it happens.
        """
        session = store.get(session_id)
        runner = app.state.agent_runner
        if runner is None:
            from aria.agent import run_agent as runner  # noqa: PLC0415

        events: queue.Queue = queue.Queue()

        def work() -> None:
            # The tools read the active session, which is per-context - so it
            # has to be set inside this thread, not the request's.
            token_ = set_active(session)
            try:
                result = runner(
                    body.message,
                    history=body.history,
                    on_tool=lambda name, args: events.put(
                        {"type": "tool", "name": name, "arguments": args}
                    ),
                    on_text=lambda chunk: events.put({"type": "text", "text": chunk}),
                )
                # Remember the exchange, so a later run resumes the thread.
                storage = get_storage()
                storage.remember_file(
                    session.sha256, session.path.name, str(session.path)
                )
                storage.save_message(session.sha256, "user", body.message)
                if result.text:
                    storage.save_message(session.sha256, "assistant", result.text)

                events.put(
                    {
                        "type": "done",
                        "text": result.text,
                        "refused": result.refused,
                        "display_text": result.display_text,
                        "tool_calls": result.tool_calls,
                        "input_tokens": result.input_tokens,
                        "output_tokens": result.output_tokens,
                        "hit_iteration_limit": result.hit_iteration_limit,
                        "model": result.model,
                    }
                )
            except Exception as exc:  # surfaced to the user, not swallowed
                events.put({"type": "error", "message": str(exc)})
            finally:
                reset_active(token_)
                events.put(None)  # sentinel: the stream is over

        threading.Thread(target=work, daemon=True).start()

        def stream():
            while True:
                try:
                    event = events.get(timeout=STREAM_TIMEOUT)
                except queue.Empty:
                    yield _sse({"type": "error", "message": "Timed out waiting for Aria."})
                    return
                if event is None:
                    return
                yield _sse(event)

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    # ----- the app itself ---------------------------------------------------
    if STATIC_DIR.is_dir():
        @app.get("/")
        def index() -> FileResponse:
            return FileResponse(STATIC_DIR / "index.html")

        app.mount("/", StaticFiles(directory=STATIC_DIR), name="static")

    return app


def _sse(payload: dict[str, Any]) -> str:
    """Format one Server-Sent Event."""
    return f"data: {json.dumps(payload, default=str)}\n\n"


def generate_token() -> str:
    """A fresh secret for one run of the server."""
    return secrets.token_urlsafe(24)
