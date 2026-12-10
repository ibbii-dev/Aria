"""Aria's command line front-end.

Commands available now:

    aria version          show versions and settings
    aria hello            send one test message to Claude (Phase 0)
    aria info <file>      run the triage tools and print the results (Phase 1)

Arriving later:

    aria analyze <file>   one-shot AI overview report      (Phase 2)
    aria chat <file>      interactive question and answer  (Phase 2)
    aria report <file>    write a Markdown report          (Phase 4)
    aria web              serve the web front-end          (after UI sign-off)

NOTE ON PRESENTATION: this output is deliberately plain. The look and feel of
both front-ends is being reviewed before it is designed properly, so nothing
here is final - it exists so Phase 1 can be tested.

The commands do no analysis of their own. Every fact comes from aria.tools, so
the CLI, the web app and Claude all see identical results.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from aria import __version__
from aria.config import VALID_EFFORTS, settings
from aria.tools import file_info, find_strings, list_exports, list_imports, pe_headers

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Aria - an AI reverse engineering assistant (static analysis only).",
)
console = Console()


def _fail(message: str) -> None:
    """Print an error and exit with a non-zero status."""
    console.print(f"[bold red]Error:[/bold red] {escape(message)}")
    raise typer.Exit(code=1)


def safe(value) -> str:
    """Escape text that came out of a binary before rich renders it.

    Rich treats square brackets as markup. Disassembly operands are full of
    them - `lea rdx, [rip + 0xfb1]` had its operand silently swallowed - and
    a file could just as easily contain a string like "[bold red]". Anything
    read from a file goes through here.
    """
    return escape("" if value is None else str(value))


# ---------------------------------------------------------------------------
# aria version
# ---------------------------------------------------------------------------
@app.command()
def version() -> None:
    """Show Aria's version and the settings in effect."""
    table = Table(show_header=False, box=None, pad_edge=False)
    table.add_column(style="dim")
    table.add_column()
    table.add_row("Aria", __version__)
    table.add_row("Model", settings.model)
    table.add_row("Effort", settings.effort)
    table.add_row("Max tokens", str(settings.max_tokens))
    table.add_row("Strings cap", str(settings.max_strings))
    table.add_row(
        "Ghidra", str(settings.ghidra_path) if settings.ghidra_path else "not configured"
    )
    table.add_row(
        "Credentials",
        "ANTHROPIC_API_KEY / AUTH_TOKEN set"
        if settings.has_credentials_hint()
        else "no env var (an `ant auth login` profile may still be in use)",
    )
    console.print(table)


# ---------------------------------------------------------------------------
# aria hello  (Phase 0)
# ---------------------------------------------------------------------------
@app.command()
def hello(
    message: Annotated[
        str | None,
        typer.Argument(help="Something to ask instead of the built-in test prompt."),
    ] = None,
) -> None:
    """Send one message to Claude and print the reply.

    This is the Phase 0 smoke test: if it prints a reply, authentication, the
    model ID and streaming all work.
    """
    # Imported here so `aria info` works even when the SDK or credentials are
    # not set up yet.
    from aria.agent import AriaApiError, AriaAuthError, ask
    from aria.prompts import HELLO_PROMPT

    prompt = message or HELLO_PROMPT

    console.print(f"[dim]Asking {settings.model} (effort: {settings.effort})...[/dim]\n")

    try:
        reply = ask(prompt, on_text=lambda chunk: console.print(chunk, end=""))
    except AriaAuthError as exc:
        console.print()
        _fail(str(exc))
    except AriaApiError as exc:
        console.print()
        _fail(str(exc))

    if reply.refused:
        console.print()
        console.print(Panel(reply.display_text, title="Declined", border_style="yellow"))
    else:
        console.print()

    console.print(
        f"\n[dim]{reply.model} - {reply.input_tokens} in / "
        f"{reply.output_tokens} out tokens[/dim]"
    )


# ---------------------------------------------------------------------------
# aria info  (Phase 1)
# ---------------------------------------------------------------------------
@app.command()
def info(
    path: Annotated[Path, typer.Argument(help="The file to inspect.")],
    strings: Annotated[
        int, typer.Option("--strings", "-s", help="How many strings to show.")
    ] = 15,
    min_len: Annotated[
        int, typer.Option("--min-len", help="Shortest string to count.")
    ] = 5,
    filter: Annotated[
        str | None, typer.Option("--filter", "-f", help="Only strings containing this.")
    ] = None,
) -> None:
    """Identify a file and show its headers, imports, exports and strings.

    No AI is involved - this is the raw output of Aria's tools, which is also
    exactly what Claude will see from Phase 2 onwards.
    """
    # --- identity ---
    identity = file_info(path)
    if "error" in identity:
        _fail(identity["error"])

    table = Table(title=f"File: {identity['name']}", show_header=False, title_justify="left")
    table.add_column(style="bold cyan", no_wrap=True)
    table.add_column(overflow="fold")
    table.add_row("Path", safe(identity["path"]))
    table.add_row("Size", f"{identity['size_human']}  ({identity['size_bytes']} bytes)")
    table.add_row(
        "Format",
        safe(identity["format"])
        + (f" - {safe(identity['format_detail'])}" if identity.get("format_detail") else ""),
    )
    table.add_row("Architecture", safe(identity["architecture"]))
    table.add_row("MD5", identity["md5"])
    table.add_row("SHA-256", identity["sha256"])
    table.add_row("Entropy", f"{identity['entropy']}  ({identity['entropy_note']})")
    console.print(table)

    if not identity.get("is_executable_format"):
        console.print(
            "\n[yellow]This is not a native executable, so there are no PE "
            "headers to read. Showing strings only.[/yellow]"
        )
        _print_strings(path, strings, min_len, filter)
        return

    if not identity["format"].startswith("PE"):
        console.print(
            f"\n[yellow]{identity['format']} files are recognised but the header, "
            "import and export tools are Windows PE only for now.[/yellow]"
        )
        _print_strings(path, strings, min_len, filter)
        return

    # --- headers ---
    headers = pe_headers(path)
    if "error" in headers:
        console.print(f"\n[red]Headers:[/red] {headers['error']}")
    else:
        header_table = Table(title="PE headers", show_header=False, title_justify="left")
        header_table.add_column(style="bold cyan", no_wrap=True)
        header_table.add_column(overflow="fold")
        header_table.add_row("Kind", "DLL" if headers["is_dll"] else "EXE")
        header_table.add_row("Subsystem", headers["subsystem"])
        compiled = headers["compile_time"]
        if headers.get("compile_time_note"):
            compiled += f"\n[yellow]{headers['compile_time_note']}[/yellow]"
        header_table.add_row("Compiled", compiled)
        header_table.add_row("Image base", headers["image_base"])
        header_table.add_row("Entry point", f"{headers['entry_point_va']}  (RVA {headers['entry_point_rva']})")
        header_table.add_row("Defences", ", ".join(headers["dll_characteristics"]) or "none flagged")
        console.print()
        console.print(header_table)

        section_table = Table(title=f"Sections ({headers['section_count']})", title_justify="left")
        section_table.add_column("Name", style="bold")
        section_table.add_column("Address")
        section_table.add_column("Virtual", justify="right")
        section_table.add_column("Raw", justify="right")
        section_table.add_column("Entropy", justify="right")
        section_table.add_column("Flags")
        for section in headers["sections"]:
            flags = "".join(
                [
                    "r" if section["readable"] else "-",
                    "w" if section["writable"] else "-",
                    "x" if section["executable"] else "-",
                ]
            )
            entropy = section["entropy"]
            section_table.add_row(
                safe(section["name"]),
                section["virtual_address"],
                str(section["virtual_size"]),
                str(section["raw_size"]),
                f"[red]{entropy}[/red]" if entropy > 7.2 else str(entropy),
                flags,
            )
        console.print()
        console.print(section_table)

    # --- imports ---
    imports = list_imports(path)
    if "error" in imports:
        console.print(f"\n[red]Imports:[/red] {imports['error']}")
    elif imports["dll_count"] == 0:
        console.print(f"\n[yellow]Imports:[/yellow] {imports.get('note', 'none')}")
    else:
        import_table = Table(
            title=f"Imports ({imports['function_count']} functions from "
            f"{imports['dll_count']} DLLs)",
            title_justify="left",
        )
        import_table.add_column("DLL", style="bold")
        import_table.add_column("Functions", overflow="fold")
        for group in imports["imports"]:
            names = ", ".join(safe(function["name"]) for function in group["functions"])
            label = safe(group["dll"]) + (
                " [dim](delay)[/dim]" if group["delay_loaded"] else ""
            )
            import_table.add_row(label, names or "[dim](truncated)[/dim]")
        console.print()
        console.print(import_table)

        if imports["capabilities"]:
            console.print(
                Panel(
                    "\n".join(f"- {safe(capability)}" for capability in imports["capabilities"]),
                    title="What the imports suggest",
                    border_style="blue",
                    title_align="left",
                )
            )
        if imports.get("truncated_note"):
            console.print(f"[dim]{imports['truncated_note']}[/dim]")

    # --- exports ---
    exports = list_exports(path)
    if "error" not in exports and exports["export_count"]:
        export_table = Table(
            title=f"Exports ({exports['export_count']})", title_justify="left"
        )
        export_table.add_column("Name", style="bold")
        export_table.add_column("Ordinal", justify="right")
        export_table.add_column("Address")
        for export in exports["exports"]:
            export_table.add_row(
                safe(export["name"]), str(export["ordinal"]), export["address"] or "-"
            )
        console.print()
        console.print(export_table)
        # Without this, a DLL with 1636 exports shows 300 rows under a header
        # saying 1636, with nothing to explain the gap.
        if exports.get("truncated_note"):
            console.print(f"[dim]{exports['truncated_note']}[/dim]")

    # --- strings ---
    _print_strings(path, strings, min_len, filter)


def _print_strings(path: Path, limit: int, min_len: int, filter: str | None) -> None:
    """Shared by the executable and non-executable paths of `aria info`."""
    result = find_strings(path, min_len=min_len, filter=filter, limit=limit)
    if "error" in result:
        console.print(f"\n[red]Strings:[/red] {result['error']}")
        return

    title = f"Strings ({result['returned']} of {result['matched']} matching"
    title += f", {result['total_found']} total)"
    if filter:
        title += f" - filter: {filter!r}"

    table = Table(title=title, title_justify="left")
    table.add_column("Offset", style="dim", no_wrap=True)
    table.add_column("Enc", style="dim", no_wrap=True)
    table.add_column("Text", overflow="fold")
    table.add_column("Tags", style="magenta", overflow="fold")
    for item in result["strings"]:
        table.add_row(
            item["offset"],
            "A" if item["encoding"] == "ascii" else "W",
            # Strings come straight out of the file and routinely contain
            # square brackets, so they must never be read as markup.
            safe(item["text"]),
            ", ".join(item["tags"]),
        )
    console.print()
    console.print(table)

    if result.get("truncated_note"):
        console.print(f"[dim]{result['truncated_note']}[/dim]")
    if result.get("note"):
        console.print(f"[dim]{result['note']}[/dim]")


# ---------------------------------------------------------------------------
# aria analyze / aria chat  (Phase 2)
# ---------------------------------------------------------------------------
def _open_session(path: Path):
    """Open a session for a file, or exit with a readable message."""
    from aria.session import Session

    try:
        return Session.open(path)
    except FileNotFoundError as exc:
        _fail(str(exc))
    except OSError as exc:
        _fail(f"Could not open {path}: {exc}")


def _tool_reporter():
    """A callback that prints what Aria is doing as it works."""
    from aria.tools.claude_tools import describe_call

    def report(name: str, arguments: dict) -> None:
        console.print(f"[dim]  ... {describe_call(name, arguments)}[/dim]")

    return report


def _run(user_message: str, *, history=None, system=None):
    """Shared by analyze and chat: run the agent, print, handle failures."""
    from aria.agent import AriaApiError, AriaAuthError, run_agent
    from aria.prompts import ARIA_SYSTEM_PROMPT

    try:
        return run_agent(
            user_message,
            history=history,
            system=system or ARIA_SYSTEM_PROMPT,
            on_tool=_tool_reporter(),
            on_text=lambda chunk: console.print(chunk, end=""),
        )
    except (AriaAuthError, AriaApiError) as exc:
        console.print()
        _fail(str(exc))


@app.command()
def analyze(
    path: Annotated[Path, typer.Argument(help="The file to analyse.")],
) -> None:
    """Have Aria look at a file and write an overview.

    Aria chooses which tools to use and in what order. It never runs the file.
    """
    from aria.prompts import ANALYZE_PROMPT
    from aria.session import reset_active, set_active

    session = _open_session(path)
    token = set_active(session)
    try:
        console.print(f"[bold]Analysing[/bold] {session.path.name}")
        console.print(f"[dim]SHA-256 {session.sha256}[/dim]\n")

        result = _run(ANALYZE_PROMPT)

        console.print()
        if result.refused:
            console.print(
                Panel(result.display_text, title="Declined", border_style="yellow")
            )
        if result.hit_iteration_limit:
            console.print(
                "[yellow]Aria stopped at the tool-call limit. Ask a narrower "
                "question to go further.[/yellow]"
            )
        console.print(
            f"\n[dim]{result.model} - {len(result.tool_calls)} tool calls, "
            f"{result.input_tokens} in / {result.output_tokens} out tokens[/dim]"
        )
    finally:
        reset_active(token)


@app.command()
def chat(
    path: Annotated[Path, typer.Argument(help="The file to ask about.")],
) -> None:
    """Ask Aria questions about a file, back and forth.

    Type 'exit' or press Ctrl-C to leave. History is kept for the session;
    saving it between runs arrives in Phase 4.
    """
    from aria.session import reset_active, set_active
    from aria.storage import get_storage

    session = _open_session(path)
    token = set_active(session)
    storage = get_storage()
    storage.remember_file(session.sha256, session.path.name, str(session.path))

    # Pick the conversation back up where it was left, so closing and
    # reopening Aria on the same file does not start from nothing.
    history: list = storage.load_history(session.sha256)
    remembered = storage.summary(session.sha256)

    try:
        console.print(f"[bold]Aria[/bold] - {session.path.name}")
        console.print(f"[dim]SHA-256 {session.sha256}[/dim]")
        if any(remembered.values()):
            console.print(
                f"[dim]Remembering {remembered['notes']} notes, "
                f"{remembered['renames']} renames and "
                f"{remembered['messages']} earlier messages.[/dim]"
            )
        console.print("[dim]Ask a question, or 'exit' to leave.[/dim]\n")

        while True:
            try:
                question = console.input("[bold cyan]> [/bold cyan]").strip()
            except (EOFError, KeyboardInterrupt):
                console.print("\n[dim]Bye.[/dim]")
                return

            if not question:
                continue
            if question.lower() in {"exit", "quit", ":q"}:
                console.print("[dim]Bye.[/dim]")
                return

            console.print()
            result = _run(question, history=history)
            console.print()

            if result.refused:
                console.print(
                    Panel(result.display_text, title="Declined", border_style="yellow")
                )

            # Keep the thread going. Only the prose is replayed: the tool
            # results stay out of history, which keeps later turns cheap.
            history.append({"role": "user", "content": question})
            storage.save_message(session.sha256, "user", question)
            if result.text:
                history.append({"role": "assistant", "content": result.text})
                storage.save_message(session.sha256, "assistant", result.text)

            console.print(
                f"[dim]{len(result.tool_calls)} tool calls, "
                f"{result.input_tokens} in / {result.output_tokens} out tokens[/dim]\n"
            )
    finally:
        reset_active(token)


# ---------------------------------------------------------------------------
# aria disasm  (Phase 3)
# ---------------------------------------------------------------------------
@app.command()
def disasm(
    path: Annotated[Path, typer.Argument(help="The binary to disassemble.")],
    address: Annotated[
        str | None,
        typer.Argument(help="Where to start. Defaults to the entry point."),
    ] = None,
    count: Annotated[int, typer.Option("--count", "-n", help="Instructions to show.")] = 30,
) -> None:
    """Disassemble machine code at an address. No AI, and no Ghidra needed.

    References are resolved: a pointer to a string shows the string, and an
    indirect call shows which imported function it calls.
    """
    from aria.tools.disasm import disassemble as run_disasm

    start = address
    if start is None:
        headers = pe_headers(path)
        if "error" in headers:
            _fail(
                headers["error"]
                + "\nGive an address explicitly, e.g. aria disasm file.exe 0x1000"
            )
        start = headers["entry_point_va"]
        console.print(f"[dim]No address given; starting at the entry point.[/dim]")

    result = run_disasm(path, start, count=count)
    if "error" in result:
        _fail(result["error"])

    console.print(
        f"[bold]{result['name']}[/bold]  {result['architecture']}  "
        f"from [cyan]{result['start_address']}[/cyan]\n"
    )

    table = Table(show_header=True, box=None, pad_edge=False)
    table.add_column("Address", style="cyan", no_wrap=True)
    table.add_column("Bytes", style="dim", overflow="fold")
    # Not no_wrap: when the terminal is narrow, rich shortens a no_wrap column
    # by cutting the end off - which here is the operand, the part that
    # matters. Wrapping keeps it.
    table.add_column("Instruction", overflow="fold", min_width=24)
    table.add_column("", overflow="fold")

    for item in result["instructions"]:
        reference = item.get("reference")
        if reference:
            comment = f"[green]{safe(reference['summary'])}[/green]"
        elif item["note"]:
            comment = f"[dim]{item['note']}[/dim]"
        else:
            comment = ""
        table.add_row(
            item["address"],
            item["bytes"],
            f"[bold]{safe(item['mnemonic'])}[/bold] {safe(item['operands'])}",
            comment,
        )
    console.print(table)

    if result.get("truncated_note"):
        console.print(f"\n[dim]{result['truncated_note']}[/dim]")


# ---------------------------------------------------------------------------
# aria functions / aria decompile / aria xrefs  (Phase 3, Ghidra)
# ---------------------------------------------------------------------------
def _require_ghidra() -> None:
    from aria.tools.ghidra_tools import INSTALL_HELP, is_available

    if not is_available():
        _fail(INSTALL_HELP)


def _with_ghidra(work) -> None:
    """Run a Ghidra-backed command, then make sure the process actually ends.

    Once JPype has started the JVM, its non-daemon threads keep Python alive
    forever - the command prints its answer and then hangs. This runs the
    command, then hands over to finish_command, which ends the process when
    the JVM is up and does nothing when it is not.
    """
    from aria.tools.ghidra_tools import finish_command

    code = 0
    try:
        work()
    except typer.Exit as exit_signal:
        code = exit_signal.exit_code
    except KeyboardInterrupt:
        console.print("\n[dim]Stopped.[/dim]")
        code = 130
    finish_command(code)
    if code:
        raise typer.Exit(code=code)


@app.command()
def functions(
    path: Annotated[Path, typer.Argument(help="The binary to analyse.")],
    filter: Annotated[
        str | None, typer.Option("--filter", "-f", help="Only matching names.")
    ] = None,
    limit: Annotated[int, typer.Option("--limit", "-n", help="How many to show.")] = 40,
) -> None:
    """List the functions Ghidra finds, largest first.

    The first run on a file is slow while Ghidra analyses it; later runs are
    fast because the analysis is cached.
    """
    _with_ghidra(lambda: _functions_impl(path, filter, limit))


def _functions_impl(path: Path, filter: str | None, limit: int) -> None:
    from aria.tools.ghidra_tools import list_functions

    _require_ghidra()
    console.print("[dim]Analysing with Ghidra (first run on a file is slow)...[/dim]")
    result = list_functions(path, filter=filter, limit=limit)
    if "error" in result:
        _fail(result["error"])

    table = Table(
        title=f"Functions ({result['function_count']})", title_justify="left"
    )
    table.add_column("Address", style="cyan", no_wrap=True)
    table.add_column("Name", style="bold", overflow="fold")
    table.add_column("Size", justify="right")
    table.add_column("", style="dim")
    for item in result["functions"]:
        kind = []
        if item["is_thunk"]:
            kind.append("thunk")
        if item["is_external"]:
            kind.append("external")
        name = safe(item.get("aria_name") or item["name"])
        if item.get("aria_name"):
            name += f" [dim](was {safe(item['name'])})[/dim]"
        table.add_row(item["address"], name, str(item["size"]), ", ".join(kind))
    console.print(table)
    if result.get("truncated_note"):
        console.print(f"[dim]{result['truncated_note']}[/dim]")


@app.command()
def decompile(
    path: Annotated[Path, typer.Argument(help="The binary.")],
    function: Annotated[str, typer.Argument(help="Function name or an address in it.")],
) -> None:
    """Decompile a function to C-like source with Ghidra."""
    _with_ghidra(lambda: _decompile_impl(path, function))


def _decompile_impl(path: Path, function: str) -> None:
    from rich.syntax import Syntax

    from aria.tools.ghidra_tools import decompile_function

    _require_ghidra()
    console.print("[dim]Decompiling...[/dim]")
    result = decompile_function(path, function)
    if "error" in result:
        _fail(result["error"])

    heading = f"{result['name']} at {result['address']}"
    if result.get("aria_name"):
        heading = f"{result['aria_name']} ({heading})"
    console.print(f"\n[bold]{safe(heading)}[/bold]  [dim]{result['line_count']} lines[/dim]\n")
    # Syntax takes the code as data, so no escaping is needed here.
    console.print(Syntax(result["code"], "c", theme="ansi_dark", line_numbers=False))

    console.print(
        "\n[dim]Reconstructed by Ghidra, not original source. Names like uVar1 "
        "and types like undefined8 are its guesses.[/dim]"
    )
    if result.get("truncated_note"):
        console.print(f"[dim]{result['truncated_note']}[/dim]")


@app.command()
def xrefs(
    path: Annotated[Path, typer.Argument(help="The binary.")],
    address: Annotated[str, typer.Argument(help="The address to look up.")],
) -> None:
    """Show what calls or references an address."""
    _with_ghidra(lambda: _xrefs_impl(path, address))


def _xrefs_impl(path: Path, address: str) -> None:
    from aria.tools.ghidra_tools import get_xrefs

    _require_ghidra()
    result = get_xrefs(path, address)
    if "error" in result:
        _fail(result["error"])

    where = result["address"]
    if result.get("in_function"):
        where += f"  (in {result['in_function']})"
    console.print(f"[bold]{safe(where)}[/bold]\n")

    if not result["references"]:
        console.print(f"[dim]{result.get('note', 'No references.')}[/dim]")
        return

    table = Table(
        title=f"References ({result['reference_count']})", title_justify="left"
    )
    table.add_column("From", style="cyan", no_wrap=True)
    table.add_column("In function", overflow="fold")
    table.add_column("Type", style="dim")
    for reference in result["references"]:
        table.add_row(
            reference["from"], safe(reference["in_function"] or "-"), safe(reference["type"])
        )
    console.print(table)
    if result.get("truncated_note"):
        console.print(f"[dim]{result['truncated_note']}[/dim]")


# ---------------------------------------------------------------------------
# aria notes  (Phase 4)
# ---------------------------------------------------------------------------
@app.command()
def notes(
    path: Annotated[Path, typer.Argument(help="The file whose findings to show.")],
    clear_history: Annotated[
        bool, typer.Option("--clear-history", help="Forget the saved conversation.")
    ] = False,
) -> None:
    """Show what Aria remembers about a file: notes, renames and history.

    Findings are keyed by the file's SHA-256, so they survive renaming or
    moving it. No AI is involved, and nothing here costs anything.
    """
    from aria.storage import get_storage

    session = _open_session(path)
    storage = get_storage()

    if clear_history:
        removed = storage.clear_history(session.sha256)
        console.print(f"Forgot {removed} saved messages.")
        return

    summary = storage.summary(session.sha256)
    console.print(f"[bold]{session.path.name}[/bold]")
    console.print(f"[dim]SHA-256 {session.sha256}[/dim]\n")

    if not any(summary.values()):
        console.print(
            "[dim]Nothing remembered about this file yet. Notes appear once "
            "Aria has looked at it.[/dim]"
        )
        return

    stored_notes = storage.read_notes(session.sha256)
    if stored_notes:
        table = Table(title=f"Notes ({len(stored_notes)})", title_justify="left")
        table.add_column("When", style="dim", no_wrap=True)
        table.add_column("Address", style="cyan", no_wrap=True)
        table.add_column("Finding", overflow="fold")
        for note in stored_notes:
            table.add_row(
                note["created_at"][:10],
                safe(note["address"] or "-"),
                safe(note["text"]),
            )
        console.print(table)

    renames = storage.read_renames(session.sha256)
    if renames:
        table = Table(title=f"Renames ({len(renames)})", title_justify="left")
        table.add_column("Address", style="cyan", no_wrap=True)
        table.add_column("Name", style="bold")
        table.add_column("Why", overflow="fold")
        for rename in renames:
            table.add_row(
                safe(rename["address"]),
                safe(rename["new_name"]),
                safe(rename["reason"] or "-"),
            )
        console.print()
        console.print(table)

    if summary["messages"]:
        console.print(
            f"\n[dim]{summary['messages']} saved messages. "
            f"`aria chat` picks the conversation back up.[/dim]"
        )


# ---------------------------------------------------------------------------
# aria web
# ---------------------------------------------------------------------------
@app.command()
def web(
    host: Annotated[
        str | None,
        typer.Option("--host", help="Address to bind. Use 0.0.0.0 to reach it from your phone."),
    ] = None,
    port: Annotated[int | None, typer.Option("--port", help="Port to listen on.")] = None,
    no_token: Annotated[
        bool, typer.Option("--no-token", help="Disable the access token. Localhost only.")
    ] = False,
) -> None:
    """Serve Aria's web app, which installs to a phone's home screen.

    Binds to localhost by default. To use it from your phone, pass
    --host 0.0.0.0 and open the printed address on the same Wi-Fi.
    """
    import socket

    import uvicorn

    from aria.web.api import create_app, generate_token

    bind_host = host or settings.web_host
    bind_port = port or settings.web_port
    is_local = bind_host in {"127.0.0.1", "localhost", "::1"}

    if no_token and not is_local:
        _fail(
            "--no-token is only allowed on localhost. Without a token, anything "
            "on your network could read files on this PC through Aria."
        )

    token = None if no_token else generate_token()

    # The address to actually type on a phone - not 0.0.0.0, which means
    # "every interface" and is not a destination.
    display_host = bind_host
    if bind_host in {"0.0.0.0", "::"}:
        try:
            probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            probe.connect(("8.8.8.8", 80))  # no packets sent; just picks a route
            display_host = probe.getsockname()[0]
            probe.close()
        except OSError:
            display_host = "<this-pc-ip>"

    url = f"http://{display_host}:{bind_port}/"
    if token:
        url += f"?token={token}"

    console.print()
    console.print(Panel(
        f"[bold]{url}[/bold]\n\n"
        + (
            "Open that link on your phone (same Wi-Fi), then use your browser's\n"
            "[bold]Add to Home Screen[/bold] to install Aria as an app."
            if not is_local
            else "Open that link in your browser."
        ),
        title="Aria is serving",
        border_style="blue",
        title_align="left",
    ))

    if not is_local:
        console.print(
            "[yellow]Note:[/yellow] Aria reads files on this PC and serves them over "
            "this address.\nThe token in the link is the only thing protecting them. "
            "Treat it as a password,\nand stop the server when you are done.\n"
        )
    if no_token:
        console.print("[yellow]Running without a token (localhost only).[/yellow]\n")

    uvicorn.run(create_app(token), host=bind_host, port=bind_port, log_level="warning")


# ---------------------------------------------------------------------------
# aria effort  (a convenience for trying effort levels)
# ---------------------------------------------------------------------------
@app.command()
def effort() -> None:
    """List the effort levels Aria can run Claude at."""
    console.print(
        "Effort controls how hard Claude thinks, and what it costs.\n"
        f"Current: [bold]{settings.effort}[/bold]\n"
    )
    for level in VALID_EFFORTS:
        marker = "->" if level == settings.effort else "  "
        console.print(f" {marker} {level}")
    console.print(
        "\n[dim]Set it with ARIA_EFFORT in .env or your shell, "
        "e.g. $env:ARIA_EFFORT = \"low\"[/dim]"
    )


if __name__ == "__main__":
    app()
