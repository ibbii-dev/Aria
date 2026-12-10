"""Aria's tools, wrapped for Claude.

The functions in the sibling modules return dicts, which is what the CLI and
the web app want. Claude wants tools with a name, a description and a schema,
and a string result. This module is the adapter between the two.

Each wrapper:

* is decorated with ``@beta_tool``, so the SDK builds the schema from the type
  hints and the docstring - the docstring IS the tool description Claude reads,
  so it is written for Claude, not for us;
* defaults ``path`` to the file the session is open on, so Claude does not have
  to repeat it (and cannot typo it) on every call;
* returns compact JSON, capped, never a traceback.

The docstrings matter more than they look. They are the only instructions
Claude has about when to reach for each tool.
"""

from __future__ import annotations

import json
from typing import Any

from anthropic import beta_tool

from aria import session as session_module
from aria.storage import get_storage
from aria.tools import disasm, ghidra_tools, pe_tools, strings_tool, triage


def _active_sha() -> str:
    """The SHA-256 of the open file - how findings are keyed."""
    current = session_module.get_active()
    if current is None:
        raise session_module.NoActiveSession(
            "No file is open, so there is nothing to remember against."
        )
    return current.sha256


def _resolve(path: str) -> str:
    """Use the path Claude gave, or fall back to the open file."""
    if path:
        return path
    return str(session_module.active_path())


def _emit(tool: str, arguments: dict[str, Any], result: dict[str, Any]) -> str:
    """Record the call and serialise the result for Claude.

    JSON is used rather than prose because it is compact, unambiguous about
    structure, and Claude reads it reliably. ``separators`` strips the spaces
    that json.dumps adds by default - a few percent of the tokens, free.
    """
    current = session_module.get_active()
    if current is not None:
        current.record(tool, arguments)
    return json.dumps(result, separators=(",", ":"), default=str)


@beta_tool
def file_info(path: str = "") -> str:
    """Identify a file: size, MD5 and SHA-256, format, architecture and entropy.

    Call this first on any new file. It tells you whether you are looking at a
    Windows PE, an ELF, a Mach-O or something that is not an executable at all,
    and whether the file looks packed (high entropy).

    Args:
        path: The file to inspect. Leave empty to use the file already open.
    """
    target = _resolve(path)
    return _emit("file_info", {"path": target}, triage.file_info(target))


@beta_tool
def pe_headers(path: str = "") -> str:
    """Read a Windows PE file's headers, entry point and section table.

    Use this after file_info says the file is a PE. The section table is where
    packing shows up: a small .text beside a large high-entropy section is the
    classic shape of a packed binary. Note that the compile time is unreliable
    and carries a caveat when it is implausible - do not state it as fact.

    Args:
        path: The file to inspect. Leave empty to use the file already open.
    """
    target = _resolve(path)
    return _emit("pe_headers", {"path": target}, pe_tools.pe_headers(target))


@beta_tool
def list_imports(path: str = "") -> str:
    """List the DLLs and functions a Windows PE imports, grouped by DLL.

    This is usually the fastest way to guess what a program does: a binary that
    imports CryptEncrypt and WriteFile is doing something very different from
    one that imports socket and send. The result includes a "capabilities"
    summary of the notable imports in plain English.

    Args:
        path: The file to inspect. Leave empty to use the file already open.
    """
    target = _resolve(path)
    return _emit("list_imports", {"path": target}, pe_tools.list_imports(target))


@beta_tool
def list_exports(path: str = "") -> str:
    """List the functions a Windows PE exports by name. Normally a DLL.

    An .exe with no exports is normal and not worth remarking on.

    Args:
        path: The file to inspect. Leave empty to use the file already open.
    """
    target = _resolve(path)
    return _emit("list_exports", {"path": target}, pe_tools.list_exports(target))


@beta_tool
def find_strings(
    path: str = "",
    min_len: int = 5,
    filter: str = "",
    limit: int = 0,
    encoding: str = "both",
) -> str:
    """Extract printable strings from a file, with their offsets.

    Covers both ASCII and UTF-16LE, which is how Windows stores most text - an
    ASCII-only scan misses half of a typical Windows binary. Error messages,
    file paths, registry keys, URLs and, in a crackme, sometimes the password
    itself all turn up here.

    Prefer a filter over a large limit: searching for "password" or "http"
    costs far fewer tokens than pulling back thousands of strings.

    Args:
        path: The file to inspect. Leave empty to use the file already open.
        min_len: Shortest run of characters to count as a string.
        filter: Only return strings containing this text, case-insensitive.
        limit: Maximum strings to return. 0 uses Aria's configured cap.
        encoding: "ascii", "utf16", or "both".
    """
    target = _resolve(path)
    arguments = {
        "path": target,
        "min_len": min_len,
        "filter": filter,
        "limit": limit,
        "encoding": encoding,
    }
    result = strings_tool.find_strings(
        target,
        min_len=min_len,
        filter=filter or None,
        limit=limit or None,
        encoding=encoding,
    )
    return _emit("find_strings", arguments, result)


@beta_tool
def disassemble(address: str, count: int = 40, path: str = "") -> str:
    """Disassemble the machine instructions at an address.

    Use this to see exactly what the code does at a specific place: which
    comparison a branch depends on, what a function actually calls, whether a
    check can be satisfied. Start from the entry point that pe_headers
    reports, or from an address you have already identified.

    Rip-relative operands are resolved for you, so a reference to a string
    shows the string, and an indirect call shows which imported function it
    calls. Read those before guessing.

    Args:
        address: where to start, e.g. "0x140001060". A VA or an RVA.
        count: how many instructions to return, up to 200.
        path: the file. Leave empty to use the file already open.
    """
    target = _resolve(path)
    arguments = {"path": target, "address": address, "count": count}
    return _emit(
        "disassemble", arguments, disasm.disassemble(target, address, count=count)
    )


@beta_tool
def list_functions(filter: str = "", path: str = "") -> str:
    """List the functions Ghidra found, largest first.

    Use this to get your bearings in a program before decompiling anything.
    Large functions are usually where the logic lives; tiny ones are often
    thunks or library stubs. If Aria has given a function a name before, it
    comes back as "aria_name" alongside Ghidra's own.

    The first call on a file is slow, because Ghidra analyses it. Later calls
    on the same file are fast, because the analysis is cached.

    Args:
        filter: only functions whose name contains this, case-insensitive.
        path: the file. Leave empty to use the file already open.
    """
    target = _resolve(path)
    return _emit(
        "list_functions",
        {"path": target, "filter": filter},
        ghidra_tools.list_functions(target, filter=filter or None),
    )


@beta_tool
def decompile_function(name_or_address: str, path: str = "") -> str:
    """Decompile a function to C-like source with Ghidra.

    This is the strongest tool available: it turns machine code back into
    something readable. Use it once you know which function matters, found
    through list_functions, an import, or a string reference.

    The output is reconstructed, not original source. Variable names like
    uVar1 and types like undefined8 are Ghidra's guesses, so describe what
    the code does rather than quoting those names as if they were meaningful.

    Args:
        name_or_address: a function name, or any address inside it.
        path: the file. Leave empty to use the file already open.
    """
    target = _resolve(path)
    return _emit(
        "decompile_function",
        {"path": target, "name_or_address": name_or_address},
        ghidra_tools.decompile_function(target, name_or_address),
    )


@beta_tool
def get_xrefs(address: str, path: str = "") -> str:
    """Find what calls or references an address.

    Cross-references answer "does this actually matter, and what triggers
    it". A check nothing reaches is dead code; a function called from twenty
    places is central.

    Args:
        address: the address to look up, e.g. "0x140001060".
        path: the file. Leave empty to use the file already open.
    """
    target = _resolve(path)
    return _emit(
        "get_xrefs",
        {"path": target, "address": address},
        ghidra_tools.get_xrefs(target, address),
    )


@beta_tool
def save_note(text: str, address: str = "") -> str:
    """Record a finding about this file so it survives between sessions.

    Save something when you work out what a function does, spot an anti-debug
    check, identify an algorithm, or reach a conclusion worth keeping. Notes
    are stored against the file's SHA-256, so they follow the file even if it
    is renamed or moved.

    Write the note for someone reading it cold in a month: say what you found
    and where, not "as discussed above".

    Args:
        text: the finding, in plain English.
        address: the address it concerns, e.g. "0x140001060". Optional.
    """
    sha = _active_sha()
    current = session_module.get_active()
    storage = get_storage()
    storage.remember_file(sha, current.path.name, str(current.path))
    try:
        note_id = storage.save_note(sha, text, address or None)
    except ValueError as exc:
        return _emit("save_note", {"text": text}, {"error": str(exc)})
    return _emit(
        "save_note",
        {"text": text, "address": address},
        {"saved": True, "note_id": note_id, "address": address or None},
    )


@beta_tool
def read_notes() -> str:
    """Read what you previously worked out about this file.

    Call this early on a file you may have seen before - it saves repeating
    analysis that is already done. Returns an empty list for a new file.
    """
    sha = _active_sha()
    storage = get_storage()
    notes = storage.read_notes(sha)
    renames = storage.read_renames(sha)
    return _emit(
        "read_notes",
        {},
        {"notes": notes, "renames": renames, "note_count": len(notes)},
    )


@beta_tool
def rename_function(address: str, new_name: str, reason: str = "") -> str:
    """Give a meaningful name to the function at an address.

    Use this once a function's purpose is clear: "check_password" tells the
    next reader far more than "sub_140001060". The name is stored against the
    file's SHA-256 and reapplied whenever the file is opened again.

    Renaming the same address twice replaces the earlier name.

    Args:
        address: the function's address, e.g. "0x140001060".
        new_name: the new name, in snake_case.
        reason: why this name - the evidence for it. Strongly encouraged.
    """
    sha = _active_sha()
    current = session_module.get_active()
    storage = get_storage()
    storage.remember_file(sha, current.path.name, str(current.path))
    previous = storage.name_for(sha, address)
    try:
        storage.save_rename(sha, address, new_name, old_name=previous, reason=reason or None)
    except ValueError as exc:
        return _emit("rename_function", {"address": address}, {"error": str(exc)})
    return _emit(
        "rename_function",
        {"address": address, "new_name": new_name, "reason": reason},
        {"renamed": True, "address": address, "new_name": new_name, "replaced": previous},
    )


# The tools handed to the Tool Runner. Order is deliberate and stable: the
# request is cached by prefix, and tools render before everything else, so
# shuffling this list would throw away the cache on every call.
CLAUDE_TOOLS = [
    file_info,
    pe_headers,
    list_imports,
    list_exports,
    find_strings,
    disassemble,
    list_functions,
    decompile_function,
    get_xrefs,
    read_notes,
    save_note,
    rename_function,
]

# Friendly labels for the "Aria is doing X" line the front-ends show.
TOOL_LABELS = {
    "file_info": "identifying the file",
    "pe_headers": "reading the PE headers",
    "list_imports": "reading the imports",
    "list_exports": "reading the exports",
    "find_strings": "searching the strings",
    "disassemble": "disassembling",
    "list_functions": "listing the functions",
    "decompile_function": "decompiling",
    "get_xrefs": "finding cross-references",
    "read_notes": "recalling earlier findings",
    "save_note": "saving a note",
    "rename_function": "naming a function",
}


def describe_call(name: str, arguments: dict[str, Any] | None = None) -> str:
    """A short phrase describing a tool call, for display."""
    label = TOOL_LABELS.get(name, name)
    if name == "find_strings" and arguments:
        needle = arguments.get("filter")
        if needle:
            return f'searching the strings for "{needle}"'
    if name == "disassemble" and arguments:
        where = arguments.get("address")
        if where:
            return f"disassembling {where}"
    if name == "decompile_function" and arguments:
        which = arguments.get("name_or_address")
        if which:
            return f"decompiling {which}"
    if name == "get_xrefs" and arguments:
        where = arguments.get("address")
        if where:
            return f"finding what references {where}"
    if name == "rename_function" and arguments:
        new_name = arguments.get("new_name")
        address = arguments.get("address")
        if new_name and address:
            return f"naming {address} → {new_name}"
    return label
