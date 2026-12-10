"""Ghidra: function listing, decompilation and cross-references.

Ghidra is a free, open-source decompiler from the NSA. It turns machine code
back into readable C-like source, which is the difference between "a loop at
0x140001067" and "a function that compares your input with a stored string".

Three facts shape this module:

* **Ghidra runs on a JVM, started once per process.** It cannot be restarted,
  so startup is done lazily and kept.
* **Analysis is slow the first time and fast afterwards**, because the results
  are written into a Ghidra project. Projects are cached per file, keyed by
  SHA-256, so re-opening a binary you have analysed before is quick.
* **The JVM is shared.** The web front-end serves requests on several threads,
  and JPype requires each one to attach before touching Java objects. All
  access is serialised behind a lock: analysis is CPU-bound anyway, and
  correctness matters more than overlapping two decompilations.

Everything here degrades gracefully. If Ghidra is not installed, the tools
return an error explaining how to install it, rather than failing obscurely.
"""

from __future__ import annotations

import hashlib
import os
import sys
import threading
from pathlib import Path
from typing import Any

from aria.config import settings
from aria.tools._common import error, resolve_target, truncate

# Ghidra's own minimum, from its GettingStarted.md. Worth naming in errors:
# an older JDK fails with an unhelpful non-zero exit from a launcher jar.
REQUIRED_JDK = 25

# One lock for all Ghidra work. See the module docstring.
_lock = threading.RLock()
_started = False

# The most recently opened program, kept so repeated questions about one file
# do not pay the open cost each time.
_open_program: dict[str, Any] = {}

INSTALL_HELP = """\
Ghidra is not configured, so decompilation is unavailable.

Aria still works without it: file_info, pe_headers, list_imports,
list_exports, find_strings and disassemble need no Ghidra.

To enable it:
  1. Install a JDK {jdk} or newer (Ghidra refuses older ones):
         winget install EclipseAdoptium.Temurin.{jdk}.JDK
  2. Download Ghidra from https://ghidra-sre.org and unzip it.
  3. Point Aria at it, e.g. in .env:
         ARIA_GHIDRA_PATH=D:\\Tools\\ghidra_12.2_PUBLIC
""".format(jdk=REQUIRED_JDK)


def ghidra_path() -> Path | None:
    """Where Ghidra is installed, if Aria knows."""
    if settings.ghidra_path and settings.ghidra_path.is_dir():
        return settings.ghidra_path

    import os

    from_env = os.environ.get("GHIDRA_INSTALL_DIR", "").strip()
    if from_env:
        candidate = Path(from_env)
        if candidate.is_dir():
            return candidate
    return None


def is_available() -> bool:
    """True if Ghidra could be used. Does not start the JVM."""
    if ghidra_path() is None:
        return False
    try:
        import pyghidra  # noqa: F401
    except ImportError:
        return False
    return True


def project_dir() -> Path:
    """Where Aria keeps its cached Ghidra projects.

    Deliberately not a dot-directory: Ghidra rejects any path element
    beginning with "." ("Path element starting with '.' is not permitted"),
    so the usual hidden-cache convention cannot be used here.
    """
    return settings.project_root / "ghidra_projects"


def _start() -> str | None:
    """Start the JVM once. Returns an error message, or None on success."""
    global _started
    if _started:
        return None

    install = ghidra_path()
    if install is None:
        return INSTALL_HELP

    try:
        import pyghidra
    except ImportError:
        return (
            "pyghidra is not installed. Install the copy bundled with your "
            "Ghidra, which is guaranteed to match it:\n"
            f"  pip install {install}/Ghidra/Features/PyGhidra/pypkg/dist/pyghidra-*.whl"
        )

    try:
        # Starting the JVM prints a wall of "Failed to add property
        # customizations ... Java slot is null" to stderr. It is harmless
        # JPype chatter and nothing can be done about it from here, but a
        # user running `aria decompile` should not have to scroll past it.
        import contextlib
        import io

        noise = io.StringIO()
        with contextlib.redirect_stderr(noise):
            pyghidra.start(install_dir=install)
    except Exception as exc:
        message = str(exc)
        if "unsupported java version" in message.lower():
            return (
                f"Ghidra rejected the Java version in JAVA_HOME. Ghidra 12 needs "
                f"JDK {REQUIRED_JDK} or newer.\n"
                f"  winget install EclipseAdoptium.Temurin.{REQUIRED_JDK}.JDK\n"
                f"then set JAVA_HOME to it.\n\nGhidra said: {message}"
            )
        return f"Could not start Ghidra: {exc.__class__.__name__}: {exc}"

    _started = True
    return None


def _file_key(target: Path) -> str:
    """A short, stable id for a file, used to name its cached project."""
    digest = hashlib.sha256()
    with target.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()[:16]


def _get_program(target: Path):
    """Open a file in Ghidra, reusing the cached project and open program.

    Returns (flat_api, error_message). The caller must hold the lock.
    """
    key = _file_key(target)
    if _open_program.get("key") == key:
        return _open_program["flat"], None

    _close_program()

    import pyghidra

    projects = project_dir()
    projects.mkdir(parents=True, exist_ok=True)

    try:
        # open_program is a context manager; entered manually so the program
        # stays open across several tool calls rather than being re-analysed
        # for each one.
        #
        # KNOWN DEBT: pyghidra 3.2 deprecates open_program in favour of
        # open_project + program_context/program_loader. It still works and
        # is verified against Ghidra 12.2; migrating is a follow-up, not
        # something to guess at now.
        import warnings

        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context = pyghidra.open_program(
                target,
                project_location=projects,
                project_name=f"aria_{key}",
                analyze=True,
            )
            flat = context.__enter__()
    except Exception as exc:
        message = str(exc)
        # A Ghidra project can only be open in one process at a time. Running
        # `aria functions` while `aria chat` holds the same file is an easy
        # mistake, and the raw Java message does not explain it.
        if "lock" in message.lower():
            return None, (
                f"That file's Ghidra project is already open in another Aria "
                f"process. Close the other one and try again.\n\n"
                f"(If nothing else is running, a stale lock may be left in "
                f"{project_dir()}; deleting that folder is safe - it only "
                f"means the next analysis runs from scratch.)\n\n"
                f"Ghidra said: {message}"
            )
        return None, f"Ghidra could not open {target.name}: {message}"

    _open_program.update({"key": key, "context": context, "flat": flat})
    return flat, None


def _close_program() -> None:
    """Close whatever program is open. The caller must hold the lock."""
    context = _open_program.get("context")
    if context is not None:
        try:
            context.__exit__(None, None, None)
        except Exception:
            pass
    _open_program.clear()


def close() -> None:
    """Release the open program. Safe to call at any time."""
    with _lock:
        _close_program()


def jvm_running() -> bool:
    """True if the JVM has been started in this process."""
    return _started


def finish_command(exit_code: int = 0) -> None:
    """End a command-line run that may have used Ghidra.

    JPype starts the JVM with non-daemon threads, so once Ghidra has been
    touched the interpreter never exits on its own: `aria decompile` would
    print its answer and then hang forever. jpype.shutdownJVM() is not a
    reliable escape either - it can block on those same threads.

    So when the JVM is up, flush and end the process outright. Everything
    Aria had to say has already been printed, and nothing is left to clean
    up that the operating system will not reclaim.

    Only for the CLI. A long-lived process - the web server, or a test run -
    must not call this.
    """
    if not _started:
        return  # Ghidra was never used; exit normally.

    close()
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(exit_code)


def _attach_thread() -> None:
    """JPype requires every thread touching Java to attach first."""
    try:
        import jpype

        if jpype.isJVMStarted() and not jpype.java.lang.Thread.isAttached():
            jpype.attachThreadToJVM()
    except Exception:
        # Older/newer JPype may not expose isAttached; attaching twice is
        # harmless, and a failure here surfaces on the next Java call anyway.
        pass


def _saved_names(target: Path) -> dict[str, str]:
    """Names Aria has given to addresses in this file, from its database."""
    from aria.storage import get_storage

    digest = hashlib.sha256()
    with target.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)

    return {
        entry["address"].lower(): entry["new_name"]
        for entry in get_storage().read_renames(digest.hexdigest())
    }


def list_functions(
    path: str | Path, filter: str | None = None, limit: int | None = None
) -> dict[str, Any]:
    """Every function Ghidra found, with addresses and sizes.

    Args:
        path: the binary.
        filter: only functions whose name contains this, case-insensitive.
        limit: maximum to return. Defaults to Aria's configured cap.
    """
    target, failure = resolve_target(path)
    if failure is not None:
        return failure

    with _lock:
        startup_error = _start()
        if startup_error:
            return error(startup_error)
        _attach_thread()

        flat, open_error = _get_program(target)
        if open_error:
            return error(open_error)

        try:
            program = flat.getCurrentProgram()
            renames = _saved_names(target)

            functions = []
            for function in program.getFunctionManager().getFunctions(True):
                name = str(function.getName())
                address = f"0x{function.getEntryPoint()}"
                entry = {
                    "name": name,
                    "address": address,
                    "size": int(function.getBody().getNumAddresses()),
                    "is_thunk": bool(function.isThunk()),
                    "is_external": bool(function.isExternal()),
                }
                # Surface the name Aria chose, without losing Ghidra's.
                given = renames.get(address.lower())
                if given:
                    entry["aria_name"] = given
                functions.append(entry)

            if filter:
                needle = filter.lower()
                functions = [
                    item
                    for item in functions
                    if needle in item["name"].lower()
                    or needle in item.get("aria_name", "").lower()
                ]

            # Biggest first: the large functions are usually the interesting
            # ones, and a cap should not hide them behind library stubs.
            functions.sort(key=lambda item: item["size"], reverse=True)

            cap = limit or settings.max_functions
            kept, truncated_flag, note = truncate(functions, cap, "functions")

            result: dict[str, Any] = {
                "path": str(target),
                "name": target.name,
                "filter": filter,
                "function_count": len(functions),
                "functions": kept,
                "truncated": truncated_flag,
            }
            if note:
                result["truncated_note"] = note
            return result
        except Exception as exc:
            return error(f"Could not list functions: {exc.__class__.__name__}: {exc}")


def _find_function(flat, program, name_or_address: str):
    """Locate a function by name or by address."""
    text = str(name_or_address).strip()

    # An address first, since that is unambiguous.
    looks_like_address = text.lower().startswith("0x") or all(
        character in "0123456789abcdefABCDEF" for character in text
    )
    if looks_like_address:
        try:
            address = flat.toAddr(text if text.lower().startswith("0x") else "0x" + text)
            function = program.getFunctionManager().getFunctionContaining(address)
            if function is not None:
                return function
        except Exception:
            pass

    lowered = text.lower()
    for function in program.getFunctionManager().getFunctions(True):
        if str(function.getName()).lower() == lowered:
            return function
    return None


def decompile_function(
    path: str | Path, name_or_address: str, timeout: int = 60
) -> dict[str, Any]:
    """Decompile one function to C-like source.

    Args:
        path: the binary.
        name_or_address: a function name, or an address inside it.
        timeout: seconds to allow. Large functions can take a while.
    """
    target, failure = resolve_target(path)
    if failure is not None:
        return failure

    with _lock:
        startup_error = _start()
        if startup_error:
            return error(startup_error)
        _attach_thread()

        flat, open_error = _get_program(target)
        if open_error:
            return error(open_error)

        try:
            from ghidra.app.decompiler import DecompInterface
            from ghidra.util.task import ConsoleTaskMonitor

            program = flat.getCurrentProgram()
            function = _find_function(flat, program, name_or_address)
            if function is None:
                return error(
                    f"No function called {name_or_address!r} in {target.name}. "
                    f"Use list_functions to see what is there."
                )

            interface = DecompInterface()
            try:
                interface.openProgram(program)
                results = interface.decompileFunction(
                    function, timeout, ConsoleTaskMonitor()
                )
                if not results.decompileCompleted():
                    return error(
                        f"Ghidra could not decompile {function.getName()}: "
                        f"{results.getErrorMessage()}"
                    )
                code = str(results.getDecompiledFunction().getC())
            finally:
                interface.dispose()

            lines = code.splitlines()
            cap = settings.max_decompile_lines
            shown = lines[:cap]

            address = f"0x{function.getEntryPoint()}"
            result: dict[str, Any] = {
                "path": str(target),
                "name": str(function.getName()),
                "address": address,
                "size": int(function.getBody().getNumAddresses()),
                "line_count": len(lines),
                "code": "\n".join(shown),
                "truncated": len(lines) > cap,
            }
            given = _saved_names(target).get(address.lower())
            if given:
                result["aria_name"] = given
            if result["truncated"]:
                result["truncated_note"] = (
                    f"Truncated: showing {cap} of {len(lines)} lines. Ask for a "
                    f"specific part, or raise ARIA_MAX_DECOMPILE_LINES."
                )
            return result
        except Exception as exc:
            return error(f"Could not decompile: {exc.__class__.__name__}: {exc}")


def get_xrefs(path: str | Path, address: str, limit: int = 100) -> dict[str, Any]:
    """Who calls or uses this address.

    Cross-references answer "what reaches this code", which is how you work
    out whether a check matters and what triggers it.
    """
    target, failure = resolve_target(path)
    if failure is not None:
        return failure

    with _lock:
        startup_error = _start()
        if startup_error:
            return error(startup_error)
        _attach_thread()

        flat, open_error = _get_program(target)
        if open_error:
            return error(open_error)

        try:
            program = flat.getCurrentProgram()
            text = str(address).strip()
            try:
                target_address = flat.toAddr(
                    text if text.lower().startswith("0x") else "0x" + text
                )
            except Exception:
                return error(f"Could not read {address!r} as an address.")
            if target_address is None:
                return error(f"{address} is not a valid address in {target.name}.")

            manager = program.getFunctionManager()
            references = []
            for reference in program.getReferenceManager().getReferencesTo(
                target_address
            ):
                source = reference.getFromAddress()
                containing = manager.getFunctionContaining(source)
                references.append(
                    {
                        "from": f"0x{source}",
                        "in_function": str(containing.getName()) if containing else None,
                        "type": str(reference.getReferenceType()),
                    }
                )

            kept, truncated_flag, note = truncate(references, limit, "references")
            containing = manager.getFunctionContaining(target_address)

            result: dict[str, Any] = {
                "path": str(target),
                "address": f"0x{target_address}",
                "in_function": str(containing.getName()) if containing else None,
                "reference_count": len(references),
                "references": kept,
                "truncated": truncated_flag,
            }
            if note:
                result["truncated_note"] = note
            if not references:
                result["note"] = (
                    "Nothing references this address. It may be an entry point, "
                    "reached only indirectly, or dead code."
                )
            return result
        except Exception as exc:
            return error(f"Could not read cross-references: {exc.__class__.__name__}: {exc}")
