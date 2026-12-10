"""Windows PE tools: headers, sections, imports, exports.

Built on ``pefile``, which is pure Python and reads the file without loading or
running it.

Imports are the single most useful early signal in a Windows binary: a program
that imports ``CryptEncrypt`` and ``WriteFile`` is doing something very
different from one that imports ``socket`` and ``send``. So ``list_imports``
groups by DLL and flags the functions that matter.
"""

from __future__ import annotations

import datetime as _dt
import math
from collections import Counter
from pathlib import Path
from typing import Any

from aria.config import settings
from aria.tools._common import error, resolve_target, truncate

# Subsystem values that matter in practice.
SUBSYSTEMS = {
    1: "native (driver)",
    2: "Windows GUI",
    3: "Windows console",
    7: "POSIX console",
    9: "Windows CE GUI",
    10: "EFI application",
    16: "Windows boot application",
}

# DLL characteristics worth naming, because they tell you about the defences.
DLL_CHARACTERISTICS = {
    0x0020: "HIGH_ENTROPY_VA (64-bit ASLR)",
    0x0040: "DYNAMIC_BASE (ASLR)",
    0x0080: "FORCE_INTEGRITY",
    0x0100: "NX_COMPAT (DEP)",
    0x0200: "NO_ISOLATION",
    0x0400: "NO_SEH",
    0x0800: "NO_BIND",
    0x1000: "APPCONTAINER",
    0x2000: "WDM_DRIVER",
    0x4000: "GUARD_CF (Control Flow Guard)",
    0x8000: "TERMINAL_SERVER_AWARE",
}

# Imported functions that hint at a capability. Substring match, lowercase.
# This is a deliberately small, readable starting point - not a detection
# engine. Everything here comes from public Win32 API documentation.
INTERESTING_IMPORTS = {
    "crypt": "cryptography",
    "hash": "hashing",
    "bcrypt": "cryptography",
    "socket": "networking",
    "connect": "networking",
    "send": "networking",
    "recv": "networking",
    "internet": "networking (WinINet)",
    "winhttp": "networking (WinHTTP)",
    "urldownload": "downloads a file",
    "createprocess": "starts other programs",
    "shellexecute": "starts other programs",
    "createremotethread": "code injection",
    "writeprocessmemory": "code injection",
    "virtualalloc": "allocates executable memory (packers, JIT, injection)",
    "virtualprotect": "changes memory permissions (packers, unpacking)",
    "loadlibrary": "loads DLLs at run time",
    "getprocaddress": "resolves functions at run time (dynamic imports)",
    "regopen": "reads the registry",
    "regset": "writes the registry",
    "createfile": "file access",
    "readfile": "file access",
    "writefile": "file access",
    "isdebuggerpresent": "anti-debugging check",
    "checkremotedebugger": "anti-debugging check",
    "outputdebugstring": "debug output (sometimes anti-debugging)",
    "queryperformancecounter": "timing (sometimes anti-debugging)",
    "gettickcount": "timing (sometimes anti-debugging)",
    "sleep": "delays execution",
    "messagebox": "shows a dialog to the user",
    "getusername": "reads the current user",
    "scanf": "reads input from the user",
    "gets": "reads input from the user",
    "strcmp": "compares strings (password or key checks)",
    "strncmp": "compares strings (password or key checks)",
    "memcmp": "compares memory (password or key checks)",
}


def _load_pe(path: str | Path, *, fast: bool = False):
    """Open a PE file with pefile, returning (pe, error_dict).

    ``fast=True`` skips directory parsing, for when only headers are needed.
    """
    target, failure = resolve_target(path)
    if failure is not None:
        return None, None, failure

    try:
        import pefile
    except ImportError:
        return None, None, error(
            "pefile is not installed. Run: pip install -e .[dev]"
        )

    try:
        pe = pefile.PE(str(target), fast_load=fast)
    except Exception as exc:
        # pefile raises PEFormatError for non-PE input, and other exceptions on
        # malformed files. Either way, say so plainly instead of raising.
        return None, None, error(
            f"Not a readable Windows PE file: {target.name} ({exc.__class__.__name__}: {exc})"
        )

    return pe, target, None


def _section_entropy(data: bytes) -> float:
    """Shannon entropy of one section's raw bytes."""
    if not data:
        return 0.0
    histogram = Counter(data)
    total = len(data)
    entropy = 0.0
    for count in histogram.values():
        probability = count / total
        entropy -= probability * math.log2(probability)
    return entropy


def _decode(value) -> str:
    """pefile hands back bytes for names; make them printable strings."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").rstrip("\x00")
    return str(value)


def pe_headers(path: str | Path) -> dict[str, Any]:
    """Compile time, subsystem, entry point and sections (with entropy).

    The section table is where packing shows up: a tiny ``.text`` with a huge
    high-entropy section next to it is the classic shape of a packed binary.
    """
    pe, target, failure = _load_pe(path)
    if failure is not None:
        return failure

    try:
        optional = pe.OPTIONAL_HEADER
        coff = pe.FILE_HEADER

        timestamp = coff.TimeDateStamp
        try:
            compiled = _dt.datetime.fromtimestamp(timestamp, _dt.UTC).strftime(
                "%Y-%m-%d %H:%M:%S UTC"
            )
        except (OverflowError, OSError, ValueError):
            compiled = "unreadable"

        # Do not state the compile time as fact. Under reproducible builds -
        # which Microsoft and modern toolchains use - TimeDateStamp holds a
        # hash of the build inputs rather than a date, which is why system
        # DLLs often claim to be from the future. It is also trivially forged.
        compile_time_note = None
        if timestamp == 0:
            compile_time_note = "Timestamp is zero - stripped, or a reproducible build."
        elif timestamp > int(_dt.datetime.now(_dt.UTC).timestamp()):
            compile_time_note = (
                "This date is in the future, so it is almost certainly not a build "
                "date: with reproducible builds the field holds a hash of the build "
                "inputs instead. Treat it as a build fingerprint, not a time."
            )
        elif timestamp < 631152000:  # before 1990 - no real PE is this old
            compile_time_note = (
                "This date is implausibly early, so the field has probably been "
                "stripped or tampered with."
            )

        # Flags that describe the binary's defences.
        characteristics = [
            name
            for bit, name in DLL_CHARACTERISTICS.items()
            if optional.DllCharacteristics & bit
        ]

        sections = []
        for section in pe.sections:
            raw = section.get_data()
            entropy = _section_entropy(raw)
            sections.append(
                {
                    "name": _decode(section.Name),
                    "virtual_address": hex(optional.ImageBase + section.VirtualAddress),
                    "rva": hex(section.VirtualAddress),
                    "virtual_size": section.Misc_VirtualSize,
                    "raw_size": section.SizeOfRawData,
                    "entropy": round(entropy, 3),
                    "executable": bool(section.Characteristics & 0x20000000),
                    "writable": bool(section.Characteristics & 0x80000000),
                    "readable": bool(section.Characteristics & 0x40000000),
                }
            )

        entry_rva = optional.AddressOfEntryPoint
        result = {
            "path": str(target),
            "name": target.name,
            "machine": hex(coff.Machine),
            "is_dll": bool(coff.Characteristics & 0x2000),
            "is_64bit": optional.Magic == 0x20B,
            "compile_time": compiled,
            "compile_timestamp": timestamp,
            "compile_time_note": compile_time_note,
            "subsystem": SUBSYSTEMS.get(optional.Subsystem, f"unknown ({optional.Subsystem})"),
            "image_base": hex(optional.ImageBase),
            "entry_point_rva": hex(entry_rva),
            # The address you would actually look at in a disassembler.
            "entry_point_va": hex(optional.ImageBase + entry_rva),
            "size_of_image": optional.SizeOfImage,
            "dll_characteristics": characteristics,
            "section_count": len(sections),
            "sections": sections,
        }
    except Exception as exc:
        return error(f"Could not read PE headers: {exc.__class__.__name__}: {exc}")
    finally:
        pe.close()

    return result


def _flag_interesting(function_name: str) -> str | None:
    """Return a note if this imported function hints at a capability."""
    lowered = function_name.lower()
    for needle, meaning in INTERESTING_IMPORTS.items():
        if needle in lowered:
            return meaning
    return None


def list_imports(path: str | Path) -> dict[str, Any]:
    """DLLs and functions this binary imports, grouped by DLL.

    Also returns a ``capabilities`` summary: the plain-English meanings of the
    notable imports, deduplicated. That is usually the fastest way to guess
    what a program does.
    """
    pe, target, failure = _load_pe(path)
    if failure is not None:
        return failure

    try:
        import pefile

        try:
            pe.parse_data_directories(
                directories=[
                    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
                ]
            )
        except Exception:
            pass  # already parsed, or nothing to parse

        groups: list[dict[str, Any]] = []
        capabilities: dict[str, None] = {}  # dict preserves order, acts as a set
        total_functions = 0

        entries = list(getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or [])
        delay_entries = list(getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", []) or [])

        for entry, delayed in [(e, False) for e in entries] + [
            (e, True) for e in delay_entries
        ]:
            dll_name = _decode(entry.dll)
            functions = []
            for imp in entry.imports or []:
                if imp.name:
                    function_name = _decode(imp.name)
                else:
                    # Imported by ordinal - no name in the file.
                    function_name = f"ordinal_{imp.ordinal}"
                note = _flag_interesting(function_name)
                if note:
                    capabilities[note] = None
                functions.append(
                    {
                        "name": function_name,
                        "address": hex(imp.address) if imp.address else None,
                        "note": note,
                    }
                )
                total_functions += 1

            groups.append(
                {
                    "dll": dll_name,
                    "delay_loaded": delayed,
                    "function_count": len(functions),
                    "functions": functions,
                }
            )

        if not groups:
            return {
                "path": str(target),
                "name": target.name,
                "dll_count": 0,
                "function_count": 0,
                "imports": [],
                "capabilities": [],
                "truncated": False,
                "note": (
                    "No import table found. That is unusual for a normal program - "
                    "it can mean the binary is packed and resolves imports at run "
                    "time, or that it is a driver or a .NET assembly."
                ),
            }

        # Cap the total number of functions reported, spending the budget
        # across DLLs rather than dropping whole DLLs.
        budget = settings.max_imports
        truncated = total_functions > budget
        if truncated:
            spent = 0
            for group in groups:
                if spent >= budget:
                    group["functions"] = []
                    continue
                remaining = budget - spent
                kept = group["functions"][:remaining]
                spent += len(kept)
                group["functions"] = kept

        result: dict[str, Any] = {
            "path": str(target),
            "name": target.name,
            "dll_count": len(groups),
            "function_count": total_functions,
            "imports": groups,
            "capabilities": list(capabilities),
            "truncated": truncated,
        }
        if truncated:
            result["truncated_note"] = (
                f"Truncated: showing {budget} of {total_functions} imported "
                f"functions. Ask about a specific DLL for the rest."
            )
    except Exception as exc:
        return error(f"Could not read imports: {exc.__class__.__name__}: {exc}")
    finally:
        pe.close()

    return result


def list_exports(path: str | Path) -> dict[str, Any]:
    """Functions this binary exports (the normal case is a DLL)."""
    pe, target, failure = _load_pe(path)
    if failure is not None:
        return failure

    try:
        import pefile

        try:
            pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]]
            )
        except Exception:
            pass

        directory = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
        if directory is None:
            return {
                "path": str(target),
                "name": target.name,
                "export_count": 0,
                "exports": [],
                "truncated": False,
                "note": (
                    "No export table. Normal for an .exe; for a .dll it means "
                    "the DLL exports nothing by name."
                ),
            }

        image_base = pe.OPTIONAL_HEADER.ImageBase
        exports = []
        for symbol in directory.symbols:
            exports.append(
                {
                    "name": _decode(symbol.name) or f"ordinal_{symbol.ordinal}",
                    "ordinal": symbol.ordinal,
                    "rva": hex(symbol.address) if symbol.address else None,
                    "address": hex(image_base + symbol.address) if symbol.address else None,
                    "forwarder": _decode(symbol.forwarder) or None,
                }
            )

        kept, truncated, note = truncate(exports, settings.max_functions, "exports")

        result: dict[str, Any] = {
            "path": str(target),
            "name": target.name,
            # pefile exposes the DLL's own recorded name as `name` (bytes);
            # `struct.Name` is only the RVA that points at it.
            "dll_name": _decode(getattr(directory, "name", None)) or None,
            "export_count": len(exports),
            "exports": kept,
            "truncated": truncated,
        }
        if note:
            result["truncated_note"] = note
    except Exception as exc:
        return error(f"Could not read exports: {exc.__class__.__name__}: {exc}")
    finally:
        pe.close()

    return result
