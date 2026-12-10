"""Disassembly with capstone.

Quick, dependency-light, and available without Ghidra or a JVM. Where Ghidra
answers "what does this function do", capstone answers "what are the exact
instructions here" - which is what you want when checking a specific jump, a
comparison, or a patch.

Addresses are the fiddly part of reading a binary, so this module is strict
about them:

* a **VA** (virtual address) is what a debugger shows, e.g. 0x140001060;
* an **RVA** is the offset from the image base, e.g. 0x1060;
* a **file offset** is where the bytes actually sit on disk.

Callers give a VA or an RVA and never a file offset; the conversion happens
here, because getting it wrong silently disassembles the wrong bytes.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from aria.tools._common import error, resolve_target

# "[rip + 0x1234]" / "[rip - 0x20]" in capstone's operand text.
_RIP_RELATIVE = re.compile(r"rip\s*([+-])\s*(0x[0-9a-f]+)", re.IGNORECASE)

# How much of a referenced string to show inline.
_STRING_PREVIEW = 48

# How many instructions to return when the caller does not say.
DEFAULT_COUNT = 40
MAX_COUNT = 200

# PE machine -> (capstone arch, capstone mode) names, resolved lazily so
# importing this module does not require capstone.
_ARCH_BY_MACHINE = {
    0x014C: ("CS_ARCH_X86", "CS_MODE_32"),
    0x8664: ("CS_ARCH_X86", "CS_MODE_64"),
    0x01C0: ("CS_ARCH_ARM", "CS_MODE_ARM"),
    0x01C4: ("CS_ARCH_ARM", "CS_MODE_THUMB"),
    0xAA64: ("CS_ARCH_ARM64", "CS_MODE_ARM"),
}

# Instructions worth a word of explanation to someone learning.
_HINTS = {
    "call": "calls a function",
    "ret": "returns to the caller",
    "jmp": "jumps unconditionally",
    "je": "jumps if the last comparison was equal",
    "jz": "jumps if the result was zero",
    "jne": "jumps if the last comparison was not equal",
    "jnz": "jumps if the result was not zero",
    "test": "sets flags from a bitwise AND, usually a zero check",
    "cmp": "compares two values",
    "lea": "computes an address without reading memory",
    "nop": "does nothing",
    "int3": "breakpoint - often padding between functions",
}


def parse_address(value: str | int) -> int | None:
    """Accept 0x140001060, 140001060 or an int. None if unparseable."""
    if isinstance(value, int):
        return value
    text = str(value).strip().lower().replace("_", "")
    if not text:
        return None
    try:
        # Base 16 either way. An address written without 0x is still hex in
        # this trade, and reading it as decimal would point somewhere else
        # entirely - int("140001060") is a different place from 0x140001060.
        return int(text, 16)
    except ValueError:
        return None


def _describe(mnemonic: str) -> str | None:
    base = mnemonic.split()[0] if mnemonic else ""
    return _HINTS.get(base)


def _build_iat_map(pe, image_base: int) -> dict[int, str]:
    """Map each import's IAT slot address to "dll!function".

    Without this, every call to an imported function reads as
    `call qword ptr [rip + 0xf93]`, which says nothing. With it, the same
    instruction reads as a call to msvcrt.dll!printf.
    """
    mapping: dict[int, str] = {}
    try:
        import pefile

        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
        )
    except Exception:
        return mapping

    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        dll = entry.dll.decode("utf-8", "replace") if entry.dll else "?"
        for imported in entry.imports or []:
            if not imported.address:
                continue
            name = (
                imported.name.decode("utf-8", "replace")
                if imported.name
                else f"ordinal_{imported.ordinal}"
            )
            mapping[imported.address] = f"{dll}!{name}"
    return mapping


def _string_at(pe, data: bytes, rva: int) -> str | None:
    """A printable C string at this RVA, if there is one."""
    try:
        offset = pe.get_offset_from_rva(rva)
    except Exception:
        return None

    chunk = data[offset : offset + 200]
    if not chunk:
        return None

    # Tabs and newlines belong inside strings - "Access granted.\n" is a
    # string, and discarding it for ending in a newline loses exactly the
    # messages worth reading.
    def printable(byte: int) -> bool:
        return 0x20 <= byte <= 0x7E or byte in (0x09, 0x0A, 0x0D)

    # ASCII first, then UTF-16LE, which is how Windows stores most text.
    ascii_run = bytearray()
    for byte in chunk:
        if byte == 0 or not printable(byte):
            break
        ascii_run.append(byte)
    if len(ascii_run) >= 4:
        return ascii_run.decode("ascii")

    wide = bytearray()
    for index in range(0, len(chunk) - 1, 2):
        low, high = chunk[index], chunk[index + 1]
        if (low == 0 and high == 0) or high != 0 or not printable(low):
            break
        wide.append(low)
    if len(wide) >= 4:
        return wide.decode("ascii")

    return None


def _resolve_reference(
    instruction, pe, data: bytes, image_base: int, iat: dict[int, str]
) -> dict[str, Any] | None:
    """Work out what a rip-relative operand actually points at."""
    match = _RIP_RELATIVE.search(instruction.op_str or "")
    if match is None:
        return None

    sign, raw = match.groups()
    displacement = int(raw, 16) * (-1 if sign == "-" else 1)
    # rip holds the address of the *next* instruction.
    target_va = instruction.address + instruction.size + displacement
    target_rva = target_va - image_base

    reference: dict[str, Any] = {"target": hex(target_va)}

    imported = iat.get(target_va)
    if imported:
        reference["import"] = imported
        reference["summary"] = (
            f"calls {imported}" if instruction.mnemonic.startswith("call")
            else f"the address of {imported}"
        )
        return reference

    text = _string_at(pe, data, target_rva)
    if text is not None:
        # Escape control characters so a referenced string cannot break the
        # line it is displayed on.
        escaped = text.replace("\\", "\\\\").replace("\n", "\\n").replace(
            "\r", "\\r"
        ).replace("\t", "\\t")
        shown = escaped[:_STRING_PREVIEW] + (
            "..." if len(escaped) > _STRING_PREVIEW else ""
        )
        reference["string"] = shown
        reference["summary"] = f'points at "{shown}"'
        return reference

    reference["summary"] = f"refers to {hex(target_va)}"
    return reference


def disassemble(
    path: str | Path,
    address: str | int,
    count: int = DEFAULT_COUNT,
) -> dict[str, Any]:
    """Disassemble instructions at an address.

    Args:
        path: the binary.
        address: a VA (0x140001060) or an RVA (0x1060). Both are accepted;
            anything at or above the image base is read as a VA.
        count: how many instructions to return.

    Returns a dict with ``instructions``, each
    ``{"address": "0x...", "bytes": "48 83 ec 28", "mnemonic": "sub",
       "operands": "rsp, 0x28", "note": ...}``.
    """
    target, failure = resolve_target(path)
    if failure is not None:
        return failure

    wanted = parse_address(address)
    if wanted is None:
        return error(f"Could not read {address!r} as an address. Try 0x140001060.")

    count = max(1, min(int(count), MAX_COUNT))

    try:
        import capstone
    except ImportError:
        return error("capstone is not installed. Run: pip install -e .[dev]")
    try:
        import pefile
    except ImportError:
        return error("pefile is not installed. Run: pip install -e .[dev]")

    try:
        pe = pefile.PE(str(target), fast_load=True)
    except Exception as exc:
        return error(
            f"Disassembly currently needs a Windows PE file. {target.name} is not "
            f"one ({exc.__class__.__name__})."
        )

    try:
        image_base = pe.OPTIONAL_HEADER.ImageBase
        machine = pe.FILE_HEADER.Machine

        # Decide whether we were handed a VA or an RVA.
        if wanted >= image_base:
            rva = wanted - image_base
            given_as = "VA"
        else:
            rva = wanted
            given_as = "RVA"

        try:
            offset = pe.get_offset_from_rva(rva)
        except Exception:
            return error(
                f"Address {hex(wanted)} ({given_as}) is not inside any section of "
                f"{target.name}. Check the entry point with pe_headers."
            )

        arch_names = _ARCH_BY_MACHINE.get(machine)
        if arch_names is None:
            return error(
                f"No disassembler configured for machine type {hex(machine)}."
            )
        arch = getattr(capstone, arch_names[0])
        mode = getattr(capstone, arch_names[1])

        whole_file = target.read_bytes()
        # Read generously: x86 instructions are up to 15 bytes.
        data = whole_file[offset : offset + count * 16]
        if not data:
            return error(f"No bytes to read at {hex(wanted)}.")

        iat = _build_iat_map(pe, image_base)
        engine = capstone.Cs(arch, mode)
        start_va = image_base + rva

        instructions = []
        for instruction in engine.disasm(data, start_va, count):
            decoded = {
                "address": hex(instruction.address),
                "rva": hex(instruction.address - image_base),
                "bytes": " ".join(f"{byte:02x}" for byte in instruction.bytes),
                "mnemonic": instruction.mnemonic,
                "operands": instruction.op_str,
                "note": _describe(instruction.mnemonic),
            }
            reference = _resolve_reference(instruction, pe, whole_file, image_base, iat)
            if reference is not None:
                decoded["reference"] = reference
            instructions.append(decoded)

        if not instructions:
            return error(
                f"Nothing disassembled at {hex(wanted)}. The bytes there may be "
                f"data rather than code."
            )

        result = {
            "path": str(target),
            "name": target.name,
            "requested": hex(wanted),
            "interpreted_as": given_as,
            "start_address": instructions[0]["address"],
            "file_offset": hex(offset),
            "architecture": {0x8664: "x86-64", 0x014C: "x86", 0xAA64: "ARM64"}.get(
                machine, hex(machine)
            ),
            "count": len(instructions),
            "instructions": instructions,
            "truncated": len(instructions) == count,
        }
        if result["truncated"]:
            last = instructions[-1]["address"]
            result["truncated_note"] = (
                f"Stopped after {count} instructions, at {last}. "
                f"Ask again from there for more."
            )
    except Exception as exc:
        return error(f"Could not disassemble: {exc.__class__.__name__}: {exc}")
    finally:
        pe.close()

    return result
