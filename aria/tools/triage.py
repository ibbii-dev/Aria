"""First-look triage: what *is* this file?

This is the tool Aria always calls first. It answers the cheap questions -
size, hashes, file format, architecture, how random the bytes look - using
nothing but a read of the file.

Format detection is done from magic bytes here rather than handed to a library,
so it works on truncated files, firmware blobs and things that are not
executables at all. ``lief`` is used only as optional enrichment, guarded by
try/except, so a lief version change can never break triage.
"""

from __future__ import annotations

import hashlib
import math
from collections import Counter
from pathlib import Path
from typing import Any

from aria.tools._common import error, human_size, resolve_target

# Read in chunks so a large file never lands in memory all at once.
CHUNK = 1024 * 1024

# ELF e_machine -> human name (the common ones).
ELF_MACHINES = {
    0x03: "x86",
    0x28: "ARM",
    0x3E: "x86-64",
    0xB7: "ARM64 (AArch64)",
    0xF3: "RISC-V",
    0x08: "MIPS",
    0x16: "PowerPC64",
}

# PE IMAGE_FILE_MACHINE_* -> human name.
PE_MACHINES = {
    0x014C: "x86 (i386)",
    0x8664: "x86-64 (AMD64)",
    0x01C0: "ARM",
    0x01C4: "ARMv7 (Thumb-2)",
    0xAA64: "ARM64 (AArch64)",
    0x0200: "Itanium (IA64)",
}

# Mach-O magics.
MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce": ("Mach-O", "32-bit, big endian"),
    b"\xce\xfa\xed\xfe": ("Mach-O", "32-bit, little endian"),
    b"\xfe\xed\xfa\xcf": ("Mach-O", "64-bit, big endian"),
    b"\xcf\xfa\xed\xfe": ("Mach-O", "64-bit, little endian"),
    b"\xca\xfe\xba\xbe": ("Mach-O FAT", "universal binary"),
}


def _hash_and_entropy(target: Path) -> tuple[dict[str, str], float, Counter]:
    """One pass over the file: MD5, SHA-256 and a byte histogram."""
    md5 = hashlib.md5()
    sha256 = hashlib.sha256()
    histogram: Counter = Counter()

    with target.open("rb") as handle:
        while chunk := handle.read(CHUNK):
            md5.update(chunk)
            sha256.update(chunk)
            histogram.update(chunk)

    return (
        {"md5": md5.hexdigest(), "sha256": sha256.hexdigest()},
        shannon_entropy(histogram),
        histogram,
    )


def shannon_entropy(histogram: Counter) -> float:
    """Shannon entropy in bits per byte, 0.0 (uniform) to 8.0 (random).

    Rules of thumb: English text and code land around 4-6; packed, compressed
    or encrypted data sits above 7.2.
    """
    total = sum(histogram.values())
    if total == 0:
        return 0.0
    entropy = 0.0
    for count in histogram.values():
        probability = count / total
        entropy -= probability * math.log2(probability)
    return entropy


def describe_entropy(entropy: float, *, is_executable: bool = True) -> str:
    """A plain-English reading of an entropy value.

    The reading depends on what the file is. 5.0 bits per byte is unremarkable
    for a compiled program and equally unremarkable for English prose, so the
    description must not call a Markdown file "typical for a compiled
    program" - Aria would repeat that as a finding.
    """
    if entropy < 1.0:
        return "almost all one byte value - padding, or a sparse blob"
    if entropy < 4.5:
        return "low - mostly text, tables or padding"
    if entropy < 6.5:
        if is_executable:
            return "typical for an ordinary compiled program"
        return "mid-range - ordinary text, markup or mixed data"
    if entropy < 7.2:
        return "high - lots of compressed or packed data mixed in"
    return "very high - likely packed, compressed or encrypted"


def _detect_format(head: bytes, target: Path) -> dict[str, Any]:
    """Work out the file format and architecture from the first bytes."""
    result: dict[str, Any] = {
        "format": "unknown",
        "format_detail": None,
        "architecture": "unknown",
        "bits": None,
        "endianness": None,
        "is_executable_format": False,
    }

    # --- Windows PE (.exe, .dll, .sys) ---
    if head[:2] == b"MZ":
        result["format"] = "DOS/MZ"
        result["is_executable_format"] = True
        # e_lfanew at 0x3c points at the PE header.
        if len(head) >= 0x40:
            pe_offset = int.from_bytes(head[0x3C:0x40], "little")
            try:
                with target.open("rb") as handle:
                    handle.seek(pe_offset)
                    pe_head = handle.read(26)
            except OSError:
                pe_head = b""

            if pe_head[:4] == b"PE\0\0" and len(pe_head) >= 26:
                machine = int.from_bytes(pe_head[4:6], "little")
                optional_magic = int.from_bytes(pe_head[24:26], "little")
                is_64 = optional_magic == 0x20B
                result["format"] = "PE32+" if is_64 else "PE32"
                result["format_detail"] = "Windows executable (PE)"
                result["bits"] = 64 if is_64 else 32
                result["endianness"] = "little"
                result["architecture"] = PE_MACHINES.get(machine, f"unknown (0x{machine:04x})")
            else:
                result["format_detail"] = "MS-DOS executable, no PE header found"
        return result

    # --- Linux / Unix ELF (.so, .elf, most firmware) ---
    if head[:4] == b"\x7fELF":
        result["format"] = "ELF"
        result["is_executable_format"] = True
        if len(head) >= 20:
            ei_class = head[4]
            ei_data = head[5]
            result["bits"] = {1: 32, 2: 64}.get(ei_class)
            result["endianness"] = {1: "little", 2: "big"}.get(ei_data)
            byteorder = "big" if ei_data == 2 else "little"
            machine = int.from_bytes(head[18:20], byteorder)
            result["architecture"] = ELF_MACHINES.get(machine, f"unknown (0x{machine:04x})")
            result["format_detail"] = f"ELF{result['bits'] or '?'}"
        return result

    # --- macOS Mach-O ---
    if head[:4] in MACHO_MAGICS:
        fmt, detail = MACHO_MAGICS[head[:4]]
        result["format"] = fmt
        result["format_detail"] = detail
        result["is_executable_format"] = True
        result["bits"] = 64 if "64" in detail else (32 if "32" in detail else None)
        return result

    # --- a few common non-executables, so Aria can say so plainly ---
    if head[:2] == b"PK":
        result["format"] = "ZIP archive"
        result["format_detail"] = "could be a .jar/.apk/.zip - not a native binary"
    elif head[:4] == b"%PDF":
        result["format"] = "PDF document"
    elif head[:2] == b"\x1f\x8b":
        result["format"] = "gzip data"
    elif head[:4] == b"dex\n":
        result["format"] = "Android DEX"
        result["format_detail"] = "Dalvik bytecode - needs APK support (Phase 5)"

    return result


def _lief_enrichment(target: Path) -> dict[str, Any]:
    """Optional extras from lief. Never allowed to break triage."""
    try:
        import lief
    except Exception:
        return {}

    try:
        lief.logging.disable()  # keep lief quiet on malformed input
    except Exception:
        pass

    try:
        binary = lief.parse(str(target))
    except Exception:
        return {}

    if binary is None:
        return {}

    extras: dict[str, Any] = {}
    try:
        extras["lief_format"] = str(binary.format).split(".")[-1]
        extras["entrypoint"] = hex(binary.entrypoint)
        extras["section_count"] = len(binary.sections)
    except Exception:
        return {k: v for k, v in extras.items()}

    return extras


def file_info(path: str | Path) -> dict[str, Any]:
    """Identify a file: size, hashes, format, architecture, entropy.

    This is Aria's first call on any new file. It never runs the program.

    Returns a dict with ``error`` set if the file cannot be read.
    """
    target, failure = resolve_target(path)
    if failure is not None:
        return failure

    try:
        with target.open("rb") as handle:
            head = handle.read(4096)
    except OSError as exc:
        return error(f"Could not read {target}: {exc}")

    try:
        hashes, entropy, _histogram = _hash_and_entropy(target)
    except OSError as exc:
        return error(f"Could not hash {target}: {exc}")

    size = target.stat().st_size
    detected = _detect_format(head, target)

    result: dict[str, Any] = {
        "path": str(target),
        "name": target.name,
        "size_bytes": size,
        "size_human": human_size(size),
        "md5": hashes["md5"],
        "sha256": hashes["sha256"],
        "entropy": round(entropy, 3),
        "entropy_note": describe_entropy(
            entropy, is_executable=detected["is_executable_format"]
        ),
        **detected,
    }
    result.update(_lief_enrichment(target))
    return result
