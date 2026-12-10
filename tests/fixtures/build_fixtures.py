"""Build the small, harmless test binaries Aria's tests run against.

Why build them instead of shipping them?

* No compiler is needed - this writes the PE bytes directly. (The machine this
  was developed on had no C compiler at all.)
* Nothing binary gets committed to git.
* The contents are known exactly, so tests can assert on real values instead
  of whatever a system DLL happens to contain this month.

Two fixtures are produced:

``pwcheck.exe``
    A 64-bit console program with a hand-assembled password-check function,
    imports from kernel32.dll and msvcrt.dll, and recognisable strings
    (including the password). This is the "crackme" Aria learns on.

``tinylib.dll``
    A 64-bit DLL that exports two functions by name, for the exports tool.

These files are structurally valid PE binaries that parse correctly in pefile,
lief and Ghidra. They are *not* meant to be run, and Aria never runs anything.
"""

from __future__ import annotations

import struct
from pathlib import Path

# ---------------------------------------------------------------------------
# Layout constants
# ---------------------------------------------------------------------------
IMAGE_BASE = 0x140000000
SECTION_ALIGNMENT = 0x1000
FILE_ALIGNMENT = 0x200

TEXT_RVA = 0x1000
RDATA_RVA = 0x2000
EDATA_RVA = 0x3000

# A fixed timestamp, so `pe_headers` tests can assert an exact compile time.
# 1700000000 = 2023-11-14 22:13:20 UTC.
TIMESTAMP = 1700000000

# The password the fixture checks against. Tests look for this string.
PASSWORD = b"s3cr3t_p4ssw0rd"

# A marker string, so strings tests have something unmistakable to find.
MARKER = b"ARIA_FIXTURE_v1"

MACHINE_AMD64 = 0x8664
SUBSYSTEM_CONSOLE = 3
MAGIC_PE32PLUS = 0x20B

CHAR_EXECUTABLE_IMAGE = 0x0002
CHAR_LARGE_ADDRESS_AWARE = 0x0020
CHAR_DLL = 0x2000

SCN_CODE = 0x60000020  # code | execute | read
SCN_RDATA = 0x40000040  # initialised data | read

DLL_CHARACTERISTICS = 0x8160  # HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | TS_AWARE


def _align(value: int, alignment: int) -> int:
    """Round value up to the next multiple of alignment."""
    remainder = value % alignment
    return value if remainder == 0 else value + (alignment - remainder)


# ---------------------------------------------------------------------------
# .rdata builder - strings and the import tables
# ---------------------------------------------------------------------------
class RData:
    """Accumulates read-only data and hands back the RVA of each piece."""

    def __init__(self, base_rva: int) -> None:
        self.base_rva = base_rva
        self.buf = bytearray()

    def add(self, data: bytes, align: int = 1) -> int:
        while len(self.buf) % align:
            self.buf.append(0)
        rva = self.base_rva + len(self.buf)
        self.buf.extend(data)
        return rva

    def add_cstring(self, text: bytes) -> int:
        return self.add(text + b"\x00")

    @property
    def end_rva(self) -> int:
        return self.base_rva + len(self.buf)


def _add_imports(
    rdata: RData, dlls: dict[str, list[str]]
) -> tuple[int, int, int, int, dict[tuple[str, str], int]]:
    """Write import tables into .rdata.

    Returns (descriptor_rva, descriptor_size, iat_rva, iat_size, slots) where
    ``slots[(dll, function)]`` is the RVA of that function's IAT entry - the
    address a ``call [rip+disp]`` instruction targets.
    """
    # 1. IMAGE_IMPORT_BY_NAME blobs: a 2-byte hint then the name.
    name_rvas: dict[tuple[str, str], int] = {}
    for dll, functions in dlls.items():
        for function in functions:
            name_rvas[(dll, function)] = rdata.add(
                struct.pack("<H", 0) + function.encode() + b"\x00", align=2
            )

    # 2. The DLL name strings.
    dll_name_rvas = {dll: rdata.add_cstring(dll.encode()) for dll in dlls}

    # 3. Import Lookup Tables (one null-terminated array of RVAs per DLL).
    ilt_rvas: dict[str, int] = {}
    for dll, functions in dlls.items():
        payload = b"".join(
            struct.pack("<Q", name_rvas[(dll, f)]) for f in functions
        ) + struct.pack("<Q", 0)
        ilt_rvas[dll] = rdata.add(payload, align=8)

    # 4. Import Address Tables, laid out back to back so they form one region.
    iat_rvas: dict[str, int] = {}
    slots: dict[tuple[str, str], int] = {}
    iat_start: int | None = None
    for dll, functions in dlls.items():
        payload = b"".join(
            struct.pack("<Q", name_rvas[(dll, f)]) for f in functions
        ) + struct.pack("<Q", 0)
        start = rdata.add(payload, align=8)
        iat_rvas[dll] = start
        if iat_start is None:
            iat_start = start
        for index, function in enumerate(functions):
            slots[(dll, function)] = start + 8 * index
    iat_size = rdata.end_rva - (iat_start or rdata.end_rva)

    # 5. The import descriptor table, terminated by a zeroed entry.
    descriptors = b""
    for dll in dlls:
        descriptors += struct.pack(
            "<IIIII",
            ilt_rvas[dll],      # OriginalFirstThunk
            0,                  # TimeDateStamp
            0,                  # ForwarderChain
            dll_name_rvas[dll], # Name
            iat_rvas[dll],      # FirstThunk (the IAT)
        )
    descriptors += b"\x00" * 20
    descriptor_rva = rdata.add(descriptors, align=4)

    return descriptor_rva, len(descriptors), iat_start or 0, iat_size, slots


# ---------------------------------------------------------------------------
# A very small x86-64 assembler - just enough for the fixture
# ---------------------------------------------------------------------------
class Asm:
    """Emits machine code, resolving labels and rip-relative references.

    Two passes: instructions are emitted with zeroed displacements and a note
    of what each one points at, then ``finish`` patches them all once every
    label offset is known.
    """

    def __init__(self, base_rva: int) -> None:
        self.base_rva = base_rva
        self.buf = bytearray()
        self.labels: dict[str, int] = {}
        self.fixups: list[tuple[str, int, object]] = []

    def label(self, name: str) -> None:
        self.labels[name] = len(self.buf)

    def db(self, *values: int) -> None:
        self.buf.extend(values)

    def rip(self, opcode: tuple[int, ...], target_rva: int) -> None:
        """An instruction whose operand is [rip + disp32], e.g. lea / call."""
        self.buf.extend(opcode)
        self.fixups.append(("rip", len(self.buf), target_rva))
        self.buf.extend(b"\x00" * 4)

    def jump8(self, opcode: tuple[int, ...], label: str) -> None:
        """A short jump (jmp/je/jne) with a signed 8-bit displacement."""
        self.buf.extend(opcode)
        self.fixups.append(("rel8", len(self.buf), label))
        self.buf.append(0)

    def call(self, label: str) -> None:
        """A direct near call with a signed 32-bit displacement."""
        self.buf.append(0xE8)
        self.fixups.append(("rel32", len(self.buf), label))
        self.buf.extend(b"\x00" * 4)

    def finish(self) -> bytes:
        for kind, offset, target in self.fixups:
            if kind == "rip":
                # rip points at the instruction *after* the displacement.
                displacement = int(target) - (self.base_rva + offset + 4)
                struct.pack_into("<i", self.buf, offset, displacement)
            elif kind == "rel8":
                displacement = self.labels[str(target)] - (offset + 1)
                if not -128 <= displacement <= 127:
                    raise ValueError(f"short jump to {target!r} is out of range")
                struct.pack_into("<b", self.buf, offset, displacement)
            elif kind == "rel32":
                displacement = self.labels[str(target)] - (offset + 4)
                struct.pack_into("<i", self.buf, offset, displacement)
        return bytes(self.buf)


IMPORTS = {
    "kernel32.dll": ["ExitProcess", "GetStdHandle", "ReadFile", "WriteFile"],
    "msvcrt.dll": ["printf", "scanf", "strcmp"],
}


def _build_rdata() -> tuple[RData, dict[str, int], dict[tuple[str, str], int], tuple]:
    """Lay out .rdata first, so code can reference concrete RVAs."""
    rdata = RData(RDATA_RVA)

    strings = {
        "prompt": rdata.add_cstring(b"Enter password: "),
        "format": rdata.add_cstring(b"%15s"),
        "password": rdata.add_cstring(PASSWORD),
        "granted": rdata.add_cstring(b"Access granted.\n"),
        "denied": rdata.add_cstring(b"Access denied.\n"),
        "marker": rdata.add_cstring(MARKER),
        "url": rdata.add_cstring(b"https://example.invalid/aria/license-check"),
        "regkey": rdata.add_cstring(b"SOFTWARE\\Aria\\Fixture\\LicenseKey"),
        "path": rdata.add_cstring(b"C:\\Users\\Public\\aria_fixture.log"),
        # A UTF-16LE string, so the wide-string scan has a target.
        "wide": rdata.add("WideStringMarker".encode("utf-16-le") + b"\x00\x00"),
        # An input buffer lives in .rdata here. A real compiler would put it in
        # .data; for static analysis it makes no difference, and it keeps the
        # fixture to two sections.
        "input": rdata.add(b"\x00" * 32, align=16),
    }

    import_info = _add_imports(rdata, IMPORTS)
    slots = import_info[4]
    return rdata, strings, slots, import_info


def _assemble_text(strings: dict[str, int], slots: dict[tuple[str, str], int]) -> Asm:
    """The fixture's code: a main that calls a password-check function.

    check_password compares its argument with the stored password one byte at a
    time and returns 1 on a match, 0 otherwise - the classic crackme shape, and
    something Aria should be able to explain from the decompilation in Phase 3.
    """
    asm = Asm(TEXT_RVA)

    # ---- entry / main ----
    asm.label("entry")
    asm.db(0x48, 0x83, 0xEC, 0x28)                       # sub  rsp, 0x28
    asm.rip((0x48, 0x8D, 0x0D), strings["prompt"])       # lea  rcx, [prompt]
    asm.rip((0xFF, 0x15), slots[("msvcrt.dll", "printf")])   # call [printf]
    asm.rip((0x48, 0x8D, 0x0D), strings["format"])       # lea  rcx, [format]
    asm.rip((0x48, 0x8D, 0x15), strings["input"])        # lea  rdx, [input]
    asm.rip((0xFF, 0x15), slots[("msvcrt.dll", "scanf")])    # call [scanf]
    asm.rip((0x48, 0x8D, 0x0D), strings["input"])        # lea  rcx, [input]
    asm.call("check_password")                           # call check_password
    asm.db(0x85, 0xC0)                                   # test eax, eax
    asm.jump8((0x74,), "denied")                         # je   denied
    asm.rip((0x48, 0x8D, 0x0D), strings["granted"])      # lea  rcx, [granted]
    asm.rip((0xFF, 0x15), slots[("msvcrt.dll", "printf")])   # call [printf]
    asm.jump8((0xEB,), "done")                           # jmp  done
    asm.label("denied")
    asm.rip((0x48, 0x8D, 0x0D), strings["denied"])       # lea  rcx, [denied]
    asm.rip((0xFF, 0x15), slots[("msvcrt.dll", "printf")])   # call [printf]
    asm.label("done")
    asm.db(0x31, 0xC9)                                   # xor  ecx, ecx
    asm.rip((0xFF, 0x15), slots[("kernel32.dll", "ExitProcess")])  # call [ExitProcess]
    asm.db(0x48, 0x83, 0xC4, 0x28)                       # add  rsp, 0x28
    asm.db(0xC3)                                         # ret

    # ---- check_password(rcx = candidate) -> eax ----
    asm.label("check_password")
    asm.rip((0x48, 0x8D, 0x15), strings["password"])     # lea  rdx, [password]
    asm.db(0x31, 0xC0)                                   # xor  eax, eax
    asm.label("compare_loop")
    asm.db(0x44, 0x8A, 0x04, 0x01)                       # mov  r8b, [rcx+rax]
    asm.db(0x44, 0x8A, 0x0C, 0x02)                       # mov  r9b, [rdx+rax]
    asm.db(0x45, 0x38, 0xC8)                             # cmp  r8b, r9b
    asm.jump8((0x75,), "mismatch")                       # jne  mismatch
    asm.db(0x45, 0x84, 0xC0)                             # test r8b, r8b
    asm.jump8((0x74,), "match")                          # je   match
    asm.db(0x48, 0xFF, 0xC0)                             # inc  rax
    asm.jump8((0xEB,), "compare_loop")                   # jmp  compare_loop
    asm.label("mismatch")
    asm.db(0x31, 0xC0)                                   # xor  eax, eax
    asm.db(0xC3)                                         # ret
    asm.label("match")
    asm.db(0xB8, 0x01, 0x00, 0x00, 0x00)                 # mov  eax, 1
    asm.db(0xC3)                                         # ret

    # ---- a DllMain-shaped stub, used as the DLL's entry point ----
    asm.label("dll_main")
    asm.db(0xB8, 0x01, 0x00, 0x00, 0x00)                 # mov  eax, 1
    asm.db(0xC3)                                         # ret

    return asm


def _build_exports(
    dll_name: str, exports: list[tuple[str, str]], labels: dict[str, int]
) -> bytes:
    """Build an .edata section holding one export directory.

    ``exports`` is a list of (exported_name, code_label). Names must end up
    sorted, because the Windows loader binary-searches the name table.
    """
    exports = sorted(exports, key=lambda pair: pair[0])
    buf = bytearray(b"\x00" * 40)  # the directory itself, filled in at the end

    def add(data: bytes, align: int = 1) -> int:
        while len(buf) % align:
            buf.append(0)
        rva = EDATA_RVA + len(buf)
        buf.extend(data)
        return rva

    functions_rva = add(
        b"".join(struct.pack("<I", TEXT_RVA + labels[label]) for _, label in exports),
        align=4,
    )
    name_string_rvas = [add(name.encode() + b"\x00") for name, _ in exports]
    names_rva = add(b"".join(struct.pack("<I", rva) for rva in name_string_rvas), align=4)
    ordinals_rva = add(
        b"".join(struct.pack("<H", index) for index in range(len(exports))), align=2
    )
    dll_name_rva = add(dll_name.encode() + b"\x00")

    struct.pack_into(
        "<IIHHIIIIIII",
        buf,
        0,
        0,                 # Characteristics
        TIMESTAMP,         # TimeDateStamp
        0,                 # MajorVersion
        0,                 # MinorVersion
        dll_name_rva,      # Name
        1,                 # Base (first ordinal)
        len(exports),      # NumberOfFunctions
        len(exports),      # NumberOfNames
        functions_rva,     # AddressOfFunctions
        names_rva,         # AddressOfNames
        ordinals_rva,      # AddressOfNameOrdinals
    )
    return bytes(buf)


def _write_pe(
    path: Path,
    sections: list[tuple[str, int, bytes, int]],
    entry_rva: int,
    *,
    is_dll: bool,
    data_directories: dict[int, tuple[int, int]],
) -> Path:
    """Assemble headers around the given sections and write the file.

    ``sections`` is a list of (name, rva, data, characteristics), in RVA order.
    ``data_directories`` maps directory index -> (rva, size).
    """
    section_count = len(sections)
    headers_size = _align(
        0x80 + 4 + 20 + 240 + section_count * 40, FILE_ALIGNMENT
    )

    # Work out each section's position in the file.
    raw_pointer = headers_size
    placed = []
    for name, rva, data, characteristics in sections:
        raw_size = _align(len(data), FILE_ALIGNMENT)
        placed.append(
            {
                "name": name,
                "rva": rva,
                "data": data,
                "characteristics": characteristics,
                "raw_size": raw_size,
                "raw_pointer": raw_pointer,
            }
        )
        raw_pointer += raw_size

    size_of_code = sum(s["raw_size"] for s in placed if s["characteristics"] == SCN_CODE)
    size_of_initialised = sum(
        s["raw_size"] for s in placed if s["characteristics"] != SCN_CODE
    )
    last = placed[-1]
    size_of_image = _align(last["rva"] + len(last["data"]), SECTION_ALIGNMENT)

    # ---- DOS header and stub ----
    dos = bytearray(b"\x00" * 0x40)
    dos[0:2] = b"MZ"
    dos[0x02:0x04] = struct.pack("<H", 0x90)   # bytes on last page
    dos[0x04:0x06] = struct.pack("<H", 0x03)   # pages in file
    dos[0x08:0x0A] = struct.pack("<H", 0x04)   # size of header in paragraphs
    dos[0x0A:0x0C] = struct.pack("<H", 0x00)
    dos[0x0C:0x0E] = struct.pack("<H", 0xFFFF)
    dos[0x3C:0x40] = struct.pack("<I", 0x80)   # e_lfanew -> PE header
    dos_stub = (
        b"\x0e\x1f\xba\x0e\x00\xb4\x09\xcd\x21\xb8\x01\x4c\xcd\x21"
        b"This program cannot be run in DOS mode.\r\r\n$"
    )
    dos_stub = dos_stub.ljust(0x40, b"\x00")

    # ---- COFF file header ----
    characteristics = CHAR_EXECUTABLE_IMAGE | CHAR_LARGE_ADDRESS_AWARE
    if is_dll:
        characteristics |= CHAR_DLL
    coff = struct.pack(
        "<HHIIIHH",
        MACHINE_AMD64,
        section_count,
        TIMESTAMP,
        0,          # PointerToSymbolTable
        0,          # NumberOfSymbols
        240,        # SizeOfOptionalHeader (PE32+)
        characteristics,
    )

    # ---- Optional header (PE32+) ----
    optional = struct.pack(
        "<HBBIIIII",
        MAGIC_PE32PLUS,
        14, 0,                  # linker version
        size_of_code,
        size_of_initialised,
        0,                      # SizeOfUninitializedData
        entry_rva,
        TEXT_RVA,               # BaseOfCode
    ) + struct.pack(
        "<QIIHHHHHHIIIIHHQQQQII",
        IMAGE_BASE,
        SECTION_ALIGNMENT,
        FILE_ALIGNMENT,
        6, 0,                   # OS version
        0, 0,                   # image version
        6, 0,                   # subsystem version
        0,                      # Win32VersionValue
        size_of_image,
        headers_size,
        0,                      # CheckSum (0 is accepted for non-drivers)
        SUBSYSTEM_CONSOLE,
        DLL_CHARACTERISTICS,
        0x100000, 0x1000,       # stack reserve / commit
        0x100000, 0x1000,       # heap reserve / commit
        0,                      # LoaderFlags
        16,                     # NumberOfRvaAndSizes
    )

    directories = bytearray()
    for index in range(16):
        rva, size = data_directories.get(index, (0, 0))
        directories += struct.pack("<II", rva, size)

    # ---- Section table ----
    section_table = bytearray()
    for entry in placed:
        section_table += struct.pack(
            "<8sIIIIIIHHI",
            entry["name"].encode().ljust(8, b"\x00")[:8],
            len(entry["data"]),      # VirtualSize
            entry["rva"],
            entry["raw_size"],
            entry["raw_pointer"],
            0, 0, 0, 0,              # relocations / line numbers
            entry["characteristics"],
        )

    headers = (
        bytes(dos) + dos_stub + b"PE\x00\x00" + coff + optional + bytes(directories)
        + bytes(section_table)
    )
    if len(headers) > headers_size:
        raise ValueError("headers do not fit in the space reserved for them")
    headers = headers.ljust(headers_size, b"\x00")

    body = bytearray()
    for entry in placed:
        body += entry["data"].ljust(entry["raw_size"], b"\x00")

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(headers + bytes(body))
    return path


def build_password_exe(path: Path) -> Path:
    """Write the password-check console .exe fixture."""
    rdata, strings, slots, import_info = _build_rdata()
    descriptor_rva, descriptor_size, iat_rva, iat_size, _slots = import_info

    asm = _assemble_text(strings, slots)
    text = asm.finish()
    if len(text) > SECTION_ALIGNMENT:
        raise ValueError(".text outgrew its single page; move .rdata up")

    return _write_pe(
        path,
        sections=[
            (".text", TEXT_RVA, text, SCN_CODE),
            (".rdata", RDATA_RVA, bytes(rdata.buf), SCN_RDATA),
        ],
        entry_rva=TEXT_RVA + asm.labels["entry"],
        is_dll=False,
        data_directories={
            1: (descriptor_rva, descriptor_size),   # import table
            12: (iat_rva, iat_size),                # IAT
        },
    )


def build_export_dll(path: Path) -> Path:
    """Write the DLL fixture, which exports two functions by name."""
    rdata, strings, slots, import_info = _build_rdata()
    descriptor_rva, descriptor_size, iat_rva, iat_size, _slots = import_info

    asm = _assemble_text(strings, slots)
    text = asm.finish()

    edata = _build_exports(
        path.name,
        [("aria_check_password", "check_password"), ("aria_entry", "entry")],
        asm.labels,
    )

    return _write_pe(
        path,
        sections=[
            (".text", TEXT_RVA, text, SCN_CODE),
            (".rdata", RDATA_RVA, bytes(rdata.buf), SCN_RDATA),
            (".edata", EDATA_RVA, edata, SCN_RDATA),
        ],
        entry_rva=TEXT_RVA + asm.labels["dll_main"],
        is_dll=True,
        data_directories={
            0: (EDATA_RVA, len(edata)),             # export table
            1: (descriptor_rva, descriptor_size),   # import table
            12: (iat_rva, iat_size),                # IAT
        },
    )


def build_all(directory: Path) -> dict[str, Path]:
    """Build every fixture into ``directory`` and return their paths."""
    return {
        "exe": build_password_exe(directory / "pwcheck.exe"),
        "dll": build_export_dll(directory / "tinylib.dll"),
    }


if __name__ == "__main__":
    here = Path(__file__).resolve().parent
    for kind, built in build_all(here).items():
        print(f"{kind}: {built} ({built.stat().st_size} bytes)")
