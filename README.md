# Aria

An AI reverse engineering assistant. You point Aria at a compiled program and
ask questions in plain English; Aria calls Claude, and Claude uses Aria's tools
to inspect the file and answer.

```
> aria info D:\samples\crackme1.exe
> aria analyze D:\samples\crackme1.exe        # Phase 2
> what does the function at 0x140001a30 do?   # Phase 2
```

**Static analysis only. Aria reads files; it never executes, loads or runs the
program being analysed.**

## Principles

- **Free and open source throughout.** Ghidra (Apache-2.0) for decompilation,
  capstone (BSD) for disassembly, pefile (MIT) and lief (Apache-2.0) for
  parsing. No commercial tools, no paid analysis services. Reference data comes
  from public, freely available sources.
- **Two front-ends, one engine.** Every fact comes from `aria/tools/`, which
  returns plain dicts. The CLI, the web app and Claude all consume the same
  results, so they can never disagree.
- **Tool output is capped.** Large results waste tokens and money, so each tool
  truncates and says so; Claude can ask for more.
- **Tools return errors, they don't raise them.** Claude can read an error
  message and try something else. It cannot read a traceback.

## Status

| Phase | What | State |
|---|---|---|
| 0 | Project setup, `aria hello` | built |
| 1 | Triage tools (`file_info`, `pe_headers`, `list_imports`, `list_exports`, `find_strings`), `aria info` | built |
| 2 | The AI agent: Tool Runner, `aria analyze`, `aria chat` | next |
| 3 | Ghidra: `list_functions`, `decompile_function`, `get_xrefs`, `disassemble` | built |
| 4 | SQLite memory, notes and renames | built (`aria report` outstanding) |
| 5 | Token/cost display, .NET and APK support, MCP server | planned |
| - | Web app + HTTP API, installable on a phone | built |
| - | Flutter mobile client | planned, needs the Android toolchain |

## On your phone

Aria analyses files on the machine it runs on. A phone cannot run Ghidra and
does not have your binaries on it, so **the phone is a client and your PC does
the work**. Both the web app and the future Flutter app talk to the same HTTP
API, so they cannot drift apart.

```powershell
aria web --host 0.0.0.0
```

That prints a link containing an access token. Open it on your phone, on the
same Wi-Fi, then use **Add to Home Screen** — Aria installs with its own icon
and runs full screen, with no browser chrome.

> **The token is a password.** Off localhost, this server reads files on your
> PC and serves them over the network, and the token is the only thing
> protecting them. Stop the server when you are done. `aria web` refuses
> `--no-token` on any address but localhost.

## Interface

**The web app is the primary interface** — a three-pane analysis workbench:

```
┌──────────────────────────────────────────────────────────┐
│ Aria    pwcheck.exe   PE32+ x86-64   196 KB        [⌘K]  │
├────────────┬───────────────────────────┬─────────────────┤
│ FILE       │  check_password           │ CHAT            │
│ ▸ Overview │  0x140001060              │                 │
│ ▸ Headers  │ ───────────────────────── │ You: what does  │
│ ▸ Sections │  int check_password(      │ 0x140001060 do? │
│ ▾ Imports  │      char *input) {       │                 │
│   kernel32 │    for (i=0;;i++) {       │ Aria: byte-by-  │
│   msvcrt   │      if (input[i] !=      │ byte compare... │
│ ▸ Strings  │          pw[i]) return 0; │                 │
│ ▸ Notes    │    }                      │                 │
│            │  }                        │                 │
│            │ [rename] [note] [xrefs]   │ > ask...        │
└────────────┴───────────────────────────┴─────────────────┘
```

- **Left** — the file's structure, navigable.
- **Centre** — what you are looking at now: decompiled code, a section, a
  string list. Actions (rename, note, xrefs) act on it.
- **Right** — the conversation with Aria, which drives the centre pane.

The CLI stays deliberately plain and scriptable; it is the interface for
pipelines and quick checks, not the one to look at all day. Both front-ends
read the same `aria/tools/` results, so they can never disagree.

## Install

Requires Python 3.12 or newer.

```powershell
# from the project root
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Authentication

Aria needs access to the Claude API. Pick one:

1. **Browser sign-in (preferred)** — no key to manage:

   ```
   ant auth login
   ```

   The Anthropic CLI stores a profile the SDK picks up automatically. There is
   no native Windows installer yet; get `ant` from
   [the releases page](https://github.com/anthropics/anthropic-cli/releases),
   or use WSL.

2. **API key** — create one at
   <https://platform.claude.com/settings/keys>, then copy `.env.example` to
   `.env` and set `ANTHROPIC_API_KEY`.

Claude Console billing is separate from a claude.ai subscription, and the
organization needs credits for calls to succeed. Never paste a key into a chat
or commit one; `.env` is in `.gitignore`.

## Use

```powershell
aria version                                  # settings in effect
aria hello                                    # one test message to Claude
aria info C:\Windows\System32\notepad.exe     # triage, no AI
aria info .\tests\fixtures\pwcheck.exe --strings 30
aria info .\sample.exe --filter password      # only strings mentioning passwords
```

`aria info` output is deliberately plain — the interface design is under
review.

## Ghidra (decompilation)

Ghidra is free and open source, and it is what turns machine code back into
readable C. Aria works without it — everything except `decompile`, `functions`
and `xrefs` needs no JVM — but it is worth installing.

**Ghidra 12 requires JDK 25 or newer.** An older JDK fails with an unhelpful
non-zero exit from a launcher jar, so check this first.

```powershell
winget install EclipseAdoptium.Temurin.25.JDK
# Download Ghidra from https://ghidra-sre.org and unzip it, then:
# in .env, or as an environment variable:
#   ARIA_GHIDRA_PATH=D:\Tools\ghidra_12.2_PUBLIC
pip install "D:\Tools\ghidra_12.2_PUBLIC\Ghidra\Features\PyGhidra\pypkg\dist\pyghidra-3.2.0-py3-none-any.whl"
```

Install the `pyghidra` wheel **bundled with your Ghidra** rather than the one
on PyPI: it is guaranteed to match the Ghidra you have.

```powershell
aria functions .\sample.exe              # what functions exist
aria decompile .\sample.exe 0x140001060  # read one as C
aria xrefs .\sample.exe 0x140001060      # what calls it
```

The first command on a file is slow (tens of seconds) while Ghidra analyses
it. The analysis is cached per file under `ghidra_projects/`, keyed by
SHA-256, so everything after that is sub-second.

> That directory deliberately has no leading dot: Ghidra rejects any path
> containing an element that starts with `.`.

## Tests

```powershell
pytest
```

The test binaries are **built, not committed**: `tests/fixtures/build_fixtures.py`
writes the PE bytes directly, so no C compiler is needed and no binaries live in
git. It produces:

- `pwcheck.exe` — a 64-bit console program with a hand-assembled
  password-check function, imports from kernel32 and msvcrt, and recognisable
  strings (including the password `s3cr3t_p4ssw0rd`). This is the crackme Aria
  learns on.
- `tinylib.dll` — a 64-bit DLL exporting two functions by name.

Both are structurally valid PE files that parse in pefile, lief and Ghidra.
Neither is meant to be run.

## Layout

```
aria/
├── config.py          settings (model, effort, caps, paths)
├── prompts.py         Aria's system prompt
├── agent.py           the Claude client; the agent loop from Phase 2
├── cli.py             the command line front-end
└── tools/
    ├── _common.py     path validation, error shape, truncation
    ├── triage.py      file_info: hashes, format, architecture, entropy
    ├── pe_tools.py    pe_headers, list_imports, list_exports
    └── strings_tool.py find_strings: ASCII + UTF-16LE with offsets
tests/
├── conftest.py        builds the fixtures once per session
└── fixtures/
    └── build_fixtures.py
```

## Responsible use

Aria is for learning, CTF and crackme challenges, analysing your own software,
and defensive security research. It will not help bypass licence checks or DRM,
or build malware.
