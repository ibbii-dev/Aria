"""Aria's analysis tools.

Rules every tool in this package follows:

1. It takes simple arguments (a path, a count, a filter string).
2. It returns a plain dict - never a library object - so the CLI, the web app
   and Claude all consume the same thing.
3. It returns ``{"error": "..."}`` instead of raising when something fails.
   Claude can read an error and try something else; it cannot read a traceback.
4. It caps its output and says so with ``truncated`` and ``truncated_note``,
   because large tool results waste tokens and money.
5. It only ever *reads* the file. Aria never executes, loads or runs the
   program being analysed.
"""

from aria.tools.pe_tools import list_exports, list_imports, pe_headers
from aria.tools.strings_tool import find_strings
from aria.tools.triage import file_info

__all__ = [
    "file_info",
    "pe_headers",
    "list_imports",
    "list_exports",
    "find_strings",
]
