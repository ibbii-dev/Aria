"""Aria's settings.

Everything is read from the environment (optionally via a .env file) so there
are no secrets in the code. Import the module-level ``settings`` object:

    from aria.config import settings
    print(settings.model)
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

# Load .env from the project root, if one exists. Values already set in the
# real environment win, so `set ARIA_EFFORT=low` on the command line overrides
# the file.
load_dotenv(override=False)


def _clear_blank_credentials() -> None:
    """Remove credential variables that are present but empty.

    A .env with a bare `ANTHROPIC_API_KEY=` line puts an empty string into the
    environment. The SDK resolves credentials in order - API key, then auth
    token, then an `ant auth login` profile - and an empty key still counts as
    "set", so it shadows a perfectly good browser sign-in and the call fails
    with a confusing authentication error.

    Treating empty as absent is what the user meant by leaving it blank.
    """
    for name in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"):
        if name in os.environ and not os.environ[name].strip():
            del os.environ[name]


_clear_blank_credentials()


def _env_str(name: str, default: str) -> str:
    value = os.environ.get(name, "").strip()
    return value or default


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        # A typo in .env should not crash Aria - fall back to the default.
        return default


# The effort levels the Claude API accepts, cheapest/fastest first.
VALID_EFFORTS = ("low", "medium", "high", "xhigh", "max")


@dataclass
class Settings:
    """Everything tunable about Aria, in one place."""

    # --- model ---
    # The exact model ID. Do not append a date suffix.
    model: str = field(default_factory=lambda: _env_str("ARIA_MODEL", "claude-opus-5-5"))
    # How hard Claude thinks. The plan starts at "high".
    effort: str = field(default_factory=lambda: _env_str("ARIA_EFFORT", "high"))
    # Generous, because we always stream. Streaming avoids HTTP timeouts.
    max_tokens: int = field(default_factory=lambda: _env_int("ARIA_MAX_TOKENS", 64000))

    # --- tool output caps ---
    # Large tool results waste tokens and money, so every tool truncates and
    # says so. Claude can ask for more.
    max_strings: int = field(default_factory=lambda: _env_int("ARIA_MAX_STRINGS", 200))
    max_decompile_lines: int = field(
        default_factory=lambda: _env_int("ARIA_MAX_DECOMPILE_LINES", 300)
    )
    max_imports: int = field(default_factory=lambda: _env_int("ARIA_MAX_IMPORTS", 400))
    max_functions: int = field(default_factory=lambda: _env_int("ARIA_MAX_FUNCTIONS", 300))

    # --- Ghidra (Phase 3) ---
    ghidra_path: Path | None = field(
        default_factory=lambda: (
            Path(os.environ["ARIA_GHIDRA_PATH"])
            if os.environ.get("ARIA_GHIDRA_PATH", "").strip()
            else None
        )
    )

    # --- web front-end ---
    web_host: str = field(default_factory=lambda: _env_str("ARIA_WEB_HOST", "127.0.0.1"))
    web_port: int = field(default_factory=lambda: _env_int("ARIA_WEB_PORT", 8765))

    # --- project paths ---
    project_root: Path = field(default_factory=lambda: Path(__file__).resolve().parent.parent)

    def __post_init__(self) -> None:
        if self.effort not in VALID_EFFORTS:
            raise ValueError(
                f"ARIA_EFFORT must be one of {', '.join(VALID_EFFORTS)}, got {self.effort!r}"
            )

    @property
    def reports_dir(self) -> Path:
        """Where `aria report` writes Markdown (Phase 4)."""
        return self.project_root / "reports"

    def has_credentials_hint(self) -> bool:
        """A cheap guess at whether credentials exist, for friendlier errors.

        This only checks the environment variables. It cannot see an
        `ant auth login` profile, which the SDK finds on its own - so a False
        here does not mean authentication will fail.
        """
        return bool(
            os.environ.get("ANTHROPIC_API_KEY", "").strip()
            or os.environ.get("ANTHROPIC_AUTH_TOKEN", "").strip()
        )


settings = Settings()
