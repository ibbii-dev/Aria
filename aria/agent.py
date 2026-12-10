"""Aria's connection to Claude.

Phase 0 only needs one thing: prove we can talk to Claude. The full agent loop
(Claude calling Aria's tools) arrives in Phase 2 and will use the SDK's Tool
Runner, so there is no hand-written loop to maintain.

Design notes, all deliberate:

* Model is the exact ID ``claude-opus-5-5`` (no date suffix).
* Thinking is adaptive. On this model thinking cannot be switched off; depth is
  controlled with ``output_config.effort`` instead, which Aria sets explicitly
  (the model's own default is "medium", and the plan wants "high").
* Every request streams. Streaming avoids HTTP timeouts on long answers.
* Server-side refusal fallbacks are enabled. Reverse engineering questions can
  trip the "cyber" safety classifier; with fallbacks the API retries the same
  request on another model inside the same call instead of just stopping.
* ``stop_reason == "refusal"`` is handled explicitly, so Aria shows a polite
  message and never crashes.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

import anthropic

from aria.config import settings
from aria.prompts import ARIA_SYSTEM_PROMPT

# Enables the server-side `fallbacks` parameter below.
FALLBACK_BETA = "server-side-fallback-2026-07-01"


class AriaAuthError(RuntimeError):
    """No usable credentials, with instructions the user can act on."""


class AriaApiError(RuntimeError):
    """The API call failed for a reason worth showing the user plainly."""


AUTH_HELP = """\
Aria could not authenticate with the Claude API.

Pick one of these:

  1. Browser sign-in (preferred - no key to manage):
         ant auth login
     The Anthropic CLI stores a profile that the SDK picks up automatically.
     On Windows there is no native installer yet; get `ant` from
     https://github.com/anthropics/anthropic-cli/releases (or use WSL).

  2. API key:
     Create one at https://platform.claude.com/settings/keys, then either put
     it in your .env file as ANTHROPIC_API_KEY=... or set it in your shell:
         $env:ANTHROPIC_API_KEY = "sk-ant-..."

Note that Claude Console billing is separate from a claude.ai subscription,
and the organization needs credits for calls to succeed.
"""


@dataclass
class Reply:
    """What Aria got back from one request."""

    text: str
    refused: bool = False
    refusal_category: str | None = None
    refusal_explanation: str | None = None
    input_tokens: int = 0
    output_tokens: int = 0
    model: str = ""

    @property
    def display_text(self) -> str:
        """Text safe to show the user, including a polite refusal note."""
        if self.refused:
            reason = self.refusal_explanation or "no explanation given"
            category = self.refusal_category or "unspecified"
            return (
                "Aria could not answer that one. A safety classifier declined "
                f"the request (category: {category}).\n\n"
                f"Details: {reason}\n\n"
                "Reverse engineering questions sometimes trip this by accident. "
                "Try asking about a specific address or function instead of the "
                "program as a whole, and say what you are using the answer for."
            )
        return self.text


def build_client() -> anthropic.Anthropic:
    """Create the Claude client.

    The zero-argument constructor resolves credentials in this order:
    ANTHROPIC_API_KEY, then ANTHROPIC_AUTH_TOKEN, then an `ant auth login`
    profile on disk. So an unset API key does *not* mean "no credentials" -
    never prompt the user for a key without trying first.
    """
    try:
        return anthropic.Anthropic()
    except Exception as exc:  # the SDK raises if it finds nothing at all
        raise AriaAuthError(AUTH_HELP) from exc


def ask(
    user_message: str,
    *,
    system: str = ARIA_SYSTEM_PROMPT,
    on_text: Callable[[str], None] | None = None,
    client: anthropic.Anthropic | None = None,
) -> Reply:
    """Send one message to Claude and return the whole Reply.

    The request always streams. If ``on_text`` is given it is called with each
    text chunk as it arrives, which is how the CLI prints the answer live; the
    web front-end passes a callback that pushes chunks to the browser.

    Holds no module-level state, so it is safe to call from several web
    requests at once.
    """
    client = client or build_client()
    try:
        with client.beta.messages.stream(
            model=settings.model,
            max_tokens=settings.max_tokens,
            betas=[FALLBACK_BETA],
            fallbacks="default",  # route around safety refusals automatically
            thinking={"type": "adaptive"},
            output_config={"effort": settings.effort},
            system=system,
            messages=[{"role": "user", "content": user_message}],
        ) as stream:
            for chunk in stream.text_stream:
                if on_text is not None:
                    on_text(chunk)
            final = stream.get_final_message()
    except anthropic.AuthenticationError as exc:
        raise AriaAuthError(AUTH_HELP) from exc
    except anthropic.PermissionDeniedError as exc:
        raise AriaAuthError(
            "Those credentials were rejected for this request. If you are using "
            "an API key, check it is for the right organization and workspace.\n\n"
            + AUTH_HELP
        ) from exc
    except anthropic.NotFoundError as exc:
        raise AriaApiError(
            f"The model {settings.model!r} was not found. Check ARIA_MODEL."
        ) from exc
    except anthropic.RateLimitError as exc:
        raise AriaApiError(
            "Rate limited, even after the SDK's automatic retries. Wait a moment "
            "and try again."
        ) from exc
    except anthropic.BadRequestError as exc:
        raise AriaApiError(f"The API rejected the request: {exc.message}") from exc
    except anthropic.APIStatusError as exc:
        if exc.status_code >= 500:
            raise AriaApiError(
                f"Anthropic server error ({exc.status_code}). Try again shortly."
            ) from exc
        raise AriaApiError(f"API error ({exc.status_code}): {exc.message}") from exc
    except anthropic.APIConnectionError as exc:
        raise AriaApiError(
            "Could not reach the Claude API. Check your internet connection."
        ) from exc

    return _reply_from_message(final)


def _reply_from_message(message) -> Reply:
    """Turn an SDK Message into Aria's small Reply record."""
    text = "".join(block.text for block in message.content if block.type == "text")

    refused = message.stop_reason == "refusal"
    category = explanation = None
    if refused and message.stop_details is not None:
        # stop_details is only populated for refusals - always guard.
        category = getattr(message.stop_details, "category", None)
        explanation = getattr(message.stop_details, "explanation", None)

    return Reply(
        text=text,
        refused=refused,
        refusal_category=category,
        refusal_explanation=explanation,
        input_tokens=message.usage.input_tokens,
        output_tokens=message.usage.output_tokens,
        model=message.model,
    )
