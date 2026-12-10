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
from dataclasses import dataclass, field

import anthropic

from aria.config import settings
from aria.prompts import ARIA_SYSTEM_PROMPT
from aria.tools.claude_tools import CLAUDE_TOOLS

# Enables the server-side `fallbacks` parameter below.
FALLBACK_BETA = "server-side-fallback-2026-07-01"

# The agent loop does not stream: the Tool Runner issues an ordinary request
# per iteration. Keep max_tokens at the non-streaming default so a long answer
# cannot run past the SDK's HTTP timeout. `aria hello` streams and can afford
# the much larger settings.max_tokens.
AGENT_MAX_TOKENS = 16000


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


NO_CREDITS_HELP = """\
The Claude API organization has no credits, so the request was refused.

Your sign-in is fine - do not sign in again or switch to an API key, as both
use the same organization and will fail the same way.

To fix it, either:

  1. Buy credits in the Console, under Plans & Billing:
         https://platform.claude.com/settings/billing

  2. Claim the API credits included with some claude.ai plans. Max, Ultra and
     Team plans include monthly API credits; Free, Pro and Enterprise do not.
     On claude.ai go to Settings > Billing (on Team, an owner goes to
     Organization settings > Billing) and link the plan to the Console
     organization you are signed in to.

     Careful: a plan links to exactly ONE organization, and afterwards only
     support can change it. Pick the organization `ant auth status` shows.

Claude Console billing is entirely separate from a claude.ai subscription.
"""


def _translate_api_error(exc: Exception) -> Exception:
    """Turn an SDK exception into something a user can act on.

    Ordered most specific first. Kept in one place because the single-shot
    path and the agent loop must explain the same failure the same way.
    """
    if isinstance(exc, anthropic.AuthenticationError):
        return AriaAuthError(AUTH_HELP)
    if isinstance(exc, anthropic.PermissionDeniedError):
        return AriaAuthError(
            "Those credentials were rejected for this request. Check the key is "
            "for the right organization and workspace.\n\n" + AUTH_HELP
        )
    if isinstance(exc, anthropic.NotFoundError):
        return AriaApiError(
            f"The model {settings.model!r} was not found. Check ARIA_MODEL."
        )
    if isinstance(exc, anthropic.RateLimitError):
        return AriaApiError(
            "Rate limited, even after the SDK's automatic retries. Wait a moment "
            "and try again."
        )
    if isinstance(exc, anthropic.BadRequestError):
        message = str(getattr(exc, "message", "") or exc)
        # A credit problem arrives as a 400, but it is nothing like a malformed
        # request and the fix is completely different - say so plainly.
        if "credit balance is too low" in message.lower():
            return AriaApiError(NO_CREDITS_HELP)
        return AriaApiError(f"The API rejected the request: {message}")
    if isinstance(exc, anthropic.APIStatusError):
        if exc.status_code >= 500:
            return AriaApiError(
                f"Anthropic server error ({exc.status_code}). Try again shortly."
            )
        return AriaApiError(f"API error ({exc.status_code}): {exc.message}")
    if isinstance(exc, anthropic.APIConnectionError):
        return AriaApiError(
            "Could not reach the Claude API. Check your internet connection."
        )
    return exc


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
    except anthropic.APIError as exc:
        raise _translate_api_error(exc) from exc

    return _reply_from_message(final)


@dataclass
class AgentResult:
    """What one run of the agent loop produced."""

    text: str
    refused: bool = False
    refusal_category: str | None = None
    refusal_explanation: str | None = None
    input_tokens: int = 0
    output_tokens: int = 0
    iterations: int = 0
    tool_calls: list[dict] = field(default_factory=list)
    model: str = ""
    hit_iteration_limit: bool = False

    @property
    def display_text(self) -> str:
        if self.refused:
            return Reply(
                text=self.text,
                refused=True,
                refusal_category=self.refusal_category,
                refusal_explanation=self.refusal_explanation,
            ).display_text
        return self.text


def run_agent(
    user_message: str,
    *,
    history: list | None = None,
    system: str = ARIA_SYSTEM_PROMPT,
    on_tool: Callable[[str, dict], None] | None = None,
    on_text: Callable[[str], None] | None = None,
    client=None,
    max_iterations: int = 20,
) -> AgentResult:
    """Run Claude with Aria's tools until it has an answer.

    The SDK's Tool Runner drives the loop: it sends the request, runs whichever
    tools Claude asks for, feeds the results back, and stops when Claude is
    done. There is no hand-written loop to maintain.

    Args:
        user_message: what to ask.
        history: earlier messages, for a continuing conversation.
        system: the system prompt.
        on_tool: called with (tool_name, arguments) as each call is seen, so
            the front-end can show "reading the imports...".
        on_text: called with each block of prose Claude writes.
        client: an Anthropic client, or a stand-in for testing.
        max_iterations: a stop, so a confused model cannot loop forever.

    The caller is expected to have opened a Session first, since the tools
    default to the file it holds.
    """
    client = client or build_client()
    messages = list(history or [])
    messages.append({"role": "user", "content": user_message})

    result = AgentResult(text="", model=settings.model)
    seen_tool_ids: set[str] = set()
    final = None

    try:
        runner = client.beta.messages.tool_runner(
            model=settings.model,
            max_tokens=AGENT_MAX_TOKENS,
            betas=[FALLBACK_BETA],
            fallbacks="default",
            thinking={"type": "adaptive"},
            output_config={"effort": settings.effort},
            system=system,
            tools=CLAUDE_TOOLS,
            messages=messages,
        )

        for message in runner:
            final = message
            result.iterations += 1

            # Usage accumulates across the whole loop, not just the last turn.
            usage = getattr(message, "usage", None)
            if usage is not None:
                result.input_tokens += getattr(usage, "input_tokens", 0) or 0
                result.output_tokens += getattr(usage, "output_tokens", 0) or 0

            for block in message.content:
                if block.type == "text" and block.text:
                    result.text += block.text
                    if on_text is not None:
                        on_text(block.text)
                elif block.type == "tool_use":
                    # The runner may re-present a message; only report once.
                    if block.id in seen_tool_ids:
                        continue
                    seen_tool_ids.add(block.id)
                    arguments = dict(block.input or {})
                    result.tool_calls.append({"tool": block.name, "arguments": arguments})
                    if on_tool is not None:
                        on_tool(block.name, arguments)

            if result.iterations >= max_iterations:
                result.hit_iteration_limit = True
                # Leaving the loop early leaves a tool call pending, so close
                # the runner rather than just breaking out of it.
                runner.close()
                break

    except anthropic.APIError as exc:
        raise _translate_api_error(exc) from exc

    if final is not None:
        if getattr(final, "stop_reason", None) == "refusal":
            result.refused = True
            details = getattr(final, "stop_details", None)
            if details is not None:
                result.refusal_category = getattr(details, "category", None)
                result.refusal_explanation = getattr(details, "explanation", None)
        result.model = getattr(final, "model", settings.model)

    return result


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
