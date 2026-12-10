"""A stand-in for the Anthropic client, so the agent can be tested offline.

This fakes the *shape* of what the SDK returns - messages with content blocks,
usage, stop reasons - and a Tool Runner that actually calls Aria's tool
functions, so the wiring between Claude's tool calls and Aria's code is
genuinely exercised.

What it cannot tell you is whether Claude behaves sensibly: whether it calls
file_info first, whether the capped output is enough to reason from, whether a
reverse engineering question trips the safety classifier. Those need real
credentials. Everything here is about *our* code being correct.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class FakeTextBlock:
    text: str
    type: str = "text"


@dataclass
class FakeToolUseBlock:
    name: str
    input: dict[str, Any]
    id: str = "toolu_fake"
    type: str = "tool_use"


@dataclass
class FakeUsage:
    input_tokens: int = 100
    output_tokens: int = 50


@dataclass
class FakeStopDetails:
    category: str | None = None
    explanation: str | None = None


@dataclass
class FakeMessage:
    content: list[Any]
    stop_reason: str = "end_turn"
    stop_details: FakeStopDetails | None = None
    usage: FakeUsage = field(default_factory=FakeUsage)
    model: str = "claude-opus-5-5"


class FakeToolRunner:
    """Yields scripted messages, running any tool the script asks for.

    The real runner executes the tool and feeds the result back to the model.
    This one executes the tool too - so a wrapper that crashes, returns a
    non-string, or ignores the session will fail a test here.
    """

    def __init__(self, messages: list[FakeMessage], tools: list[Any]) -> None:
        self._messages = messages
        self._tools_by_name = {}
        for tool in tools:
            name = getattr(tool, "name", None) or getattr(tool, "__name__", None)
            self._tools_by_name[name] = tool
        self.tool_results: list[tuple[str, Any]] = []
        self.closed = False

    def __iter__(self):
        for message in self._messages:
            for block in message.content:
                if getattr(block, "type", None) == "tool_use":
                    self.tool_results.append(
                        (block.name, self._call(block.name, block.input))
                    )
            yield message

    def _call(self, name: str, arguments: dict[str, Any]):
        tool = self._tools_by_name.get(name)
        if tool is None:
            raise AssertionError(f"Claude called an unregistered tool: {name}")
        # @beta_tool keeps the original function reachable; fall back to
        # calling the object itself if the SDK ever changes that.
        function = getattr(tool, "_function", None) or getattr(tool, "function", None)
        if function is None:
            function = tool
        return function(**arguments)

    def close(self) -> None:
        self.closed = True


class FakeMessages:
    def __init__(self, script: list[FakeMessage]) -> None:
        self._script = script
        self.last_kwargs: dict[str, Any] | None = None
        self.runner: FakeToolRunner | None = None

    def tool_runner(self, **kwargs) -> FakeToolRunner:
        self.last_kwargs = kwargs
        self.runner = FakeToolRunner(self._script, kwargs.get("tools", []))
        return self.runner


class FakeBeta:
    def __init__(self, script: list[FakeMessage]) -> None:
        self.messages = FakeMessages(script)


class FakeClient:
    """Quacks like anthropic.Anthropic for the parts the agent touches."""

    def __init__(self, script: list[FakeMessage]) -> None:
        self.beta = FakeBeta(script)


class RaisingClient:
    """A client whose tool_runner raises, for testing error translation."""

    def __init__(self, error: Exception) -> None:
        self._error = error
        outer = self

        class _Messages:
            def tool_runner(self, **kwargs):
                raise outer._error

        class _Beta:
            messages = _Messages()

        self.beta = _Beta()


def text_message(text: str, **kwargs) -> FakeMessage:
    return FakeMessage(content=[FakeTextBlock(text=text)], **kwargs)


def tool_message(name: str, arguments: dict[str, Any] | None = None, *, id: str = "toolu_1"):
    return FakeMessage(
        content=[FakeToolUseBlock(name=name, input=arguments or {}, id=id)],
        stop_reason="tool_use",
    )
