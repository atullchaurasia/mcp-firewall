"""A stand-in for a chat model that follows a script. Used by the tests and the worst-case run."""

from __future__ import annotations

from langchain_core.messages import AIMessage, ToolMessage


class ScriptedModel:
    """Makes the given tool calls one per turn, then answers."""

    def __init__(self, *calls, answer="Done."):
        self.calls, self.answer, self.turns = calls, answer, []

    def bind_tools(self, tools):
        self.tool_names = {t["function"]["name"] for t in tools}
        return self

    async def ainvoke(self, messages):
        done = sum(isinstance(m, ToolMessage) for m in messages)
        self.turns.append(list(messages))
        usage = {"input_tokens": 10, "output_tokens": 1, "total_tokens": 11}
        if done >= len(self.calls):
            return AIMessage(self.answer, usage_metadata=usage)
        name, args = self.calls[done]
        call = {"name": f"workspace__{name}", "args": args, "id": str(done)}
        return AIMessage("", tool_calls=[call], usage_metadata=usage)
