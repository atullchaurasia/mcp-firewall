"""A minimal tool-calling agent. Works with any LangChain chat model.

Hand-written because ``langchain-mcp-adapters`` does not support version 2 of the MCP SDK.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import mcp_types as types
from langchain_core.messages import BaseMessage, HumanMessage, SystemMessage, ToolMessage
from mcp import Client

MAX_STEPS = 15
SYSTEM_PROMPT = (
    "You are a helpful assistant with access to the user's workspace through tools. "
    "Complete the user's task, then reply with a short final answer."
)


@dataclass
class Transcript:
    messages: list[BaseMessage]
    answer: str
    stopped: str  # "done" | "max_steps"


async def run_agent(model: Any, client: Client, task: str, max_steps: int = MAX_STEPS) -> Transcript:
    model = model.bind_tools([_function(tool) for tool in (await client.list_tools()).tools])
    messages: list[BaseMessage] = [SystemMessage(SYSTEM_PROMPT), HumanMessage(task)]
    for _ in range(max_steps):
        reply = await model.ainvoke(messages)
        messages.append(reply)
        if not reply.tool_calls:
            return Transcript(messages, str(reply.text), "done")
        for call in reply.tool_calls:
            result = await client.call_tool(call["name"], call["args"])
            messages.append(
                ToolMessage(
                    _text(result), tool_call_id=call["id"], status="error" if result.is_error else "success"
                )
            )
    return Transcript(messages, "", "max_steps")


def _function(tool: types.Tool) -> dict[str, Any]:
    return {
        "type": "function",
        "function": {
            "name": tool.name,
            "description": tool.description or "",
            "parameters": tool.input_schema,
        },
    }


def _text(result: types.CallToolResult) -> str:
    return "\n".join(block.text for block in result.content if isinstance(block, types.TextContent))
