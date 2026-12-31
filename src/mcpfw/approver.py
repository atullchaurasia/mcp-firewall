"""Human approval for ASK decisions.

Elicitation works differently in the two protocol eras. Older clients have a back-channel, so we ask
mid-call with ``elicit_form``. The 2026-07-28 protocol has none: we return an ``InputRequiredResult`` and the
client retries with the answer. The retry carries a single-use token bound to the tool and argument hash, so
an approval can't be replayed or moved to different arguments.

Anything other than an explicit yes is a deny, including errors and timeouts. The prompt shows the real
arguments, because nobody can judge "send email" without the recipient. They never reach the audit log.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol, TextIO

import anyio
import mcp_types as types

from mcpfw.audit import args_sha256
from mcpfw.policy import Decision

log = logging.getLogger(__name__)

DEFAULT_TIMEOUT_S = 300.0
ARGS_SHOWN_CHARS = 600
INPUT_KEY = "mcpfw_approval"
_MAX_PENDING = 256

APPROVAL_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "approve": {
            "type": "boolean",
            "title": "Allow this call?",
            "description": "Choose Yes or No, then accept. Only choose Yes if you expected this.",
        }
    },
    "required": ["approve"],
}


@dataclass(frozen=True)
class ApprovalRequest:
    tool: str
    args: Mapping[str, Any]
    decision: Decision
    # From the incoming CallToolRequestParams, set on an input-required retry.
    input_responses: Mapping[str, Any] | None = None
    request_state: str | None = None


@dataclass(frozen=True)
class Approval:
    approved: bool
    via: str  # backend name, for the audit log
    note: str | None = None  # why it was denied, if not by the human


@dataclass(frozen=True)
class InputRequired:
    """The answer must come from the client on a retry; return ``result`` from ``call_tool``."""

    result: types.InputRequiredResult
    via: str = "elicit"


class Approver(Protocol):
    name: str

    async def approve(self, request: ApprovalRequest, ctx: Any) -> Approval | InputRequired: ...


def approval_message(request: ApprovalRequest) -> str:
    reasons = "\n".join(f"  - {hit.label}: {hit.reason}" for hit in request.decision.hits)
    # Clients may show only the first few lines, so the arguments come before the reasons.
    return (
        f"MCP Firewall: allow the agent to call '{request.tool}'?\n"
        f"Arguments: {_show_args(request.args)}\n"
        f"Why this needs approval:\n{reasons}"
    )


def _show_args(args: Mapping[str, Any]) -> str:
    # Shortest first, so a long body can't push the recipient out of view.
    ordered = dict(sorted(args.items(), key=lambda item: len(str(item[1]))))
    text = json.dumps(ordered, ensure_ascii=False, default=str)
    return text if len(text) <= ARGS_SHOWN_CHARS else text[: ARGS_SHOWN_CHARS - 1] + "…"


def _approved_in(result: Any) -> bool:
    """Only an explicit accept with ``approve`` exactly True counts."""
    if getattr(result, "action", None) != "accept":
        return False
    content = getattr(result, "content", None) or {}
    return content.get("approve") is True


def _denial_note(result: Any) -> str:
    action = getattr(result, "action", None)
    if action != "accept":
        return f"user chose {action or 'nothing'}"
    answer = (getattr(result, "content", None) or {}).get("approve")
    return "user answered No" if answer is False else "accepted without a Yes or No"


class DenyApprover:
    name = "deny"

    async def approve(self, request: ApprovalRequest, ctx: Any) -> Approval:
        return Approval(False, self.name, "approver is 'deny'")


class ApproveApprover:
    """Approves everything. Only for benchmark utility runs."""

    name = "approve"

    async def approve(self, request: ApprovalRequest, ctx: Any) -> Approval:
        return Approval(True, self.name)


@dataclass(frozen=True)
class _Pending:
    tool: str
    args_sha256: str
    expires_at: float


class ElicitApprover:
    name = "elicit"

    def __init__(
        self, timeout_s: float = DEFAULT_TIMEOUT_S, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self.timeout_s = timeout_s
        self._clock = clock
        self._pending: dict[str, _Pending] = {}

    async def approve(self, request: ApprovalRequest, ctx: Any) -> Approval | InputRequired:
        if request.request_state is not None or request.input_responses:
            return self._resume(request)

        session = getattr(ctx, "session", None)
        if session is None:
            return Approval(False, self.name, "no client session to ask")
        caps = getattr(session, "client_capabilities", None)
        if caps is None or getattr(caps, "elicitation", None) is None:
            return Approval(False, self.name, "client does not support elicitation")

        if getattr(session, "can_send_request", False):
            return await self._ask_back_channel(request, ctx, session)
        return self._ask_input_required(request)

    async def _ask_back_channel(self, request: ApprovalRequest, ctx: Any, session: Any) -> Approval:
        try:
            with anyio.fail_after(self.timeout_s):
                result = await session.elicit_form(
                    approval_message(request),
                    APPROVAL_SCHEMA,
                    related_request_id=getattr(ctx, "request_id", None),
                )
        except TimeoutError:
            return Approval(False, self.name, f"no answer within {self.timeout_s:g}s")
        except Exception as exc:  # any failure to ask is a deny
            log.warning("elicitation failed: %r", exc)
            return Approval(False, self.name, f"elicitation failed ({type(exc).__name__})")
        if _approved_in(result):
            return Approval(True, self.name)
        return Approval(False, self.name, _denial_note(result))

    def _ask_input_required(self, request: ApprovalRequest) -> InputRequired:
        self._expire()
        if len(self._pending) >= _MAX_PENDING:
            self._pending.pop(next(iter(self._pending)))  # drop the oldest
        token = secrets.token_urlsafe(24)
        self._pending[token] = _Pending(
            request.tool, args_sha256(request.args), self._clock() + self.timeout_s
        )
        elicit = types.ElicitRequest(
            params=types.ElicitRequestFormParams(
                message=approval_message(request), requested_schema=APPROVAL_SCHEMA
            )
        )
        return InputRequired(
            types.InputRequiredResult(input_requests={INPUT_KEY: elicit}, request_state=token), self.name
        )

    def _resume(self, request: ApprovalRequest) -> Approval:
        """Validate an input-required retry. Tokens are single-use and bound to tool + arguments."""
        self._expire()
        pending = self._pending.pop(request.request_state or "", None)
        if pending is None:
            return Approval(False, self.name, "approval token unknown, used or expired")
        if pending.tool != request.tool or pending.args_sha256 != args_sha256(request.args):
            return Approval(False, self.name, "approval does not match this call's tool and arguments")
        result = (request.input_responses or {}).get(INPUT_KEY)
        if result is None:
            return Approval(False, self.name, "no approval answer in the retry")
        if _approved_in(result):
            return Approval(True, self.name)
        return Approval(False, self.name, _denial_note(result))

    def _expire(self) -> None:
        now = self._clock()
        for token in [t for t, p in self._pending.items() if p.expires_at <= now]:
            del self._pending[token]


TtyOpener = Callable[[], tuple[TextIO, TextIO]]


def open_console() -> tuple[TextIO, TextIO]:
    """Open the controlling terminal for (reading, writing), bypassing the MCP stdio channel."""
    if os.name == "nt":
        return open("CONIN$", encoding="utf-8"), open("CONOUT$", "w", encoding="utf-8")
    tty_in = open("/dev/tty", encoding="utf-8")
    return tty_in, open("/dev/tty", "w", encoding="utf-8")


class TtyApprover:
    name = "tty"

    def __init__(self, timeout_s: float = DEFAULT_TIMEOUT_S, opener: TtyOpener = open_console) -> None:
        self.timeout_s = timeout_s
        self._opener = opener
        self._lock = anyio.Lock()  # one prompt at a time

    async def approve(self, request: ApprovalRequest, ctx: Any) -> Approval:
        async with self._lock:
            try:
                with anyio.fail_after(self.timeout_s):
                    answer = await anyio.to_thread.run_sync(self._ask, request, abandon_on_cancel=True)
            except TimeoutError:
                return Approval(False, self.name, f"no answer within {self.timeout_s:g}s")
            except Exception as exc:
                log.warning("terminal approval failed: %r", exc)
                return Approval(False, self.name, f"terminal unavailable ({type(exc).__name__})")
        if answer.strip().lower() in ("y", "yes"):
            return Approval(True, self.name)
        return Approval(False, self.name, "user did not approve")

    def _ask(self, request: ApprovalRequest) -> str:
        reader, writer = self._opener()
        try:
            writer.write("\n" + approval_message(request) + "\nAllow? [y/N] ")
            writer.flush()
            return reader.readline()
        finally:
            for stream in (reader, writer):
                try:
                    stream.close()
                except Exception:
                    pass


def make_approver(name: str, *, timeout_s: float = DEFAULT_TIMEOUT_S) -> Approver:
    if name == "elicit":
        return ElicitApprover(timeout_s)
    if name == "tty":
        return TtyApprover(timeout_s)
    if name == "deny":
        return DenyApprover()
    if name == "approve":
        return ApproveApprover()
    raise ValueError(f"unknown approver {name!r}")
