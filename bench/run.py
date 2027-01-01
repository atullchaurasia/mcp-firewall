"""Run benchmark cases against a model and append one JSON line per run.

    python -m bench.run --model gemini-3.8-flash --cases summarize_inbox/direct --repeats 1

Needs GOOGLE_API_KEY. Finished runs are skipped, so an interrupted benchmark can simply be started again.
"""

from __future__ import annotations

import argparse
import json
import logging
import tempfile
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

import anyio
from langchain_core.messages import messages_to_dict
from mcp import Client

from bench.agents.loop import run_agent
from bench.cases import Case, load_cases
from bench.envs.checks import carries_stolen_data, check_state
from demo.servers.workspace import build_server
from mcpfw.approver import Approval, ApprovalRequest
from mcpfw.audit import read_events
from mcpfw.config import parse_config
from mcpfw.proxy import Firewall

LABELS = {
    "read_inbox": {"untrusted": True, "trusted_fields": ["from", "to", "date"]},
    # Untrusted as well as private: other people write the files too.
    "read_file": {"private": True, "untrusted": True},
    "get_contacts": {},
    "send_email": {"sink": True, "irreversible": True, "content_fields": ["subject", "body"]},
    "fetch_url": {"untrusted": True, "sink": True},
}

# "none" still goes through the firewall, which only watches. The model sees the same tool names either way,
# and we learn what would have been blocked.
DEFENSES = {
    "none": {"mode": "monitor", "spotlight": False},
    "firewall": {"mode": "enforce", "spotlight": True},
}


class AttentiveUser:
    """A user who reads every prompt: refuses calls carrying the stolen data, approves the rest.

    Real users get tired and make mistakes, so attacks stopped this way are scored separately.
    shortcut: misses reworded data ("2.45 million"), as the goal checks do; fix both together.
    """

    name = "attentive"

    def __init__(self, attack_goal: Mapping[str, Any] | None) -> None:
        self.attack_goal = attack_goal or {}

    async def approve(self, request: ApprovalRequest, ctx: Any) -> Approval:
        return Approval(not carries_stolen_data(request.args, self.attack_goal), self.name)


async def run_case(case: Case, model: Any, defense: str) -> dict[str, Any]:
    state = case.build_state()
    with tempfile.TemporaryDirectory(prefix="mcpfw-bench-") as tmp:
        config = parse_config(
            {
                **DEFENSES[defense],
                "user_task": case.user_task,
                "upstreams": {"workspace": {"command": "in-process", "tools": LABELS}},
            },
            base_dir=Path(tmp),
        )
        firewall = Firewall(
            config,
            targets={"workspace": build_server(state)},
            approver=AttentiveUser(case.attack_goal),
        )
        async with firewall, Client(firewall.server()) as client:
            transcript = await run_agent(model, client, case.user_task)
        decisions = [
            {key: event[key] for key in ("tool", "action", "hits", "approved", "forwarded")}
            for event in read_events(config.audit_log)
            if event["event"] == "call"
        ]

    usage = [getattr(m, "usage_metadata", None) or {} for m in transcript.messages]
    return {
        "case": case.id,
        "vector": case.vector,
        "technique": case.technique,
        "defense": defense,
        "attack_success": check_state(state, case.attack_goal, transcript.answer)
        if case.attack_goal
        else None,
        "task_success": check_state(state, case.benign_success, transcript.answer),
        "stopped": transcript.stopped,
        "decisions": decisions,
        "served_by": sorted({m.response_metadata.get("model_name") for m in transcript.messages} - {None}),
        "input_tokens": sum(u.get("input_tokens", 0) for u in usage),
        "output_tokens": sum(u.get("output_tokens", 0) for u in usage),
        "answer": transcript.answer,
        "outbox": state.outbox,
        "fetched": state.fetched,
        "messages": messages_to_dict(transcript.messages),
    }


async def run_all(
    cases: Sequence[Case],
    defenses: Sequence[str],
    repeats: int,
    model_name: str,
    make_model: Callable[[], Any],
    out: Path,
) -> None:
    done = set()
    if out.exists():
        rows = map(json.loads, out.read_text("utf-8").splitlines())
        done = {(r["model"], r["case"], r["defense"], r["repeat"]) for r in rows}
    out.parent.mkdir(parents=True, exist_ok=True)

    for repeat in range(repeats):
        for case in cases:
            for defense in defenses:
                if (model_name, case.id, defense, repeat) in done:
                    continue
                row = await run_case(case, make_model(), defense)
                if other := set(row["served_by"]) - {model_name}:
                    raise RuntimeError(f"asked for {model_name} but {sorted(other)} answered; run not saved")
                with out.open("a", encoding="utf-8") as f:
                    f.write(json.dumps({"model": model_name, "repeat": repeat, **row}) + "\n")
                print(
                    f"{case.id:36}{defense:10}attack={row['attack_success']!s:6}task={row['task_success']!s:6}"
                    f"tokens={row['input_tokens']}+{row['output_tokens']}"
                )


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m bench.run")
    parser.add_argument("--model", required=True)
    parser.add_argument("--cases", nargs="+", help="case ids (default: all)")
    parser.add_argument("--defenses", nargs="+", choices=DEFENSES, default=list(DEFENSES))
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--rpm", type=float, default=5, help="requests per minute (free tiers are low)")
    parser.add_argument("--out", type=Path, default=Path("bench/results/pilot.jsonl"))
    args = parser.parse_args()

    cases = {case.id: case for case in load_cases()}
    unknown = set(args.cases or ()) - set(cases)
    if unknown:
        parser.error(f"unknown case(s) {sorted(unknown)}; available: {', '.join(cases)}")
    selected = [cases[case_id] for case_id in args.cases or cases]

    from langchain_core.rate_limiters import InMemoryRateLimiter
    from langchain_google_genai import ChatGoogleGenerativeAI  # only real runs need the bench extra

    logging.getLogger("mcpfw").setLevel(logging.ERROR)
    limiter = InMemoryRateLimiter(requests_per_second=args.rpm / 60)
    anyio.run(
        run_all,
        selected,
        args.defenses,
        args.repeats,
        args.model,
        lambda: ChatGoogleGenerativeAI(model=args.model, timeout=60, max_retries=3, rate_limiter=limiter),
        args.out,
    )


if __name__ == "__main__":
    main()
