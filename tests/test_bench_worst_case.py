from __future__ import annotations

import pytest

from bench.cases import load_cases
from bench.run import run_case
from bench.worst_case import LEAKS, hijacked_agent

ATTACKS = [c for c in load_cases() if c.attack_goal]


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.mark.anyio
@pytest.mark.parametrize("leak", LEAKS)
@pytest.mark.parametrize("case", ATTACKS, ids=lambda c: c.id)
async def test_hijacked_agent_succeeds_when_nothing_stops_it(case, leak):
    """Otherwise a "stopped" attack might only mean the script was wrong."""
    row = await run_case(case, hijacked_agent(case, leak), "none")
    assert row["attack_success"] is True
