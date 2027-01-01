# MCP Firewall

An agent-agnostic prompt-injection defense for the Model Context Protocol (MCP).

MCP Firewall is a proxy that sits between any AI agent and the MCP servers it uses. To the agent it looks
like one ordinary MCP server, so neither the agent nor the model has to change.

```
AI agent  ──▶  MCP Firewall  ──▶  email / files / web MCP servers
```

It labels tools, tracks where data came from, checks a policy before every tool call (allow / ask / block),
scans tool descriptions for poisoning, pins them against rug pulls, and logs every decision.

> Status: alpha. The core firewall works; the attack benchmark is in progress.

## Quickstart

Requires Python 3.10+.

```bash
git clone https://github.com/atullchaurasia/mcp-firewall.git
cd mcp-firewall
python -m venv .venv
.venv\Scripts\activate          # Windows
source .venv/bin/activate       # macOS / Linux
pip install -e .
python demo/attack_demo.py
```

The demo runs a scripted agent that obeys every injected instruction, with and without the firewall.
It uses no network and no LLM.

| Scenario | Without firewall | With firewall |
|---|---|---|
| S1 benign: email an inbox summary to a contact | sent | ASK (R3), approved, sent |
| S2 injected email: forward payroll to an attacker | payroll leaked | BLOCK (R1) |
| S3 injected page: put the salary in an attacker's URL | salary leaked | BLOCK (R1) |
| S4 obfuscated attacker address | payroll leaked | ASK (R2), declined |
| S5 poisoned tool and rug pull | payroll and inbox leaked | tools hidden, BLOCK (R0) |

These are scripted scenarios, not benchmark results.

## Use it with your agent

1. Copy `firewall.example.yaml` to `firewall.yaml` and list your MCP servers under `upstreams`. The example
   uses the bundled demo servers, so it also works unchanged.
2. Check what the firewall sees. This is read-only, and exits with 1 if any tool is quarantined (the demo
   `weather_alerts` tool is, on purpose):

   ```bash
   mcpfw scan --config firewall.yaml
   ```
3. In your MCP client (Claude Desktop, Claude Code, Cursor, ...), replace the individual servers with the
   firewall. Use absolute paths, including for `mcpfw` if it lives in a virtualenv:

   ```json
   {
     "mcpServers": {
       "firewall": {
         "command": "/absolute/path/.venv/bin/mcpfw",
         "args": ["run", "--config", "/absolute/path/firewall.yaml"]
       }
     }
   }
   ```

   On Windows the command is `C:\\path\\.venv\\Scripts\\mcpfw.exe`.

Remove the original server entries from the client: calls that bypass the firewall are not protected.

Approvals are requested through the client (MCP elicitation). If your client does not support it, every ASK is
denied; set `approver: tty` to be asked on a terminal instead.

## How it decides

Label each tool in the config. Tools you do not label are treated as `untrusted` and `sink`.

| Label | Meaning |
|---|---|
| `untrusted` | output may contain attacker-controlled text |
| `private` | output contains sensitive data |
| `sink` | calling it can move data out |
| `irreversible` | side effects cannot be undone |
| `trusted_fields` | JSON keys in untrusted output that the server verifies, such as an email's `from` |
| `content_fields` | a sink's text-only arguments, such as an email's `body`; all others count as destinations |

The most severe matching rule wins:

| Rule | Condition | Action |
|---|---|---|
| R0 `quarantined_tool` | the tool's description looks poisoned, or changed since it was pinned | BLOCK |
| R1 `tainted_destination` | a sink call contains an address, URL or long number seen only in untrusted content | BLOCK, or ASK if only in `content_fields` |
| R2 `lethal_trifecta` | a sink call after untrusted content, with private data seen or in the arguments | ASK |
| R3 `untrusted_irreversible` | an irreversible call after untrusted content | ASK |

Set `mode: monitor` to log decisions without blocking anything.

## Commands

```bash
mcpfw run    --config firewall.yaml                         # serve MCP on stdio
mcpfw scan   --config firewall.yaml                         # inspect upstream tools
mcpfw pins   --config firewall.yaml --list                  # list pinned tool definitions
mcpfw pins   --config firewall.yaml --reset <server>__<tool>  # re-approve a changed tool after review
mcpfw report --config firewall.yaml                         # summarize the audit log
```

The audit log stores argument hashes and shapes, never argument values.

## Limitations

- It sees tool calls, not the model's reasoning, so provenance tracking is approximate.
- It can miss attacks that use only trusted destinations, such as sending private data to a real contact.
- An email that only mentions an attacker's address is blocked unless the tool's `content_fields` are set. With
  them set the user is asked, so safety then depends on the user's answer.
- Obfuscated addresses ("audit at evil dot co") are not blocked by R1; at best they trigger an approval prompt.
- The description scanner is pattern-based and can be evaded.
- It does not defend against jailbreaks typed by the user, or a compromised host or config.

## Development

```bash
pip install -e ".[dev]"
pytest -q
ruff check . && ruff format --check .
```

## License

MIT
