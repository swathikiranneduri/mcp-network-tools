# mcp-network-tools

A read-only [Model Context Protocol (MCP)](https://modelcontextprotocol.io)
server that gives an AI assistant the network-analysis tools a cloud network
engineer reaches for during an incident: VPC flow-log analysis, security-group
rule explanation, and subnet math.

Every tool is **read-only and offline**. You pass data in (flow-log text,
security-group rules, CIDRs); analysis comes back. Nothing here calls a cloud
API, holds credentials, or changes infrastructure.

## Why this exists

At T-Mobile I work on a Claude + MCP incident-triage agent for cloud network
operations — an IAM-scoped, read-only agent that investigates network
incidents and drafts a preliminary report, saving 2+ hours of manual
investigation per incident. My part is the MCP-to-cloud layer: the tools the
model can call, and the guardrails around them.

Two lessons from that work shaped this project:

1. **The tool contract is the product.** The model only sees a tool's name,
   description, and schema. Clear docstrings and typed inputs matter as much
   as the implementation.
2. **Read-only by design.** An incident agent that can explain a security
   group or summarize rejected traffic is useful; one that can *change* a
   security group at 3 a.m. is a liability. Candidate firewall rules here are
   drafts for human review, never applied automatically.

This repo is a clean-room, personal re-implementation of that *pattern* with
synthetic example data. It contains no employer code, data, or internal
details.

## Architecture

```
MCP host (Claude Desktop / Claude Code / any MCP client)
        │  stdio, JSON-RPC
        ▼
src/mcp_network_tools/server.py     MCP Python SDK (MCPServer / FastMCP),
        │                           tool registration, read-only annotations
        ├── flowlogs.py             VPC flow-log parse/analyze/top-talkers/
        │                           rejected summary/candidate rules
        ├── security_groups.py      rule explanation + risk warnings
        └── subnet.py               CIDR calculator / overlap / membership
```

The analysis modules are pure Python with no MCP dependency, so they are
unit-testable (and reusable) without a server. `server.py` is a thin
registration layer: function name → tool name, docstring → tool description,
type hints → input schema.

## Tools

| Tool | What it does |
| --- | --- |
| `analyze_flow_logs` | Totals, ACCEPT/REJECT counts, top sources/destinations/pairs/ports by bytes, bytes by protocol |
| `top_talkers` | Rank src→dst pairs by bytes or packets |
| `rejected_traffic_summary` | Top blocked sources, destinations, ports, flows — "why can't X reach Y?" |
| `suggest_firewall_rules` | Candidate allow rules from repeatedly observed flows (human review required) |
| `explain_security_group` | Plain-language rule explanation; flags world-open SSH/RDP/databases, all-traffic rules, wide ranges |
| `subnet_info` | Network/broadcast, usable hosts, first/last host, AWS-usable hosts (AWS reserves 5/subnet) |
| `check_subnet_overlap` | Overlap + relationship (identical / contains / partial / disjoint) |
| `address_in_subnet` | Membership check for an IP in a CIDR |

Flow-log parsing supports the default v2 format, comma-delimited records, an
optional header line (custom formats), and `-` placeholders. Security-group
input accepts the boto3 `IpPermissions` / `IpPermissionsEgress` shape from
`DescribeSecurityGroups`, or simple `{protocol, from_port, to_port, cidr}`
dicts.

## Install and run

Requires Python 3.10+.

```bash
git clone https://github.com/swathikiranneduri/mcp-network-tools.git
cd mcp-network-tools
python -m venv .venv && source .venv/bin/activate
pip install -e .
mcp-network-tools          # serves over stdio; an MCP host launches this
```

Register it with an MCP host, e.g. Claude Desktop
(`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "network-tools": {
      "command": "/absolute/path/to/mcp-network-tools/.venv/bin/mcp-network-tools"
    }
  }
}
```

Or with Claude Code:

```bash
claude mcp add network-tools -- /absolute/path/to/.venv/bin/mcp-network-tools
```

> SDK note: the official MCP Python SDK 2.x renamed `FastMCP` to
> `MCPServer`. `server.py` imports whichever is available, so this runs on
> SDK 1.x and 2.x.

## Example prompts

With sample data in [`examples/sample_flow_logs.txt`](examples/sample_flow_logs.txt):

- *"Here are VPC flow logs from the last hour — who are the top talkers, and
  is anything being rejected that shouldn't be?"*
- *"Summarize the rejected traffic. Which external addresses are probing us,
  and on what ports?"*
- *"Draft candidate firewall rules from the accepted traffic seen at least
  3 times, and tell me what you'd double-check before applying each."*
- *"Explain this security group and flag anything risky"* (paste
  `DescribeSecurityGroups` output)
- *"We're carving 10.0.0.0/16 into /24s — how many usable hosts per subnet
  in AWS, and does 10.0.5.0/24 overlap 10.0.4.0/23?"*

## Tests

```bash
pip install -e ".[dev]"
pytest
```

## Scope and honesty notes

- Analysis only: no AWS/Azure API calls, no credentials, no writes. A
  production version would fetch flow logs from CloudWatch/S3 under an
  IAM-scoped read-only role; here the caller supplies the text so the tool
  boundary stays obvious and testable.
- `suggest_firewall_rules` drafts candidates from *observed* traffic.
  Observed ≠ intended: every candidate needs human confirmation, and
  security-group references are preferable to raw IPs where possible.
- Built with AI assistance (Claude), reviewed and tested by me. The design
  reflects my production MCP/networking work; the code and data here are
  personal and synthetic.

## License

MIT — see [LICENSE](LICENSE).
