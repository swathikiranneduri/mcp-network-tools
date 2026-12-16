"""MCP server exposing read-only network/cloud analysis tools.

Built on the official MCP Python SDK. SDK 2.x renamed ``FastMCP`` to
``MCPServer``; this module supports both so the server runs on either.
Every tool is read-only and offline: callers pass data (flow-log text,
security-group rules, CIDRs) and get analysis back. Nothing here calls
AWS or mutates infrastructure — the same least-privilege shape as an
IAM-scoped read-only incident-triage agent.
"""

from __future__ import annotations

from typing import Any

try:  # MCP Python SDK >= 2.0
    from mcp.server import MCPServer as _Server
except ImportError:  # MCP Python SDK 1.x
    from mcp.server.fastmcp import FastMCP as _Server  # type: ignore[no-redef]

try:
    from mcp.types import ToolAnnotations

    _READ_ONLY = ToolAnnotations(readOnlyHint=True)
except Exception:  # pragma: no cover - very old SDKs
    _READ_ONLY = None

from . import flowlogs, security_groups, subnet

mcp = _Server(
    "mcp-network-tools",
    instructions=(
        "Read-only network analysis: VPC flow-log parsing/top-talkers/"
        "rejected-traffic/candidate firewall rules, security-group rule "
        "explanation with risk warnings, and subnet CIDR math. Tools "
        "analyze data you pass in; they never call cloud APIs or change "
        "infrastructure. Candidate firewall rules always need human review."
    ),
)


def _tool(fn):
    """Register a read-only tool across SDK versions."""
    if _READ_ONLY is not None:
        return mcp.tool(annotations=_READ_ONLY)(fn)
    return mcp.tool()(fn)


@_tool
def analyze_flow_logs(log_text: str, top_n: int = 10) -> dict[str, Any]:
    """Summarize AWS VPC flow-log text: totals, ACCEPT/REJECT counts,
    top sources/destinations/pairs/ports by bytes, bytes by protocol.
    Accepts the default v2 format, comma-delimited, or a header line."""
    return flowlogs.analyze_flow_logs(log_text, top_n=top_n)


@_tool
def top_talkers(log_text: str, top_n: int = 10, by: str = "bytes") -> dict[str, Any]:
    """Rank source->destination pairs in VPC flow logs by bytes or packets."""
    return flowlogs.top_talkers(log_text, top_n=top_n, by=by)


@_tool
def rejected_traffic_summary(log_text: str, top_n: int = 10) -> dict[str, Any]:
    """Summarize REJECT records in VPC flow logs: top blocked sources,
    destinations, ports, and flows. Useful for 'why can't X reach Y?'."""
    return flowlogs.rejected_traffic_summary(log_text, top_n=top_n)


@_tool
def suggest_firewall_rules(
    log_text: str, min_flows: int = 3, action: str = "ACCEPT", top_n: int = 25
) -> dict[str, Any]:
    """Draft candidate allow rules from repeatedly observed flow-log
    traffic (src, dst, protocol, dstport seen >= min_flows times).
    Candidates only — a human must confirm each flow is intended."""
    return flowlogs.suggest_firewall_rules(
        log_text, min_flows=min_flows, action=action, top_n=top_n
    )


@_tool
def explain_security_group(
    ingress_rules: list[dict] | None = None,
    egress_rules: list[dict] | None = None,
) -> dict[str, Any]:
    """Explain AWS security-group rules in plain language and flag risks
    (world-open SSH/RDP/databases, all-traffic rules, wide port ranges).
    Accepts boto3 IpPermissions/IpPermissionsEgress shapes or simple
    {protocol, from_port, to_port, cidr} dicts."""
    return security_groups.explain_security_group(ingress_rules, egress_rules)


@_tool
def subnet_info(cidr: str) -> dict[str, Any]:
    """CIDR calculator: network/broadcast, usable hosts, first/last host,
    and AWS-usable hosts (AWS reserves 5 addresses per IPv4 subnet)."""
    return subnet.subnet_info(cidr)


@_tool
def check_subnet_overlap(cidr_a: str, cidr_b: str) -> dict[str, Any]:
    """Check whether two CIDR blocks overlap and how they relate
    (identical / contains / contained / partial / disjoint)."""
    return subnet.check_subnet_overlap(cidr_a, cidr_b)


@_tool
def address_in_subnet(address: str, cidr: str) -> dict[str, Any]:
    """Check whether an IP address falls inside a subnet CIDR."""
    return subnet.address_in_subnet(address, cidr)


def main() -> None:
    """Run the server over stdio (the transport MCP hosts launch)."""
    mcp.run()


if __name__ == "__main__":
    main()
