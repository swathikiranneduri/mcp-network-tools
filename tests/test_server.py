"""Smoke-test the MCP server registration (skipped without the SDK)."""

import asyncio

import pytest

pytest.importorskip("mcp")

from mcp_network_tools.server import mcp  # noqa: E402

EXPECTED_TOOLS = {
    "analyze_flow_logs",
    "top_talkers",
    "rejected_traffic_summary",
    "suggest_firewall_rules",
    "explain_security_group",
    "subnet_info",
    "check_subnet_overlap",
    "address_in_subnet",
}


def test_all_tools_registered():
    tools = asyncio.run(mcp.list_tools())
    assert {t.name for t in tools} == EXPECTED_TOOLS
    for tool in tools:
        assert tool.description  # docstring becomes the model-facing description
