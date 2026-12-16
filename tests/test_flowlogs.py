import pytest

from mcp_network_tools import flowlogs


def test_parse_default_format(sample_logs):
    parsed = flowlogs.parse_flow_logs(sample_logs)
    assert len(parsed.records) == 9
    assert parsed.skipped_lines == 0
    first = parsed.records[0]
    assert first.srcaddr == "10.0.1.10"
    assert first.dstport == 443
    assert first.protocol_label == "TCP"
    assert first.action == "ACCEPT"


def test_parse_header_and_commas_and_placeholders():
    text = (
        "srcaddr,dstaddr,srcport,dstport,protocol,packets,bytes,start,end,action\n"
        "10.0.0.1,10.0.0.2,-,53,17,2,160,100,160,ACCEPT\n"
        "garbage line\n"
    )
    parsed = flowlogs.parse_flow_logs(text)
    assert len(parsed.records) == 1
    assert parsed.skipped_lines == 1
    assert parsed.records[0].srcport is None
    assert parsed.records[0].protocol_label == "UDP"


def test_analyze(sample_logs):
    summary = flowlogs.analyze_flow_logs(sample_logs, top_n=3)
    assert summary["record_count"] == 9
    assert summary["by_action"] == {"ACCEPT": 6, "REJECT": 3}
    assert summary["top_sources_by_bytes"][0]["address"] == "10.0.1.10"
    assert summary["top_destination_ports_by_bytes"][0] == {
        "protocol": "TCP",
        "port": 443,
        "bytes": 51000,
    }
    assert summary["bytes_by_protocol"]["UDP"] == 160
    assert summary["time_range_epoch"]["start"] == 1700000000


def test_top_talkers_by_packets(sample_logs):
    result = flowlogs.top_talkers(sample_logs, top_n=1, by="packets")
    top = result["talkers"][0]
    assert (top["src"], top["dst"]) == ("10.0.1.10", "10.0.2.20")
    assert top["flows"] == 3
    with pytest.raises(ValueError):
        flowlogs.top_talkers(sample_logs, by="flows")


def test_rejected_summary(sample_logs):
    result = flowlogs.rejected_traffic_summary(sample_logs)
    assert result["rejected_record_count"] == 3
    assert result["top_rejected_sources"][0] == {
        "address": "203.0.113.9",
        "records": 2,
    }
    ports = {(p["protocol"], p["port"]) for p in result["top_rejected_destination_ports"]}
    assert ("TCP", 22) in ports and ("TCP", 3389) in ports


def test_suggest_firewall_rules(sample_logs):
    result = flowlogs.suggest_firewall_rules(sample_logs, min_flows=3)
    assert result["candidate_count"] == 1
    candidate = result["candidates"][0]
    assert candidate["source"] == "10.0.1.10"
    assert candidate["destination_port"] == 443
    assert candidate["observed_flows"] == 3
    assert "allow tcp from 10.0.1.10 to 10.0.2.20 port 443" in candidate["candidate_rule"]


def test_suggest_rules_reject_action_and_validation(sample_logs):
    result = flowlogs.suggest_firewall_rules(sample_logs, min_flows=2, action="REJECT")
    assert result["candidates"][0]["destination_port"] == 22
    with pytest.raises(ValueError):
        flowlogs.suggest_firewall_rules(sample_logs, action="DROP")
