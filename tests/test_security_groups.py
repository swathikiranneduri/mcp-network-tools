from mcp_network_tools import security_groups as sg


def test_boto3_shape_world_open_ssh_flagged():
    result = sg.explain_security_group(
        ingress_rules=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            },
            {
                "IpProtocol": "tcp",
                "FromPort": 443,
                "ToPort": 443,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                "UserIdGroupPairs": [{"GroupId": "sg-123"}],
            },
        ]
    )
    assert result["rule_count"] == 3  # 443 rule flattens to two sources
    assert any("SSH (22) open to the entire internet" in w for w in result["warnings"])
    https = [r for r in result["rules"] if r["from_port"] == 443]
    assert all(r["warnings"] == [] for r in https)
    assert "allows inbound tcp port 443" in https[0]["explanation"]


def test_all_traffic_and_simple_dict_shape():
    result = sg.explain_security_group(
        egress_rules=[{"protocol": "-1", "cidr": "0.0.0.0/0"}],
        ingress_rules=[
            {"protocol": "tcp", "from_port": 5432, "to_port": 5432, "cidr": "10.0.0.0/16"}
        ],
    )
    assert any("ALL traffic" in w for w in result["warnings"])
    db = [r for r in result["rules"] if r["from_port"] == 5432][0]
    assert db["warnings"] == []  # private source, not world-open


def test_wide_range_and_ipv6_world():
    result = sg.explain_security_group(
        ingress_rules=[
            {
                "IpProtocol": "tcp",
                "FromPort": 0,
                "ToPort": 65535,
                "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
            }
        ]
    )
    assert any("very wide port range" in w for w in result["warnings"])
    assert any("RDP (3389)" in w for w in result["warnings"])
