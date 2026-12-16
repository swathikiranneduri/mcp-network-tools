import pytest

from mcp_network_tools import subnet


def test_subnet_info_24():
    info = subnet.subnet_info("10.0.1.0/24")
    assert info["network_address"] == "10.0.1.0"
    assert info["broadcast_address"] == "10.0.1.255"
    assert info["total_addresses"] == 256
    assert info["usable_hosts"] == 254
    assert info["aws_usable_hosts"] == 251
    assert info["first_usable_host"] == "10.0.1.1"
    assert info["is_private"] is True
    assert info["input_had_host_bits_set"] is False


def test_subnet_info_host_bits_and_small():
    info = subnet.subnet_info("10.0.1.5/24")
    assert info["cidr"] == "10.0.1.0/24"
    assert info["input_had_host_bits_set"] is True
    assert subnet.subnet_info("10.0.0.0/30")["aws_usable_hosts"] == 0


def test_overlap_relationships():
    assert subnet.check_subnet_overlap("10.0.0.0/16", "10.0.1.0/24")["overlaps"]
    assert "contains" in subnet.check_subnet_overlap("10.0.0.0/16", "10.0.1.0/24")["relationship"]
    assert subnet.check_subnet_overlap("10.0.0.0/24", "10.0.0.0/24")["relationship"] == "identical"
    disjoint = subnet.check_subnet_overlap("10.0.0.0/24", "10.0.1.0/24")
    assert disjoint["overlaps"] is False and disjoint["relationship"] == "disjoint"
    assert subnet.check_subnet_overlap("10.0.0.0/24", "fd00::/64")["overlaps"] is False


def test_address_in_subnet():
    assert subnet.address_in_subnet("10.0.1.50", "10.0.1.0/24")["in_subnet"]
    assert not subnet.address_in_subnet("10.0.2.50", "10.0.1.0/24")["in_subnet"]
    assert subnet.address_in_subnet("10.0.1.0", "10.0.1.0/24")["is_network_address"]
    with pytest.raises(ValueError):
        subnet.subnet_info("not-a-cidr")
