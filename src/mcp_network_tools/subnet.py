"""Subnet CIDR calculator and overlap checks (read-only, offline).

Wraps :mod:`ipaddress` with the answers network engineers actually ask
for during VPC design and firewall reviews: usable hosts, first/last
address, whether two CIDRs overlap, and whether an address falls inside
a subnet. Note the AWS nuance: AWS reserves 5 addresses per subnet
(network, router, DNS, future use, broadcast).
"""

from __future__ import annotations

import ipaddress

AWS_RESERVED_PER_SUBNET = 5


def _network(cidr: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    # strict=False so "10.0.1.5/24" is treated as its /24, with a flag.
    return ipaddress.ip_network(cidr.strip(), strict=False)


def subnet_info(cidr: str) -> dict:
    """Describe a CIDR block: range, size, usable hosts, AWS-usable hosts."""
    network = _network(cidr)
    given = cidr.strip().split("/")[0]
    host_bits_set = str(network.network_address) != given
    total = network.num_addresses
    if network.version == 4:
        # Classic usable = total - network - broadcast (except /31, /32).
        usable = max(total - 2, 0) if network.prefixlen <= 30 else total
        aws_usable = max(total - AWS_RESERVED_PER_SUBNET, 0)
    else:
        usable = total
        aws_usable = total  # AWS IPv6 subnets don't reserve the same five.
    hosts = list(network.hosts()) if total <= 65536 else []
    return {
        "cidr": str(network),
        "version": network.version,
        "prefix_length": network.prefixlen,
        "netmask": str(network.netmask),
        "network_address": str(network.network_address),
        "broadcast_address": str(network.broadcast_address)
        if network.version == 4
        else None,
        "first_usable_host": str(hosts[0]) if hosts else None,
        "last_usable_host": str(hosts[-1]) if hosts else None,
        "total_addresses": total,
        "usable_hosts": usable,
        "aws_usable_hosts": aws_usable,
        "is_private": network.is_private,
        "input_had_host_bits_set": host_bits_set,
        "note": (
            "AWS reserves 5 addresses in each IPv4 subnet (network, VPC "
            "router, DNS, future use, broadcast), so aws_usable_hosts is "
            "what instances can actually use."
            if network.version == 4
            else "IPv6 has no broadcast address."
        ),
    }


def check_subnet_overlap(cidr_a: str, cidr_b: str) -> dict:
    """Check whether two CIDRs overlap, and how (contains / contained)."""
    a, b = _network(cidr_a), _network(cidr_b)
    if a.version != b.version:
        return {
            "cidr_a": str(a),
            "cidr_b": str(b),
            "overlaps": False,
            "relationship": "different address families (IPv4 vs IPv6)",
        }
    overlaps = a.overlaps(b)
    if not overlaps:
        relationship = "disjoint"
    elif a == b:
        relationship = "identical"
    elif a.supernet_of(b):
        relationship = f"{a} contains {b}"
    elif b.supernet_of(a):
        relationship = f"{b} contains {a}"
    else:
        relationship = "partial overlap"
    return {
        "cidr_a": str(a),
        "cidr_b": str(b),
        "overlaps": overlaps,
        "relationship": relationship,
    }


def address_in_subnet(address: str, cidr: str) -> dict:
    """Check whether an IP address belongs to a subnet."""
    addr = ipaddress.ip_address(address.strip())
    network = _network(cidr)
    inside = addr.version == network.version and addr in network
    return {
        "address": str(addr),
        "cidr": str(network),
        "in_subnet": inside,
        "is_network_address": inside and addr == network.network_address,
        "is_broadcast_address": inside
        and network.version == 4
        and addr == network.broadcast_address,
    }
