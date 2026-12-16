"""Explain AWS security-group rules in plain language (read-only, offline).

Accepts the ``IpPermissions`` / ``IpPermissionsEgress`` shape returned by
EC2 ``DescribeSecurityGroups`` (boto3), or a simple list of rule dicts:

    {"direction": "ingress", "protocol": "tcp", "from_port": 443,
     "to_port": 443, "cidr": "0.0.0.0/0", "description": "https"}

Flags the patterns that bite in reviews: world-open sensitive ports,
all-traffic rules, and very wide port ranges.
"""

from __future__ import annotations

SENSITIVE_PORTS = {
    22: "SSH",
    23: "Telnet",
    3389: "RDP",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
    9200: "Elasticsearch",
    1433: "SQL Server",
}

WORLD_CIDRS = {"0.0.0.0/0", "::/0"}


def _protocol_label(protocol: str) -> str:
    protocol = str(protocol).lower()
    return {"-1": "all protocols", "6": "tcp", "17": "udp", "1": "icmp"}.get(
        protocol, protocol
    )


def _normalize(rules: list[dict], default_direction: str) -> list[dict]:
    """Flatten boto3 IpPermissions entries (or simple dicts) to flat rules."""
    flat: list[dict] = []
    for rule in rules:
        if "IpProtocol" in rule:  # boto3 DescribeSecurityGroups shape
            protocol = _protocol_label(rule.get("IpProtocol", "-1"))
            from_port = rule.get("FromPort")
            to_port = rule.get("ToPort")
            sources: list[str] = []
            for rng in rule.get("IpRanges", []):
                sources.append(rng.get("CidrIp", ""))
            for rng in rule.get("Ipv6Ranges", []):
                sources.append(rng.get("CidrIpv6", ""))
            for pair in rule.get("UserIdGroupPairs", []):
                sources.append(f"security-group:{pair.get('GroupId', '?')}")
            for prefix in rule.get("PrefixListIds", []):
                sources.append(f"prefix-list:{prefix.get('PrefixListId', '?')}")
            for source in sources or ["(no source)"]:
                flat.append(
                    {
                        "direction": default_direction,
                        "protocol": protocol,
                        "from_port": from_port,
                        "to_port": to_port,
                        "source": source,
                        "description": rule.get("Description", ""),
                    }
                )
        else:  # simple dict shape
            flat.append(
                {
                    "direction": rule.get("direction", default_direction),
                    "protocol": _protocol_label(rule.get("protocol", "-1")),
                    "from_port": rule.get("from_port"),
                    "to_port": rule.get("to_port"),
                    "source": rule.get("cidr") or rule.get("source") or "(no source)",
                    "description": rule.get("description", ""),
                }
            )
    return flat


def _explain(rule: dict) -> tuple[str, list[str]]:
    direction = rule["direction"]
    verb = "allows inbound" if direction == "ingress" else "allows outbound"
    proto = rule["protocol"]
    from_port, to_port = rule["from_port"], rule["to_port"]
    if proto == "all protocols" or (from_port is None and to_port is None):
        ports = "all ports"
    elif from_port == to_port:
        ports = f"port {from_port}"
    else:
        ports = f"ports {from_port}-{to_port}"
    peer = "from" if direction == "ingress" else "to"
    text = f"{verb} {proto} {ports} {peer} {rule['source']}"
    if rule["description"]:
        text += f" ({rule['description']})"

    warnings: list[str] = []
    world_open = rule["source"] in WORLD_CIDRS
    if proto == "all protocols" and world_open:
        warnings.append("ALL traffic open to the entire internet")
    elif proto == "all protocols":
        warnings.append("all protocols/ports open to this source")
    if world_open and from_port is not None and to_port is not None:
        for port, service in SENSITIVE_PORTS.items():
            if from_port <= port <= to_port:
                warnings.append(f"{service} ({port}) open to the entire internet")
        if to_port - from_port >= 1000:
            warnings.append(f"very wide port range ({from_port}-{to_port}) world-open")
    return text, warnings


def explain_security_group(
    ingress_rules: list[dict] | None = None,
    egress_rules: list[dict] | None = None,
) -> dict:
    """Explain ingress/egress rules and collect risk warnings.

    Pass boto3 ``IpPermissions`` as ``ingress_rules`` and
    ``IpPermissionsEgress`` as ``egress_rules``, or simple rule dicts.
    """
    flat = _normalize(ingress_rules or [], "ingress") + _normalize(
        egress_rules or [], "egress"
    )
    explained = []
    all_warnings: list[str] = []
    for rule in flat:
        text, warnings = _explain(rule)
        explained.append({**rule, "explanation": text, "warnings": warnings})
        all_warnings.extend(warnings)
    return {
        "rule_count": len(explained),
        "rules": explained,
        "warnings": all_warnings,
        "note": (
            "Security groups are stateful: return traffic for an allowed "
            "connection is permitted without a matching rule in the other "
            "direction. Rules only allow; there are no deny rules."
        ),
    }
