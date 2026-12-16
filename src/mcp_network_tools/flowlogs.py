"""Parse and analyze AWS VPC Flow Log records (read-only, offline).

Supports the default (version 2) space-delimited format:

    version account-id interface-id srcaddr dstaddr srcport dstport
    protocol packets bytes start end action log-status

Also tolerates comma-delimited records, an optional header line naming the
fields, and ``-`` placeholders for missing values. No AWS calls are made;
callers pass log text they already retrieved.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field

DEFAULT_FIELDS = [
    "version",
    "account-id",
    "interface-id",
    "srcaddr",
    "dstaddr",
    "srcport",
    "dstport",
    "protocol",
    "packets",
    "bytes",
    "start",
    "end",
    "action",
    "log-status",
]

# IANA protocol numbers that show up most often in flow logs.
PROTOCOL_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 58: "ICMPv6"}


def protocol_name(number: int | None) -> str:
    if number is None:
        return "unknown"
    return PROTOCOL_NAMES.get(number, f"proto-{number}")


def _to_int(value: str | None) -> int | None:
    if value is None or value == "-":
        return None
    try:
        return int(value)
    except ValueError:
        return None


@dataclass(frozen=True)
class FlowRecord:
    srcaddr: str | None
    dstaddr: str | None
    srcport: int | None
    dstport: int | None
    protocol: int | None
    packets: int
    bytes: int
    start: int | None
    end: int | None
    action: str  # "ACCEPT" or "REJECT" (upper-cased; "" if unknown)
    interface_id: str | None = None
    account_id: str | None = None
    log_status: str | None = None

    @property
    def protocol_label(self) -> str:
        return protocol_name(self.protocol)


@dataclass
class ParseResult:
    records: list[FlowRecord] = field(default_factory=list)
    skipped_lines: int = 0


def parse_flow_logs(text: str) -> ParseResult:
    """Parse flow-log text into records; malformed lines are counted, not fatal."""
    result = ParseResult()
    fields = DEFAULT_FIELDS
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = [p.strip() for p in (line.split(",") if "," in line else line.split())]
        # Header line: names the fields (custom formats included).
        if parts[0].lower() in ("version", "srcaddr") and not parts[0].isdigit():
            fields = [p.lower() for p in parts]
            continue
        if len(parts) != len(fields):
            result.skipped_lines += 1
            continue
        row = dict(zip(fields, parts))

        def val(name: str) -> str | None:
            v = row.get(name)
            return None if v in (None, "-") else v

        result.records.append(
            FlowRecord(
                srcaddr=val("srcaddr"),
                dstaddr=val("dstaddr"),
                srcport=_to_int(row.get("srcport")),
                dstport=_to_int(row.get("dstport")),
                protocol=_to_int(row.get("protocol")),
                packets=_to_int(row.get("packets")) or 0,
                bytes=_to_int(row.get("bytes")) or 0,
                start=_to_int(row.get("start")),
                end=_to_int(row.get("end")),
                action=(val("action") or "").upper(),
                interface_id=val("interface-id"),
                account_id=val("account-id"),
                log_status=val("log-status"),
            )
        )
    return result


def analyze_flow_logs(text: str, top_n: int = 10) -> dict:
    """Summarize flow logs: totals, actions, top talkers, ports, protocols."""
    parsed = parse_flow_logs(text)
    records = parsed.records
    by_action = Counter(r.action or "UNKNOWN" for r in records)
    src_bytes: Counter[str] = Counter()
    dst_bytes: Counter[str] = Counter()
    pair_bytes: Counter[tuple[str, str]] = Counter()
    dst_ports: Counter[tuple[str, int]] = Counter()
    protocols: Counter[str] = Counter()
    for r in records:
        if r.srcaddr:
            src_bytes[r.srcaddr] += r.bytes
        if r.dstaddr:
            dst_bytes[r.dstaddr] += r.bytes
        if r.srcaddr and r.dstaddr:
            pair_bytes[(r.srcaddr, r.dstaddr)] += r.bytes
        if r.dstport is not None:
            dst_ports[(r.protocol_label, r.dstport)] += r.bytes
        protocols[r.protocol_label] += r.bytes

    starts = [r.start for r in records if r.start is not None]
    ends = [r.end for r in records if r.end is not None]
    return {
        "record_count": len(records),
        "skipped_lines": parsed.skipped_lines,
        "total_bytes": sum(r.bytes for r in records),
        "total_packets": sum(r.packets for r in records),
        "by_action": dict(by_action),
        "time_range_epoch": {
            "start": min(starts) if starts else None,
            "end": max(ends) if ends else None,
        },
        "top_sources_by_bytes": [
            {"address": addr, "bytes": b} for addr, b in src_bytes.most_common(top_n)
        ],
        "top_destinations_by_bytes": [
            {"address": addr, "bytes": b} for addr, b in dst_bytes.most_common(top_n)
        ],
        "top_pairs_by_bytes": [
            {"src": s, "dst": d, "bytes": b} for (s, d), b in pair_bytes.most_common(top_n)
        ],
        "top_destination_ports_by_bytes": [
            {"protocol": proto, "port": port, "bytes": b}
            for (proto, port), b in dst_ports.most_common(top_n)
        ],
        "bytes_by_protocol": dict(protocols.most_common()),
    }


def top_talkers(text: str, top_n: int = 10, by: str = "bytes") -> dict:
    """Rank source/destination pairs by bytes or packets."""
    if by not in ("bytes", "packets"):
        raise ValueError("by must be 'bytes' or 'packets'")
    records = parse_flow_logs(text).records
    totals: dict[tuple[str, str], dict] = defaultdict(
        lambda: {"bytes": 0, "packets": 0, "flows": 0}
    )
    for r in records:
        if not (r.srcaddr and r.dstaddr):
            continue
        entry = totals[(r.srcaddr, r.dstaddr)]
        entry["bytes"] += r.bytes
        entry["packets"] += r.packets
        entry["flows"] += 1
    ranked = sorted(totals.items(), key=lambda kv: kv[1][by], reverse=True)[:top_n]
    return {
        "ranked_by": by,
        "talkers": [
            {"src": src, "dst": dst, **stats} for (src, dst), stats in ranked
        ],
    }


def rejected_traffic_summary(text: str, top_n: int = 10) -> dict:
    """Summarize REJECT records: who is being blocked, on what ports."""
    records = [r for r in parse_flow_logs(text).records if r.action == "REJECT"]
    src_counts: Counter[str] = Counter()
    dst_counts: Counter[str] = Counter()
    port_counts: Counter[tuple[str, int]] = Counter()
    pair_counts: Counter[tuple[str, str, str, int | None]] = Counter()
    for r in records:
        if r.srcaddr:
            src_counts[r.srcaddr] += 1
        if r.dstaddr:
            dst_counts[r.dstaddr] += 1
        if r.dstport is not None:
            port_counts[(r.protocol_label, r.dstport)] += 1
        if r.srcaddr and r.dstaddr:
            pair_counts[(r.srcaddr, r.dstaddr, r.protocol_label, r.dstport)] += 1
    return {
        "rejected_record_count": len(records),
        "rejected_bytes": sum(r.bytes for r in records),
        "top_rejected_sources": [
            {"address": a, "records": c} for a, c in src_counts.most_common(top_n)
        ],
        "top_rejected_destinations": [
            {"address": a, "records": c} for a, c in dst_counts.most_common(top_n)
        ],
        "top_rejected_destination_ports": [
            {"protocol": p, "port": port, "records": c}
            for (p, port), c in port_counts.most_common(top_n)
        ],
        "top_rejected_flows": [
            {"src": s, "dst": d, "protocol": p, "dstport": port, "records": c}
            for (s, d, p, port), c in pair_counts.most_common(top_n)
        ],
    }


def suggest_firewall_rules(
    text: str, min_flows: int = 3, action: str = "ACCEPT", top_n: int = 25
) -> dict:
    """Draft candidate allow rules from repeatedly observed flows.

    Aggregates records with the given action by
    (src, dst, protocol, dstport) and emits a candidate rule for each
    combination seen at least ``min_flows`` times. These are *candidates
    for human review* — observed traffic is not proof traffic is wanted,
    and ephemeral source ports are deliberately not part of a rule.
    """
    action = action.upper()
    if action not in ("ACCEPT", "REJECT"):
        raise ValueError("action must be 'ACCEPT' or 'REJECT'")
    groups: dict[tuple, dict] = defaultdict(
        lambda: {"flows": 0, "bytes": 0, "packets": 0}
    )
    for r in parse_flow_logs(text).records:
        if r.action != action or not (r.srcaddr and r.dstaddr):
            continue
        key = (r.srcaddr, r.dstaddr, r.protocol_label, r.dstport)
        groups[key]["flows"] += 1
        groups[key]["bytes"] += r.bytes
        groups[key]["packets"] += r.packets

    candidates = [
        {
            "source": src,
            "destination": dst,
            "protocol": proto,
            "destination_port": port,
            "observed_flows": stats["flows"],
            "observed_bytes": stats["bytes"],
            "observed_packets": stats["packets"],
            "candidate_rule": (
                f"allow {proto.lower()} from {src} to {dst}"
                + (f" port {port}" if port is not None else "")
            ),
        }
        for (src, dst, proto, port), stats in groups.items()
        if stats["flows"] >= min_flows
    ]
    candidates.sort(key=lambda c: c["observed_flows"], reverse=True)
    return {
        "based_on_action": action,
        "min_flows": min_flows,
        "candidate_count": len(candidates),
        "candidates": candidates[:top_n],
        "review_note": (
            "Candidates only: confirm each flow is intended before adding a "
            "rule, widen host addresses to subnets only deliberately, and "
            "prefer security-group references over raw IPs where possible."
        ),
    }
