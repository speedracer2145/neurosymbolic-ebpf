"""
layer2/protocol_resolver.py — Packet Offset → Protocol Field Resolver

Resolves raw packet byte offsets to named protocol fields.
Handles: Ethernet II, IPv4, IPv6, TCP, UDP, ICMP.
Context-sensitive for VLAN-tagged frames.
"""
from __future__ import annotations
from typing import Optional
from semantic_ir import FieldRef, Protocol


# ─── Standard Ethernet II + IPv4/IPv6 (no VLAN, no IP options) ──────────────
# Format: (offset_bytes, size_bytes) → FieldRef
#
# Ethernet header: 14 bytes (bytes 0-13)
# IPv4 header:     20 bytes (bytes 14-33, assuming no options)
# IPv6 header:     40 bytes (bytes 14-53)
# TCP header:      20 bytes (bytes 34-53, assuming no options)
# UDP header:       8 bytes (bytes 34-41)

_BASE_FIELDS: dict = {
    # ── Ethernet II (offsets 0-13) ────────────────────────────────────────────
    (0,  6): FieldRef(Protocol.ETHERNET, "dst_mac",    0,  6),
    (6,  6): FieldRef(Protocol.ETHERNET, "src_mac",    6,  6),
    (12, 2): FieldRef(Protocol.ETHERNET, "ethertype",  12, 2),
    # Single-byte and multi-byte reads inside ethertype word
    # (eBPF programs use different load widths depending on compiler output)
    (12, 1): FieldRef(Protocol.ETHERNET, "ethertype_hi", 12, 1),
    (13, 1): FieldRef(Protocol.ETHERNET, "ethertype_lo", 13, 1),
    (12, 4): FieldRef(Protocol.ETHERNET, "ethertype",    12, 4),  # 4-byte load covering ethertype

    # ── IPv4 header (offsets 14-33) ───────────────────────────────────────────
    (14, 1): FieldRef(Protocol.IPV4, "version_ihl",  14, 1),
    (15, 1): FieldRef(Protocol.IPV4, "dscp_ecn",     15, 1),
    (16, 2): FieldRef(Protocol.IPV4, "total_length", 16, 2),
    (18, 2): FieldRef(Protocol.IPV4, "id",           18, 2),
    (20, 2): FieldRef(Protocol.IPV4, "flags_frag",   20, 2),
    (22, 1): FieldRef(Protocol.IPV4, "ttl",          22, 1),
    (23, 1): FieldRef(Protocol.IPV4, "protocol",     23, 1),
    (24, 2): FieldRef(Protocol.IPV4, "checksum",     24, 2),
    (26, 4): FieldRef(Protocol.IPV4, "src_ip",       26, 4),
    (30, 4): FieldRef(Protocol.IPV4, "dst_ip",       30, 4),

    # ── IPv6 header (offsets 14-53) ───────────────────────────────────────────
    (14, 1): FieldRef(Protocol.IPV6, "version_tc",   14, 1),
    (15, 1): FieldRef(Protocol.IPV6, "tc_flow",      15, 1),
    (16, 2): FieldRef(Protocol.IPV6, "flow_label",   16, 2),
    (18, 2): FieldRef(Protocol.IPV6, "payload_length", 18, 2),
    (20, 1): FieldRef(Protocol.IPV6, "next_header",  20, 1),
    (21, 1): FieldRef(Protocol.IPV6, "hop_limit",    21, 1),
    (22, 16): FieldRef(Protocol.IPV6, "src_ip",      22, 16),
    (38, 16): FieldRef(Protocol.IPV6, "dst_ip",      38, 16),

    # ── TCP header (offsets 34-53, after Ethernet+IPv4 no-options) ───────────
    (34, 2): FieldRef(Protocol.TCP, "src_port",       34, 2),
    (36, 2): FieldRef(Protocol.TCP, "dst_port",       36, 2),
    (38, 4): FieldRef(Protocol.TCP, "seq_num",        38, 4),
    (42, 4): FieldRef(Protocol.TCP, "ack_num",        42, 4),
    (46, 1): FieldRef(Protocol.TCP, "flags",          46, 1),
    (47, 1): FieldRef(Protocol.TCP, "flags",          47, 1),
    (48, 2): FieldRef(Protocol.TCP, "window",         48, 2),

    # ── UDP header (offsets 34-41) ────────────────────────────────────────────
    (34, 2): FieldRef(Protocol.UDP, "src_port",       34, 2),
    (36, 2): FieldRef(Protocol.UDP, "dst_port",       36, 2),
    (38, 2): FieldRef(Protocol.UDP, "length",         38, 2),
    (40, 2): FieldRef(Protocol.UDP, "checksum",       40, 2),
}

# ─── VLAN-tagged frames: Ethernet header offsets stay same, L3 shifts +4 ────
_VLAN_FIELDS: dict = {
    (12, 2): FieldRef(Protocol.ETHERNET, "ethertype",        12, 2),   # TPID (0x8100)
    (14, 2): FieldRef(Protocol.VLAN,     "tci",              14, 2),   # TCI
    (16, 2): FieldRef(Protocol.ETHERNET, "inner_ethertype",  16, 2),
    # IPv4 shifted by +4
    (18, 1): FieldRef(Protocol.IPV4, "version_ihl",  18, 1),
    (19, 1): FieldRef(Protocol.IPV4, "dscp_ecn",     19, 1),
    (20, 2): FieldRef(Protocol.IPV4, "total_length", 20, 2),
    (22, 1): FieldRef(Protocol.IPV4, "ttl",          26, 1),
    (23, 1): FieldRef(Protocol.IPV4, "protocol",     27, 1),
    (34, 4): FieldRef(Protocol.IPV4, "src_ip",       34, 4),
    (38, 4): FieldRef(Protocol.IPV4, "dst_ip",       38, 4),
    # TCP shifted by +4
    (42, 2): FieldRef(Protocol.TCP, "src_port",   42, 2),
    (44, 2): FieldRef(Protocol.TCP, "dst_port",   44, 2),
}

# ─── Ethertype named constants (Linux <linux/if_ether.h>) ────────────────────
ETHERTYPE_NAMES: dict = {
    0x0800: "ETH_P_IP (IPv4)",
    0x86DD: "ETH_P_IPV6 (IPv6)",
    0x0806: "ETH_P_ARP",
    0x8100: "ETH_P_8021Q (VLAN)",
    0x88A8: "ETH_P_8021AD (QinQ)",
    0x0835: "ETH_P_RARP",
    # Little-endian (byte-swapped) — used in direct eBPF comparisons without ntohs
    0x0008: "ETH_P_IP (IPv4) [LE]",
    0xDD86: "ETH_P_IPV6 (IPv6) [LE]",
    0x0608: "ETH_P_ARP [LE]",
    0x0081: "ETH_P_8021Q (VLAN) [LE]",
    0xA888: "ETH_P_8021AD (QinQ) [LE]",
}

# ─── IP protocol numbers (Linux <linux/in.h>) ─────────────────────────────────
IP_PROTO_NAMES: dict = {
    0x01: "IPPROTO_ICMP",
    0x06: "IPPROTO_TCP",
    0x11: "IPPROTO_UDP",
    0x3A: "IPPROTO_ICMPV6",
    0x59: "IPPROTO_OSPF",
}

# ─── XDP return code names ─────────────────────────────────────────────────────
XDP_ACTION_NAMES: dict = {
    0: "XDP_ABORTED",
    1: "XDP_DROP",
    2: "XDP_PASS",
    3: "XDP_TX",
    4: "XDP_REDIRECT",
}

# ─── Well-known port numbers ──────────────────────────────────────────────────
WELL_KNOWN_PORTS: dict = {
    22:   "SSH",
    23:   "Telnet",
    25:   "SMTP",
    53:   "DNS",
    67:   "DHCP server",
    68:   "DHCP client",
    80:   "HTTP",
    110:  "POP3",
    123:  "NTP",
    143:  "IMAP",
    179:  "BGP",
    443:  "HTTPS",
    500:  "IKE (IPsec)",
    514:  "Syslog",
    3306: "MySQL",
    6379: "Redis",
    8080: "HTTP alt",
}


def resolve_immediate(field_ref: Optional["FieldRef"], raw_value: int) -> str:
    """
    Resolve a raw immediate value to a human-readable named constant.

    When field_ref is known: look up only in the field's own table.
    When field_ref is None: try all tables in order (ethertype → proto → port).
    Falls back to hex string if no named constant exists.
    """
    if field_ref is not None:
        fn = field_ref.field_name
        if fn in ("ethertype", "ethertype_hi", "ethertype_lo", "inner_ethertype"):
            name = ETHERTYPE_NAMES.get(raw_value)
            if name:
                return f"{name} (0x{raw_value:04x})"
        elif fn == "protocol":
            name = IP_PROTO_NAMES.get(raw_value)
            if name:
                return f"{name} (0x{raw_value:02x})"
        elif fn in ("src_port", "dst_port"):
            port_name = WELL_KNOWN_PORTS.get(raw_value, "")
            if port_name:
                return f"{raw_value} ({port_name})"
        # Known field but value not in its table — just return hex, no cross-table lookup
        return f"0x{raw_value:04x}"
    # field_ref is None: register content wasn't tracked to a named field.
    # Try all constant tables so values like 0x0008 (ETH_P_IP LE) still resolve.
    name = ETHERTYPE_NAMES.get(raw_value)
    if name:
        return f"{name} (0x{raw_value:04x})"
    name = IP_PROTO_NAMES.get(raw_value)
    if name:
        return f"{name} (0x{raw_value:02x})"
    port_name = WELL_KNOWN_PORTS.get(raw_value, "")
    if port_name:
        return f"{raw_value} ({port_name})"
    return f"0x{raw_value:04x}"


class ProtocolResolver:
    """Resolves packet byte offsets to named protocol fields."""

    def __init__(self, vlan_context: bool = False):
        self._vlan = vlan_context
        self._fields = _VLAN_FIELDS if vlan_context else _BASE_FIELDS

    def resolve(self, offset: int, size: int) -> Optional[FieldRef]:
        """Return FieldRef for (offset, size), or None if unknown."""
        return self._fields.get((offset, size))

    def describe_value(self, field: FieldRef, value: int) -> str:
        """Return human-readable description of a field value."""
        fn = field.field_name
        if fn in ("ethertype", "ethertype_hi", "ethertype_lo", "inner_ethertype"):
            return ETHERTYPE_NAMES.get(value, f"0x{value:04x}")
        if fn == "protocol":
            return IP_PROTO_NAMES.get(value, f"proto={value}")
        if fn in ("src_port", "dst_port"):
            port_name = WELL_KNOWN_PORTS.get(value, "")
            return f"{value}" + (f" ({port_name})" if port_name else "")
        if fn == "ttl":
            return f"TTL={value}"
        if fn in ("src_ip", "dst_ip"):
            # Convert 32-bit int to dotted quad
            return f"{(value>>24)&0xFF}.{(value>>16)&0xFF}.{(value>>8)&0xFF}.{value&0xFF}"
        return f"0x{value:x}"

    def set_vlan_context(self, is_vlan: bool):
        self._vlan = is_vlan
        self._fields = _VLAN_FIELDS if is_vlan else _BASE_FIELDS
