"""
Module 2: SMT Data Schema
=========================
Defines the symbolic Z3 variables that represent the eBPF execution state.
Every register, packet field, and action is modelled as a Z3 BitVec or Bool.

This schema is the "vocabulary" for both C_prog (program constraints)
and C_query (operator query constraints).
"""
from z3 import BitVec, Bool, EnumSort, Const

# ── Register file (eBPF has r0-r10) ──────────────────────────────────────────
REGS = {f"r{i}": BitVec(f"r{i}", 64) for i in range(11)}

# ── Packet field symbols ──────────────────────────────────────────────────────
PKT = {
    "eth_type":  BitVec("eth_type",  16),   # e.g. 0x0800 = IPv4
    "ip_proto":  BitVec("ip_proto",  8),    # e.g. 6 = TCP, 17 = UDP
    "ip_src":    BitVec("ip_src",    32),
    "ip_dst":    BitVec("ip_dst",    32),
    "ip_ttl":    BitVec("ip_ttl",    8),
    "l4_sport":  BitVec("l4_sport",  16),
    "l4_dport":  BitVec("l4_dport",  16),
    "tcp_flags": BitVec("tcp_flags", 8),    # SYN=0x02, ACK=0x10 …
}

# ── XDP action (the final decision) ──────────────────────────────────────────
ActionSort, (XDP_PASS, XDP_DROP, XDP_TX, XDP_REDIRECT) = EnumSort(
    "Action", ["PASS", "DROP", "TX", "REDIRECT"]
)
FINAL_ACTION = Const("final_action", ActionSort)

# ── Map / state symbols ───────────────────────────────────────────────────────
FLOW_EXISTS   = Bool("flow_exists")    # True if conntrack table has an entry
MAP_LOOKUP_OK = Bool("map_lookup_ok")  # True if bpf_map_lookup_elem succeeded

# ── Protocol presence flags ───────────────────────────────────────────────────
HAS_ETH  = Bool("has_eth")
HAS_IPV4 = Bool("has_ipv4")
HAS_IPV6 = Bool("has_ipv6")
HAS_TCP  = Bool("has_tcp")
HAS_UDP  = Bool("has_udp")

# ── Temporal / ordering symbols ───────────────────────────────────────────────
# Used to encode pipeline ordering queries (e.g. ACL before NAT)
NF_SEQ = {
    "acl_applied":  Bool("acl_applied"),
    "nat_applied":  Bool("nat_applied"),
    "acl_time":     BitVec("acl_time",  32),
    "nat_time":     BitVec("nat_time",  32),
}
