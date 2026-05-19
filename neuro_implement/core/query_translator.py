"""
query_translator.py — Natural Language → Z3 Constraints
========================================================
Two-tier approach:
  Tier 1: Rule-based grammar (fast, deterministic, no LLM needed)
  Tier 2: Pattern-matched semantic queries using structural analysis

Each query returns a VerificationTask:
  - z3_constraints: list of Z3 formulas to add to solver
  - description: human-readable explanation
  - expected: "UNSAT" (property holds) or "SAT" (find counter-example)
"""
import re
from dataclasses import dataclass, field
from typing import Optional, Callable
from z3 import *

# ── Packet field knowledge base ───────────────────────────────────────────────
FIELDS = {
    "eth_dst":       (0,  6, "Ethernet destination MAC"),
    "eth_src":       (6,  6, "Ethernet source MAC"),
    "eth_type":      (12, 2, "EtherType (0x0800=IPv4, 0x86DD=IPv6, 0x0806=ARP)"),
    "ip_ver_ihl":    (14, 1, "IP version + header length"),
    "ip_tos":        (15, 1, "IP DSCP/TOS"),
    "ip_len":        (16, 2, "IP total length"),
    "ip_id":         (18, 2, "IP identification"),
    "ip_frag":       (20, 2, "IP fragment offset + flags"),
    "ip_ttl":        (22, 1, "IP Time To Live"),
    "ip_proto":      (23, 1, "IP Protocol (6=TCP,17=UDP,1=ICMP)"),
    "ip_csum":       (24, 2, "IP checksum"),
    "ip_src":        (26, 4, "Source IP address"),
    "ip_dst":        (30, 4, "Destination IP address"),
    "l4_sport":      (34, 2, "Layer-4 source port"),
    "l4_dport":      (36, 2, "Layer-4 destination port"),
    "tcp_seq":       (38, 4, "TCP sequence number"),
    "tcp_ack_seq":   (42, 4, "TCP acknowledgment number"),
    "tcp_data_off":  (46, 1, "TCP data offset"),
    "tcp_flags":     (47, 1, "TCP flags (SYN=0x02,ACK=0x10,FIN=0x01,RST=0x04)"),
    "tcp_window":    (48, 2, "TCP window size"),
    "vlan_tpid":     (12, 2, "VLAN TPID (0x8100)"),
    "vlan_tci":      (14, 2, "VLAN TCI (PCP+DEI+VID)"),
}

PROTO_VALS = {
    "icmp": 1, "tcp": 6, "udp": 17, "sctp": 132,
    "ipv4": 0x0800, "ipv6": 0x86DD, "arp": 0x0806,
}

XDP_ACTIONS = {"drop": 1, "pass": 2, "tx": 3, "redirect": 4, "aborted": 0}
TCP_FLAGS   = {"fin": 0x01, "syn": 0x02, "rst": 0x04, "psh": 0x08,
               "ack": 0x10, "urg": 0x20, "ece": 0x40, "cwr": 0x80}


@dataclass
class VerificationTask:
    description: str
    constraints: list          # Z3 formulas to add to Solver
    expected: str              # "UNSAT" or "SAT"
    category: str = "generic"  # for reporting


def _pkt_field(prog_id: str, field_name: str) -> BitVecRef:
    """Build a Z3 expression reading a named packet field."""
    pkt = Array(f"{prog_id}_pkt", BitVecSort(16), BitVecSort(8))
    off, nbytes, _ = FIELDS[field_name]

    if nbytes == 1:
        return ZeroExt(56, Select(pkt, BitVecVal(off, 16)))
    elif nbytes == 2:
        b0 = ZeroExt(56, Select(pkt, BitVecVal(off, 16)))
        b1 = ZeroExt(56, Select(pkt, BitVecVal(off+1, 16)))
        return (b0 << 8) | b1
    elif nbytes == 4:
        parts = [ZeroExt(56, Select(pkt, BitVecVal(off+d, 16)))
                 for d in range(4)]
        return (parts[0] << 24) | (parts[1] << 16) | \
               (parts[2] << 8)  | parts[3]
    else:
        return ZeroExt(56, Select(pkt, BitVecVal(off, 16)))


# ── Query Patterns (rule-based) ───────────────────────────────────────────────
class QueryTranslator:
    """
    Translates natural language queries into Z3 VerificationTasks.

    Works in two steps:
      1. Parse intent from NL using regex patterns
      2. Construct Z3 constraints based on intent + program formula

    For any query not matched by rules, the structural analysis
    (packet_reads, helper_calls, etc.) fills in the answer.
    """

    def __init__(self, prog_id: str, formula, state):
        """
        prog_id: unique identifier for Z3 variable naming
        formula: the Z3 BitVec expression (program return value)
        state:   Z3State object with packet_reads, helper_calls etc.
        """
        self.prog_id = prog_id
        self.formula = formula
        self.state   = state

    def translate(self, query: str) -> Optional[VerificationTask]:
        """
        Try to translate query to a VerificationTask.
        Returns None if no pattern matches (→ use structural analysis).
        """
        q = query.lower().strip()

        # ── Safety / correctness properties ───────────────────────────────
        task = (
            self._q_drop_non_ipv4(q)    or
            self._q_drop_zero_ttl(q)    or
            self._q_drop_proto(q)       or
            self._q_pass_implies_ipv4(q) or
            self._q_forward_implies_ttl(q) or
            self._q_any_packet_dropped(q) or
            self._q_any_packet_passed(q)  or
            self._q_port_filter(q)      or
            self._q_tcp_flag_check(q)   or
            self._q_modifies_headers(q) or
            self._q_nat(q)
        )
        return task

    def _action(self, name: str) -> BitVecRef:
        return BitVecVal(XDP_ACTIONS.get(name, 1), 64)

    def _field(self, name: str) -> BitVecRef:
        return _pkt_field(self.prog_id, name)

    # ── Individual query patterns ──────────────────────────────────────────

    def _q_drop_non_ipv4(self, q) -> Optional[VerificationTask]:
        if not re.search(r"(drop|reject|block).*(non.?ip|not.?ip|non.?ipv4)|"
                         r"(non.?ip|not.?ip|non.?ipv4).*(drop|reject|block)", q):
            return None
        eth = self._field("eth_type")
        # Ask: can a non-IPv4 packet NOT be dropped?
        return VerificationTask(
            description="Non-IPv4 packets must be dropped",
            constraints=[
                eth != BitVecVal(0x0800, 64),   # non-IPv4
                self.formula != self._action("drop"),  # but not dropped
            ],
            expected="UNSAT",
            category="safety"
        )

    def _q_drop_zero_ttl(self, q) -> Optional[VerificationTask]:
        if not re.search(r"(ttl|time.?to.?live).*(zero|0|drop|decrement)|"
                         r"(zero|0).*(ttl|time.?to.?live)", q):
            return None
        ttl  = self._field("ip_ttl")
        eth  = self._field("eth_type")
        return VerificationTask(
            description="Zero-TTL IPv4 packets must be dropped",
            constraints=[
                eth  == BitVecVal(0x0800, 64),
                ttl  == BitVecVal(0, 64),
                self.formula != self._action("drop"),
            ],
            expected="UNSAT",
            category="safety"
        )

    def _q_drop_proto(self, q) -> Optional[VerificationTask]:
        for proto_name, proto_val in PROTO_VALS.items():
            if proto_name in ("ipv4","ipv6","arp"):
                continue
            pat = rf"(drop|block|filter).*(only )?{proto_name}|{proto_name}.*(drop|block|filter)"
            if re.search(pat, q):
                eth   = self._field("eth_type")
                proto = self._field("ip_proto")
                return VerificationTask(
                    description=f"{proto_name.upper()} packets must be dropped",
                    constraints=[
                        eth   == BitVecVal(0x0800, 64),
                        proto == BitVecVal(proto_val, 64),
                        self.formula != self._action("drop"),
                    ],
                    expected="UNSAT",
                    category="protocol"
                )
        return None

    def _q_pass_implies_ipv4(self, q) -> Optional[VerificationTask]:
        if not re.search(r"(forward|pass|allow).*(ipv4|ip)|"
                         r"(ipv4|ip).*(forward|pass|allow)|"
                         r"only ipv4", q):
            return None
        eth = self._field("eth_type")
        return VerificationTask(
            description="Only IPv4 packets can be forwarded/passed",
            constraints=[
                eth != BitVecVal(0x0800, 64),
                self.formula == self._action("pass"),
            ],
            expected="UNSAT",
            category="safety"
        )

    def _q_forward_implies_ttl(self, q) -> Optional[VerificationTask]:
        if not re.search(r"(forward|pass).*(ttl|non.?zero)|"
                         r"ttl.*(valid|non.?zero|greater)", q):
            return None
        ttl = self._field("ip_ttl")
        return VerificationTask(
            description="Forwarded packets must have non-zero TTL",
            constraints=[
                ttl == BitVecVal(0, 64),
                self.formula == self._action("pass"),
            ],
            expected="UNSAT",
            category="safety"
        )

    def _q_any_packet_dropped(self, q) -> Optional[VerificationTask]:
        if not re.search(r"(any|some|exist|can).*(packet|pkt).*(drop|block)|"
                         r"(drop|block).*(any|some|packet|pkt)", q):
            return None
        return VerificationTask(
            description="Is there any packet that gets dropped?",
            constraints=[self.formula == self._action("drop")],
            expected="SAT",   # SAT = yes, such a packet exists
            category="existence"
        )

    def _q_any_packet_passed(self, q) -> Optional[VerificationTask]:
        if not re.search(r"(any|some|exist|can).*(packet|pkt).*(pass|allow|forward)|"
                         r"(pass|allow|forward).*(any|some|packet|pkt)", q):
            return None
        return VerificationTask(
            description="Is there any packet that gets passed/forwarded?",
            constraints=[self.formula == self._action("pass")],
            expected="SAT",
            category="existence"
        )

    def _q_port_filter(self, q) -> Optional[VerificationTask]:
        m = re.search(r"port\s+(\d+).*(drop|block|filter)|"
                      r"(drop|block|filter).*port\s+(\d+)", q)
        if not m:
            return None
        port = int(m.group(1) or m.group(4))
        dport = self._field("l4_dport")
        return VerificationTask(
            description=f"Packets to port {port} must be dropped",
            constraints=[
                dport == BitVecVal(port, 64),
                self.formula != self._action("drop"),
            ],
            expected="UNSAT",
            category="port_filter"
        )

    def _q_tcp_flag_check(self, q) -> Optional[VerificationTask]:
        for flag_name, flag_val in TCP_FLAGS.items():
            if flag_name in q:
                flags = self._field("tcp_flags")
                proto = self._field("ip_proto")
                eth   = self._field("eth_type")
                return VerificationTask(
                    description=f"TCP {flag_name.upper()} flag handling check",
                    constraints=[
                        eth   == BitVecVal(0x0800, 64),
                        proto == BitVecVal(6, 64),
                        (flags & BitVecVal(flag_val, 64)) != BitVecVal(0, 64),
                    ],
                    expected="SAT",
                    category="tcp_flags"
                )
        return None

    def _q_modifies_headers(self, q) -> Optional[VerificationTask]:
        if not re.search(r"modif|rewrit|chang|updat.*(header|packet|field)", q):
            return None
        # This is answered structurally (write_offsets) not via Z3
        return None

    def _q_nat(self, q) -> Optional[VerificationTask]:
        if not re.search(r"\bnat\b|address.?translat|snat|dnat|masquerade", q):
            return None
        # NAT detection is structural (write to IP src/dst fields)
        return None


# ── Structural Query Answerer ─────────────────────────────────────────────────
HELPER_NAMES = {
    1: "bpf_map_lookup_elem", 2: "bpf_map_update_elem",
    3: "bpf_map_delete_elem", 4: "bpf_probe_read",
    5: "bpf_ktime_get_ns",    6: "bpf_trace_printk",
    23: "bpf_redirect",       51: "bpf_redirect_map",
    52: "bpf_perf_event_output",
}

FIELD_OFFSETS = {off: (name, sz, desc)
                 for name, (off, sz, desc) in FIELDS.items()}

FLOW_OFFSETS  = {26,27,28,29, 30,31,32,33, 34,35, 36,37, 23}
IP_SRC_OFFS   = {26,27,28,29}
IP_DST_OFFS   = {30,31,32,33}
PORT_OFFS     = {34,35,36,37}
TCP_FLAG_OFFS = {47}


def structural_answer(query: str, state, prog_name: str) -> dict:
    """
    Answer a query purely from structural bytecode analysis
    (what offsets are read/written, what helpers are called).
    Returns a dict with 'verdict', 'evidence', 'confidence'.
    """
    q = query.lower()

    reads  = state.packet_reads
    read_offs  = {r["offset"] for r in reads}
    write_offs = getattr(state, "write_offsets", set())
    helpers    = state.helper_calls

    def has_helper(*ids): return any(h in helpers for h in ids)
    def reads_any(offsets): return bool(read_offs & offsets)

    # Flow affinity
    if re.search(r"flow.*(cpu|same|affin)|same.*(cpu|flow)|per.?flow", q):
        has_flow   = reads_any(FLOW_OFFSETS)
        has_hash   = getattr(state, "_has_hash_ops", False)
        has_redir  = has_helper(51, 23)
        if has_flow and has_hash and has_redir:
            verdict = "YES"
            ev = f"Reads flow fields {read_offs & FLOW_OFFSETS}, uses hash ops + bpf_redirect_map"
        elif has_redir:
            verdict = "NO"
            ev = "Redirects packets but without flow-based hashing"
        else:
            verdict = "NO"; ev = "No redirect mechanism found"
        return dict(verdict=verdict, evidence=ev, confidence="HIGH")

    # Firewall/filter
    if re.search(r"firewall|acl|filter|block", q):
        score = 0
        ev = []
        if reads_any({12,13}): score+=1; ev.append("reads EtherType")
        if reads_any({23}):    score+=1; ev.append("reads IP proto")
        if reads_any(IP_SRC_OFFS|IP_DST_OFFS): score+=1; ev.append("reads IPs")
        if reads_any(PORT_OFFS): score+=1; ev.append("reads ports")
        if has_helper(1):      score+=1; ev.append("does map lookup (ACL table)")
        verdict = "LIKELY YES" if score>=3 else "LIKELY NO"
        return dict(verdict=verdict, evidence=", ".join(ev),
                    confidence="MEDIUM")

    # Load balancer
    if re.search(r"load.?balanc|lb|backend", q):
        has_flow  = reads_any(FLOW_OFFSETS)
        has_redir = has_helper(51, 23)
        has_hash  = getattr(state, "_has_hash_ops", False)
        if has_flow and has_hash and has_redir:
            return dict(verdict="LIKELY YES",
                        evidence="Reads flow fields, hashes, redirects",
                        confidence="HIGH")
        return dict(verdict="UNLIKELY",
                    evidence="Missing flow+hash+redirect pattern",
                    confidence="MEDIUM")

    # NAT
    if re.search(r"\bnat\b|translat|snat|dnat", q):
        if write_offs & (IP_SRC_OFFS | IP_DST_OFFS):
            return dict(verdict="YES",
                        evidence=f"Writes to IP address fields: {write_offs}",
                        confidence="HIGH")
        return dict(verdict="NO",
                    evidence="Does not write IP address fields",
                    confidence="HIGH")

    # TTL check
    if re.search(r"\bttl\b|time.?to.?live", q):
        if reads_any({22}):
            return dict(verdict="YES", evidence="Reads TTL field (offset 22)",
                        confidence="HIGH")
        return dict(verdict="NO", evidence="Does not read TTL field",
                    confidence="HIGH")

    # Fields read
    if re.search(r"(which|what|list).*(field|header|offset|read|access)", q):
        named = []
        for off in sorted(read_offs):
            for base_off, (name, sz, desc) in FIELD_OFFSETS.items():
                if base_off <= off < base_off + sz:
                    named.append(f"{name} (off={off})")
                    break
            else:
                named.append(f"off={off}")
        return dict(verdict="INFO",
                    evidence="Reads: " + (", ".join(named) or "none"),
                    confidence="HIGH")

    # Map usage
    if re.search(r"\bmap\b|table|state|conntrack", q):
        ev = []
        if has_helper(1): ev.append("bpf_map_lookup_elem (reads map)")
        if has_helper(2): ev.append("bpf_map_update_elem (writes map)")
        if has_helper(3): ev.append("bpf_map_delete_elem")
        verdict = "STATEFUL" if has_helper(2) else ("READ-ONLY" if has_helper(1) else "NO MAP")
        return dict(verdict=verdict,
                    evidence=", ".join(ev) or "no map helpers",
                    confidence="HIGH")

    # Redirect / forwarding
    if re.search(r"redirect|forward|steer|send", q):
        if has_helper(51):
            return dict(verdict="YES (bpf_redirect_map)",
                        evidence="calls helper #51", confidence="HIGH")
        if has_helper(23):
            return dict(verdict="YES (bpf_redirect)",
                        evidence="calls helper #23", confidence="HIGH")
        return dict(verdict="NO", evidence="no redirect helpers",
                    confidence="HIGH")

    # Summary
    if re.search(r"summar|overview|describe|explain|what does", q):
        helper_str = ", ".join(
            f"#{h}({HELPER_NAMES.get(h,'?')})" for h in sorted(set(helpers))
        )
        return dict(
            verdict="INFO",
            evidence=(
                f"Reads {len(read_offs)} packet offsets, "
                f"calls helpers [{helper_str}], "
                f"{'has' if reads_any(FLOW_OFFSETS) else 'no'} flow fields, "
                f"{'stateful' if has_helper(1,2) else 'stateless'}"
            ),
            confidence="HIGH"
        )

    return dict(verdict="UNKNOWN",
                evidence="Query not matched by any pattern",
                confidence="LOW")
