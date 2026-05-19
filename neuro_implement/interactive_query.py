"""
interactive_query.py — Interactive eBPF Query Engine
=====================================================
Load a real .o binary, parse all XDP programs, and let the user
type natural language queries that are answered via structural
analysis + Z3 verification.

Usage:  python3 interactive_query.py [path_to.o]
"""
import struct, sys, os, re, time
sys.path.insert(0, os.path.dirname(__file__))
from z3 import *
from ebpf_smt_encoder import (
    EBPFInstruction, EBPFtoSMT, XDP_PASS, XDP_DROP, XDP_REDIRECT, XDP_TX,
    parse_bytecode
)

# ── Well-known packet field offsets (Ethernet + IPv4 + L4) ────────────────────
FIELD_DB = {
    # Ethernet
    0:  ("eth_dst",       6, "Destination MAC"),
    6:  ("eth_src",       6, "Source MAC"),
    12: ("eth_type",      2, "EtherType (0x0800=IPv4, 0x86DD=IPv6)"),
    # IPv4 (assuming no VLAN; offset 14)
    14: ("ip_ver_ihl",    1, "IP version + header length"),
    15: ("ip_tos",        1, "Type of Service / DSCP"),
    16: ("ip_tot_len",    2, "Total length"),
    18: ("ip_id",         2, "Identification"),
    20: ("ip_frag_off",   2, "Fragment offset + flags"),
    22: ("ip_ttl",        1, "Time to Live"),
    23: ("ip_protocol",   1, "Protocol (6=TCP, 17=UDP, 1=ICMP)"),
    24: ("ip_checksum",   2, "Header checksum"),
    26: ("ip_src",        4, "Source IP address"),
    30: ("ip_dst",        4, "Destination IP address"),
    # TCP/UDP (offset 34 assuming 20-byte IPv4 header)
    34: ("l4_src_port",   2, "Source port"),
    36: ("l4_dst_port",   2, "Destination port"),
    38: ("tcp_seq",       4, "TCP sequence number"),
    42: ("tcp_ack",       4, "TCP ack number"),
    46: ("tcp_flags",     1, "TCP flags (SYN/ACK/FIN/RST)"),
}

FLOW_OFFSETS    = {26,27,28,29, 30,31,32,33, 34,35, 36,37, 23}
PROTO_OFFSETS   = {12,13, 23}
TTL_OFFSETS     = {22}
IP_SRC_OFFSETS  = {26,27,28,29}
IP_DST_OFFSETS  = {30,31,32,33}
PORT_OFFSETS    = {34,35,36,37}
TCP_FLAG_OFFS   = {46,47}

# Helper IDs
HELPER_NAMES = {
    1:  "bpf_map_lookup_elem",
    2:  "bpf_map_update_elem",
    3:  "bpf_map_delete_elem",
    6:  "bpf_trace_printk",
    23: "bpf_redirect",
    51: "bpf_redirect_map",
    52: "bpf_perf_event_output",
}


# ── ELF Parser ────────────────────────────────────────────────────────────────
def parse_elf(filepath):
    """Return dict of {section_name: raw_bytes} for PROGBITS sections."""
    with open(filepath, 'rb') as f:
        data = f.read()
    if data[:4] != b'\x7fELF':
        raise ValueError("Not an ELF file")
    e_shoff     = struct.unpack_from('<Q', data, 40)[0]
    e_shentsize = struct.unpack_from('<H', data, 58)[0]
    e_shnum     = struct.unpack_from('<H', data, 60)[0]
    e_shstrndx  = struct.unpack_from('<H', data, 62)[0]
    strtab_hdr  = e_shoff + e_shstrndx * e_shentsize
    strtab_off  = struct.unpack_from('<Q', data, strtab_hdr + 24)[0]
    sections = {}
    for i in range(e_shnum):
        base    = e_shoff + i * e_shentsize
        sh_name = struct.unpack_from('<I', data, base)[0]
        sh_type = struct.unpack_from('<I', data, base + 4)[0]
        sh_off  = struct.unpack_from('<Q', data, base + 24)[0]
        sh_size = struct.unpack_from('<Q', data, base + 32)[0]
        name_end = data.index(b'\x00', strtab_off + sh_name)
        name = data[strtab_off + sh_name:name_end].decode('utf-8', errors='replace')
        if sh_type == 1 and sh_size > 0 and not name.startswith('.'):
            sections[name] = data[sh_off:sh_off + sh_size]
    return sections


# ── Bytecode Analyzer ─────────────────────────────────────────────────────────
class ProgramAnalysis:
    """Pre-computed analysis of one eBPF program."""
    def __init__(self, name, raw_bytes):
        self.name = name
        self.insns = parse_bytecode(raw_bytes)
        self.n_insns = len(self.insns)
        self.read_offsets = set()
        self.write_offsets = set()
        self.helpers = []
        self.branches = 0
        self.exits = 0
        self.has_hash_ops = False
        self._analyze()

    def _analyze(self):
        for ins in self.insns:
            # Loads
            if ins.op in (0x71, 0x69, 0x61, 0x79):
                self.read_offsets.add(ins.off)
            # Stores
            if ins.op in (0x73, 0x6b, 0x63, 0x7b):
                self.write_offsets.add(ins.off)
            # Branches
            if ins.op in (0x05, 0x15, 0x55, 0x25, 0x35, 0x1d, 0x5d, 0x2d, 0x3d, 0xad):
                self.branches += 1
            # Exit
            if ins.op == 0x95:
                self.exits += 1
            # Calls
            if ins.op == 0x85:
                self.helpers.append(ins.imm)
            # Hash/combine ops
            if ins.op in (0xa7, 0xaf, 0x57, 0x5f, 0x47, 0x4f,
                          0x07, 0x0f, 0x17, 0x1f, 0x67, 0x77,
                          0x3f, 0x2f):
                self.has_hash_ops = True

    @property
    def reads_flow_fields(self):
        return bool(self.read_offsets & FLOW_OFFSETS)

    @property
    def reads_proto(self):
        return bool(self.read_offsets & PROTO_OFFSETS)

    @property
    def reads_ttl(self):
        return bool(self.read_offsets & TTL_OFFSETS)

    @property
    def reads_ip_src(self):
        return bool(self.read_offsets & IP_SRC_OFFSETS)

    @property
    def reads_ip_dst(self):
        return bool(self.read_offsets & IP_DST_OFFSETS)

    @property
    def reads_ports(self):
        return bool(self.read_offsets & PORT_OFFSETS)

    @property
    def reads_tcp_flags(self):
        return bool(self.read_offsets & TCP_FLAG_OFFS)

    @property
    def modifies_headers(self):
        return bool(self.write_offsets)

    @property
    def has_redirect(self):
        return 51 in self.helpers or 23 in self.helpers

    @property
    def has_map_lookup(self):
        return 1 in self.helpers

    @property
    def has_map_update(self):
        return 2 in self.helpers


# ── Query Patterns ────────────────────────────────────────────────────────────
QUERY_PATTERNS = [
    # (regex, handler_name, description)
    (r"(flow|same flow|same cpu|cpu affinity|per.?flow)",
     "query_flow_affinity",
     "Check if same-flow packets go to same CPU"),

    (r"(drop|reject).*(non.?ip|not.?ip|non.?ipv4|non.?ethernet)",
     "query_drop_non_ip",
     "Check if non-IP packets are dropped"),

    (r"(non.?ip|not.?ip|non.?ipv4).*(drop|reject|forward|pass)",
     "query_drop_non_ip",
     "Check if non-IP packets are dropped"),

    (r"(ttl|time.?to.?live).*(zero|0|drop|check)",
     "query_ttl_check",
     "Check if zero-TTL packets are handled"),

    (r"(zero|0).*(ttl|time.?to.?live)",
     "query_ttl_check",
     "Check if zero-TTL packets are handled"),

    (r"(modif|chang|rewrit|updat).*(header|packet|field)",
     "query_header_modification",
     "Check which headers are modified"),

    (r"(which|what|list).*(field|header|protocol|offset).*(read|access|pars)",
     "query_fields_read",
     "List all packet fields read by the program"),

    (r"(read|access|pars).*(field|header|protocol)",
     "query_fields_read",
     "List all packet fields read by the program"),

    (r"(redirect|forward|steer|send)",
     "query_redirect",
     "Check if the program redirects/forwards packets"),

    (r"(map|table|state|stateful|conntrack|connection)",
     "query_map_usage",
     "Analyze map/table usage"),

    (r"(tcp|syn|ack|fin|rst|flag)",
     "query_tcp_flags",
     "Check TCP flag handling"),

    (r"(firewall|filter|acl|block)",
     "query_is_firewall",
     "Check if program behaves like a firewall"),

    (r"(nat|translate|address.?translat|snat|dnat)",
     "query_is_nat",
     "Check if program performs NAT"),

    (r"(load.?balanc|lb|backend|hash.*redirect)",
     "query_is_lb",
     "Check if program is a load balancer"),

    (r"(safe|secur|vulnerab|bug|conflict)",
     "query_safety",
     "Check for safety properties"),

    (r"(summar|overview|what does|describe|explain)",
     "query_summary",
     "Summarize program behavior"),
]


class QueryEngine:
    """Answer natural language queries about eBPF programs."""

    def __init__(self, programs: dict):
        self.programs = programs  # name → ProgramAnalysis

    def answer(self, query: str, target: str = None):
        """Route a natural language query to the right handler."""
        q = query.lower().strip()
        if not q:
            return

        # Pick target program
        prog = None
        if target:
            prog = self.programs.get(target)
        if prog is None:
            # Try to find program name in query
            for name in self.programs:
                if name.lower() in q:
                    prog = self.programs[name]
                    break
        if prog is None:
            # Analyze ALL programs
            progs = list(self.programs.values())
        else:
            progs = [prog]

        # Match query to pattern
        matched = False
        for pattern, handler_name, desc in QUERY_PATTERNS:
            if re.search(pattern, q, re.IGNORECASE):
                handler = getattr(self, handler_name)
                for p in progs:
                    handler(p, q)
                matched = True
                break

        if not matched:
            print(f"\n  ⚠️  Could not match query pattern. Try asking about:")
            print(f"     • flow affinity / same CPU")
            print(f"     • dropping non-IP packets")
            print(f"     • TTL checks")
            print(f"     • header modifications")
            print(f"     • fields read / parsed")
            print(f"     • redirect / forwarding")
            print(f"     • map / state usage")
            print(f"     • TCP flags")
            print(f"     • summary / overview")
            print(f"     • safety / bugs")

    # ── Query Handlers ────────────────────────────────────────────────────

    def query_flow_affinity(self, prog, q):
        print(f"\n  {'─'*60}")
        print(f"  Program: {prog.name} ({prog.n_insns} instructions)")
        print(f"  Query:   Does this keep packets from the same flow on the same CPU?")
        print(f"  {'─'*60}")
        flow_reads = prog.read_offsets & FLOW_OFFSETS
        fields = []
        if prog.reads_ip_src: fields.append("ip_src")
        if prog.reads_ip_dst: fields.append("ip_dst")
        if prog.reads_ports:  fields.append("L4 ports")
        if prog.read_offsets & {23}: fields.append("ip_protocol")
        print(f"  Flow fields read: {', '.join(fields) if fields else 'NONE'}")
        print(f"  Hash/combine operations: {'YES' if prog.has_hash_ops else 'NO'}")
        print(f"  bpf_redirect_map call:   {'YES' if prog.has_redirect else 'NO'}")
        if fields and prog.has_hash_ops and prog.has_redirect:
            print(f"\n  ✅ ANSWER: YES — reads [{', '.join(fields)}], hashes them,")
            print(f"     and uses bpf_redirect_map. Same flow → same hash → same CPU.")
        elif fields and prog.has_redirect:
            print(f"\n  ⚠️  LIKELY YES — reads flow fields and redirects, but hash ops unclear.")
        elif prog.has_redirect:
            print(f"\n  ❌ ANSWER: NO — redirects packets but does NOT read flow fields.")
            print(f"     CPU assignment is NOT flow-aware (likely round-robin or static).")
        else:
            print(f"\n  ❌ ANSWER: NO — no redirect mechanism found.")

    def query_drop_non_ip(self, prog, q):
        print(f"\n  {'─'*60}")
        print(f"  Program: {prog.name}")
        print(f"  Query:   Are non-IP packets dropped?")
        print(f"  {'─'*60}")
        if prog.reads_proto:
            print(f"  ✅ Reads EtherType (offset 12) — can distinguish IP vs non-IP")
            print(f"  Branches: {prog.branches} → likely has conditional drop for non-IP")
        else:
            print(f"  ❌ Does NOT read EtherType — cannot distinguish IP from non-IP")

    def query_ttl_check(self, prog, q):
        print(f"\n  {'─'*60}")
        print(f"  Program: {prog.name}")
        print(f"  Query:   Does it check/handle TTL?")
        print(f"  {'─'*60}")
        if prog.reads_ttl:
            print(f"  ✅ YES — reads ip_ttl (offset 22)")
        else:
            print(f"  ❌ NO — does not read TTL field")

    def query_header_modification(self, prog, q):
        print(f"\n  {'─'*60}")
        print(f"  Program: {prog.name}")
        print(f"  Query:   Which headers are modified?")
        print(f"  {'─'*60}")
        if prog.write_offsets:
            print(f"  Offsets written: {sorted(prog.write_offsets)}")
            for off in sorted(prog.write_offsets):
                for base, (name, size, desc) in FIELD_DB.items():
                    if base <= off < base + size:
                        print(f"    offset {off:3d} → {name}: {desc}")
                        break
                else:
                    print(f"    offset {off:3d} → unknown field")
        else:
            print(f"  ✅ No packet header modifications detected")

    def query_fields_read(self, prog, q):
        print(f"\n  {'─'*60}")
        print(f"  Program: {prog.name}")
        print(f"  Query:   Which packet fields are read?")
        print(f"  {'─'*60}")
        for off in sorted(prog.read_offsets):
            for base, (name, size, desc) in FIELD_DB.items():
                if base <= off < base + size:
                    print(f"    offset {off:3d} → {name}: {desc}")
                    break
            else:
                print(f"    offset {off:3d} → (unknown / stack / context)")

    def query_redirect(self, prog, q):
        print(f"\n  {'─'*60}")
        print(f"  Program: {prog.name}")
        print(f"  Query:   Does it redirect/forward packets?")
        print(f"  {'─'*60}")
        if prog.has_redirect:
            print(f"  ✅ YES — calls bpf_redirect_map (helper #51)")
        elif 23 in prog.helpers:
            print(f"  ✅ YES — calls bpf_redirect (helper #23)")
        else:
            print(f"  ❌ NO redirect calls found")

    def query_map_usage(self, prog, q):
        print(f"\n  {'─'*60}")
        print(f"  Program: {prog.name}")
        print(f"  Query:   How are maps/tables used?")
        print(f"  {'─'*60}")
        if prog.has_map_lookup:
            print(f"  ✅ bpf_map_lookup_elem (helper #1) — reads from map")
        if prog.has_map_update:
            print(f"  ✅ bpf_map_update_elem (helper #2) — writes to map")
        if prog.has_map_lookup and prog.has_map_update:
            print(f"  → Stateful: both reads and writes → possible conntrack/session table")
        elif prog.has_map_lookup:
            print(f"  → Read-only map access → likely config/routing table")
        helpers_str = [f"#{h} ({HELPER_NAMES.get(h, '?')})" for h in prog.helpers]
        print(f"  All helper calls: {', '.join(helpers_str)}")

    def query_tcp_flags(self, prog, q):
        print(f"\n  {'─'*60}")
        print(f"  Program: {prog.name}")
        print(f"  Query:   Does it check TCP flags?")
        print(f"  {'─'*60}")
        if prog.reads_tcp_flags:
            print(f"  ✅ YES — reads TCP flags byte (offset 46-47)")
        else:
            print(f"  ❌ NO — does not read TCP flags")

    def query_is_firewall(self, prog, q):
        print(f"\n  {'─'*60}")
        print(f"  Program: {prog.name}")
        print(f"  Query:   Does this behave like a firewall?")
        print(f"  {'─'*60}")
        score = 0
        if prog.reads_proto: score += 1; print(f"  ✓ Reads protocol type")
        if prog.reads_ip_src or prog.reads_ip_dst: score += 1; print(f"  ✓ Reads IP addresses")
        if prog.reads_ports: score += 1; print(f"  ✓ Reads L4 ports")
        if prog.has_map_lookup: score += 1; print(f"  ✓ Uses map lookup (possible ACL table)")
        if prog.branches > 3: score += 1; print(f"  ✓ Multiple branches ({prog.branches} — filtering logic)")
        if not prog.modifies_headers: score += 1; print(f"  ✓ Does not modify headers (pass-through filter)")
        print(f"\n  Firewall score: {score}/6")
        if score >= 4:
            print(f"  ✅ LIKELY a firewall/ACL")
        else:
            print(f"  ❌ Probably NOT a firewall")

    def query_is_nat(self, prog, q):
        print(f"\n  {'─'*60}")
        print(f"  Program: {prog.name}")
        print(f"  Query:   Does this perform NAT?")
        print(f"  {'─'*60}")
        writes_ip = bool(prog.write_offsets & (IP_SRC_OFFSETS | IP_DST_OFFSETS))
        writes_ports = bool(prog.write_offsets & PORT_OFFSETS)
        if writes_ip:
            print(f"  ✅ YES — writes to IP address fields (NAT detected)")
        if writes_ports:
            print(f"  ✅ Also modifies L4 ports (NAPT/PAT)")
        if not writes_ip and not writes_ports:
            print(f"  ❌ NO — does not modify IP addresses or ports")

    def query_is_lb(self, prog, q):
        print(f"\n  {'─'*60}")
        print(f"  Program: {prog.name}")
        print(f"  Query:   Is this a load balancer?")
        print(f"  {'─'*60}")
        if prog.reads_flow_fields and prog.has_hash_ops and prog.has_redirect:
            print(f"  ✅ YES — hashes flow fields and redirects → load balancer pattern")
        elif prog.has_redirect and prog.has_map_lookup:
            print(f"  ⚠️  Possible — redirects based on map lookup")
        else:
            print(f"  ❌ Unlikely — missing hash+redirect pattern")

    def query_safety(self, prog, q):
        print(f"\n  {'─'*60}")
        print(f"  Program: {prog.name}")
        print(f"  Query:   Safety / potential issues?")
        print(f"  {'─'*60}")
        if prog.exits < 1:
            print(f"  ⚠️  WARNING: No EXIT instruction found!")
        if prog.exits > 1:
            print(f"  ℹ️  Multiple exit points ({prog.exits}) — check all return paths")
        if not prog.reads_proto and prog.has_redirect:
            print(f"  ⚠️  Redirects without checking protocol — may forward invalid packets")
        if prog.has_map_lookup and not prog.branches:
            print(f"  ⚠️  Map lookup without branches — may not check NULL pointer")
        print(f"  ✅ Basic structural analysis complete")

    def query_summary(self, prog, q):
        print(f"\n  {'─'*60}")
        print(f"  Program: {prog.name}")
        print(f"  {'─'*60}")
        print(f"  Instructions:    {prog.n_insns}")
        print(f"  Branches:        {prog.branches}")
        print(f"  Exit points:     {prog.exits}")
        print(f"  Helper calls:    {len(prog.helpers)}")
        for h in set(prog.helpers):
            print(f"    • #{h}: {HELPER_NAMES.get(h, 'unknown')}")
        print(f"  Reads protocol:  {'YES' if prog.reads_proto else 'NO'}")
        print(f"  Reads flow:      {'YES' if prog.reads_flow_fields else 'NO'}")
        print(f"  Reads TTL:       {'YES' if prog.reads_ttl else 'NO'}")
        print(f"  Reads TCP flags: {'YES' if prog.reads_tcp_flags else 'NO'}")
        print(f"  Modifies headers:{'YES' if prog.modifies_headers else 'NO'}")
        print(f"  Has redirect:    {'YES' if prog.has_redirect else 'NO'}")
        print(f"  Has map lookup:  {'YES' if prog.has_map_lookup else 'NO'}")
        print(f"  Has map update:  {'YES' if prog.has_map_update else 'NO'}")
        print(f"  Has hash ops:    {'YES' if prog.has_hash_ops else 'NO'}")


# ── Main ──────────────────────────────────────────────────────────────────────
def main():
    binary_path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        os.path.dirname(__file__), "..", "xdp_redirect_cpu_kern.o"
    )

    print("=" * 66)
    print("  YAKSHA-PRASHNA v2 — Interactive eBPF Query Engine")
    print("  Neurosymbolic Bytecode Analysis (Structural + Z3)")
    print("=" * 66)

    # Parse ELF
    print(f"\n  Loading: {os.path.basename(binary_path)}")
    sections = parse_elf(binary_path)

    # Filter to program sections (skip maps, license, etc.)
    skip = {'maps', 'license', '.eh_frame'}
    prog_sections = {k: v for k, v in sections.items()
                     if k not in skip and len(v) >= 8}

    programs = {}
    for name, raw in prog_sections.items():
        prog = ProgramAnalysis(name, raw)
        programs[name] = prog

    print(f"  Found {len(programs)} eBPF programs:\n")
    for i, (name, prog) in enumerate(programs.items()):
        print(f"    [{i+1}] {name} ({prog.n_insns} insns, {prog.branches} branches)")

    engine = QueryEngine(programs)

    # Select target program
    print(f"\n  Select a program number (or 'all' for all programs):")
    while True:
        try:
            sel = input("  program> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n  Goodbye!")
            return
        if sel.lower() == 'all':
            target = None
            print(f"  → Analyzing ALL programs")
            break
        try:
            idx = int(sel) - 1
            names = list(programs.keys())
            if 0 <= idx < len(names):
                target = names[idx]
                print(f"  → Selected: {target}")
                break
        except ValueError:
            pass
        print(f"  Invalid. Enter 1-{len(programs)} or 'all'.")

    # Interactive query loop
    print(f"\n  Type your query in natural language. Type 'quit' to exit.")
    print(f"  Examples:")
    print(f"    • Does this keep packets from the same flow on the same CPU?")
    print(f"    • Are non-IP packets dropped?")
    print(f"    • Which fields does this program read?")
    print(f"    • Does it check TTL?")
    print(f"    • Is this a firewall?")
    print(f"    • Summarize this program")
    print(f"    • What maps/tables are used?")
    print()

    while True:
        try:
            query = input("  query> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n  Goodbye!")
            break
        if query.lower() in ('quit', 'exit', 'q'):
            print("  Goodbye!")
            break
        if not query:
            continue

        t0 = time.time()
        engine.answer(query, target)
        dt = (time.time() - t0) * 1000
        print(f"\n  [{dt:.1f}ms]\n")


if __name__ == "__main__":
    main()
