"""
universal_query.py — RAG for eBPF Bytecode
Any query → fact retrieval → Z3 verification → answer

Architecture:
  1. Fact Extraction: extract ALL facts from bytecode into text sentences
  2. TF-IDF Retrieval: find facts relevant to ANY query
  3. Z3 Verification: formally verify facts where possible
  4. Answer synthesis
"""
import os, sys, re, math, struct
from collections import Counter
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from z3 import Solver, sat, unsat, Array, BitVecSort, BitVecVal, Select, ZeroExt, If, BitVec, UGT, ULT
from core.ebpf_decoder import decode_program
from core.neural_classifier import extract_features, MLPClassifier, _extract_any_code_section, ROLES

# ─── Packet field knowledge ───────────────────────────────────────────────────
FIELD_DB = {
    0: "ethernet destination MAC address",
    6: "ethernet source MAC address",
    12: "EtherType protocol identifier (0x0800=IPv4 0x86DD=IPv6 0x0806=ARP)",
    14: "IP version and header length",
    15: "IP type-of-service DSCP QoS",
    16: "IP total packet length",
    18: "IP identification fragmentation",
    20: "IP fragment offset flags DF MF",
    22: "IP time-to-live TTL hop count",
    23: "IP protocol number (1=ICMP 6=TCP 17=UDP 132=SCTP)",
    24: "IP header checksum",
    26: "source IP address IPv4",
    27: "source IP address IPv4 byte2",
    28: "source IP address IPv4 byte3",
    29: "source IP address IPv4 byte4",
    30: "destination IP address IPv4",
    31: "destination IP address IPv4 byte2",
    32: "destination IP address IPv4 byte3",
    33: "destination IP address IPv4 byte4",
    34: "layer4 source port TCP UDP",
    35: "layer4 source port TCP UDP byte2",
    36: "layer4 destination port TCP UDP",
    37: "layer4 destination port TCP UDP byte2",
    38: "TCP sequence number",
    42: "TCP acknowledgment number",
    46: "TCP data offset reserved",
    47: "TCP flags SYN ACK FIN RST PSH URG",
    48: "TCP window size flow control",
}

HELPER_DB = {
    1:  "bpf_map_lookup_elem reads value from BPF map table",
    2:  "bpf_map_update_elem writes stores value into BPF map table stateful",
    3:  "bpf_map_delete_elem removes entry from BPF map",
    4:  "bpf_probe_read reads kernel memory tracing",
    5:  "bpf_ktime_get_ns gets current timestamp nanoseconds",
    6:  "bpf_trace_printk prints debug trace message",
    7:  "bpf_get_prandom_u32 generates random number",
    14: "bpf_get_hash_recalc computes packet hash",
    23: "bpf_redirect redirects packet to different network interface",
    25: "bpf_perf_event_output sends data to perf ring buffer",
    36: "bpf_skb_change_head adjusts packet head room",
    43: "bpf_skb_change_tail adjusts packet tail",
    51: "bpf_redirect_map redirects packet to CPU map XDP steering flow",
    52: "bpf_perf_event_output performance monitoring",
    63: "bpf_sk_lookup_tcp searches for TCP socket",
    64: "bpf_sk_lookup_udp searches for UDP socket",
}

ALU_SEMANTICS = {
    0xA0: "XOR operation used in hash computation mixing",
    0x50: "AND operation used in masking flag checking bit extraction",
    0x60: "LSH left shift used in hash spreading bit manipulation",
    0x70: "RSH right shift used in hash spreading normalization",
    0x00: "ADD addition used in pointer arithmetic offset calculation",
    0x10: "SUB subtraction used in length calculation bounds checking",
    0x20: "MUL multiplication used in hash computation scaling",
    0x40: "OR operation used in flag setting header construction",
    0xB0: "MOV move assignment register initialization",
}

XDP_ACTIONS = {0: "XDP_ABORTED error", 1: "XDP_DROP packet dropped discarded",
               2: "XDP_PASS packet passed forwarded to kernel",
               3: "XDP_TX packet transmitted back same interface",
               4: "XDP_REDIRECT packet redirected another interface CPU"}


# ─── Comprehensive Fact Extractor ─────────────────────────────────────────────
def extract_all_facts(insns: list, prog_name: str) -> list[dict]:
    """
    Extract EVERY observable fact from bytecode as structured text.
    Returns list of {text, category, confidence, z3_checkable}.
    """
    facts = []

    def fact(text, cat, conf=1.0, z3=False):
        facts.append({"text": text, "category": cat,
                       "confidence": conf, "z3_checkable": z3})

    if not insns:
        return facts

    n = len(insns)
    fact(f"Program has {n} instructions", "structure")

    # ── Instruction class breakdown ────────────────────────────────────────
    counts = Counter(i.opcode & 0x07 for i in insns)
    cls_names = {0:"LD",1:"LDX",2:"ST",3:"STX",4:"ALU32",5:"JMP",6:"JMP32",7:"ALU64"}
    for cls, cnt in counts.most_common():
        fact(f"Has {cnt} {cls_names.get(cls,'?')} instructions",
             "structure")

    # ── Branch / complexity analysis ──────────────────────────────────────
    branches = [i for i in insns if (i.opcode & 0x07) == 5 and
                (i.opcode & 0xF0) not in (0x80, 0x90)]
    exits    = [i for i in insns if i.opcode == 0x95]
    calls    = [i for i in insns if i.opcode == 0x85]

    fact(f"Has {len(branches)} conditional branches decision points", "control_flow")
    fact(f"Has {len(exits)} exit return points", "control_flow")
    if len(exits) > 1:
        fact("Multiple exit paths suggests different outcomes for different packet types",
             "behavior")

    complexity = "simple" if n < 50 else ("moderate" if n < 200 else "complex")
    fact(f"Program complexity is {complexity} based on {n} instructions",
         "complexity")

    # ── Packet field accesses ──────────────────────────────────────────────
    read_offs  = set()
    write_offs = set()
    for i in insns:
        cls = i.opcode & 0x07
        if cls == 1:   # LDX
            read_offs.add(i.off)
        elif cls == 3: # STX
            write_offs.add(i.off)
        elif cls == 2: # ST
            write_offs.add(i.off)

    for off in sorted(read_offs):
        if off in FIELD_DB:
            fact(f"Reads packet field: {FIELD_DB[off]} at offset {off}",
                 "packet_access", z3=True)
        elif 0 <= off < 14:
            fact(f"Reads ethernet layer field at offset {off}", "packet_access")
        elif 14 <= off < 34:
            fact(f"Reads IP layer field at offset {off}", "packet_access")
        elif 34 <= off < 54:
            fact(f"Reads transport layer field at offset {off}", "packet_access")
        else:
            fact(f"Reads memory/stack at offset {off}", "memory_access")

    for off in sorted(write_offs):
        if off in FIELD_DB:
            fact(f"WRITES (modifies) packet field: {FIELD_DB[off]} at offset {off} — header modification",
                 "packet_modification", z3=False)

    # Semantic groupings
    ip_src_read  = bool(read_offs & {26,27,28,29})
    ip_dst_read  = bool(read_offs & {30,31,32,33})
    port_read    = bool(read_offs & {34,35,36,37})
    proto_read   = 23 in read_offs
    ttl_read     = 22 in read_offs
    eth_type_read= bool(read_offs & {12,13})
    tcp_flag_read= bool(read_offs & {46,47})
    mac_read     = bool(read_offs & set(range(12)))

    flow_fields  = read_offs & {26,27,28,29,30,31,32,33,34,35,36,37,23}

    if eth_type_read:
        fact("Inspects EtherType field — can distinguish IPv4 IPv6 ARP VLAN protocol types",
             "protocol_detection", z3=True)
    if proto_read:
        fact("Inspects IP protocol field — can distinguish TCP UDP ICMP SCTP",
             "protocol_detection", z3=True)
    if ttl_read:
        fact("Inspects TTL time-to-live field — may drop zero-TTL packets or perform routing",
             "ttl_handling", z3=True)
    if ip_src_read:
        fact("Reads source IP address — can filter route or log based on origin",
             "ip_addressing", z3=True)
    if ip_dst_read:
        fact("Reads destination IP address — can route forward filter by destination",
             "ip_addressing", z3=True)
    if port_read:
        fact("Reads layer-4 port numbers — can filter by port number service type",
             "port_filtering", z3=True)
    if tcp_flag_read:
        fact("Reads TCP flags byte — can detect SYN ACK FIN RST flag combinations",
             "tcp_analysis", z3=True)
    if mac_read:
        fact("Reads MAC address — can filter or route at layer 2 ethernet level",
             "l2_processing")

    # Header modification detection
    ip_src_write = bool(write_offs & {26,27,28,29})
    ip_dst_write = bool(write_offs & {30,31,32,33})
    port_write   = bool(write_offs & {34,35,36,37})
    if ip_src_write:
        fact("MODIFIES source IP address — performs source NAT SNAT masquerading",
             "nat_behavior", conf=0.9)
    if ip_dst_write:
        fact("MODIFIES destination IP address — performs destination NAT DNAT",
             "nat_behavior", conf=0.9)
    if port_write:
        fact("MODIFIES port numbers — performs port translation NAPT PAT",
             "nat_behavior", conf=0.9)
    if not write_offs or not (ip_src_write or ip_dst_write or port_write):
        fact("Does not modify packet headers — acts as pure filter or redirector",
             "packet_immutability")

    # ── Helper function analysis ───────────────────────────────────────────
    helper_ids = [i.imm for i in calls]
    for h in sorted(set(helper_ids)):
        desc = HELPER_DB.get(h, f"unknown helper function #{h}")
        count = helper_ids.count(h)
        fact(f"Calls {desc} ({count} time{'s' if count>1 else ''})",
             "helper_usage")

    has_lookup  = 1  in helper_ids
    has_update  = 2  in helper_ids
    has_delete  = 3  in helper_ids
    has_redirect= 51 in helper_ids or 23 in helper_ids
    has_random  = 7  in helper_ids

    if has_lookup and has_update:
        fact("Stateful behavior: both reads and writes BPF maps — tracks connection session flow state",
             "statefulness", conf=0.95)
    elif has_lookup:
        fact("Reads BPF map table — uses pre-configured rules policy or routing table",
             "statefulness")
    if has_redirect:
        fact("Redirects packets to different CPU interface or backend — forwarding load balancing",
             "forwarding")
    if has_random:
        fact("Uses random number generation — may implement random sampling load balancing ECMP",
             "randomization")

    # ── ALU / computation patterns ─────────────────────────────────────────
    alu_ops = Counter((i.opcode & 0xF0) for i in insns
                      if (i.opcode & 0x07) in (4, 7))
    has_xor  = alu_ops.get(0xA0, 0) > 0
    has_and  = alu_ops.get(0x50, 0) > 0
    has_lsh  = alu_ops.get(0x60, 0) > 0
    has_rsh  = alu_ops.get(0x70, 0) > 0
    has_hash = has_xor or (has_lsh and has_rsh)

    if has_hash:
        fact("Uses XOR LSH RSH bit operations — indicative of hash computation for load balancing flow affinity CPU steering",
             "hashing", conf=0.9)
    if has_and:
        fact("Uses AND masking — extracts specific bits flags protocol fields",
             "bitmasking")

    # ── Combined behavioral inferences ────────────────────────────────────
    # Flow affinity
    if flow_fields and has_hash and has_redirect:
        fact("FLOW AFFINITY: reads flow 5-tuple fields, hashes them, and redirects — same flow goes to same CPU",
             "flow_affinity", conf=0.95)
    elif has_redirect and not flow_fields:
        fact("NON-FLOW-AWARE redirect: steers packets without inspecting flow fields — round-robin or static assignment",
             "flow_affinity", conf=0.85)

    # Firewall / ACL
    fw_score = sum([eth_type_read, proto_read, ip_src_read or ip_dst_read,
                    port_read, has_lookup, len(branches) > 3])
    if fw_score >= 4:
        fact(f"FIREWALL pattern detected: inspects protocol fields with {len(branches)} conditional branches and map lookups",
             "nf_role", conf=min(fw_score/6, 0.95))

    # Router
    if ttl_read and ip_dst_read and has_redirect and not has_update:
        fact("ROUTER pattern: reads destination IP and TTL, redirects without stateful updates",
             "nf_role", conf=0.85)

    # Load balancer
    if flow_fields and has_hash and has_redirect:
        fact("LOAD BALANCER pattern: hashes flow fields to select backend/CPU",
             "nf_role", conf=0.9)

    # DDoS / rate limiting
    if has_lookup and len(branches) > 10 and proto_read:
        fact("RATE LIMITER or DDoS FILTER pattern: many branches with map lookup and protocol inspection",
             "nf_role", conf=0.7)

    # Monitor / tracepoint
    if "tracepoint" in prog_name.lower() or "trace" in prog_name.lower():
        fact("MONITOR/TRACING program: attached to tracepoint or kprobe for observability",
             "nf_role", conf=0.99)

    # NAT
    if (ip_src_write or ip_dst_write) and ip_dst_read:
        fact("NAT pattern: reads and modifies IP addresses for address translation",
             "nf_role", conf=0.9)

    # Summary fact
    roles = [f["text"] for f in facts if f["category"] == "nf_role"]
    if roles:
        fact(f"Primary function summary: {roles[0]}", "summary")
    else:
        fact(f"General-purpose eBPF program with {n} instructions", "summary")

    # ── Packet size / bounds checks ────────────────────────────────────────
    jgt_insns = [i for i in insns if (i.opcode & 0xF0) == 0x20]
    if jgt_insns:
        fact(f"Performs {len(jgt_insns)} bounds checks (JGT/JLT) — validates packet length before access",
             "safety_checks")

    return facts


# ─── TF-IDF Retriever ─────────────────────────────────────────────────────────
def tfidf_retrieve(query: str, facts: list[dict], top_k: int = 6) -> list[dict]:
    """Find the most relevant facts for any query using TF-IDF cosine similarity."""
    docs  = [f["text"].lower() for f in facts]
    query = query.lower()

    # Build vocabulary
    tokenize = lambda s: re.findall(r'\b\w+\b', s)
    q_terms  = set(tokenize(query))
    vocab    = set()
    for d in docs:
        vocab.update(tokenize(d))
    vocab = list(vocab)
    v_idx = {w: i for i, w in enumerate(vocab)}
    N     = len(docs)

    # IDF
    df    = Counter()
    tdocs = [tokenize(d) for d in docs]
    for td in tdocs:
        for w in set(td):
            df[w] += 1
    idf   = {w: math.log((N + 1) / (df[w] + 1)) + 1 for w in vocab}

    def tfidf_vec(tokens):
        tf = Counter(tokens)
        vec = {}
        for w in set(tokens):
            if w in v_idx:
                vec[v_idx[w]] = (tf[w] / len(tokens)) * idf.get(w, 1)
        return vec

    def cosine(a, b):
        dot  = sum(a.get(k, 0) * b.get(k, 0) for k in a)
        na   = math.sqrt(sum(v**2 for v in a.values()))
        nb   = math.sqrt(sum(v**2 for v in b.values()))
        return dot / (na * nb + 1e-10)

    q_vec  = tfidf_vec(tokenize(query))
    scores = [(cosine(q_vec, tfidf_vec(td)), facts[i])
              for i, td in enumerate(tdocs)]
    scores.sort(key=lambda x: -x[0])

    # Return top_k facts with score > 0
    return [(s, f) for s, f in scores[:top_k] if s > 0.01]


# ─── Z3 Property Verifier ─────────────────────────────────────────────────────
def try_z3_verify(query: str, insns: list, prog_id: str) -> dict | None:
    """
    If the query maps to a verifiable Z3 property, prove it.
    Returns result dict or None.
    """
    q = query.lower()
    pkt = Array(f"{prog_id}_pkt", BitVecSort(16), BitVecSort(8))

    def byte(off): return ZeroExt(56, Select(pkt, BitVecVal(off, 16)))
    def hword(off): return (byte(off) << 8) | byte(off+1)
    def word(off): return ((byte(off)<<24)|(byte(off+1)<<16)|(byte(off+2)<<8)|byte(off+3))

    # Try to encode program formula
    try:
        from core.z3_encoder import EBPFtoZ3
        enc = EBPFtoZ3(insns, prog_id=prog_id)
        action = enc.encode()
    except Exception:
        return None

    props = []

    if re.search(r"non.?ip|not.?ipv4|non.?ipv4", q) and re.search(r"drop|block", q):
        eth = hword(12)
        props = [(eth != BitVecVal(0x0800, 64),
                  action != BitVecVal(1, 64)),
                 "Non-IPv4 packets must be dropped"]

    elif re.search(r"ttl.*(zero|0)|zero.?ttl", q):
        ttl = byte(22)
        eth = hword(12)
        props = [(eth == BitVecVal(0x0800, 64),
                  ttl == BitVecVal(0, 64),
                  action != BitVecVal(1, 64)),
                 "Zero-TTL IPv4 packets must be dropped"]

    elif re.search(r"icmp.*(drop|block)|drop.*icmp", q):
        eth   = hword(12)
        proto = byte(23)
        props = [(eth == BitVecVal(0x0800, 64),
                  proto == BitVecVal(1, 64),
                  action != BitVecVal(1, 64)),
                 "ICMP packets must be dropped"]

    elif re.search(r"(pass|forward).*(ipv4|ip)|(ipv4|ip).*(pass|forward)", q):
        eth = hword(12)
        props = [(eth != BitVecVal(0x0800, 64),
                  action == BitVecVal(2, 64)),
                 "Only IPv4 packets can be passed"]

    elif re.search(r"port\s+(\d+)", q):
        port_match = re.search(r"port\s+(\d+)", q)
        port = int(port_match.group(1))
        dport = hword(36)
        props = [(dport == BitVecVal(port, 64),
                  action != BitVecVal(1, 64)),
                 f"Packets to port {port} must be dropped"]

    if not props:
        return None

    *constraints, description = props
    s = Solver()
    s.set("timeout", 8000)
    for c in constraints:
        s.add(c)
    r = s.check()

    status = "UNSAT" if r == unsat else "SAT" if r == sat else "UNKNOWN"
    holds  = status == "UNSAT"
    return {
        "description": description,
        "z3_result": status,
        "holds": holds,
        "verdict": "✅ FORMALLY PROVEN" if holds else
                   "❌ VIOLATED (SAT = counter-example found)" if status == "SAT"
                   else "❓ TIMEOUT",
    }


# ─── Universal Query Engine ────────────────────────────────────────────────────
class UniversalQueryEngine:
    """
    RAG for eBPF bytecode:
    Any query → fact retrieval → Z3 check → synthesized answer.
    """

    def __init__(self, binary_path: str):
        self.binary_path = binary_path
        self.programs    = {}  # name → {insns, facts, neural_role}
        self.model       = MLPClassifier()
        model_path = os.path.join(os.path.dirname(__file__), "core", "model")
        if os.path.exists(model_path + ".npz"):
            self.model.load(model_path)
        self._load_binary()

    def _load_binary(self):
        raw = open(self.binary_path, "rb").read()

        if raw[:4] != b'\x7fELF':
            print("Not an ELF file."); return

        # Parse ELF
        e_shoff     = struct.unpack_from('<Q', raw, 40)[0]
        e_shentsize = struct.unpack_from('<H', raw, 58)[0]
        e_shnum     = struct.unpack_from('<H', raw, 60)[0]
        e_shstrndx  = struct.unpack_from('<H', raw, 62)[0]
        strtab_off  = struct.unpack_from('<Q', raw,
                      e_shoff + e_shstrndx * e_shentsize + 24)[0]

        skip = {'.text','maps','license','.BTF','.eh_frame','.debug','.rel'}

        for i in range(e_shnum):
            base    = e_shoff + i * e_shentsize
            sh_type = struct.unpack_from('<I', raw, base+4)[0]
            sh_off  = struct.unpack_from('<Q', raw, base+24)[0]
            sh_size = struct.unpack_from('<Q', raw, base+32)[0]
            sh_name = struct.unpack_from('<I', raw, base)[0]
            try:
                name_end = raw.index(b'\x00', strtab_off + sh_name)
                name = raw[strtab_off+sh_name:name_end].decode('utf-8','replace')
            except Exception:
                continue
            if sh_type != 1 or sh_size < 8 or sh_size % 8 != 0:
                continue
            if any(name.startswith(s) or s in name for s in skip):
                continue

            sec_raw = raw[sh_off:sh_off+sh_size]
            insns   = decode_program(sec_raw)
            if not insns:
                continue

            feats = extract_features(insns)
            role, conf = self.model.predict(feats)
            facts = extract_all_facts(insns, name)

            self.programs[name] = {
                "insns":       insns,
                "facts":       facts,
                "neural_role": role,
                "neural_conf": conf,
                "n_insns":     len(insns),
            }

        print(f"  Loaded {len(self.programs)} programs from "
              f"{os.path.basename(self.binary_path)}")

    def query(self, q: str, prog_name: str) -> None:
        prog  = self.programs[prog_name]
        facts = prog["facts"]
        pid   = prog_name.replace("/","_").replace(".","_")

        print(f"\n  ╔══ QUERY: {q}")
        print(f"  ║  Program: {prog_name} ({prog['n_insns']} insns)")
        print(f"  ║  Neural:  {prog['neural_role']} ({prog['neural_conf']:.0%})")

        # ── Step 1: Retrieve relevant facts ──────────────────────────────
        hits = tfidf_retrieve(q, facts, top_k=6)

        if hits:
            print(f"  ║")
            print(f"  ║  ── Relevant Facts (retrieved from bytecode) ──")
            for score, f in hits:
                icon = "★" if f["confidence"] >= 0.9 else "◆"
                print(f"  ║  {icon} [{f['category']:20s}] {f['text']}")
        else:
            print(f"  ║  No matching facts found for this query.")

        # ── Step 2: Z3 formal verification ───────────────────────────────
        z3_result = try_z3_verify(q, prog["insns"], pid)
        if z3_result:
            print(f"  ║")
            print(f"  ║  ── Z3 Formal Verification ──")
            print(f"  ║  Property: {z3_result['description']}")
            print(f"  ║  Result:   {z3_result['verdict']}")
        print(f"  ╚{'═'*50}")


def run_interactive(binary_path: str):
    engine = UniversalQueryEngine(binary_path)

    if not engine.programs:
        print("No programs found."); return

    names = list(engine.programs.keys())
    print(f"\n  Programs:")
    for i, n in enumerate(names, 1):
        p = engine.programs[n]
        print(f"  [{i:2d}] {n[:50]:50s} {p['n_insns']:4d} insns "
              f"| {p['neural_role']} ({p['neural_conf']:.0%})")

    print(f"\n  Select [1-{len(names)}] or 'all': ", end="")
    sel = input().strip()
    if sel.lower() == "all":
        targets = names
    else:
        try:
            targets = [names[int(sel)-1]]
        except (ValueError, IndexError):
            print("Invalid."); return

    print(f"\n  ── Universal Query Engine ──")
    print(f"  Type ANY question about the program. No predefined patterns.")
    print(f"  Examples: 'Does it handle VLAN?'  'Can it rate limit?'")
    print(f"            'What security checks?'  'How does it handle errors?'")
    print(f"            'Does it touch TCP headers?' 'What hash algorithm?'\n")

    while True:
        try:
            q = input("  query> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n  Goodbye!"); break
        if q.lower() in ("quit","exit","q",""):
            if not q:
                continue
            print("  Goodbye!"); break
        for t in targets:
            engine.query(q, t)


if __name__ == "__main__":
    import sys
    path = sys.argv[1] if len(sys.argv) > 1 else \
           os.path.join(os.path.dirname(__file__), "..", "xdp_redirect_cpu_kern.o")
    run_interactive(path)
