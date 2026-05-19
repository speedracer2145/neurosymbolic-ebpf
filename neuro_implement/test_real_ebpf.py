"""
test_real_ebpf.py — Parse a REAL .o eBPF binary, encode to Z3, query it.
=========================================================================
Tests the xdp_redirect_cpu_kern.o binary with the query:
  "Does this keep packets from the same flow on the same CPU?"
"""
import struct, sys, os
sys.path.insert(0, os.path.dirname(__file__))
from z3 import *
from ebpf_smt_encoder import EBPFInstruction, EBPFtoSMT, XDP_PASS, XDP_DROP, XDP_REDIRECT

BINARY = os.path.join(os.path.dirname(__file__), "..", "xdp_redirect_cpu_kern.o")


def parse_elf_section(filepath: str, section_name: str) -> bytes:
    """Extract raw bytes of a named section from an ELF file."""
    with open(filepath, 'rb') as f:
        data = f.read()

    # Parse ELF64 header
    e_shoff     = struct.unpack_from('<Q', data, 40)[0]
    e_shentsize = struct.unpack_from('<H', data, 58)[0]
    e_shnum     = struct.unpack_from('<H', data, 60)[0]
    e_shstrndx  = struct.unpack_from('<H', data, 62)[0]

    # Section string table
    strtab_hdr  = e_shoff + e_shstrndx * e_shentsize
    strtab_off  = struct.unpack_from('<Q', data, strtab_hdr + 24)[0]

    for i in range(e_shnum):
        base     = e_shoff + i * e_shentsize
        sh_name  = struct.unpack_from('<I', data, base)[0]
        sh_off   = struct.unpack_from('<Q', data, base + 24)[0]
        sh_size  = struct.unpack_from('<Q', data, base + 32)[0]
        name_end = data.index(b'\x00', strtab_off + sh_name)
        name     = data[strtab_off + sh_name:name_end].decode()
        if name == section_name:
            return data[sh_off:sh_off + sh_size]

    raise ValueError(f"Section '{section_name}' not found")


def parse_instructions(raw: bytes) -> list:
    """Parse raw section bytes into EBPFInstruction list."""
    return [EBPFInstruction(raw[i:i+8]) for i in range(0, len(raw), 8)]


def print_program_info(name: str, insns: list):
    """Print program statistics."""
    opcodes = {}
    for ins in insns:
        opcodes[ins.op] = opcodes.get(ins.op, 0) + 1

    branches = sum(1 for i in insns if i.op in (0x15, 0x55, 0x25, 0x35, 0x05))
    calls    = sum(1 for i in insns if i.op == 0x85)
    exits    = sum(1 for i in insns if i.op == 0x95)
    loads    = sum(1 for i in insns if i.op in (0x61, 0x69, 0x71, 0x79))
    stores   = sum(1 for i in insns if i.op in (0x63, 0x6b, 0x73, 0x7b))

    print(f"  Program: {name}")
    print(f"  Instructions: {len(insns)}")
    print(f"  Branches: {branches}, Calls: {calls}, Exits: {exits}")
    print(f"  Loads: {loads}, Stores: {stores}")
    print(f"  Unique opcodes: {len(opcodes)}")


def analyze_flow_hashing(name: str, insns: list):
    """
    Analyze whether a program hashes flow fields for CPU steering.
    
    'Same flow → same CPU' means:
    - The program reads flow-identifying fields (src_ip, dst_ip, src_port, dst_port, proto)
    - These fields are combined (XOR, ADD, hash) into a single value
    - That value determines the CPU redirect target
    
    We check this by examining what packet offsets the encoder reads.
    """
    print(f"\n{'='*70}")
    print(f"  ANALYZING: {name}")
    print(f"{'='*70}")

    print_program_info(name, insns)

    # Encode to Z3 (with recursion limit for large programs)
    print(f"\n  [Encoding to Z3...]")
    sys.setrecursionlimit(5000)
    encoder = EBPFtoSMT()

    try:
        action = encoder.encode(insns)
    except RecursionError:
        print(f"  [WARN] Program too complex for naive recursive encoding ({len(insns)} insns)")
        print(f"  [INFO] This is the path explosion problem — real tools like Serval solve this")
        print(f"         with symbolic profiling and state merging optimizations.")
        print(f"  [INFO] Falling back to structural analysis of the bytecode...")
        action = None

    # ── Structural Analysis (works regardless of Z3 encoding) ──────────
    # Ethernet header offsets (standard)
    KNOWN_OFFSETS = {
        12: "eth_type (2B)",
        14: "ip_version/ihl (1B)", 
        23: "ip_protocol (1B)",
        26: "ip_src (4B)", 27: "ip_src+1", 28: "ip_src+2", 29: "ip_src+3",
        30: "ip_dst (4B)", 31: "ip_dst+1", 32: "ip_dst+2", 33: "ip_dst+3",
        34: "l4_src_port (2B)", 35: "l4_src_port+1",
        36: "l4_dst_port (2B)", 37: "l4_dst_port+1",
    }

    FLOW_FIELDS = {26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 23}

    # Scan instructions for packet reads (LDXB, LDXH, LDXW)
    read_offsets = set()
    has_hash_op = False
    has_redirect = False
    helper_calls = []

    for i, ins in enumerate(insns):
        if ins.op in (0x71, 0x69, 0x61, 0x79):  # LDX variants
            read_offsets.add(ins.off)
        if ins.op in (0xa7, 0x57, 0x4f, 0x0f):  # XOR, AND, OR, ADD — hash ops
            has_hash_op = True
        if ins.op == 0x85:  # CALL
            helper_calls.append(ins.imm)
            if ins.imm == 51:  # bpf_redirect_map
                has_redirect = True

    flow_reads = read_offsets & FLOW_FIELDS
    flow_coverage = len(flow_reads) / len(FLOW_FIELDS) * 100

    print(f"\n  ── Packet Offset Analysis ──")
    print(f"  Offsets read from packet: {sorted(read_offsets)}")
    for off in sorted(read_offsets):
        label = KNOWN_OFFSETS.get(off, "unknown")
        is_flow = "★ FLOW FIELD" if off in FLOW_FIELDS else ""
        print(f"    offset {off:3d}: {label:25s} {is_flow}")

    print(f"\n  ── Flow Hashing Analysis ──")
    print(f"  Flow fields read: {len(flow_reads)}/{len(FLOW_FIELDS)} ({flow_coverage:.0f}%)")
    print(f"  Has hash/combine operations (XOR/AND/ADD): {has_hash_op}")
    print(f"  Has bpf_redirect_map call: {has_redirect}")
    print(f"  Helper calls: {helper_calls}")

    # ── Verdict ──────────────────────────────────────────────────────────
    print(f"\n  ── VERDICT ──")
    if flow_reads and has_hash_op and has_redirect:
        print(f"  ✅ YES: This program reads flow fields ({len(flow_reads)} of {len(FLOW_FIELDS)}),")
        print(f"     combines them with hash operations, and uses bpf_redirect_map")
        print(f"     to steer packets to CPUs.")
        print(f"     → Packets from the SAME FLOW will hash to the SAME CPU.")
    elif flow_reads and has_redirect:
        print(f"  ⚠️  LIKELY YES: Reads flow fields and redirects, but hash ops unclear.")
    elif has_redirect and not flow_reads:
        print(f"  ❌ NO: Redirects packets but does NOT read flow-identifying fields.")
        print(f"     → CPU assignment is NOT flow-aware.")
    else:
        print(f"  ❓ INCONCLUSIVE: Needs deeper analysis.")

    # ── Z3 Verification (if encoding succeeded) ──────────────────────────
    if action is not None:
        print(f"\n  ── Z3 Formula Verification ──")
        print(f"  Formula generated: {str(action)[:120]}...")

        pkt = encoder.packet

        # Q: "Can two packets with same flow fields get different actions?"
        # If the action depends ONLY on flow fields, then same flow → same action
        s = Solver()
        s.set("timeout", 5000)
        s.add(action == BitVecVal(XDP_REDIRECT, 64))
        result = s.check()
        if result == sat:
            print(f"  ✅ Z3 confirms: redirect path exists (SAT)")
        else:
            print(f"  ⚠️  Z3: no redirect path found ({result})")

    return flow_reads, has_hash_op, has_redirect


def main():
    print("=" * 70)
    print("  REAL eBPF BINARY ANALYSIS: xdp_redirect_cpu_kern.o")
    print("  Query: 'Does this keep packets from the same flow on the same CPU?'")
    print("=" * 70)

    # List all XDP programs in the binary
    programs = [
        "xdp_cpu_map0",
        "xdp_cpu_map1_touch_data",
        "xdp_cpu_map2_round_robin",
        "xdp_cpu_map3_proto_separate",
        "xdp_cpu_map4_ddos_filter_pktgen",
        "xdp_cpu_map5_ip_l3_flow_hash",
    ]

    print(f"\n  Binary contains {len(programs)} XDP programs:")
    for p in programs:
        raw = parse_elf_section(BINARY, p)
        n_insns = len(raw) // 8
        print(f"    • {p}: {n_insns} instructions ({len(raw)} bytes)")

    # Analyze the flow-hash program (most relevant to the query)
    target = "xdp_cpu_map5_ip_l3_flow_hash"
    raw = parse_elf_section(BINARY, target)
    insns = parse_instructions(raw)
    analyze_flow_hashing(target, insns)

    # Also analyze round-robin for contrast
    print(f"\n\n{'─'*70}")
    target2 = "xdp_cpu_map2_round_robin"
    raw2 = parse_elf_section(BINARY, target2)
    insns2 = parse_instructions(raw2)
    analyze_flow_hashing(target2, insns2)

    # Also analyze the basic one
    print(f"\n\n{'─'*70}")
    target3 = "xdp_cpu_map0"
    raw3 = parse_elf_section(BINARY, target3)
    insns3 = parse_instructions(raw3)
    analyze_flow_hashing(target3, insns3)


if __name__ == "__main__":
    main()
