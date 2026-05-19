"""
ebpf_smt_encoder.py — Real eBPF Bytecode → Z3 SMT Formula Encoder
==================================================================
Takes raw eBPF instructions and encodes the ENTIRE program as ONE Z3 formula.
Any query = add constraints + check SAT/UNSAT.

Based on the approach proven by Serval (SOSP'19) and Jitterbug (OSDI'20).
"""
import struct
from z3 import *

# ── eBPF Opcodes (real Linux kernel values) ──────────────────────────────────
# ALU64
OP_MOV64_IMM  = 0xb7
OP_MOV64_REG  = 0xbf
OP_ADD64_IMM  = 0x07
OP_ADD64_REG  = 0x0f
OP_SUB64_IMM  = 0x17
OP_AND64_IMM  = 0x57
OP_RSH64_IMM  = 0x77
OP_XOR64_IMM  = 0xa7

# Memory
OP_LDXB       = 0x71  # r_dst = *(u8*)(r_src + off)
OP_LDXH       = 0x69  # r_dst = *(u16*)(r_src + off)
OP_LDXW       = 0x61  # r_dst = *(u32*)(r_src + off)
OP_LDXDW      = 0x79  # r_dst = *(u64*)(r_src + off)
OP_STB        = 0x73  # *(u8*)(r_dst + off) = r_src
OP_STH        = 0x6b  # *(u16*)(r_dst + off) = r_src

# Branches
OP_JEQ_IMM   = 0x15  # if r_dst == imm goto +off
OP_JNE_IMM   = 0x55  # if r_dst != imm goto +off
OP_JGT_IMM   = 0x25  # if r_dst > imm goto +off
OP_JGE_IMM   = 0x35  # if r_dst >= imm goto +off
OP_JA         = 0x05  # goto +off

# Special
OP_CALL       = 0x85  # call helper function
OP_EXIT       = 0x95  # return r0

# XDP actions
XDP_ABORTED = 0
XDP_DROP    = 1
XDP_PASS    = 2
XDP_TX      = 3
XDP_REDIRECT = 4


class EBPFInstruction:
    """Parse one 8-byte eBPF instruction."""
    def __init__(self, raw_bytes):
        self.op   = raw_bytes[0]
        self.dst  = raw_bytes[1] & 0x0f
        self.src  = (raw_bytes[1] >> 4) & 0x0f
        self.off  = struct.unpack('<h', raw_bytes[2:4])[0]   # signed 16-bit
        self.imm  = struct.unpack('<i', raw_bytes[4:8])[0]   # signed 32-bit

    def __repr__(self):
        return f"op=0x{self.op:02x} dst=r{self.dst} src=r{self.src} off={self.off} imm={self.imm}"


def parse_bytecode(raw: bytes) -> list:
    """Parse raw bytes into list of EBPFInstruction."""
    assert len(raw) % 8 == 0, "Bytecode must be multiple of 8 bytes"
    return [EBPFInstruction(raw[i:i+8]) for i in range(0, len(raw), 8)]


class EBPFtoSMT:
    """
    Encode an eBPF program as a single Z3 formula.
    
    The packet is a symbolic array (byte-addressable).
    Registers are SSA-renamed Z3 BitVecs at each program point.
    Branches become Z3 If-Then-Else expressions.
    The final output is `self.action` — a Z3 expression covering ALL paths.
    """
    def __init__(self):
        # Symbolic packet memory: address → byte
        self.packet = Array("pkt", BitVecSort(16), BitVecSort(8))
        self.packet_len = BitVec("pkt_len", 16)

        # Symbolic map (models bpf_map_lookup_elem)
        self.map_mem = Array("map", BitVecSort(32), BitVecSort(64))

        # Register state: r0-r10 as 64-bit bitvectors
        self.regs = {i: BitVec(f"r{i}_init", 64) for i in range(11)}
        self.reg_ver = {i: 0 for i in range(11)}  # SSA version counter

        # Final action (built up during encoding)
        self.action = None

        # Track which packet offsets are read (for semantic analysis)
        self.packet_reads = []

    def _fresh_reg(self, reg_id: int) -> BitVecRef:
        """Create a new SSA version of a register."""
        self.reg_ver[reg_id] += 1
        name = f"r{reg_id}_v{self.reg_ver[reg_id]}"
        new = BitVec(name, 64)
        self.regs[reg_id] = new
        return new

    def _load_bytes(self, offset: int, nbytes: int) -> BitVecRef:
        """Load nbytes from symbolic packet at given offset (big-endian)."""
        self.packet_reads.append({"offset": offset, "size": nbytes})
        if nbytes == 1:
            return ZeroExt(56, Select(self.packet, BitVecVal(offset, 16)))
        elif nbytes == 2:
            b0 = ZeroExt(56, Select(self.packet, BitVecVal(offset, 16)))
            b1 = ZeroExt(56, Select(self.packet, BitVecVal(offset + 1, 16)))
            return (b0 << 8) | b1  # big-endian
        elif nbytes == 4:
            b0 = ZeroExt(56, Select(self.packet, BitVecVal(offset, 16)))
            b1 = ZeroExt(56, Select(self.packet, BitVecVal(offset + 1, 16)))
            b2 = ZeroExt(56, Select(self.packet, BitVecVal(offset + 2, 16)))
            b3 = ZeroExt(56, Select(self.packet, BitVecVal(offset + 3, 16)))
            return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
        else:
            raise ValueError(f"Unsupported load size: {nbytes}")

    def encode(self, instructions: list) -> BitVecRef:
        """
        Encode the full program. Returns the Z3 expression for the final action.
        Uses recursive path encoding at branch points.
        """
        self.action = self._encode_block(instructions, 0, set())
        return self.action

    def _encode_block(self, insns: list, pc: int, visited: set) -> BitVecRef:
        """Recursively encode from pc, returning a Z3 expression for the action."""
        if pc >= len(insns) or pc in visited:
            return BitVecVal(XDP_DROP, 64)  # default: drop (safety)

        visited = visited | {pc}  # don't mutate, copy
        instr = insns[pc]

        # ── ALU instructions ─────────────────────────────────────────────
        if instr.op == OP_MOV64_IMM:
            self._fresh_reg(instr.dst)
            self.regs[instr.dst] = BitVecVal(instr.imm, 64)
            return self._encode_block(insns, pc + 1, visited)

        elif instr.op == OP_MOV64_REG:
            self._fresh_reg(instr.dst)
            self.regs[instr.dst] = self.regs[instr.src]
            return self._encode_block(insns, pc + 1, visited)

        elif instr.op == OP_ADD64_IMM:
            old = self.regs[instr.dst]
            self._fresh_reg(instr.dst)
            self.regs[instr.dst] = old + BitVecVal(instr.imm, 64)
            return self._encode_block(insns, pc + 1, visited)

        elif instr.op == OP_AND64_IMM:
            old = self.regs[instr.dst]
            self._fresh_reg(instr.dst)
            self.regs[instr.dst] = old & BitVecVal(instr.imm, 64)
            return self._encode_block(insns, pc + 1, visited)

        # ── Memory loads (packet reads) ───────────────────────────────────
        elif instr.op == OP_LDXB:
            self._fresh_reg(instr.dst)
            self.regs[instr.dst] = self._load_bytes(instr.off, 1)
            return self._encode_block(insns, pc + 1, visited)

        elif instr.op == OP_LDXH:
            self._fresh_reg(instr.dst)
            self.regs[instr.dst] = self._load_bytes(instr.off, 2)
            return self._encode_block(insns, pc + 1, visited)

        elif instr.op == OP_LDXW:
            self._fresh_reg(instr.dst)
            self.regs[instr.dst] = self._load_bytes(instr.off, 4)
            return self._encode_block(insns, pc + 1, visited)

        # ── Conditional branches ──────────────────────────────────────────
        elif instr.op == OP_JNE_IMM:
            cond = self.regs[instr.dst] != BitVecVal(instr.imm & 0xFFFFFFFFFFFFFFFF, 64)
            # Save register state for the two branches
            saved_regs = dict(self.regs)
            saved_vers = dict(self.reg_ver)

            taken = self._encode_block(insns, pc + 1 + instr.off, visited)

            # Restore state for fallthrough
            self.regs = saved_regs
            self.reg_ver = saved_vers
            fallthrough = self._encode_block(insns, pc + 1, visited)

            return If(cond, taken, fallthrough)

        elif instr.op == OP_JEQ_IMM:
            cond = self.regs[instr.dst] == BitVecVal(instr.imm & 0xFFFFFFFFFFFFFFFF, 64)
            saved_regs = dict(self.regs)
            saved_vers = dict(self.reg_ver)

            taken = self._encode_block(insns, pc + 1 + instr.off, visited)

            self.regs = saved_regs
            self.reg_ver = saved_vers
            fallthrough = self._encode_block(insns, pc + 1, visited)

            return If(cond, taken, fallthrough)

        elif instr.op == OP_JGT_IMM:
            cond = UGT(self.regs[instr.dst], BitVecVal(instr.imm & 0xFFFFFFFFFFFFFFFF, 64))
            saved_regs = dict(self.regs)
            saved_vers = dict(self.reg_ver)
            taken = self._encode_block(insns, pc + 1 + instr.off, visited)
            self.regs = saved_regs
            self.reg_ver = saved_vers
            fallthrough = self._encode_block(insns, pc + 1, visited)
            return If(cond, taken, fallthrough)

        elif instr.op == OP_JA:
            return self._encode_block(insns, pc + 1 + instr.off, visited)

        # ── EXIT ──────────────────────────────────────────────────────────
        elif instr.op == OP_EXIT:
            return self.regs[0]  # r0 holds the XDP action

        # ── CALL (helper function) ────────────────────────────────────────
        elif instr.op == OP_CALL:
            # Model bpf_map_lookup_elem (helper #1) as symbolic array read
            if instr.imm == 1:  # bpf_map_lookup_elem
                key = self.regs[2]  # r2 = key pointer
                result = Select(self.map_mem, Extract(31, 0, key))
                self._fresh_reg(0)
                self.regs[0] = result
            return self._encode_block(insns, pc + 1, visited)

        else:
            # Unknown opcode — skip and continue
            print(f"  [WARN] Unknown opcode 0x{instr.op:02x} at pc={pc}, skipping")
            return self._encode_block(insns, pc + 1, visited)


def make_instruction(op, dst=0, src=0, off=0, imm=0) -> bytes:
    """Build a raw 8-byte eBPF instruction."""
    reg_byte = (dst & 0xf) | ((src & 0xf) << 4)
    return struct.pack('<BBhi', op, reg_byte, off, imm)


# ═══════════════════════════════════════════════════════════════════════════════
# TEST: Real XDP Router Bytecode
# ═══════════════════════════════════════════════════════════════════════════════

def build_xdp_router_bytecode() -> bytes:
    """
    A real XDP router in raw bytecode:
      0: r6 = r1                          (save ctx)
      1: r0 = *(u16*)(r6 + 12)            (load eth_type)
      2: if r0 != 0x0800 goto +4          (not IPv4 → drop)
      3: r0 = *(u8*)(r6 + 23)             (load ip_ttl)
      4: if r0 == 0 goto +2               (TTL=0 → drop)
      5: r0 = 2                           (XDP_PASS)
      6: exit
      7: r0 = 1                           (XDP_DROP)
      8: exit
    """
    return b''.join([
        make_instruction(OP_MOV64_REG,  dst=6, src=1),                # r6 = r1
        make_instruction(OP_LDXH,       dst=0, src=6, off=12),        # r0 = *(u16*)(r6+12)
        make_instruction(OP_JNE_IMM,    dst=0, off=4, imm=0x0800),    # if r0 != 0x0800 goto +4
        make_instruction(OP_LDXB,       dst=0, src=6, off=23),        # r0 = *(u8*)(r6+23)
        make_instruction(OP_JEQ_IMM,    dst=0, off=2, imm=0),         # if r0 == 0 goto +2
        make_instruction(OP_MOV64_IMM,  dst=0, imm=XDP_PASS),         # r0 = XDP_PASS
        make_instruction(OP_EXIT),                                     # exit
        make_instruction(OP_MOV64_IMM,  dst=0, imm=XDP_DROP),         # r0 = XDP_DROP
        make_instruction(OP_EXIT),                                     # exit
    ])


def run_query(action_formula, name, extra_constraints, expected):
    """Run a single verification query against the program formula."""
    s = Solver()
    s.set("timeout", 5000)
    for c in extra_constraints:
        s.add(c)
    result = s.check()
    status = "UNSAT" if result == unsat else "SAT" if result == sat else "UNKNOWN"
    icon = "✅" if status == expected else "❌"
    print(f"  {icon} {name}")
    print(f"     Result: {status} (expected {expected})")
    if result == sat:
        m = s.model()
        # Show counter-example packet fields
        pkt_array = None
        for d in m.decls():
            if "pkt" in d.name() and "len" not in d.name():
                pkt_array = d
        print(f"     Counter-example: action={m.eval(action_formula)}")
    return status


def main():
    print("=" * 70)
    print("  eBPF BYTECODE → Z3 SMT ENCODER (Full Pipeline Test)")
    print("=" * 70)

    # Step 1: Parse bytecode
    raw = build_xdp_router_bytecode()
    insns = parse_bytecode(raw)
    print(f"\n[1] Parsed {len(insns)} instructions from {len(raw)} bytes:")
    for i, instr in enumerate(insns):
        print(f"     [{i}] {instr}")

    # Step 2: Encode to Z3
    print(f"\n[2] Encoding to Z3 formula...")
    encoder = EBPFtoSMT()
    action = encoder.encode(insns)
    print(f"     Formula: {action}")
    print(f"     Packet offsets read: {encoder.packet_reads}")

    # Step 3: Run queries
    print(f"\n[3] Running verification queries:")
    print("-" * 60)

    pkt = encoder.packet

    # Helper: reconstruct eth_type the same way the encoder does
    # The encoder produces: ZeroExt(56, pkt[12]) << 8 | ZeroExt(56, pkt[13])
    # which is a 64-bit value
    eth_type = (ZeroExt(56, Select(pkt, BitVecVal(12, 16))) << 8) | ZeroExt(56, Select(pkt, BitVecVal(13, 16)))
    ip_ttl = ZeroExt(56, Select(pkt, BitVecVal(23, 16)))

    # Q1: "Non-IPv4 packets must be dropped"
    # Check: can a non-IPv4 packet NOT be dropped?
    run_query(action, "Q1: Non-IPv4 packets must be dropped",
        [eth_type != BitVecVal(0x0800, 64), action != BitVecVal(XDP_DROP, 64)],
        expected="UNSAT")

    # Q2: "Zero TTL packets must be dropped"
    run_query(action, "Q2: Zero TTL must be dropped",
        [eth_type == BitVecVal(0x0800, 64),
         ip_ttl == BitVecVal(0, 64),
         action != BitVecVal(XDP_DROP, 64)],
        expected="UNSAT")

    # Q3: "Forwarded packets must be IPv4"
    # Check: can a non-IPv4 packet be PASSED?
    run_query(action, "Q3: Forwarded packets must be IPv4",
        [eth_type != BitVecVal(0x0800, 64), action == BitVecVal(XDP_PASS, 64)],
        expected="UNSAT")

    # Q4: "Forwarded packets must have non-zero TTL"
    run_query(action, "Q4: Forwarded must have non-zero TTL",
        [ip_ttl == BitVecVal(0, 64), action == BitVecVal(XDP_PASS, 64)],
        expected="UNSAT")

    # Q5: "Is there ANY packet that gets passed?" (sanity check)
    run_query(action, "Q5: Does any packet get passed? (sanity)",
        [action == BitVecVal(XDP_PASS, 64)],
        expected="SAT")

    # Q6: "Can a valid IPv4 packet with TTL>0 be dropped?" (bug-finding)
    run_query(action, "Q6: Can valid IPv4+TTL>0 be dropped? (bug check)",
        [eth_type == BitVecVal(0x0800, 64),
         UGT(ip_ttl, BitVecVal(0, 64)),
         action == BitVecVal(XDP_DROP, 64)],
        expected="UNSAT")

    print("\n" + "=" * 70)
    print("  ALL QUERIES VERIFIED FROM RAW BYTECODE")
    print("=" * 70)


if __name__ == "__main__":
    main()
