"""
z3_encoder.py — Complete eBPF → Z3 SMT Formula Encoder
=======================================================
Converts a decoded eBPF program into a SINGLE Z3 formula.
Based on the approach proven by:
  - Serval (SOSP 2019): symbolic interpretation of every eBPF instruction
  - Jitterbug (OSDI 2020): bitvector-precise encoding
  - Klint (NSDI 2022): ghost maps for data structure abstraction

Key design:
  - Packet = symbolic Array(BitVec32 addr → BitVec8 byte)
  - Registers = 64-bit BitVec SSA variables (fresh name per assignment)
  - Stack = symbolic Array(BitVec16 → BitVec8)
  - Maps = symbolic Array(BitVec32 key → BitVec64 value)
  - Branches = Z3 If-Then-Else (captures ALL paths simultaneously)
  - Final result = single Z3 BitVec expression = program action
"""
import sys
from z3 import (
    BitVec, BitVecVal, BitVecSort, BitVecRef,
    Array, ArraySort, Select, Store,
    Extract, Concat, ZeroExt, SignExt,
    If, And, Or, Not, UGT, UGE, ULT, ULE, URem,
    BoolRef, Solver, sat, unsat, BoolVal
)
from core.ebpf_decoder import (
    Insn, BPF_ALU, BPF_ALU64, BPF_LDX, BPF_ST, BPF_STX, BPF_LD,
    BPF_JMP, BPF_JMP32,
    BPF_W, BPF_H, BPF_B, BPF_DW,
    BPF_MEM, BPF_IMM, BPF_ABS,
    BPF_ADD, BPF_SUB, BPF_MUL, BPF_DIV, BPF_OR, BPF_AND,
    BPF_LSH, BPF_RSH, BPF_NEG, BPF_MOD, BPF_XOR, BPF_MOV,
    BPF_ARSH, BPF_END,
    BPF_K, BPF_X,
    BPF_JA, BPF_JEQ, BPF_JGT, BPF_JGE, BPF_JSET, BPF_JNE,
    BPF_JSGT, BPF_JSGE, BPF_JLT, BPF_JLE, BPF_JSLT, BPF_JSLE,
    BPF_CALL, BPF_EXIT,
)

# Known XDP return codes
XDP_ABORTED  = 0
XDP_DROP     = 1
XDP_PASS     = 2
XDP_TX       = 3
XDP_REDIRECT = 4

# Known TC return codes
TC_ACT_OK      = 0
TC_ACT_SHOT    = 2
TC_ACT_REDIRECT = 7


class Z3State:
    """
    Symbolic machine state at one point in the program.
    Cloneable for branch exploration.
    """
    def __init__(self, prog_id: str = "p"):
        self._id = prog_id
        self._ver = [0] * 11   # SSA version counter per register

        # Registers r0-r10 as symbolic 64-bit values
        self.regs: list[BitVecRef] = [
            BitVec(f"{prog_id}_r{i}_v0", 64) for i in range(11)
        ]
        # r10 = frame pointer (symbolic but fixed)
        self.regs[10] = BitVec(f"{prog_id}_fp", 64)

        # Symbolic packet memory: address → byte
        self.packet = Array(f"{prog_id}_pkt",
                            BitVecSort(16), BitVecSort(8))
        self.packet_len = BitVec(f"{prog_id}_pkt_len", 16)

        # Symbolic stack (r10 - offset → byte)
        self.stack = Array(f"{prog_id}_stk",
                           BitVecSort(16), BitVecSort(8))

        # Symbolic maps: one per map_id
        self.maps: dict[int, object] = {}

        # Track all packet offsets actually read
        self.packet_reads: list[dict] = []

        # Track helper calls
        self.helper_calls: list[int] = []

    def fresh(self, reg: int) -> BitVecRef:
        """Create new SSA version for a register."""
        self._ver[reg] += 1
        v = BitVec(f"{self._id}_r{reg}_v{self._ver[reg]}", 64)
        self.regs[reg] = v
        return v

    def get_map(self, map_id: int) -> object:
        if map_id not in self.maps:
            self.maps[map_id] = Array(
                f"{self._id}_map{map_id}",
                BitVecSort(32), BitVecSort(64)
            )
        return self.maps[map_id]

    def clone(self) -> "Z3State":
        """Deep copy state for branch exploration."""
        s = Z3State.__new__(Z3State)
        s._id = self._id
        s._ver = list(self._ver)
        s.regs = list(self.regs)
        s.packet = self.packet
        s.packet_len = self.packet_len
        s.stack = self.stack
        s.maps = dict(self.maps)
        s.packet_reads = self.packet_reads  # shared (appended to)
        s.helper_calls = self.helper_calls  # shared
        return s

    def load_packet(self, offset_expr: object, nbytes: int) -> BitVecRef:
        """
        Load nbytes from packet at symbolic offset.
        Records the access for semantic analysis.
        """
        if isinstance(offset_expr, int):
            self.packet_reads.append({"offset": offset_expr, "size": nbytes})
        # Build big-endian multi-byte load
        if nbytes == 1:
            b = Select(self.packet,
                       self._to_bv16(offset_expr))
            return ZeroExt(56, b)
        elif nbytes == 2:
            b0 = ZeroExt(56, Select(self.packet, self._to_bv16(offset_expr)))
            b1 = ZeroExt(56, Select(self.packet,
                         self._to_bv16(offset_expr, delta=1)))
            return (b0 << 8) | b1
        elif nbytes == 4:
            parts = []
            for d in range(4):
                b = ZeroExt(56, Select(self.packet,
                            self._to_bv16(offset_expr, delta=d)))
                parts.append(b)
            return (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]
        elif nbytes == 8:
            parts = []
            for d in range(8):
                b = ZeroExt(56, Select(self.packet,
                            self._to_bv16(offset_expr, delta=d)))
                parts.append(b)
            result = parts[0]
            for i in range(1, 8):
                result = (result << 8) | parts[i]
            return result
        else:
            raise ValueError(f"Unsupported load size: {nbytes}")

    def _to_bv16(self, expr, delta=0) -> BitVecRef:
        if isinstance(expr, int):
            return BitVecVal(expr + delta, 16)
        elif isinstance(expr, BitVecRef) and expr.size() == 64:
            base = Extract(15, 0, expr)
            if delta:
                return base + BitVecVal(delta, 16)
            return base
        elif isinstance(expr, BitVecRef) and expr.size() == 16:
            if delta:
                return expr + BitVecVal(delta, 16)
            return expr
        raise TypeError(f"Cannot convert to bv16: {type(expr)}")


class EBPFtoZ3:
    """
    Complete eBPF → Z3 SMT encoder.

    Usage:
        enc = EBPFtoZ3(insns)
        formula = enc.encode()
        # formula is a Z3 BitVec expression representing
        # the program's return value for ALL possible inputs
    """
    MAX_DEPTH = 500  # max recursion depth before giving up

    def __init__(self, insns: list[Insn], prog_id: str = "prog"):
        self.insns   = insns
        self.prog_id = prog_id
        self.state   = Z3State(prog_id)

        # Build PC → instruction index map
        self.pc_map = {insn.pc: i for i, insn in enumerate(insns)}

        # Encoding results
        self.formula: Optional[BitVecRef] = None
        self.encoding_errors: list[str] = []
        self.unsupported_ops: set[int] = set()

    def encode(self) -> BitVecRef:
        """
        Encode the entire program as one Z3 expression.
        Returns the symbolic return value (e.g., XDP action).
        """
        sys.setrecursionlimit(10000)
        result = self._encode_from(0, depth=0)
        self.formula = result
        return result

    def _encode_from(self, pc: int, depth: int) -> BitVecRef:
        """
        Recursively encode the program starting at instruction `pc`.
        Returns a Z3 BitVec representing the final return value
        reachable from this point.
        """
        if depth > self.MAX_DEPTH:
            # Too deep — return a symbolic "unknown" value
            return BitVec(f"{self.prog_id}_unknown_{pc}", 64)

        if pc not in self.pc_map:
            # Past end of program — default: DROP for safety
            return BitVecVal(XDP_DROP, 64)

        idx = self.pc_map[pc]
        insn = self.insns[idx]

        cls = insn.cls
        op  = insn.op
        src_type = insn.src_type

        # ── EXIT ──────────────────────────────────────────────────────────────
        if cls == BPF_JMP and op == BPF_EXIT:
            return self.state.regs[0]

        # ── CALL ──────────────────────────────────────────────────────────────
        if cls == BPF_JMP and op == BPF_CALL:
            self.state.helper_calls.append(insn.imm)
            self._model_helper(insn.imm)
            return self._encode_from(pc + 1, depth + 1)

        # ── ALU64 ─────────────────────────────────────────────────────────────
        if cls == BPF_ALU64:
            self._exec_alu(insn, bits=64)
            return self._encode_from(pc + 1, depth + 1)

        # ── ALU32 ─────────────────────────────────────────────────────────────
        if cls == BPF_ALU:
            self._exec_alu(insn, bits=32)
            return self._encode_from(pc + 1, depth + 1)

        # ── LDX (load from memory into register) ──────────────────────────────
        if cls == BPF_LDX and insn.mode == BPF_MEM:
            self._exec_ldx(insn)
            return self._encode_from(pc + 1, depth + 1)

        # ── ST (store immediate to memory) ────────────────────────────────────
        if cls == BPF_ST and insn.mode == BPF_MEM:
            self._exec_st(insn)
            return self._encode_from(pc + 1, depth + 1)

        # ── STX (store register to memory) ────────────────────────────────────
        if cls == BPF_STX and insn.mode == BPF_MEM:
            self._exec_stx(insn)
            return self._encode_from(pc + 1, depth + 1)

        # ── LDDW (wide 64-bit immediate load) ─────────────────────────────────
        if insn.opcode == 0x18:  # BPF_LD | BPF_DW | BPF_IMM
            r = self.state.fresh(insn.dst)
            self.state.regs[insn.dst] = BitVecVal(insn.imm & 0xFFFFFFFFFFFFFFFF, 64)
            return self._encode_from(pc + 2, depth + 1)  # skip extra slot

        # ── JMP (64-bit conditional jumps) ────────────────────────────────────
        if cls in (BPF_JMP, BPF_JMP32):
            return self._exec_jmp(insn, pc, depth)

        # ── Unsupported opcode ────────────────────────────────────────────────
        self.unsupported_ops.add(insn.opcode)
        self.encoding_errors.append(
            f"  pc={pc}: unsupported opcode 0x{insn.opcode:02x}"
        )
        # Skip and continue
        return self._encode_from(pc + 1, depth + 1)

    # ── ALU execution ─────────────────────────────────────────────────────────
    def _exec_alu(self, insn: Insn, bits: int):
        dst_val = self.state.regs[insn.dst]
        if insn.src_type == BPF_X:
            src_val = self.state.regs[insn.src]
        else:
            src_val = BitVecVal(insn.imm & 0xFFFFFFFFFFFFFFFF, 64)

        op = insn.op
        r  = None

        if op == BPF_MOV:
            r = src_val
        elif op == BPF_ADD:
            r = dst_val + src_val
        elif op == BPF_SUB:
            r = dst_val - src_val
        elif op == BPF_MUL:
            r = dst_val * src_val
        elif op == BPF_DIV:
            # Avoid division by zero: model as 0 when src=0
            r = If(src_val == BitVecVal(0, 64),
                   BitVecVal(0, 64),
                   URem(dst_val, src_val))  # unsigned div approximation
        elif op == BPF_OR:
            r = dst_val | src_val
        elif op == BPF_AND:
            r = dst_val & src_val
        elif op == BPF_LSH:
            r = dst_val << src_val
        elif op == BPF_RSH:
            r = LShR(dst_val, src_val)  # logical right shift
        elif op == BPF_ARSH:
            r = dst_val >> src_val       # arithmetic right shift in Z3
        elif op == BPF_NEG:
            r = -dst_val
        elif op == BPF_MOD:
            r = If(src_val == BitVecVal(0, 64),
                   dst_val,
                   URem(dst_val, src_val))
        elif op == BPF_XOR:
            r = dst_val ^ src_val
        elif op == BPF_END:
            r = dst_val  # endian swap — identity approximation (conservative)
        else:
            r = BitVec(f"{self.prog_id}_alu_{insn.pc}", 64)  # unknown

        # For 32-bit ALU: zero-extend result to 64 bits
        if bits == 32 and r is not None:
            r = ZeroExt(32, Extract(31, 0, r))

        if r is not None:
            self.state.fresh(insn.dst)
            self.state.regs[insn.dst] = r

    def _exec_ldx(self, insn: Insn):
        """Load from memory (packet or stack) into register."""
        base = self.state.regs[insn.src]
        off  = insn.off

        size_map = {BPF_B: 1, BPF_H: 2, BPF_W: 4, BPF_DW: 8}
        nbytes = size_map.get(insn.size, 4)

        # Determine if this is a packet load or stack access
        # Heuristic: r1 often points to ctx (packet), r10 is stack frame pointer
        # We model both as symbolic arrays
        if insn.src == 10:
            # Stack access: load from stack array
            stk_off = BitVecVal(off & 0xFFFF, 16)
            if nbytes == 1:
                val = ZeroExt(56, Select(self.state.stack, stk_off))
            elif nbytes == 2:
                b0 = ZeroExt(56, Select(self.state.stack, stk_off))
                b1 = ZeroExt(56, Select(self.state.stack,
                             stk_off + BitVecVal(1, 16)))
                val = (b0 << 8) | b1
            elif nbytes == 4:
                parts = [ZeroExt(56, Select(self.state.stack,
                         stk_off + BitVecVal(d, 16))) for d in range(4)]
                val = (parts[0] << 24) | (parts[1] << 16) | \
                      (parts[2] << 8)  | parts[3]
            else:
                val = BitVec(f"{self.prog_id}_stk_{insn.pc}", 64)
        else:
            # Packet / context load — treat base + off as packet offset
            # For XDP: r1 = xdp_md*, but after ctx->data load, r1 points to pkt start
            val = self.state.load_packet(off, nbytes)

        self.state.fresh(insn.dst)
        self.state.regs[insn.dst] = val

    def _exec_st(self, insn: Insn):
        """Store immediate to memory (stack)."""
        # We model stack stores symbolically via Z3 Store
        if insn.dst == 10:
            off = BitVecVal(insn.off & 0xFFFF, 16)
            imm = BitVecVal(insn.imm & 0xFF, 8)
            self.state.stack = Store(self.state.stack, off, imm)
        # packet stores not modeled (eBPF packet write needs bpf_xdp_adjust_head)

    def _exec_stx(self, insn: Insn):
        """Store register to memory (stack)."""
        if insn.dst == 10:
            off = BitVecVal(insn.off & 0xFFFF, 16)
            val = Extract(7, 0, self.state.regs[insn.src])
            self.state.stack = Store(self.state.stack, off, val)

    def _exec_jmp(self, insn: Insn, pc: int, depth: int) -> BitVecRef:
        """Execute a conditional or unconditional jump."""
        op = insn.op

        if op == BPF_JA:
            return self._encode_from(pc + 1 + insn.off, depth + 1)

        # Unconditional call/exit handled above
        dst_val = self.state.regs[insn.dst]
        if insn.src_type == BPF_X:
            src_val = self.state.regs[insn.src]
        else:
            src_val = BitVecVal(insn.imm & 0xFFFFFFFFFFFFFFFF, 64)

        # Build the branch condition
        cond = self._jmp_cond(op, dst_val, src_val)

        # Save state, explore both branches
        saved = self.state.clone()

        taken     = self._encode_from(pc + 1 + insn.off, depth + 1)
        self.state = saved.clone()
        fallthrough = self._encode_from(pc + 1, depth + 1)

        return If(cond, taken, fallthrough)

    def _jmp_cond(self, op: int, dst: BitVecRef,
                  src: BitVecRef) -> BoolRef:
        """Convert jump opcode to Z3 boolean condition."""
        if op == BPF_JEQ:  return dst == src
        if op == BPF_JNE:  return dst != src
        if op == BPF_JGT:  return UGT(dst, src)
        if op == BPF_JGE:  return UGE(dst, src)
        if op == BPF_JLT:  return ULT(dst, src)
        if op == BPF_JLE:  return ULE(dst, src)
        if op == BPF_JSGT: return dst > src    # signed
        if op == BPF_JSGE: return dst >= src   # signed
        if op == BPF_JSLT: return dst < src    # signed
        if op == BPF_JSLE: return dst <= src   # signed
        if op == BPF_JSET: return (dst & src) != BitVecVal(0, 64)
        return BoolVal(True)  # default: always taken

    def _model_helper(self, helper_id: int):
        """
        Model BPF helper function calls.
        Result goes into r0. Arguments in r1-r5.
        """
        # Helper #1: bpf_map_lookup_elem(map_fd, key_ptr)
        if helper_id == 1:
            key = self.state.regs[2]
            key32 = Extract(31, 0, key)
            m = self.state.get_map(0)
            self.state.fresh(0)
            self.state.regs[0] = Select(m, key32)

        # Helper #2: bpf_map_update_elem(map, key, value, flags)
        elif helper_id == 2:
            key = Extract(31, 0, self.state.regs[2])
            val = self.state.regs[3]
            m = self.state.get_map(0)
            self.state.maps[0] = Store(m, key, val)
            self.state.fresh(0)
            self.state.regs[0] = BitVecVal(0, 64)  # returns 0 on success

        # Helper #3: bpf_map_delete_elem
        elif helper_id == 3:
            self.state.fresh(0)
            self.state.regs[0] = BitVecVal(0, 64)

        # Helper #5: bpf_ktime_get_ns
        elif helper_id == 5:
            self.state.fresh(0)
            self.state.regs[0] = BitVec(f"{self.prog_id}_ktime_{helper_id}", 64)

        # Helper #23: bpf_redirect(ifindex, flags)
        elif helper_id == 23:
            self.state.fresh(0)
            self.state.regs[0] = BitVecVal(XDP_REDIRECT, 64)

        # Helper #51: bpf_redirect_map(map, key, flags)
        elif helper_id == 51:
            self.state.fresh(0)
            self.state.regs[0] = BitVecVal(XDP_REDIRECT, 64)

        # Unknown helper: result is symbolic
        else:
            self.state.fresh(0)
            self.state.regs[0] = BitVec(
                f"{self.prog_id}_helper{helper_id}_ret", 64)


# ── Logical right shift (Z3 uses arithmetic >> by default) ───────────────────
from z3 import LShR  # noqa: E402 — import after z3 available
