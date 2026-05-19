"""
layer1/insn_decoder.py — eBPF Instruction Decoder

Decodes raw bytes from an ELF .text section into List[Instruction].
eBPF ISA: each instruction is 8 bytes. Wide loads (LD_IMM64) are 16 bytes.

Reference: https://www.kernel.org/doc/html/latest/bpf/standardization/instruction-set.html
"""
from __future__ import annotations
import struct
from typing import List, Tuple
from semantic_ir import Instruction, XDPAction

# ─── BPF opcode constants ─────────────────────────────────────────────────────
BPF_CLASS_LD    = 0x00
BPF_CLASS_LDX   = 0x01
BPF_CLASS_ST    = 0x02
BPF_CLASS_STX   = 0x03
BPF_CLASS_ALU   = 0x04
BPF_CLASS_JMP   = 0x05
BPF_CLASS_JMP32 = 0x06
BPF_CLASS_ALU64 = 0x07

BPF_SIZE_W  = 0x00   # 32-bit
BPF_SIZE_H  = 0x08   # 16-bit
BPF_SIZE_B  = 0x10   # 8-bit
BPF_SIZE_DW = 0x18   # 64-bit

BPF_MODE_IMM = 0x00
BPF_MODE_MEM = 0x60

BPF_JA   = 0x00
BPF_JEQ  = 0x10
BPF_JGT  = 0x20
BPF_JGE  = 0x30
BPF_JSET = 0x40
BPF_JNE  = 0x50
BPF_JSGT = 0x60
BPF_JSGE = 0x70
BPF_CALL = 0x80
BPF_EXIT = 0x90
BPF_JLT  = 0xa0
BPF_JLE  = 0xb0
BPF_JSLT = 0xc0
BPF_JSLE = 0xd0

BPF_K = 0x00   # use immediate
BPF_X = 0x08   # use src register

BPF_ALU_ADD  = 0x00
BPF_ALU_SUB  = 0x10
BPF_ALU_MUL  = 0x20
BPF_ALU_DIV  = 0x30
BPF_ALU_OR   = 0x40
BPF_ALU_AND  = 0x50
BPF_ALU_LSH  = 0x60
BPF_ALU_RSH  = 0x70
BPF_ALU_NEG  = 0x80
BPF_ALU_MOD  = 0x90
BPF_ALU_XOR  = 0xa0
BPF_ALU_MOV  = 0xb0
BPF_ALU_ARSH = 0xc0
BPF_ALU_END  = 0xd0

# ─── Helper function ID → name mapping ───────────────────────────────────────
HELPER_NAMES = {
    1:  "bpf_map_lookup_elem",
    2:  "bpf_map_update_elem",
    3:  "bpf_map_delete_elem",
    4:  "bpf_probe_read",
    5:  "bpf_ktime_get_ns",
    6:  "bpf_trace_printk",
    7:  "bpf_get_prandom_u32",
    8:  "bpf_get_smp_processor_id",
    12: "bpf_tail_call",
    13: "bpf_clone_redirect",
    23: "bpf_redirect",
    25: "bpf_perf_event_output",
    34: "bpf_get_hash_recalc",
    44: "bpf_xdp_adjust_head",
    51: "bpf_redirect_map",
    54: "bpf_xdp_adjust_meta",
    63: "bpf_redirect_neigh",
    87: "bpf_xdp_adjust_tail",
}

# ─── XDP return code values ───────────────────────────────────────────────────
XDP_RETURN_CODES = {
    0: XDPAction.ABORTED,
    1: XDPAction.DROP,
    2: XDPAction.PASS,
    3: XDPAction.TX,
    4: XDPAction.REDIRECT,
}

# ─── Comparison operator strings ─────────────────────────────────────────────
JMP_OPS = {
    BPF_JEQ:  "==",
    BPF_JNE:  "!=",
    BPF_JGT:  ">",
    BPF_JGE:  ">=",
    BPF_JLT:  "<",
    BPF_JLE:  "<=",
    BPF_JSGT: ">s",
    BPF_JSGE: ">=s",
    BPF_JSLT: "<s",
    BPF_JSLE: "<=s",
    BPF_JSET: "&",
    BPF_JA:   "always",
}


def decode(bytecode: bytes) -> List[Instruction]:
    """Decode raw eBPF bytecode bytes → List[Instruction]."""
    instructions = []
    i = 0
    insn_index = 0

    while i + 8 <= len(bytecode):
        raw = bytecode[i:i+8]
        opcode, regs, offset_raw, imm_raw = struct.unpack_from("<BBhI", raw)
        # Note: imm is signed 32-bit
        imm = struct.unpack_from("<i", raw, 4)[0]
        dst_reg = regs & 0x0F
        src_reg = (regs >> 4) & 0x0F

        bpf_class = opcode & 0x07

        # ── Wide instruction: LD_IMM64 (0x18) ──
        is_wide = False
        wide_imm = 0
        if opcode == 0x18 and bpf_class == BPF_CLASS_LD:
            is_wide = True
            if i + 16 <= len(bytecode):
                upper_raw = bytecode[i+8:i+16]
                upper_imm = struct.unpack_from("<i", upper_raw, 4)[0]
                wide_imm = (upper_imm << 32) | (imm & 0xFFFFFFFF)

        mnemonic = _make_mnemonic(opcode, dst_reg, src_reg, offset_raw, imm, is_wide, wide_imm)

        insn = Instruction(
            pc=insn_index,
            opcode=opcode,
            dst_reg=dst_reg,
            src_reg=src_reg,
            offset=offset_raw,
            imm=imm,
            mnemonic=mnemonic,
            is_wide=is_wide,
            wide_imm=wide_imm,
        )
        instructions.append(insn)

        if is_wide:
            i += 16
            insn_index += 2   # wide instruction counts as 2 slots
        else:
            i += 8
            insn_index += 1

    return instructions


def is_jump(insn: Instruction) -> bool:
    """Returns True if instruction is a conditional or unconditional jump."""
    bpf_class = insn.opcode & 0x07
    if bpf_class not in (BPF_CLASS_JMP, BPF_CLASS_JMP32):
        return False
    op = insn.opcode & 0xF0
    return op != BPF_CALL and op != BPF_EXIT


def is_unconditional_jump(insn: Instruction) -> bool:
    return (insn.opcode & 0xF7) == 0x05  # JA


def is_call(insn: Instruction) -> bool:
    return insn.opcode == 0x85


def is_exit(insn: Instruction) -> bool:
    return insn.opcode == 0x95


def jump_target(insn: Instruction) -> int:
    """For a jump instruction, return the target PC (pc + 1 + offset)."""
    return insn.pc + 1 + insn.offset


def get_jmp_op(insn: Instruction) -> str:
    op = insn.opcode & 0xF0
    return JMP_OPS.get(op, "?")


def get_load_size(opcode: int) -> int:
    """Return load/store size in bytes from opcode."""
    size_bits = opcode & 0x18
    return {BPF_SIZE_B: 1, BPF_SIZE_H: 2, BPF_SIZE_W: 4, BPF_SIZE_DW: 8}.get(size_bits, 0)


def is_packet_load(insn: Instruction) -> Tuple[bool, int, int]:
    """
    Returns (is_packet_load, offset, size_bytes).
    A packet load is: LDX from r1 (xdp_md->data pointer typically in r2/r1)
    More precisely: opcode=LDX, src_reg is the data pointer reg.
    We detect this by checking if the instruction is a memory load (LDX).
    """
    bpf_class = insn.opcode & 0x07
    mode = insn.opcode & 0xE0
    if bpf_class == BPF_CLASS_LDX and mode == BPF_MODE_MEM:
        size = get_load_size(insn.opcode)
        return True, insn.offset, size
    return False, 0, 0


def _make_mnemonic(opcode, dst, src, offset, imm, is_wide, wide_imm) -> str:
    bpf_class = opcode & 0x07
    
    if opcode == 0x95:
        return "EXIT"
    if opcode == 0x85:
        name = HELPER_NAMES.get(imm, f"helper_{imm}")
        return f"CALL {name}"
    if is_wide:
        return f"LD_IMM64 r{dst}, 0x{wide_imm & 0xFFFFFFFFFFFFFFFF:x}"
    
    size_map = {0x00: "W", 0x08: "H", 0x10: "B", 0x18: "DW"}
    sz = size_map.get(opcode & 0x18, "?")
    
    if bpf_class in (BPF_CLASS_LDX,):
        return f"LDX_{sz} r{dst}, [r{src}+{offset}]"
    if bpf_class == BPF_CLASS_ST:
        return f"ST_{sz} [r{dst}+{offset}], #{imm}"
    if bpf_class == BPF_CLASS_STX:
        return f"STX_{sz} [r{dst}+{offset}], r{src}"
    
    alu_ops = {
        0x00: "ADD", 0x10: "SUB", 0x20: "MUL", 0x30: "DIV",
        0x40: "OR",  0x50: "AND", 0x60: "LSH", 0x70: "RSH",
        0x80: "NEG", 0x90: "MOD", 0xa0: "XOR", 0xb0: "MOV",
        0xc0: "ARSH",
    }
    if bpf_class in (BPF_CLASS_ALU, BPF_CLASS_ALU64):
        suffix = "64" if bpf_class == BPF_CLASS_ALU64 else "32"
        op_name = alu_ops.get(opcode & 0xF0, "ALU")
        if opcode & 0x08:
            return f"{op_name}{suffix} r{dst}, r{src}"
        else:
            return f"{op_name}{suffix} r{dst}, #{imm}"
    
    if bpf_class in (BPF_CLASS_JMP, BPF_CLASS_JMP32):
        op = opcode & 0xF0
        op_str = JMP_OPS.get(op, "JMP?")
        if op == BPF_JA:
            return f"JA +{offset}"
        if opcode & 0x08:
            return f"J{op_str} r{dst}, r{src}, +{offset}"
        else:
            return f"J{op_str} r{dst}, #0x{imm & 0xFFFFFFFF:x}, +{offset}"
    
    return f"OP_0x{opcode:02x} r{dst}, r{src}, #{imm}, +{offset}"
