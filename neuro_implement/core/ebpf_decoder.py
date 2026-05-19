"""
ebpf_decoder.py — Complete eBPF Instruction Set Decoder
========================================================
Covers ALL opcodes from the Linux kernel eBPF ISA spec.
Reference: https://www.kernel.org/doc/html/latest/bpf/instruction-set.html
           Serval (SOSP'19), Jitterbug (OSDI'20)

Instruction format (64-bit, little-endian):
  [opcode:8][dst:4|src:4][offset:16][immediate:32]
"""
import struct
from dataclasses import dataclass, field
from typing import Optional

# ── Instruction Classes (lowest 3 bits of opcode) ─────────────────────────────
BPF_LD    = 0x00  # non-standard loads (BPF_ABS, BPF_IND, BPF_IMM)
BPF_LDX   = 0x01  # load from memory into register
BPF_ST    = 0x02  # store immediate to memory
BPF_STX   = 0x03  # store register to memory
BPF_ALU   = 0x04  # 32-bit ALU
BPF_JMP   = 0x05  # 64-bit jumps / call / exit
BPF_JMP32 = 0x06  # 32-bit conditional jumps
BPF_ALU64 = 0x07  # 64-bit ALU

# ── Size modifiers (bits 3-4 of load/store opcodes) ───────────────────────────
BPF_W  = 0x00  # 32-bit word
BPF_H  = 0x08  # 16-bit half-word
BPF_B  = 0x10  # 8-bit byte
BPF_DW = 0x18  # 64-bit double-word

# ── Mode modifiers (bits 5-7 of load/store opcodes) ───────────────────────────
BPF_IMM  = 0x00  # immediate value
BPF_ABS  = 0x20  # absolute (cBPF legacy)
BPF_IND  = 0x40  # indirect (cBPF legacy)
BPF_MEM  = 0x60  # memory (standard load/store)
BPF_ATOMIC = 0xC0  # atomic operations

# ── ALU/JMP operation codes (highest 4 bits) ─────────────────────────────────
BPF_ADD  = 0x00
BPF_SUB  = 0x10
BPF_MUL  = 0x20
BPF_DIV  = 0x30
BPF_OR   = 0x40
BPF_AND  = 0x50
BPF_LSH  = 0x60
BPF_RSH  = 0x70
BPF_NEG  = 0x80
BPF_MOD  = 0x90
BPF_XOR  = 0xA0
BPF_MOV  = 0xB0
BPF_ARSH = 0xC0
BPF_END  = 0xD0

# ── Source operand (bit 3) ─────────────────────────────────────────────────────
BPF_K = 0x00  # use immediate
BPF_X = 0x08  # use source register

# ── Jump codes ────────────────────────────────────────────────────────────────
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
BPF_JLT  = 0xA0
BPF_JLE  = 0xB0
BPF_JSLT = 0xC0
BPF_JSLE = 0xD0


@dataclass
class Insn:
    """One decoded eBPF instruction."""
    pc:     int           # program counter (instruction index)
    opcode: int           # raw 8-bit opcode
    dst:    int           # destination register (0-10)
    src:    int           # source register (0-10)
    off:    int           # signed 16-bit offset
    imm:    int           # signed 32-bit immediate
    raw:    bytes = field(repr=False, default=b'')

    # Decoded fields
    @property
    def cls(self):   return self.opcode & 0x07
    @property
    def size(self):  return self.opcode & 0x18
    @property
    def mode(self):  return self.opcode & 0xE0
    @property
    def op(self):    return self.opcode & 0xF0   # ALU/JMP operation
    @property
    def src_type(self): return self.opcode & 0x08  # BPF_K or BPF_X

    def mnemonic(self) -> str:
        """Human-readable assembly mnemonic."""
        c = self.cls
        if c in (BPF_ALU, BPF_ALU64):
            suffix = "64" if c == BPF_ALU64 else "32"
            ops = {BPF_ADD:"add",BPF_SUB:"sub",BPF_MUL:"mul",BPF_DIV:"div",
                   BPF_OR:"or",BPF_AND:"and",BPF_LSH:"lsh",BPF_RSH:"rsh",
                   BPF_NEG:"neg",BPF_MOD:"mod",BPF_XOR:"xor",BPF_MOV:"mov",
                   BPF_ARSH:"arsh",BPF_END:"end"}
            opname = ops.get(self.op, f"alu{self.op:#x}")
            rhs = f"r{self.src}" if self.src_type == BPF_X else f"#{self.imm}"
            if self.op == BPF_NEG:
                return f"r{self.dst} = -r{self.dst}"
            if self.op == BPF_MOV:
                return f"r{self.dst} = {rhs}"
            return f"r{self.dst} {opname}= {rhs}"

        if c in (BPF_LDX, BPF_ST, BPF_STX):
            sizes = {BPF_B:"u8",BPF_H:"u16",BPF_W:"u32",BPF_DW:"u64"}
            sz = sizes.get(self.size, "?")
            if c == BPF_LDX:
                return f"r{self.dst} = *({sz}*)(r{self.src}+{self.off})"
            elif c == BPF_ST:
                return f"*({sz}*)(r{self.dst}+{self.off}) = {self.imm}"
            else:
                return f"*({sz}*)(r{self.dst}+{self.off}) = r{self.src}"

        if c == BPF_LD:
            if self.mode == BPF_IMM and self.size == BPF_DW:
                return f"r{self.dst} = #{self.imm} (LDDW)"
            return f"ld abs/ind (cBPF legacy)"

        if c in (BPF_JMP, BPF_JMP32):
            jops = {BPF_JA:"ja",BPF_JEQ:"jeq",BPF_JGT:"jgt",BPF_JGE:"jge",
                    BPF_JSET:"jset",BPF_JNE:"jne",BPF_JSGT:"jsgt",BPF_JSGE:"jsge",
                    BPF_JLT:"jlt",BPF_JLE:"jle",BPF_JSLT:"jslt",BPF_JSLE:"jsle"}
            if self.op == BPF_CALL:
                return f"call #{self.imm}"
            if self.op == BPF_EXIT:
                return "exit"
            jname = jops.get(self.op, f"j{self.op:#x}")
            rhs = f"r{self.src}" if self.src_type == BPF_X else f"#{self.imm}"
            if self.op == BPF_JA:
                return f"goto +{self.off}"
            return f"if r{self.dst} {jname} {rhs} goto +{self.off}"

        return f"op=0x{self.opcode:02x} dst=r{self.dst} src=r{self.src} off={self.off} imm={self.imm}"


def decode_program(raw: bytes) -> list[Insn]:
    """
    Decode raw eBPF section bytes into a list of Insn objects.
    Handles wide (128-bit) LDDW instructions correctly.
    """
    if len(raw) % 8 != 0:
        raw = raw[:len(raw) - (len(raw) % 8)]  # truncate to 8-byte boundary

    insns = []
    i = 0
    pc = 0
    while i < len(raw):
        chunk = raw[i:i+8]
        if len(chunk) < 8:
            break
        opcode = chunk[0]
        reg    = chunk[1]
        dst    = reg & 0x0F
        src    = (reg >> 4) & 0x0F
        off    = struct.unpack_from('<h', chunk, 2)[0]   # signed 16-bit
        imm    = struct.unpack_from('<i', chunk, 4)[0]   # signed 32-bit

        insn = Insn(pc=pc, opcode=opcode, dst=dst, src=src,
                    off=off, imm=imm, raw=chunk)

        # LDDW: wide instruction (2 x 8-byte slots)
        # cls=BPF_LD, mode=BPF_IMM, size=BPF_DW → opcode = 0x18
        if opcode == 0x18 and i + 8 < len(raw):
            next_chunk = raw[i+8:i+16]
            if len(next_chunk) == 8:
                imm_hi = struct.unpack_from('<I', next_chunk, 4)[0]
                insn.imm = imm | (imm_hi << 32)
                insns.append(insn)
                i += 16
                pc += 2  # LDDW occupies 2 slots
                continue

        insns.append(insn)
        i += 8
        pc += 1

    return insns
