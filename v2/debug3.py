import sys
sys.path.append(".")
from layer1.elf_parser import parse_elf, get_primary_section
from layer1.insn_decoder import decode
from layer2.semantic_extractor import SemanticExtractor

parsed = parse_elf("../data/xdp_ddos01_blacklist_kern.o")
name, bytec, sha = get_primary_section(parsed)
insns = decode(bytec)

ext = SemanticExtractor(parsed["maps"])
for insn in insns:
    if insn.pc == 38:
        print("At PC 38:")
        print("r2 =", ext._regs.get(2))
        break
    
    # Run the real extract code block manually for this insn
    op = insn.opcode
    bpf_class = op & 0x07

    # ── Memory load from packet ───────────────────────────────────
    if bpf_class == 0x01 and (op & 0xE0) == 0x60:
        size = [0, 1, 2, 0, 4][(op >> 3) & 0x03] if ((op >> 3) & 0x03) != 3 else 8
        src_info = ext._regs.get(insn.src_reg, {})
        src_type = src_info.get("type", "")

        if src_type in ("xdp_md_ptr",):
            if insn.offset == 0:
                ext._regs[insn.dst_reg] = {"type": "data_ptr"}
            elif insn.offset == 4:
                ext._regs[insn.dst_reg] = {"type": "data_end_ptr"}
            else:
                ext._regs[insn.dst_reg] = {"type": "xdp_md_field", "offset": insn.offset}
            continue

        data_ptr_regs = {2}  # simplified
        is_pkt = src_type in ("data_ptr", "pkt_derived") or insn.src_reg in data_ptr_regs
        if is_pkt:
            field = ext.resolver.resolve(insn.offset, size)
            ext._regs[insn.dst_reg] = {
                "type": "pkt_field",
                "field": field,
                "offset": insn.offset,
            }
        else:
            ext._regs[insn.dst_reg] = {"type": "mem_load"}
        continue

    # ── MOV / ALU: track register state ──────────────────────────
    if bpf_class in (0x04, 0x07):
        alu_op = op & 0xF0
        use_imm = not (op & 0x08)
        if alu_op == 0xb0:  # MOV
            if use_imm:
                ext._regs[insn.dst_reg] = {"type": "imm", "value": insn.imm}
            else:
                src = ext._regs.get(insn.src_reg, {})
                ext._regs[insn.dst_reg] = dict(src)
        elif alu_op == 0x00:  # ADD
            src_info = ext._regs.get(insn.dst_reg, {})
            if src_info.get("type") in ("data_ptr", "pkt_derived"):
                ext._regs[insn.dst_reg] = {"type": "pkt_derived"}
        continue
