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
        print(f"AT PC 38, JMP op: {insn.mnemonic}")
        print(f"dst_reg={insn.dst_reg}, src_reg={insn.src_reg}, imm={insn.imm}")
        print(f"_regs state for r2: {ext._regs.get(2)}")
        break
    # replicate extraction
    op = insn.opcode
    bpf_class = op & 0x07
    if insn.is_wide:
        ext._regs[insn.dst_reg] = {"type": "imm64"}
        continue
    if bpf_class == 0x01 and (op & 0xE0) == 0x60: # LDX MEM
        src_info = ext._regs.get(insn.src_reg, {})
        src_type = src_info.get("type", "")
        if src_type == "xdp_md_ptr":
            if insn.offset == 0: ext._regs[insn.dst_reg] = {"type": "data_ptr"}
            elif insn.offset == 4: ext._regs[insn.dst_reg] = {"type": "data_end_ptr"}
            else: ext._regs[insn.dst_reg] = {"type": "xdp_md_field"}
            continue
        if src_type in ("data_ptr", "pkt_derived") or insn.src_reg in {2}: # simplistic
            field = ext.resolver.resolve(insn.offset, ext.resolver.__class__) # mock
            ext._regs[insn.dst_reg] = {"type": "pkt_field", "field": "mocked", "offset": insn.offset}
        continue
    if bpf_class in (0x04, 0x07):
        alu_op = op & 0xF0
        use_imm = not (op & 0x08)
        if alu_op == 0xb0:
            if use_imm: ext._regs[insn.dst_reg] = {"type": "imm"}
            else: ext._regs[insn.dst_reg] = ext._regs.get(insn.src_reg, {})
