import sys
sys.path.append(".")
from layer1.elf_parser import parse_elf, get_primary_section
from layer1.insn_decoder import decode
from layer2.semantic_extractor import SemanticExtractor

parsed = parse_elf("../data/xdp_ddos01_blacklist_kern.o")
name, bytec, sha = get_primary_section(parsed)
insns = decode(bytec)

ext = SemanticExtractor(parsed["maps"])
result = ext.extract(insns)

for b in result["branch_semantics"]:
    if b.pc == 38:
        print("PC 38 branch:")
        print("annotated:", getattr(b, "_annotated_condition", None))
        print("meaning:", b.semantic_meaning)
        break

print("Extracted packet accesses:")
for p in result["packet_accesses"]:
    print(f"offset {p.offset}, size {p.size}, field {p.field}")

