import re

with open('layer2/semantic_extractor.py', 'r') as f:
    content = f.read()

replacement = """                # ── Resolve LHS name from register state ───────────────────
                dst_type = dst_info.get("type", "")
                if field is not None:
                    lhs = f"{field.protocol.value}.{field.field_name}"
                elif dst_type in ("data_ptr", "pkt_derived"):
                    lhs = "packet_data_ptr"
                elif dst_type == "data_end_ptr":
                    lhs = "packet_end_ptr"
                else:
                    lhs_reg_info = self._regs.get(insn.dst_reg, {})
                    if lhs_reg_info.get("type") == "pkt_field":
                        field_ref = lhs_reg_info.get("field")
                        if field_ref:
                            lhs = f"{field_ref.protocol.value}.{field_ref.field_name}"
                        else:
                            lhs = f"r{insn.dst_reg}"
                    else:
                        lhs = f"r{insn.dst_reg}"

                # ── Detect packet bounds check pattern ─────────────────────
                is_bounds_check = False
                if imm_val is None:
                    src_info2 = self._regs.get(insn.src_reg, {})
                    src_type2 = src_info2.get("type", "")
                    both_ptr = (
                        dst_type in ("data_ptr", "pkt_derived", "data_end_ptr")
                        or src_type2 in ("data_ptr", "pkt_derived", "data_end_ptr")
                    )
                    if both_ptr:
                        is_bounds_check = True

                # ── Build meaning ──────────────────────────────────────────
                if is_bounds_check:
                    meaning = "PACKET_BOUNDS_CHECK"
                else:
                    meaning = self._classify_branch(field, imm_val, cmp_op)

                # Fallback to infer lhs from meaning if it's a raw register and meaning implies ethertype
                if lhs == f"r{insn.dst_reg}" and "ETHERTYPE_CHECK" in meaning:
                    lhs = "ethernet.ethertype"
"""

content = re.sub(
    r'                # ── Resolve LHS name from register state ───────────────────\n'
    r'                dst_type = dst_info\.get\("type", ""\)\n'
    r'                if field is not None:\n'
    r'                    lhs = f"\{field\.protocol\.value\}\.\{field\.field_name\}"\n'
    r'                elif dst_type in \("data_ptr", "pkt_derived"\):\n'
    r'                    lhs = "packet_data_ptr"\n'
    r'                elif dst_type == "data_end_ptr":\n'
    r'                    lhs = "packet_end_ptr"\n'
    r'                else:\n'
    r'                    lhs = f"r\{insn\.dst_reg\}"\n\n'
    r'                # ── Detect packet bounds check pattern ─────────────────────\n'
    r'                is_bounds_check = False\n'
    r'                if imm_val is None:\n'
    r'                    src_info2 = self\._regs\.get\(insn\.src_reg, \{\}\)\n'
    r'                    src_type2 = src_info2\.get\("type", ""\)\n'
    r'                    both_ptr = \(\n'
    r'                        dst_type in \("data_ptr", "pkt_derived", "data_end_ptr"\)\n'
    r'                        or src_type2 in \("data_ptr", "pkt_derived", "data_end_ptr"\)\n'
    r'                    \)\n'
    r'                    if both_ptr:\n'
    r'                        is_bounds_check = True\n\n'
    r'                # ── Build meaning ──────────────────────────────────────────\n'
    r'                if is_bounds_check:\n'
    r'                    meaning = "PACKET_BOUNDS_CHECK"\n'
    r'                else:\n'
    r'                    meaning = self\._classify_branch\(field, imm_val, cmp_op\)\n',
    replacement,
    content
)

with open('layer2/semantic_extractor.py', 'w') as f:
    f.write(content)

