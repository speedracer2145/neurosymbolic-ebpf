"""
layer2/semantic_extractor.py — Layer 2 Semantic Annotation

Extracts PacketAccess, MapAccess, MapSemantic, HelperCall,
BranchSemantic, FlowKey, RuntimeAssumption from decoded instructions.
"""
from __future__ import annotations
from typing import List, Dict, Optional
from semantic_ir import (
    Instruction, MapInfo, PacketAccess, MapAccess, MapSemantic,
    HelperCall, BranchSemantic, FlowKey, RuntimeAssumption,
    FieldRef, Protocol, MapType, MapSemanticClass, CPUSelectionType,
    XDPAction, Source
)
from layer1.insn_decoder import (
    is_call, is_exit, is_jump, get_jmp_op, jump_target,
    HELPER_NAMES, XDP_RETURN_CODES, get_load_size
)
from layer2.protocol_resolver import (
    ProtocolResolver, ETHERTYPE_NAMES, IP_PROTO_NAMES, XDP_ACTION_NAMES,
    resolve_immediate,
)

BPF_CLASS_LDX = 0x01
BPF_CLASS_LD  = 0x00
BPF_MODE_MEM  = 0x60


class SemanticExtractor:
    """Extract all Layer 2 semantic facts from a list of instructions."""

    def __init__(self, maps: List[MapInfo]):
        self.maps = {m.map_id: m for m in maps}
        self.resolver = ProtocolResolver()
        # Simple register file: tracks last assigned value/origin per register
        self._regs: Dict[int, dict] = {}   # reg_num → {type, value, field, map_id}

    def extract(self, instructions: List[Instruction]):
        """Run all extractors. Returns dict of Layer 2 facts."""
        self._regs = {}
        self._map_refs: Dict[int, int] = {}   # reg_num → map_id (from LD_IMM64)
        self._insns = {insn.pc: insn for insn in instructions}
        # Tracks FieldRef for registers spilled to stack so field info survives
        # the spill/fill round-trip (e.g. ethertype in r2 → stack → r2).
        self._stack_fields: Dict[int, object] = {}  # frame_offset → FieldRef

        packet_accesses: List[PacketAccess] = []
        helper_calls: List[HelperCall] = []
        branch_semantics: List[BranchSemantic] = []
        map_accesses: List[MapAccess] = []

        # Initialize XDP calling convention:
        # r1 = pointer to xdp_md struct (guaranteed by XDP hook)
        self._regs[1] = {"type": "xdp_md_ptr"}
        data_ptr_regs = {2}  # r2 commonly holds data ptr; will be refined below

        for insn in instructions:
            op = insn.opcode
            bpf_class = op & 0x07

            # ── Wide LD_IMM64: map reference ──────────────────────────────
            if insn.is_wide:
                # src_reg==1 means BPF_PSEUDO_MAP_FD (map reference)
                if insn.src_reg == 1:
                    # The map_id in our list corresponds to the order of LD_IMM64 map loads
                    # imm holds the map fd (gets relocated — use our running map counter)
                    map_idx = len(self._map_refs)
                    self._map_refs[insn.dst_reg] = map_idx
                    self._regs[insn.dst_reg] = {"type": "map_fd", "map_id": map_idx}
                else:
                    self._regs[insn.dst_reg] = {"type": "imm64", "value": insn.wide_imm}
                continue

            # ── STX: spill tracking (preserve pkt_field across stack stores) ─
            # BPF_STX class = 0x03; save field when a pkt_field reg is stored.
            if (bpf_class == 0x03) and (op & 0xE0) == BPF_MODE_MEM:
                src_info = self._regs.get(insn.src_reg, {})
                if src_info.get("type") == "pkt_field" and src_info.get("field") is not None:
                    self._stack_fields[insn.offset] = src_info["field"]
                continue

            # ── Memory load from packet ───────────────────────────────────
            if bpf_class == BPF_CLASS_LDX and (op & 0xE0) == BPF_MODE_MEM:
                size = get_load_size(op)
                src_info = self._regs.get(insn.src_reg, {})
                src_type = src_info.get("type", "")

                # Detect data pointer from xdp_md->data (offset 0) or data_end (offset 4)
                if src_type in ("xdp_md_ptr",):
                    if insn.offset == 0:
                        self._regs[insn.dst_reg] = {"type": "data_ptr"}
                        data_ptr_regs.add(insn.dst_reg)
                    elif insn.offset == 4:
                        self._regs[insn.dst_reg] = {"type": "data_end_ptr"}
                    else:
                        self._regs[insn.dst_reg] = {"type": "xdp_md_field", "offset": insn.offset}
                    continue

                # Stack restore: LDX from r10 (frame pointer) — recover spilled field
                if insn.src_reg == 10:  # r10 = BPF frame pointer
                    spilled = self._stack_fields.get(insn.offset)
                    if spilled is not None:
                        size = get_load_size(op)
                        self._regs[insn.dst_reg] = {
                            "type": "pkt_field",
                            "field": spilled,
                            "offset": spilled.offset,
                            "ssa_var": f"r{insn.dst_reg}_fill_{insn.pc}",
                        }
                        continue

                is_pkt = src_type in ("data_ptr", "pkt_derived") or insn.src_reg in data_ptr_regs
                if is_pkt:
                    field = self.resolver.resolve(insn.offset, size)
                    ssa_var = f"r{insn.dst_reg}_pkt_{insn.offset}"
                    pa = PacketAccess(
                        pc=insn.pc,
                        offset=insn.offset,
                        size=size,
                        direction="read",
                        field=field,
                        ssa_var=ssa_var,
                    )
                    packet_accesses.append(pa)
                    self._regs[insn.dst_reg] = {
                        "type": "pkt_field",
                        "field": field,
                        "offset": insn.offset,
                        "ssa_var": ssa_var,
                    }
                else:
                    self._regs[insn.dst_reg] = {"type": "mem_load", "src": insn.src_reg, "offset": insn.offset}
                continue

            # ── MOV / ALU: track register state ──────────────────────────
            if bpf_class in (0x04, 0x07):  # ALU32/ALU64
                alu_op = op & 0xF0
                use_imm = not (op & 0x08)
                if alu_op == 0xb0:  # MOV
                    if use_imm:
                        # MOV-imm: if the destination held a pkt_field, carry the
                        # field forward so branches after a "mov r2, #const" idiom
                        # (used for bounds arithmetic) still resolve the field name.
                        prev = self._regs.get(insn.dst_reg, {})
                        new_entry = {"type": "imm", "value": insn.imm}
                        if prev.get("type") == "pkt_field" and prev.get("field") is not None:
                            new_entry["field"] = prev["field"]
                        self._regs[insn.dst_reg] = new_entry
                    else:
                        src = self._regs.get(insn.src_reg, {})
                        self._regs[insn.dst_reg] = dict(src)
                elif alu_op == 0x00:  # ADD
                    src_info = self._regs.get(insn.dst_reg, {})
                    if src_info.get("type") in ("data_ptr", "pkt_derived"):
                        self._regs[insn.dst_reg] = {"type": "pkt_derived"}
                    # If a pkt_field reg is ADDed to (e.g. pointer arithmetic),
                    # preserve field so comparisons after the ADD still resolve.
                    elif src_info.get("type") == "pkt_field" and src_info.get("field") is not None:
                        pass  # keep existing pkt_field state unchanged
                continue

            # ── Helper CALL ────────────────────────────────────────────────
            if is_call(insn):
                helper_id = insn.imm
                helper_name = HELPER_NAMES.get(helper_id, f"bpf_helper_{helper_id}")
                args = self._snapshot_call_args()
                role, extra = self._classify_helper(helper_id, args, instructions, insn.pc)

                hc = HelperCall(
                    pc=insn.pc,
                    helper_id=helper_id,
                    helper_name=helper_name,
                    args=args,
                    return_ssa=f"r0_after_{insn.pc}",
                    semantic_role=role,
                )
                helper_calls.append(hc)

                # After call: r0 = return value
                self._regs[0] = {"type": "call_ret", "helper": helper_name, "extra": extra}
                # r1-r5 are clobbered
                for r in (1, 2, 3, 4, 5):
                    self._regs.pop(r, None)

                # Build MapAccess for map helpers
                if helper_id in (1, 2, 3):  # lookup / update / delete
                    map_id = args.get("map_id", -1)
                    key_fields = self._get_key_fields(args)
                    result_used, action_on_null = self._check_result_used(insn.pc, instructions)
                    ma = MapAccess(
                        pc=insn.pc,
                        map_id=map_id,
                        helper_name=helper_name,
                        result_used_in_branch=result_used,
                        result_action_if_null=action_on_null,
                        key_fields=key_fields,
                    )
                    map_accesses.append(ma)
                continue

            # ── EXIT ───────────────────────────────────────────────────────
            if is_exit(insn):
                r0 = self._regs.get(0, {})
                if r0.get("type") == "imm":
                    action = XDP_RETURN_CODES.get(r0["value"])
                continue

            # ── Conditional JUMP: BranchSemantic ──────────────────────────
            if is_jump(insn) and not (insn.opcode & 0xF0) in (0x00, 0x80, 0x90):
                cmp_op = get_jmp_op(insn)
                dst_info = self._regs.get(insn.dst_reg, {})
                field    = dst_info.get("field")
                imm_val  = insn.imm if not (insn.opcode & 0x08) else None

                true_action, false_action = self._predict_branch_actions(insn, instructions)

                # ── Resolve LHS name from register state ───────────────────
                dst_type = dst_info.get("type", "")
                if field is not None:
                    lhs = f"{field.protocol.value}.{field.field_name}"
                elif dst_type in ("data_ptr", "pkt_derived"):
                    lhs = "packet_data_ptr"
                elif dst_type == "data_end_ptr":
                    lhs = "packet_end_ptr"
                else:
                    lhs = f"r{insn.dst_reg}"

                # ── Detect packet bounds check pattern ─────────────────────
                # Pattern: reg-reg compare (imm_val is None) where at least
                # one operand is a packet pointer and true path → XDP_ABORTED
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

                # ── VLAN context update ────────────────────────────────────
                if field and field.field_name in ("ethertype", "ethertype_hi", "ethertype_lo") and imm_val == 0x8100:
                    self.resolver.set_vlan_context(True)

                # ── Build human-readable condition string ──────────────────
                if is_bounds_check:
                    cond_ssa = "packet bounds check"
                elif imm_val is not None:
                    imm_str = resolve_immediate(field, imm_val)
                    cond_ssa = f"{lhs} {cmp_op} {imm_str}"
                else:
                    src_info2 = self._regs.get(insn.src_reg, {})
                    rhs_field = src_info2.get("field")
                    rhs_type  = src_info2.get("type", "")
                    if rhs_field is not None:
                        rhs = f"{rhs_field.protocol.value}.{rhs_field.field_name}"
                    elif rhs_type in ("data_ptr", "pkt_derived"):
                        rhs = "packet_data_ptr"
                    elif rhs_type == "data_end_ptr":
                        rhs = "packet_end_ptr"
                    else:
                        rhs = f"r{insn.src_reg}"
                    cond_ssa = f"{lhs} {cmp_op} {rhs}"

                # ── Annotate terminal actions with XDP names ───────────────
                _ACTION_STR_MAP = {
                    "DROP": "XDP_DROP", "PASS": "XDP_PASS", "TX": "XDP_TX",
                    "REDIRECT": "XDP_REDIRECT", "ABORTED": "XDP_ABORTED",
                }

                def _action_label(a) -> str:
                    if a is None:
                        return "continue"
                    if isinstance(a, int):
                        return XDP_ACTION_NAMES.get(a, f"xdp_action_{a}")
                    s = str(a)
                    if "." in s:
                        s = s.split(".")[-1]
                    return _ACTION_STR_MAP.get(s.upper(), s)

                true_str  = _action_label(true_action)
                false_str = _action_label(false_action)

                bs = BranchSemantic(
                    pc=insn.pc,
                    condition_ssa=cond_ssa,
                    condition_value=imm_val if imm_val is not None else 0,
                    comparison=cmp_op,
                    field=field,
                    true_action=true_action,
                    false_action=false_action,
                    semantic_meaning=meaning,
                )
                bs._annotated_condition = cond_ssa
                bs._true_action_name = true_str
                bs._false_action_name = false_str
                branch_semantics.append(bs)

        # ── Build MapSemantic ──────────────────────────────────────────────
        map_semantics = self._build_map_semantics(map_accesses)

        # ── Build FlowKey ──────────────────────────────────────────────────
        flow_key = self._extract_flow_key(helper_calls, map_accesses, packet_accesses)

        # ── Detect RuntimeAssumptions ──────────────────────────────────────
        runtime_assumptions = self._detect_runtime_assumptions(helper_calls, map_semantics)

        return {
            "packet_accesses": packet_accesses,
            "helper_calls": helper_calls,
            "branch_semantics": branch_semantics,
            "map_accesses": map_accesses,
            "map_semantics": map_semantics,
            "flow_key": flow_key,
            "runtime_assumptions": runtime_assumptions,
        }

    # ── Internal helpers ──────────────────────────────────────────────────────

    def _snapshot_call_args(self) -> dict:
        """Snapshot r1-r5 as call arguments."""
        args = {}
        for i in range(1, 6):
            info = self._regs.get(i, {})
            if info.get("type") == "map_fd":
                args["map_id"] = info.get("map_id", -1)
            elif info.get("type") == "imm":
                args[f"r{i}"] = info["value"]
            elif info.get("type") == "pkt_field":
                args[f"r{i}_field"] = info.get("field")
            else:
                args[f"r{i}_type"] = info.get("type", "unknown")
        return args

    def _classify_helper(self, helper_id: int, args: dict, insns, pc: int):
        name = HELPER_NAMES.get(helper_id, f"helper_{helper_id}")
        if helper_id == 1:
            return "MAP_LOOKUP", {}
        if helper_id == 2:
            return "MAP_UPDATE", {}
        if helper_id == 51:  # bpf_redirect_map
            cpu_type = self._infer_cpu_selection_type(args)
            return f"CPU_REDIRECT (selection={cpu_type.value})", {"cpu_sel": cpu_type}
        if helper_id == 23:  # bpf_redirect
            return "IFINDEX_REDIRECT", {}
        if helper_id == 5:
            return "GET_TIMESTAMP", {}
        if helper_id == 7:
            return "GET_RANDOM", {}
        return f"{name.upper()}", {}

    def _infer_cpu_selection_type(self, args: dict) -> CPUSelectionType:
        r2_field = args.get("r2_field")
        if r2_field:
            if hasattr(r2_field, 'field_name'):
                fn = r2_field.field_name
                if fn in ("src_ip",):
                    return CPUSelectionType.HASH_SRC_IP
                if fn in ("dst_ip",):
                    return CPUSelectionType.HASH_DST_IP
        r2_type = args.get("r2_type", "")
        if r2_type == "imm":
            return CPUSelectionType.CONSTANT
        return CPUSelectionType.UNKNOWN

    def _get_key_fields(self, args: dict) -> List[FieldRef]:
        fields = []
        for k, v in args.items():
            if "_field" in k and isinstance(v, FieldRef):
                fields.append(v)
        return fields

    def _check_result_used(self, call_pc: int, instructions: List[Instruction]):
        """Check if r0 (call result) is used in a NULL check after this call."""
        pcs = sorted(i.pc for i in instructions)
        try:
            idx = pcs.index(call_pc)
        except ValueError:
            return False, None
        # Look ahead up to 5 instructions for a jump based on r0
        for next_pc in pcs[idx+1:idx+6]:
            insn = self._insns.get(next_pc)
            if insn is None:
                continue
            if is_jump(insn) and insn.dst_reg == 0:
                # r0 used in branch → result is used
                # Heuristic: JEQ r0, 0 → NULL check; action = DROP on null
                if insn.imm == 0:
                    return True, XDPAction.DROP
                return True, None
        return False, None

    def _classify_branch(self, field: Optional[FieldRef], value: Optional[int], op: str) -> str:
        if value is None:
            return "UNKNOWN_CHECK"
        if field is None:
            # Field not resolved — infer meaning from the immediate value itself
            if value in ETHERTYPE_NAMES:
                return f"ETHERTYPE_CHECK ({ETHERTYPE_NAMES[value]})"
            if value in IP_PROTO_NAMES:
                return f"IP_PROTOCOL_CHECK ({IP_PROTO_NAMES[value]})"
            return "UNKNOWN_CHECK"
        fn = field.field_name
        if fn in ("ethertype", "ethertype_hi", "ethertype_lo", "inner_ethertype"):
            name = ETHERTYPE_NAMES.get(value, f"0x{value:04x}")
            return f"ETHERTYPE_CHECK ({name})"
        if fn == "protocol":
            name = IP_PROTO_NAMES.get(value, f"proto={value}")
            return f"IP_PROTOCOL_CHECK ({name})"
        if fn == "next_header":
            name = IP_PROTO_NAMES.get(value, f"proto={value}")
            return f"IPV6_NEXT_HEADER_CHECK ({name})"
        if fn == "ttl":
            return "TTL_CHECK"
        if fn in ("src_port", "dst_port"):
            return f"PORT_CHECK ({fn}={value})"
        if fn in ("src_ip", "dst_ip"):
            return f"IP_ADDR_CHECK ({fn})"
        return f"{fn.upper()}_CHECK"

    def _predict_branch_actions(self, insn: Instruction, instructions: List[Instruction]):
        """
        Heuristically determine if a branch leads to DROP/PASS.
        Look at the instructions on the taken path and the fallthrough path.
        """
        pcs = sorted(i.pc for i in instructions)
        target_pc = jump_target(insn)

        def trace_action(start_pc, max_depth=5):
            pc = start_pc
            for _ in range(max_depth):
                i = self._insns.get(pc)
                if i is None:
                    break
                if is_exit(i):
                    r0 = self._regs.get(0, {})
                    if r0.get("type") == "imm":
                        return XDP_RETURN_CODES.get(r0["value"])
                    return None
                if is_jump(i):
                    break
                # Check for MOV r0, #imm before EXIT
                if (i.opcode & 0xF7) == 0xB7 and i.dst_reg == 0:  # MOV64/32 r0, imm
                    self._regs[0] = {"type": "imm", "value": i.imm}
                idx = pcs.index(pc)
                if idx + 1 < len(pcs):
                    pc = pcs[idx + 1]
                else:
                    break
            return None

        # Try index of current insn
        try:
            idx = pcs.index(insn.pc)
            fall_pc = pcs[idx + 1] if idx + 1 < len(pcs) else None
        except (ValueError, IndexError):
            fall_pc = None

        true_action = trace_action(target_pc) if target_pc in self._insns else None
        false_action = trace_action(fall_pc) if fall_pc else None
        return true_action, false_action

    def _build_map_semantics(self, map_accesses: List[MapAccess]) -> List[MapSemantic]:
        """Infer semantic class for each map based on its usage pattern."""
        by_map: Dict[int, List[MapAccess]] = {}
        for ma in map_accesses:
            by_map.setdefault(ma.map_id, []).append(ma)

        result = []
        for map_id, accesses in by_map.items():
            map_info = self.maps.get(map_id)
            if map_info is None:
                map_info = MapInfo(map_id, MapType.UNKNOWN, 0, 0, 0)

            pattern = self._classify_access_pattern(accesses)
            sem_class, confidence = self._classify_map_semantic(map_info, accesses, pattern)
            key_fields = []
            for acc in accesses:
                key_fields.extend(acc.key_fields)
            # Deduplicate fields
            seen = set()
            unique_fields = []
            for f in key_fields:
                key = str(f)
                if key not in seen:
                    seen.add(key)
                    unique_fields.append(f)

            result.append(MapSemantic(
                map_id=map_id,
                map_info=map_info,
                access_pattern=pattern,
                key_fields=unique_fields,
                semantic_class=sem_class,
                semantic_class_confidence=confidence,
            ))
        return result

    def _classify_access_pattern(self, accesses: List[MapAccess]) -> str:
        helpers = [a.helper_name for a in accesses]
        has_lookup = any("lookup" in h for h in helpers)
        has_update = any("update" in h for h in helpers)
        has_drop_on_miss = any(a.result_action_if_null == XDPAction.DROP for a in accesses)
        if has_lookup and has_drop_on_miss and not has_update:
            return "lookup_then_drop"
        if has_lookup and has_update:
            return "lookup_update"
        if has_lookup and not has_update:
            return "lookup_only"
        if has_update and not has_lookup:
            return "counter_increment"
        return "unknown"

    def _classify_map_semantic(self, info: MapInfo, accesses, pattern: str):
        if info.map_type == MapType.CPUMAP:
            return MapSemanticClass.CPU_MAP, 1.0
        if info.map_type == MapType.DEVMAP or info.map_type == MapType.XSKMAP:
            return MapSemanticClass.REDIRECT_MAP, 1.0
        if info.map_type == MapType.LPM_TRIE:
            return MapSemanticClass.ROUTING_TABLE, 0.95
        if info.map_type in (MapType.LRU_HASH, MapType.HASH):
            if pattern == "lookup_then_drop":
                # Could be firewall blacklist or conntrack
                if info.key_size >= 12:   # 5-tuple is 13 bytes
                    return MapSemanticClass.FLOW_TABLE, 0.88
                return MapSemanticClass.BLACKLIST, 0.82
            if pattern == "lookup_update":
                return MapSemanticClass.FLOW_TABLE, 0.91
        if info.map_type in (MapType.ARRAY, MapType.PERCPU_ARRAY):
            if pattern == "counter_increment":
                return MapSemanticClass.COUNTER, 0.92
            return MapSemanticClass.CONFIG_STORE, 0.75
        return MapSemanticClass.UNKNOWN, 0.5

    def _extract_flow_key(self, helper_calls, map_accesses, packet_accesses) -> Optional[FlowKey]:
        """Extract FlowKey from bpf_redirect_map or map key fields."""
        redirect_calls = [h for h in helper_calls if h.helper_id == 51]
        if not redirect_calls:
            return None

        # Gather all packet fields accessed before the redirect
        redirect_pc = redirect_calls[0].pc
        pre_redirect_fields = [
            pa.field for pa in packet_accesses
            if pa.field and pa.pc < redirect_pc
        ]

        if not pre_redirect_fields:
            return None

        # Detect hash type from field combination
        field_names = {f.field_name for f in pre_redirect_fields}
        five_tuple = {"src_ip", "dst_ip", "src_port", "dst_port", "protocol"}

        if five_tuple.issubset(field_names):
            cpu_type = CPUSelectionType.HASH_5TUPLE
            hash_type = "symmetric_jhash"
        elif {"src_ip", "dst_ip"}.issubset(field_names):
            cpu_type = CPUSelectionType.HASH_SRC_IP
            hash_type = "ip_hash"
        elif "dst_ip" in field_names and len(field_names) == 1:
            cpu_type = CPUSelectionType.HASH_DST_IP
            hash_type = "fibonacci_hash"
        else:
            cpu_type = CPUSelectionType.UNKNOWN
            hash_type = "unknown"

        return FlowKey(
            components=pre_redirect_fields,
            hash_type=hash_type,
            cpu_selection_type=cpu_type,
            confidence=0.85,
        )

    def _detect_runtime_assumptions(self, helper_calls, map_semantics) -> List[RuntimeAssumption]:
        assumptions = []
        helper_names = {h.helper_name for h in helper_calls}
        map_classes = {ms.semantic_class for ms in map_semantics}

        if "bpf_redirect_map" in helper_names:
            cpu_maps = [ms for ms in map_semantics if ms.semantic_class == MapSemanticClass.CPU_MAP]
            if cpu_maps:
                assumptions.append(RuntimeAssumption(
                    name="CPUMAP_FULLY_POPULATED",
                    description="bpf_redirect_map silently drops packets if the target CPU entry is not populated",
                    affected_properties=["FlowAffinity", "CPUFairness", "PacketDelivery"],
                    failure_mode="Silent packet drop when targeting unpopulated cpumap entry",
                    verifiable_at_deploy=True,
                ))

        if MapSemanticClass.FLOW_TABLE in map_classes:
            lru_maps = [ms for ms in map_semantics
                        if ms.map_info.map_type == MapType.LRU_HASH
                        and ms.semantic_class == MapSemanticClass.FLOW_TABLE]
            if lru_maps:
                assumptions.append(RuntimeAssumption(
                    name="LRU_MAP_NOPRESSURE",
                    description="LRU hash map may evict active flow entries under memory pressure",
                    affected_properties=["ConnectionTracking", "FlowStateCorrectness"],
                    failure_mode="Active connections treated as new flows after eviction",
                    verifiable_at_deploy=False,
                ))

        if "bpf_ktime_get_ns" in helper_names:
            assumptions.append(RuntimeAssumption(
                name="TSC_GLOBAL_MONOTONIC",
                description="bpf_ktime_get_ns timestamps may not be globally monotonic across NUMA nodes",
                affected_properties=["TemporalOrdering", "RateLimiting"],
                failure_mode="Stale timestamps on multi-socket systems causing incorrect temporal ordering",
                verifiable_at_deploy=False,
            ))

        return assumptions
