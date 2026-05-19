"""
rag/fact_converter.py — Semantic IR → Natural Language Facts

Converts each Layer 2 semantic fact into a natural language string
suitable for embedding and retrieval.

These strings ARE the "documents" in our RAG system.
Each fact is a self-contained semantic statement about the eBPF program.
"""
from __future__ import annotations
from typing import List, Tuple
from semantic_ir import (
    SemanticIR, PacketAccess, MapAccess, MapSemantic, HelperCall,
    BranchSemantic, FlowKey, RuntimeAssumption, BehavioralContract,
    XDPAction, MapSemanticClass, CPUSelectionType, NFRole
)

FACT_TYPE_PACKET    = "packet_access"
FACT_TYPE_MAP       = "map_semantic"
FACT_TYPE_HELPER    = "helper_call"
FACT_TYPE_BRANCH    = "branch_condition"
FACT_TYPE_FLOW      = "flow_key"
FACT_TYPE_ASSUME    = "runtime_assumption"
FACT_TYPE_ROLE      = "nf_role"
FACT_TYPE_CONTRACT  = "behavioral_contract"
FACT_TYPE_STATS     = "program_stats"


def convert_to_facts(ir: SemanticIR) -> List[Tuple[str, str, dict]]:
    """
    Convert a SemanticIR into a list of (fact_type, fact_text, metadata) tuples.
    
    fact_type   : category string for filtering
    fact_text   : natural language description (the RAG document chunk)
    metadata    : dict with program_id, fact_type, confidence, etc.
    """
    facts = []
    base_meta = {"program_id": ir.program_id, "filename": ir.filename}

    # ── Program overview ──────────────────────────────────────────────────────
    stats_text = (
        f"eBPF program '{ir.filename}' in section '{ir.section_name}': "
        f"{ir.instruction_count} instructions, "
        f"{len(ir.maps)} maps, "
        f"{ir.branch_count} branch conditions, "
        f"{ir.helper_call_count} helper function calls."
    )
    facts.append((FACT_TYPE_STATS, stats_text, {**base_meta, "fact_type": FACT_TYPE_STATS, "confidence": 1.0}))

    # ── NF Role ───────────────────────────────────────────────────────────────
    if ir.nf_role:
        role_text = (
            f"This eBPF program is classified as a '{ir.nf_role.role.value}' "
            f"(sub-role: {ir.nf_role.sub_role}). "
            f"Confidence: {ir.nf_role.confidence:.0%}."
        )
        facts.append((FACT_TYPE_ROLE, role_text, {
            **base_meta, "fact_type": FACT_TYPE_ROLE,
            "confidence": ir.nf_role.confidence, "role": ir.nf_role.role.value
        }))

    # ── Packet field accesses ─────────────────────────────────────────────────
    seen_fields = set()
    for pa in ir.packet_accesses:
        if pa.field is None:
            text = (
                f"Reads {pa.size} bytes from raw packet offset {pa.offset} "
                f"(unknown protocol field)."
            )
        else:
            key = str(pa.field)
            if key in seen_fields:
                continue
            seen_fields.add(key)
            text = (
                f"Reads the {pa.field.protocol.value} field '{pa.field.field_name}' "
                f"from the packet (offset {pa.offset}, {pa.size} bytes)."
            )
        facts.append((FACT_TYPE_PACKET, text, {
            **base_meta, "fact_type": FACT_TYPE_PACKET,
            "confidence": pa.confidence,
            "field": str(pa.field) if pa.field else f"offset_{pa.offset}",
        }))

    # ── Map semantics ─────────────────────────────────────────────────────────
    for ms in ir.map_semantics:
        key_str = ", ".join(str(f) for f in ms.key_fields) if ms.key_fields else "unknown key"
        text = (
            f"Uses a {ms.map_info.map_type.value} map (map_{ms.map_id}) "
            f"with semantic role '{ms.semantic_class.value}'. "
            f"Key fields: [{key_str}]. "
            f"Access pattern: {ms.access_pattern}. "
            f"Map has max {ms.map_info.max_entries} entries "
            f"(key_size={ms.map_info.key_size}B, value_size={ms.map_info.value_size}B)."
        )
        facts.append((FACT_TYPE_MAP, text, {
            **base_meta, "fact_type": FACT_TYPE_MAP,
            "confidence": ms.semantic_class_confidence,
            "map_id": ms.map_id,
            "map_type": ms.map_info.map_type.value,
            "semantic_class": ms.semantic_class.value,
        }))

    # ── Helper calls ──────────────────────────────────────────────────────────
    for hc in ir.helper_calls:
        text = (
            f"Calls kernel helper '{hc.helper_name}' at instruction {hc.pc}. "
            f"Semantic role: {hc.semantic_role}."
        )
        facts.append((FACT_TYPE_HELPER, text, {
            **base_meta, "fact_type": FACT_TYPE_HELPER,
            "confidence": hc.confidence,
            "helper": hc.helper_name,
        }))

    # ── Branch conditions ─────────────────────────────────────────────────────
    for bs in ir.branch_semantics:
        field_str = str(bs.field) if bs.field else "unknown field"

        # Prefer the annotated strings set by semantic_extractor (named constants
        # + XDP action names); fall back to raw values for backward compatibility.
        annotated_cond = getattr(bs, "_annotated_condition", None)
        true_str  = getattr(bs, "_true_action_name",  None)
        false_str = getattr(bs, "_false_action_name", None)

        if annotated_cond is None:
            annotated_cond = f"{field_str} {bs.comparison} 0x{bs.condition_value:x}"
        if true_str is None:
            true_str  = bs.true_action.name  if bs.true_action  else "continue"
        if false_str is None:
            false_str = bs.false_action.name if bs.false_action else "continue"

        text = (
            f"Branch at instruction {bs.pc}: if {annotated_cond} → {true_str}. "
            f"Else → {false_str}. "
            f"Semantic meaning: {bs.semantic_meaning}."
        )
        facts.append((FACT_TYPE_BRANCH, text, {
            **base_meta, "fact_type": FACT_TYPE_BRANCH,
            "confidence": bs.confidence,
            "field": field_str,
            "meaning": bs.semantic_meaning,
        }))

    # ── Flow key ──────────────────────────────────────────────────────────────
    if ir.flow_key:
        fk = ir.flow_key
        fields_str = ", ".join(str(f) for f in fk.components)
        cpu_risk = {
            CPUSelectionType.CONSTANT: "HIGH (all traffic to one CPU — guaranteed hotspot)",
            CPUSelectionType.HASH_DST_IP: "MEDIUM (destination-only hash, vulnerable to skewed traffic)",
            CPUSelectionType.HASH_SRC_IP: "MEDIUM (source-only hash)",
            CPUSelectionType.HASH_5TUPLE: "LOW (full 5-tuple hash, good distribution)",
            CPUSelectionType.MAP_LOOKUP: "DEPENDS (flow-pinned via map lookup)",
            CPUSelectionType.UNKNOWN: "UNKNOWN",
        }.get(fk.cpu_selection_type, "UNKNOWN")
        text = (
            f"Flow key for CPU/queue selection is based on: [{fields_str}]. "
            f"Hash function: {fk.hash_type}. "
            f"CPU selection type: {fk.cpu_selection_type.value}. "
            f"CPU hotspot risk: {cpu_risk}. "
            f"Flow affinity: packets with same [{fields_str}] always go to the same CPU."
        )
        facts.append((FACT_TYPE_FLOW, text, {
            **base_meta, "fact_type": FACT_TYPE_FLOW,
            "confidence": fk.confidence,
            "cpu_selection_type": fk.cpu_selection_type.value,
        }))

    # ── Runtime assumptions ────────────────────────────────────────────────────
    for ra in ir.runtime_assumptions:
        text = (
            f"Hidden runtime assumption: {ra.name}. "
            f"{ra.description}. "
            f"If violated: {ra.failure_mode}. "
            f"Affects: {', '.join(ra.affected_properties)}. "
            f"Can be checked at deploy time: {'yes' if ra.verifiable_at_deploy else 'no'}."
        )
        facts.append((FACT_TYPE_ASSUME, text, {
            **base_meta, "fact_type": FACT_TYPE_ASSUME,
            "confidence": 1.0,
            "assumption_name": ra.name,
        }))

    # ── Behavioral contracts ───────────────────────────────────────────────────
    for bc in ir.behavioral_contracts:
        verified_str = "Z3-verified" if bc.z3_verified else f"inferred ({bc.confidence:.0%} confidence)"
        text = (
            f"Behavioral property: {bc.name}. "
            f"{bc.description}. "
            f"Status: {verified_str}. "
            f"Verdict: {bc.verdict.value}."
            + (f" Depends on: {', '.join(bc.runtime_assumptions)}." if bc.runtime_assumptions else "")
        )
        facts.append((FACT_TYPE_CONTRACT, text, {
            **base_meta, "fact_type": FACT_TYPE_CONTRACT,
            "confidence": bc.confidence,
            "contract": bc.name,
            "verdict": bc.verdict.value,
        }))

    return facts
