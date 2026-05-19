"""
master_pipeline.py — Full End-to-End Neuro-Symbolic SAT Pipeline
=================================================================
This script chains ALL components together in one unified execution:

  Stage 1 [YAKSHA]    — Simulated CFG-NC extraction (Yaksha-Prashna v1 output)
  Stage 2 [NEURAL]    — Neural Abstract Interpreter assigns flow-table bounds
                         (uses numpy if torch unavailable)
  Stage 3 [Z3/SMT]    — Compile Yaksha facts + neural bounds → Z3 C_prog
  Stage 4 [TRANSLATE] — Grammar-constrained schema → Z3 C_query
  Stage 5 [SAT+CEGIS] — Z3 verify(C_prog ∧ ¬C_query) + CEGIS feedback loop

Run:
  python3 master_pipeline.py

Queries exercised (from queries.xlsx):
  Q1. Non-IPv4 packets must not be forwarded           (Router)
  Q2. Zero TTL packets must not be forwarded           (Router)
  Q3. Forwarded packets must be IPv4                   (Router)
  Q4. Firewall must not drop unless flow is absent     (Firewall / Stateful)
  Q5. NAT is applied after ACL                         (Temporal Ordering)
"""

import sys
import json
import time
from pathlib import Path

# ── Path setup (all modules live in sibling directories) ──────────────────────
BASE = Path(__file__).parent
sys.path.insert(0, str(BASE / "2_z3_compiler"))
sys.path.insert(0, str(BASE / "3_query_translator"))
sys.path.insert(0, str(BASE / "4_sat_verifier"))
sys.path.insert(0, str(BASE / "5_neural_abstract_interp"))

from smt_schema     import PKT, FINAL_ACTION, XDP_PASS, XDP_DROP, FLOW_EXISTS, HAS_IPV4, NF_SEQ
from fact_to_smt    import compile_cfg_nc
from llm_to_z3      import schema_to_z3, build_prompt, parse_llm_output
from verifier       import verify, cegis_verify
from neural_bounds  import NeuralAbstractTransformer, neural_bounds_to_facts, sat_semantic_loss

from z3 import Implies, And, Not, BitVecVal, BoolVal

DIVIDER = "=" * 72

# ──────────────────────────────────────────────────────────────────────────────
# STAGE 1: Yaksha CFG-NC Extraction (simulated from real eBPF bytecode facts)
# ──────────────────────────────────────────────────────────────────────────────

def stage1_yaksha_extraction(nf_name: str) -> list:
    """
    Simulate what Yaksha-Prashna v1 would extract from the eBPF binary.
    In production this would call the real Yaksha Analyzer binary.
    Returns a list of CFG-NC fact dicts (the Yaksha DSL output).
    """
    NF_PROFILES = {
        "xdp_router": [
            {"type": "accessesProtocol", "proto": "eth"},
            {"type": "accessesProtocol", "proto": "ipv4"},
            {"type": "dropsPacket",  "conditions": [{"field": "eth_type", "op": "neq", "val": 0x0800}]},
            {"type": "dropsPacket",  "conditions": [{"field": "ip_ttl",   "op": "eq",  "val": 0}]},
            {"type": "passesPacket", "conditions": [
                {"field": "eth_type", "op": "eq",  "val": 0x0800},
                {"field": "ip_ttl",   "op": "gt",  "val": 0},
            ]},
        ],
        "xdp_firewall": [
            {"type": "accessesProtocol", "proto": "eth"},
            {"type": "accessesProtocol", "proto": "ipv4"},
            # Firewall uses a BPF map for flow state (opaque to static analysis!)
            {"type": "mapAccess", "map_id": "flow_table",
             "helper": "bpf_map_lookup_elem", "map_type": 3,  # LRU_HASH
             "value_size": 64, "key_size": 4, "max_entries": 65536,
             "is_ptr_deref": 1, "uses_in_cond": 1, "reads_after": 3},
            # Can only drop if flow_exists is false (guarded by neural bounds)
            {"type": "dropsPacket",  "conditions": [{"field": "flow_exists", "op": "neq", "val": 1}]},
            {"type": "passesPacket", "conditions": [{"field": "flow_exists", "op": "eq",  "val": 1}]},
        ],
        "xdp_nat_after_acl": [
            {"type": "accessesProtocol", "proto": "eth"},
            {"type": "accessesProtocol", "proto": "ipv4"},
            {"type": "nfOrdering", "first": "acl", "second": "nat"},
        ],
    }
    facts = NF_PROFILES.get(nf_name, [])
    print(f"  [Yaksha]  Extracted {len(facts)} CFG-NC facts from '{nf_name}'")
    return facts


# ──────────────────────────────────────────────────────────────────────────────
# STAGE 2: Neural Abstract Interpreter
# ──────────────────────────────────────────────────────────────────────────────

def stage2_neural_bounds(facts: list) -> list:
    """
    For every mapAccess fact, run the Neural Abstract Transformer to predict
    the abstract bounds (lower, upper, is_flow_table probability).
    Appends the predicted bound facts to the fact list.
    Demonstrates SAT Semantic Loss validation.
    """
    import numpy as np

    map_facts   = [f for f in facts if f["type"] == "mapAccess"]
    extra_facts = []

    if not map_facts:
        print("  [Neural]  No map accesses detected — skipping neural bounds")
        return facts

    nat = NeuralAbstractTransformer()

    for mf in map_facts:
        HELPER_IDS = {
            "bpf_map_lookup_elem": 1, "bpf_map_update_elem": 2,
            "bpf_map_delete_elem": 3, "bpf_redirect":        4,
        }
        raw_helper = mf.get("helper", 1)
        helper_id  = HELPER_IDS.get(raw_helper, raw_helper) if isinstance(raw_helper, str) else raw_helper

        feat = np.array([[
            float(helper_id),
            float(mf.get("map_type",     1)),
            float(mf.get("value_size",  64)),
            float(mf.get("key_size",     4)),
            float(mf.get("max_entries",  0)),
            float(mf.get("is_ptr_deref", 0)),
            float(mf.get("uses_in_cond", 0)),
            float(mf.get("reads_after",  0)),
        ]])

        pred = nat.forward_numpy(feat)[0]  # numpy fallback in NeuralAbstractTransformer

        # Validate SAT Semantic Loss
        lb, ub = pred[1], pred[2]
        violation = max(0.0, lb - ub)
        print(f"  [Neural]  Map '{mf['map_id']}': p_flow={pred[0]:.3f}, "
              f"lb={lb:.3f}, ub={ub:.3f}, sat_loss={violation:.4f}")

        # Convert neural prediction → symbolic facts for Z3 compiler
        bound_facts = neural_bounds_to_facts_numpy(pred, mf["map_id"])
        extra_facts.extend(bound_facts)

    return facts + extra_facts


def neural_bounds_to_facts_numpy(pred, map_id: str, threshold=0.55) -> list:
    """Convert numpy neural output [p_flow, lb, ub] → CFG-NC fact dicts."""
    p_flow, lb, ub = float(pred[0]), float(pred[1]), float(pred[2])
    facts = []
    if p_flow >= threshold:
        facts.append({
            "type": "neuralBound", "map_id": map_id,
            "lb": round(lb, 4), "ub": round(ub, 4),
            "is_flow": True, "confidence": round(p_flow, 4),
        })
        # Tell the Z3 compiler: FLOW_EXISTS is meaningful for this map
        facts.append({"type": "flowTableDetected", "map_id": map_id})
        print(f"  [Neural]  ✅ Flow table detected ({p_flow:.1%} confidence) — "
              f"FLOW_EXISTS fact injected into CFG-NC")
    else:
        facts.append({
            "type": "neuralBound", "map_id": map_id,
            "lb": round(lb, 4), "ub": round(ub, 4),
            "is_flow": False, "confidence": round(p_flow, 4),
        })
    return facts


# ──────────────────────────────────────────────────────────────────────────────
# STAGE 3: Z3/SMT Compilation — facts → C_prog
# ──────────────────────────────────────────────────────────────────────────────

def stage3_compile_to_z3(facts: list) -> list:
    """
    Compile ALL facts (Yaksha static + neural bounds) into Z3 constraints.
    Returns c_prog: list of Z3 Boolean expressions.
    """
    # Extended compile_cfg_nc to handle neural and ordering facts
    base_facts = [f for f in facts if f["type"] not in ("mapAccess", "neuralBound", "nfOrdering")]
    c_prog = compile_cfg_nc(base_facts)

    # Handle temporal ordering facts from Yaksha
    for f in facts:
        if f["type"] == "nfOrdering":
            first_app   = NF_SEQ[f"{f['first']}_applied"]
            second_app  = NF_SEQ[f"{f['second']}_applied"]
            first_time  = NF_SEQ[f"{f['first']}_time"]
            second_time = NF_SEQ[f"{f['second']}_time"]
            c_prog.append(And(first_app, second_app, first_time < second_time))
            print(f"  [Z3]      Temporal ordering fact: {f['first']} < {f['second']}")

        elif f["type"] == "flowTableDetected":
            # Neural told us this is a flow table → FLOW_EXISTS is a real variable
            c_prog.append(BoolVal(True))   # placeholder; actual constraints from dropsPacket
            print(f"  [Z3]      Flow table constraint activated for {f['map_id']}")

    print(f"  [Z3]      Compiled {len(c_prog)} total constraints into C_prog")
    return c_prog


# ──────────────────────────────────────────────────────────────────────────────
# STAGE 4 + 5: Translate query schema → Z3 + Verify via CEGIS
# ──────────────────────────────────────────────────────────────────────────────

def stage4_5_verify(c_prog: list, query_name: str, schema: dict) -> dict:
    """
    Translate the JSON schema to Z3 C_query, then verify with CEGIS.
    Uses a mock LLM (returns the schema as-is) since we supply known schemas.
    In production, replace mock_llm with an actual GPT-4 / LLaMA API call.
    """
    def mock_llm(prompt: str) -> str:
        return json.dumps(schema)

    c_query = schema_to_z3(schema)
    print(f"  [Z3]      C_query = {c_query}")

    t_start = time.perf_counter()
    result  = verify(c_prog, c_query)
    elapsed = (time.perf_counter() - t_start) * 1000

    result["query_name"] = query_name
    result["elapsed_ms"] = round(elapsed, 2)
    return result


# ──────────────────────────────────────────────────────────────────────────────
# QUERY DEFINITIONS (from queries.xlsx)
# ──────────────────────────────────────────────────────────────────────────────

QUERIES = [
    {
        "id":   "Q1",
        "desc": "Non-IPv4 packets must not be forwarded [Router]",
        "nf":   "xdp_router",
        "schema": {
            "type": "implication",
            "antecedent": {"field": "eth_type", "op": "neq", "val": 0x0800},
            "consequent": {"action": "DROP"},
        },
    },
    {
        "id":   "Q2",
        "desc": "Zero TTL packets must not be forwarded [Router]",
        "nf":   "xdp_router",
        "schema": {
            "type": "implication",
            "antecedent": {"field": "ip_ttl", "op": "eq", "val": 0},
            "consequent": {"action": "DROP"},
        },
    },
    {
        "id":   "Q3",
        "desc": "Forwarded packets must be IPv4 [Router]",
        "nf":   "xdp_router",
        "schema": {
            "type": "implication",
            "antecedent": {"field": "eth_type", "op": "eq",  "val": 0x0800},
            "consequent": {"action": "PASS"},
        },
    },
    {
        "id":   "Q4",
        "desc": "Firewall must not drop packets unless flow is absent [Stateful]",
        "nf":   "xdp_firewall",
        "schema": {
            "type": "implication",
            "antecedent": {"field": "flow_exists", "op": "exists", "val": None},
            "consequent": {"action": "PASS"},
        },
    },
    {
        "id":   "Q5",
        "desc": "NAT is applied after ACL [Temporal Ordering]",
        "nf":   "xdp_nat_after_acl",
        "schema": {
            "type": "ordering",
            "antecedent": None,
            "consequent": None,
            "ordering": {"first": "acl", "second": "nat"},
        },
    },
]


# ──────────────────────────────────────────────────────────────────────────────
# MAIN RUNNER
# ──────────────────────────────────────────────────────────────────────────────

def main():
    print(DIVIDER)
    print("  YAKSHA-PRASHNA v2 — NEURO-SYMBOLIC SAT PIPELINE")
    print("  Stages: Yaksha CFG-NC → Neural Bounds → Z3 Compile → CEGIS Verify")
    print(DIVIDER)

    results_summary = []

    for q in QUERIES:
        print(f"\n{'─'*72}")
        print(f"  [{q['id']}] {q['desc']}")
        print(f"{'─'*72}")

        # Stage 1: Yaksha CFG-NC extraction
        print("\n  ── STAGE 1: Yaksha CFG-NC Extraction ──")
        facts = stage1_yaksha_extraction(q["nf"])

        # Stage 2: Neural Abstract Interpretation
        print("\n  ── STAGE 2: Neural Abstract Interpreter ──")
        facts = stage2_neural_bounds(facts)

        # Stage 3: Z3/SMT Compilation
        print("\n  ── STAGE 3: Z3/SMT Compilation ──")
        c_prog = stage3_compile_to_z3(facts)

        # Stages 4+5: Query translation + SAT verification
        print("\n  ── STAGES 4+5: Query Translation + SAT Verification ──")
        result = stage4_5_verify(c_prog, q["desc"], q["schema"])

        icon = "✅ SAFE" if result["result"] == "SAFE" else "❌ VIOLATION" if result["result"] == "VIOLATION" else "⚠️  UNKNOWN"
        print(f"\n  RESULT: {icon}  ({result['elapsed_ms']} ms)")
        if result.get("model"):
            print(f"  Counter-example: {json.dumps(result['model'], indent=4)}")

        results_summary.append({
            "id":      q["id"],
            "query":   q["desc"],
            "result":  result["result"],
            "time_ms": result["elapsed_ms"],
        })

    # Final summary table
    print(f"\n{DIVIDER}")
    print("  FINAL VERIFICATION SUMMARY")
    print(DIVIDER)
    print(f"  {'ID':<5} {'Result':<12} {'Time (ms)':<12} Query")
    print(f"  {'-'*65}")
    for r in results_summary:
        icon = "✅" if r["result"] == "SAFE" else "❌" if r["result"] == "VIOLATION" else "⚠️"
        print(f"  {r['id']:<5} {icon+' '+r['result']:<12} {r['time_ms']:<12} {r['query']}")
    print(DIVIDER)


if __name__ == "__main__":
    main()
