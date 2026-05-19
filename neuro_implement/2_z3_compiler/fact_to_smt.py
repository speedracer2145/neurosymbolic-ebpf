"""
Module 2: CFG-NC Facts → Z3 SMT Formula Compiler (C_prog)
==========================================================
Takes the structured CFG-NC fact list produced by the extractor and
emits a list of Z3 constraints that mathematically model the program.

Pattern: Symbolic → Neural (the facts come in, neural bounds are merged later)
"""
from z3 import And, Or, Implies, Not, BitVecVal, sat, Solver
from smt_schema import REGS, PKT, FINAL_ACTION, XDP_PASS, XDP_DROP, HAS_IPV4, HAS_ETH, FLOW_EXISTS


def compile_fact(fact: dict) -> list:
    """
    Convert a single CFG-NC fact (dict) into one or more Z3 constraints.

    Supported fact types (mirrors Yaksha-Prashna DSL predicates):
      - dropsPacket       → Final action == XDP_DROP under conditions
      - passesPacket      → Final action == XDP_PASS under conditions
      - accessesProtocol  → Packet field existence check
      - updatesField      → Register assignment constraint
      - readsField        → Register read constraint
    """
    constraints = []
    kind = fact.get("type")

    if kind == "dropsPacket":
        # e.g. {"type": "dropsPacket", "conditions": [{"field": "ip_ttl", "op": "eq", "val": 0}]}
        conds = _build_conditions(fact.get("conditions", []))
        if conds:
            constraints.append(Implies(And(*conds), FINAL_ACTION == XDP_DROP))
        else:
            constraints.append(FINAL_ACTION == XDP_DROP)

    elif kind == "passesPacket":
        conds = _build_conditions(fact.get("conditions", []))
        if conds:
            constraints.append(Implies(And(*conds), FINAL_ACTION == XDP_PASS))
        else:
            constraints.append(FINAL_ACTION == XDP_PASS)

    elif kind == "accessesProtocol":
        proto = fact.get("proto")
        if proto == "eth":
            constraints.append(HAS_ETH == True)
        elif proto == "ipv4":
            constraints.append(HAS_IPV4 == True)

    elif kind == "updatesField":
        field = fact.get("field")
        val   = fact.get("val")
        if field in PKT and val is not None:
            constraints.append(PKT[field] == BitVecVal(val, PKT[field].size()))

    return constraints


def compile_cfg_nc(facts: list) -> list:
    """
    Compile a full list of CFG-NC facts into the program constraint C_prog.
    Returns a flat list of Z3 Boolean expressions.
    """
    all_constraints = []
    for fact in facts:
        all_constraints.extend(compile_fact(fact))
    return all_constraints


# ── Helpers ───────────────────────────────────────────────────────────────────

def _build_conditions(cond_list: list) -> list:
    z3_conds = []
    for c in cond_list:
        field = c.get("field")
        op    = c.get("op")
        val   = c.get("val")
        if field in PKT:
            sym = PKT[field]
            bv_val = BitVecVal(val, sym.size())
            if op == "eq":
                z3_conds.append(sym == bv_val)
            elif op == "neq":
                z3_conds.append(sym != bv_val)
            elif op == "lt":
                z3_conds.append(sym < bv_val)
            elif op == "gt":
                z3_conds.append(sym > bv_val)
    return z3_conds


# ── Quick smoke test ──────────────────────────────────────────────────────────
if __name__ == "__main__":
    sample_facts = [
        {"type": "accessesProtocol", "proto": "eth"},
        {"type": "accessesProtocol", "proto": "ipv4"},
        {"type": "dropsPacket", "conditions": [{"field": "ip_ttl", "op": "eq", "val": 0}]},
        {"type": "passesPacket", "conditions": [
            {"field": "eth_type", "op": "eq", "val": 0x0800},
            {"field": "ip_ttl",   "op": "gt", "val": 0},
        ]},
    ]
    c_prog = compile_cfg_nc(sample_facts)
    print(f"[✓] Compiled {len(c_prog)} Z3 constraints from {len(sample_facts)} facts")
    for c in c_prog:
        print("   ", c)
