"""
Tests: Router Queries from queries.xlsx
========================================
Verifies router properties using the full Neuro-Symbolic SAT pipeline.
These tests serve as the initial benchmark to validate the implementation.
"""
import sys
import json
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "2_z3_compiler"))
sys.path.insert(0, str(Path(__file__).parent.parent / "4_sat_verifier"))

from fact_to_smt import compile_cfg_nc
from verifier import verify, cegis_verify


# ── Simulated CFG-NC for a simple XDP Router ─────────────────────────────────
ROUTER_FACTS = [
    {"type": "accessesProtocol", "proto": "eth"},
    {"type": "accessesProtocol", "proto": "ipv4"},
    # Router drops if ETH type is not IPv4
    {"type": "dropsPacket", "conditions": [
        {"field": "eth_type", "op": "neq", "val": 0x0800}
    ]},
    # Router drops if TTL == 0
    {"type": "dropsPacket", "conditions": [
        {"field": "ip_ttl", "op": "eq", "val": 0}
    ]},
    # Router passes only IPv4 + non-zero TTL
    {"type": "passesPacket", "conditions": [
        {"field": "eth_type", "op": "eq", "val": 0x0800},
        {"field": "ip_ttl",   "op": "gt", "val": 0},
    ]},
]


def test_q1_non_ipv4_not_forwarded():
    """
    Query (queries.xlsx): Non-ethernet and non-IPv4 packets must not be forwarded.
    Expected: SAFE (router drops non-IPv4)
    """
    print("\n=== Test Q1: Non-IPv4 must not be forwarded ===")
    c_prog = compile_cfg_nc(ROUTER_FACTS)

    # Manually provide the correctly compiled schema (no LLM needed in unit test)
    from llm_to_z3 import schema_to_z3
    sys.path.insert(0, str(Path(__file__).parent.parent / "3_query_translator"))
    schema = {
        "type": "implication",
        "antecedent": {"field": "eth_type", "op": "neq", "val": 0x0800},
        "consequent": {"action": "DROP"}
    }
    c_query = schema_to_z3(schema)

    result = verify(c_prog, c_query)
    print(f"  Result: {result['result']}")
    assert result["result"] == "SAFE", f"FAILED: {result}"
    print("  ✅ PASSED")


def test_q2_zero_ttl_not_forwarded():
    """
    Query (queries.xlsx): Packets with zero TTL must not be forwarded.
    Expected: SAFE
    """
    print("\n=== Test Q2: Zero TTL must not be forwarded ===")
    c_prog = compile_cfg_nc(ROUTER_FACTS)

    from llm_to_z3 import schema_to_z3
    sys.path.insert(0, str(Path(__file__).parent.parent / "3_query_translator"))
    schema = {
        "type": "implication",
        "antecedent": {"field": "ip_ttl", "op": "eq", "val": 0},
        "consequent": {"action": "DROP"}
    }
    c_query = schema_to_z3(schema)
    result  = verify(c_prog, c_query)
    print(f"  Result: {result['result']}")
    assert result["result"] == "SAFE", f"FAILED: {result}"
    print("  ✅ PASSED")


def test_q3_forwarded_must_be_ipv4():
    """
    Query (queries.xlsx): Forwarded packets must be IPv4.
    Expected: SAFE (only IPv4 packets pass)
    """
    print("\n=== Test Q3: Forwarded packets must be IPv4 ===")
    from z3 import Implies
    from smt_schema import FINAL_ACTION, XDP_PASS, PKT, BitVecVal
    c_prog = compile_cfg_nc(ROUTER_FACTS)

    # P(PASS) => eth_type == 0x0800
    eth_type = PKT["eth_type"]
    c_query  = Implies(FINAL_ACTION == XDP_PASS, eth_type == BitVecVal(0x0800, 16))

    result = verify(c_prog, c_query)
    print(f"  Result: {result['result']}")
    assert result["result"] == "SAFE", f"FAILED: {result}"
    print("  ✅ PASSED")


if __name__ == "__main__":
    test_q1_non_ipv4_not_forwarded()
    test_q2_zero_ttl_not_forwarded()
    test_q3_forwarded_must_be_ipv4()
    print("\n=== ALL ROUTER TESTS PASSED ✅ ===")
