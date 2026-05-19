"""
Module 3: Grammar-Constrained LLM Query Translator
====================================================
Translates a natural language operator query into a strict Z3 assertion
(C_query) using few-shot prompt engineering + grammar-constrained output.

The grammar constraint is the KEY anti-hallucination mechanism here.
Instead of free-form Python, the LLM is forced to output JSON matching
a strict schema, which is then compiled deterministically into Z3.

Pattern: Neural → Symbolic (LLM generates structured intent → Z3 compiles it)
"""
import sys
import json
import re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent / "2_z3_compiler"))
from z3 import And, Or, Not, Implies, Bool, BitVecVal
from smt_schema import (
    PKT, FINAL_ACTION, XDP_PASS, XDP_DROP, XDP_TX, XDP_REDIRECT,
    FLOW_EXISTS, HAS_IPV4, HAS_ETH, HAS_TCP, HAS_UDP, NF_SEQ
)

# ── Few-shot prompt template ──────────────────────────────────────────────────
SYSTEM_PROMPT = """
You are a formal verification assistant for eBPF network functions.
Convert the given natural language property into EXACTLY this JSON schema:
{
  "type": "<implication|conjunction|negation|ordering>",
  "antecedent": { "field": "<field_name>", "op": "<eq|neq|gt|lt|exists|not_exists>", "val": <int_or_null> },
  "consequent": { "action": "<DROP|PASS|TX|REDIRECT>" },
  "ordering": { "first": "<acl|nat|firewall>", "second": "<acl|nat|firewall>" }
}

Available fields: eth_type, ip_proto, ip_src, ip_dst, ip_ttl, l4_sport, l4_dport, tcp_flags
Available actions: DROP, PASS, TX, REDIRECT
Respond with ONLY valid JSON. No prose, no code fences.
"""

FEW_SHOTS = [
    {
        "nl": "Packets with zero TTL must not be forwarded",
        "json": {
            "type": "implication",
            "antecedent": {"field": "ip_ttl", "op": "eq", "val": 0},
            "consequent": {"action": "DROP"}
        }
    },
    {
        "nl": "Non-ethernet and non-IPv4 packets must not be forwarded",
        "json": {
            "type": "implication",
            "antecedent": {"field": "eth_type", "op": "neq", "val": 0x0800},
            "consequent": {"action": "DROP"}
        }
    },
    {
        "nl": "NAT is applied after ACL",
        "json": {
            "type": "ordering",
            "antecedent": None,
            "consequent": None,
            "ordering": {"first": "acl", "second": "nat"}
        }
    },
]


def build_prompt(nl_query: str) -> str:
    shots = "\n".join(
        f'NL: "{s["nl"]}"\nJSON: {json.dumps(s["json"])}'
        for s in FEW_SHOTS
    )
    return f"{SYSTEM_PROMPT}\n\nExamples:\n{shots}\n\nNL: \"{nl_query}\"\nJSON:"


def parse_llm_output(raw: str) -> dict:
    """Extract JSON from LLM output robustly."""
    match = re.search(r'\{.*\}', raw, re.DOTALL)
    if not match:
        raise ValueError(f"LLM did not return valid JSON: {raw[:200]}")
    return json.loads(match.group())


def schema_to_z3(schema: dict):
    """
    Deterministic, hallucination-free compiler: JSON schema → Z3 expression.
    Because this step is purely deterministic, there is ZERO risk of the LLM
    hallucinating incorrect Z3 syntax.
    """
    kind = schema.get("type")

    if kind == "implication":
        ant = schema["antecedent"]
        con = schema["consequent"]
        lhs = _field_to_z3(ant)
        rhs = _action_to_z3(con["action"])
        return Implies(lhs, FINAL_ACTION == rhs)

    elif kind == "negation":
        ant = schema["antecedent"]
        return Not(_field_to_z3(ant))

    elif kind == "ordering":
        o = schema["ordering"]
        first_time  = NF_SEQ.get(f"{o['first']}_time")
        second_time = NF_SEQ.get(f"{o['second']}_time")
        first_app   = NF_SEQ.get(f"{o['first']}_applied")
        second_app  = NF_SEQ.get(f"{o['second']}_applied")
        return And(first_app, second_app, first_time < second_time)

    raise ValueError(f"Unknown schema type: {kind}")


# ── Helpers ───────────────────────────────────────────────────────────────────

def _field_to_z3(ant: dict):
    if ant is None:
        return True
    field = ant["field"]
    op    = ant["op"]
    val   = ant.get("val")

    if field == "flow_exists":
        return FLOW_EXISTS if op == "exists" else Not(FLOW_EXISTS)
    if field == "has_ipv4":
        return HAS_IPV4 if op == "exists" else Not(HAS_IPV4)
    if field not in PKT:
        raise ValueError(f"Unknown field: {field}")

    sym   = PKT[field]
    bv_v  = BitVecVal(val, sym.size())
    ops   = {"eq": sym == bv_v, "neq": sym != bv_v, "gt": sym > bv_v, "lt": sym < bv_v}
    if op not in ops:
        raise ValueError(f"Unknown op: {op}")
    return ops[op]


def _action_to_z3(action: str):
    mapping = {"PASS": XDP_PASS, "DROP": XDP_DROP, "TX": XDP_TX, "REDIRECT": XDP_REDIRECT}
    if action not in mapping:
        raise ValueError(f"Unknown action: {action}")
    return mapping[action]


# ── Demo (no LLM needed — shows the deterministic compile path) ───────────────
if __name__ == "__main__":
    sample_schema = {
        "type": "implication",
        "antecedent": {"field": "ip_ttl", "op": "eq", "val": 0},
        "consequent": {"action": "DROP"}
    }
    z3_expr = schema_to_z3(sample_schema)
    print("[✓] Compiled schema → Z3:", z3_expr)

    ordering_schema = {
        "type": "ordering",
        "ordering": {"first": "acl", "second": "nat"}
    }
    z3_order = schema_to_z3(ordering_schema)
    print("[✓] Compiled ordering → Z3:", z3_order)
