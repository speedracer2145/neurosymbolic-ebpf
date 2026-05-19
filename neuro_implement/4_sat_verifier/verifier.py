"""
Module 4: Core Z3 SAT Verifier + CEGIS Loop
=============================================
This is the beating heart of the Neuro-Symbolic pipeline.

Given:
  C_prog  — Z3 constraints encoding the eBPF program (from module 2)
  C_query — Z3 constraint encoding the operator's property (from module 3)

The verifier asks Z3: "Does there exist ANY packet that satisfies C_prog
but VIOLATES C_query?"  (i.e.  C_prog ∧ ¬C_query)

  UNSAT → property is guaranteed for ALL packets  → ✅ SAFE
  SAT   → Z3 found a concrete counter-example     → ❌ VIOLATION + CEGIS fires

The CEGIS loop (Counter-Example Guided Inductive Synthesis):
  1. Z3 returns a model (concrete failing packet).
  2. We extract human-readable fields from the model.
  3. We feed the counter-example back into the LLM prompt.
  4. LLM produces a revised C_query.
  5. We re-run verification.  Repeat up to MAX_ITERS times.
"""
import sys
import json
from pathlib import Path
from z3 import Solver, And, Not, sat, unsat, unknown, ModelRef

sys.path.insert(0, str(Path(__file__).parent.parent / "2_z3_compiler"))
sys.path.insert(0, str(Path(__file__).parent.parent / "3_query_translator"))

from smt_schema import PKT, FINAL_ACTION, FLOW_EXISTS, HAS_IPV4, NF_SEQ
from fact_to_smt import compile_cfg_nc
from llm_to_z3 import schema_to_z3, build_prompt, parse_llm_output

MAX_ITERS = 5


# ── Core verifier ─────────────────────────────────────────────────────────────

def verify(c_prog: list, c_query) -> dict:
    """
    Attempt to falsify c_query given c_prog.
    Returns {"result": "SAFE"|"VIOLATION"|"UNKNOWN", "model": dict|None}
    """
    solver = Solver()
    solver.add(c_prog)          # assert program behaviour
    solver.add(Not(c_query))    # try to find a counter-example to the property

    outcome = solver.check()

    if outcome == unsat:
        return {"result": "SAFE", "model": None}

    elif outcome == sat:
        model = solver.model()
        ce = _extract_counter_example(model)
        return {"result": "VIOLATION", "model": ce}

    else:  # unknown (timeout / complexity limit)
        return {"result": "UNKNOWN", "model": None}


def _extract_counter_example(model: ModelRef) -> dict:
    """Pull readable values from a Z3 model for counter-example reporting."""
    ce = {}
    for sym_name, sym in PKT.items():
        val = model.eval(sym, model_completion=True)
        ce[sym_name] = str(val)
    ce["final_action"] = str(model.eval(FINAL_ACTION, model_completion=True))
    ce["flow_exists"]  = str(model.eval(FLOW_EXISTS,  model_completion=True))
    return ce


# ── CEGIS Loop ────────────────────────────────────────────────────────────────

def cegis_verify(
    c_prog: list,
    nl_query: str,
    llm_call_fn,          # callable(prompt: str) -> str  (your LLM wrapper)
    initial_schema: dict = None,
) -> dict:
    """
    Full CEGIS loop.
    llm_call_fn is injected so you can swap GPT-4, LLaMA, or a mock.
    Returns the final verification result dict with iteration history.
    """
    history = []
    schema  = initial_schema  # can be None for first iteration

    for iteration in range(1, MAX_ITERS + 1):
        print(f"\n[CEGIS iter {iteration}/{MAX_ITERS}]")

        # ── Step A: Translate NL query to Z3 ─────────────────────────────────
        if schema is None:
            prompt   = build_prompt(nl_query)
            raw_out  = llm_call_fn(prompt)
            print(f"  LLM raw output: {raw_out[:120]}...")
            schema   = parse_llm_output(raw_out)

        print(f"  Schema: {json.dumps(schema, indent=2)}")
        c_query = schema_to_z3(schema)
        print(f"  Z3 constraint: {c_query}")

        # ── Step B: Run SAT verification ──────────────────────────────────────
        result = verify(c_prog, c_query)
        history.append({"iteration": iteration, "schema": schema, "result": result})

        if result["result"] == "SAFE":
            print("  ✅ VERIFIED SAFE — Property holds for all packets")
            return {"result": "SAFE", "iterations": iteration, "history": history}

        if result["result"] == "UNKNOWN":
            print("  ⚠️  UNKNOWN — Z3 timed out / complexity too high")
            return {"result": "UNKNOWN", "iterations": iteration, "history": history}

        # ── Step C: SAT → CEGIS Feedback to LLM ──────────────────────────────
        ce      = result["model"]
        ce_str  = json.dumps(ce, indent=2)
        print(f"  ❌ VIOLATION found:\n{ce_str}")

        # Build refined prompt with counter-example
        refine_prompt = (
            f"{build_prompt(nl_query)}\n\n"
            f"IMPORTANT: Your previous attempt failed.\n"
            f"Z3 found a concrete counter-example packet:\n{ce_str}\n"
            f"This means your constraint did not cover this case.\n"
            f"Revise the JSON constraint to handle this packet correctly.\n"
            f"JSON:"
        )
        raw_out = llm_call_fn(refine_prompt)
        schema  = parse_llm_output(raw_out)   # refined schema for next iteration

    print("  ⛔ CEGIS exhausted — could not converge in {MAX_ITERS} iterations")
    return {"result": "FAILED", "iterations": MAX_ITERS, "history": history}


# ── Demo with mock LLM ────────────────────────────────────────────────────────
if __name__ == "__main__":
    # Simulate a router's CFG-NC facts (from queries.xlsx)
    facts = [
        {"type": "accessesProtocol", "proto": "eth"},
        {"type": "accessesProtocol", "proto": "ipv4"},
        {"type": "dropsPacket",  "conditions": [{"field": "ip_ttl", "op": "eq", "val": 0}]},
        {"type": "passesPacket", "conditions": [
            {"field": "eth_type", "op": "eq", "val": 0x0800},
            {"field": "ip_ttl",   "op": "gt", "val": 0},
        ]},
    ]
    c_prog = compile_cfg_nc(facts)

    # Mock LLM that returns a well-formed schema on the first try
    def mock_llm(prompt: str) -> str:
        return json.dumps({
            "type": "implication",
            "antecedent": {"field": "ip_ttl", "op": "eq", "val": 0},
            "consequent": {"action": "DROP"}
        })

    result = cegis_verify(
        c_prog=c_prog,
        nl_query="Packets with zero TTL must not be forwarded",
        llm_call_fn=mock_llm,
    )
    print("\n=== FINAL RESULT ===")
    print(json.dumps(result, indent=2, default=str))
