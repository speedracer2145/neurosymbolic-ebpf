"""
rag/query_engine.py — The RAG Query Engine

THE CORE of the system. User types anything → grounded answer.

Flow:
1. Embed the user query
2. Retrieve top-k most relevant semantic facts
3. Build a structured prompt with retrieved facts as context
4. LLM generates answer grounded in those facts
5. Return structured QueryAnswer
"""
from __future__ import annotations
import time
from typing import List, Tuple, Optional
from semantic_ir import QueryAnswer, Verdict
from rag.embedder import Embedder
from rag.store import FactStore
from rag.llm_client import LLMClient

# Query intent keywords for routing
HOTSPOT_KEYWORDS    = {"hotspot", "overload", "cpu", "imbalance", "skew", "bottleneck", "load"}
AFFINITY_KEYWORDS   = {"affinity", "flow", "same cpu", "consistent", "sticky", "reorder", "ordering"}
DROP_KEYWORDS       = {"drop", "block", "filter", "firewall", "acl", "deny", "discard"}
PASS_KEYWORDS       = {"pass", "allow", "forward", "permit", "bypass"}
CONNTRACK_KEYWORDS  = {"conntrack", "connection", "stateful", "session", "track", "established"}
ROLE_KEYWORDS       = {"load balancer", "firewall", "router", "nat", "monitor", "what is", "what does", "type of"}
ASSUMPTION_KEYWORDS = {"assumption", "depend", "require", "runtime", "hidden", "environment"}
FIELD_KEYWORDS      = {"read", "field", "packet", "header", "protocol", "access", "inspect", "check"}
MAP_KEYWORDS        = {"map", "table", "store", "lookup", "hash", "lru", "array"}


def _classify_intent(query: str) -> str:
    q = query.lower()
    if any(k in q for k in HOTSPOT_KEYWORDS):
        return "hotspot"
    if any(k in q for k in AFFINITY_KEYWORDS):
        return "affinity"
    if any(k in q for k in DROP_KEYWORDS):
        return "drop"
    if any(k in q for k in CONNTRACK_KEYWORDS):
        return "conntrack"
    if any(k in q for k in ASSUMPTION_KEYWORDS):
        return "assumption"
    if any(k in q for k in ROLE_KEYWORDS):
        return "role"
    if any(k in q for k in FIELD_KEYWORDS):
        return "packet_fields"
    if any(k in q for k in MAP_KEYWORDS):
        return "maps"
    return "general"


RAG_SYSTEM_PROMPT = """You are an expert eBPF program analyzer. You answer questions about eBPF bytecode programs based ONLY on the verified semantic facts provided below. 

RULES:
1. ONLY use information from the "SEMANTIC FACTS" section. Do NOT hallucinate any maps, helpers, or packet fields not listed there.
2. If the facts don't contain enough information, say "INSUFFICIENT FACTS: [what's missing]".
3. For runtime-dependent properties (CPU load, traffic patterns), state the condition explicitly.
4. Be precise and technical. Use the exact field names and values from the facts.
5. End your answer with: VERDICT: [PROVEN | VIOLATED | CONDITIONAL | UNKNOWN]

SEMANTIC FACTS FROM BYTECODE ANALYSIS:
{facts}

USER QUESTION: {query}

Provide a structured answer:
- DIRECT ANSWER: (yes/no/conditional + explanation)  
- EVIDENCE: (which facts support this)
- CAVEATS: (runtime assumptions that matter)
- VERDICT: (PROVEN | VIOLATED | CONDITIONAL | UNKNOWN)
"""

TEMPLATE_ANSWERS = {
    "hotspot": (
        "Based on the flow key analysis: {flow_key_fact}\n"
        "CPU hotspot risk depends on the CPU selection type. "
        "If traffic is concentrated (e.g., single destination), an imbalance is possible."
    ),
    "affinity": (
        "Flow affinity analysis: {flow_key_fact}\n"
        "Same-flow packets will consistently reach the same CPU IF the cpumap remains stable."
    ),
    "assumption": (
        "Runtime assumptions detected:\n{assumption_facts}"
    ),
    "role": (
        "Program role: {role_fact}\n"
        "Based on: {stats_fact}"
    ),
}


class QueryEngine:
    def __init__(self, store: FactStore, embedder: Embedder, llm: LLMClient):
        self.store = store
        self.embedder = embedder
        self.llm = llm

    def query(self, user_query: str, program_id: Optional[str] = None,
              top_k: int = 10) -> QueryAnswer:
        t0 = time.time()

        intent = _classify_intent(user_query)

        # ── Step 1: Embed query ───────────────────────────────────────────────
        query_vec = self.embedder.embed_one(user_query)

        # ── Step 2: Retrieve relevant facts ──────────────────────────────────
        # Always get general semantic context
        hits = self.store.search(query_vec, top_k=top_k)

        # Also always pull assumptions (they're always relevant)
        assumption_hits = self.store.get_all_by_type("runtime_assumption")
        assumption_texts = [t for t, _ in assumption_hits[:3]]

        # Pull role/stats as baseline context
        role_hits    = self.store.get_all_by_type("nf_role")
        stats_hits   = self.store.get_all_by_type("program_stats")
        flow_hits    = self.store.get_all_by_type("flow_key")

        # ── Step 3: Build context ─────────────────────────────────────────────
        retrieved_facts = [text for _, text, _ in hits]

        # Inject high-priority facts based on intent
        priority_facts = []
        if intent == "hotspot":
            priority_facts = [t for t, _ in flow_hits] + assumption_texts
        elif intent == "affinity":
            priority_facts = [t for t, _ in flow_hits] + assumption_texts
        elif intent == "assumption":
            priority_facts = assumption_texts
        elif intent == "role":
            priority_facts = [t for t, _ in role_hits] + [t for t, _ in stats_hits]
        elif intent in ("drop", "packet_fields", "general"):
            # TF-IDF cannot bridge "IPv6" → "ETH_P_IP" semantic gap.
            # Inject ALL branch and packet facts directly so the LLM gets
            # the ethertype/protocol checks it needs to reason about filtering.
            branch_hits = self.store.get_all_by_type("branch_condition")
            packet_hits = self.store.get_all_by_type("packet_access")
            priority_facts = (
                [t for t, _ in role_hits]
                + [t for t, _ in stats_hits]
                + [t for t, _ in packet_hits]
                + [t for t, _ in branch_hits]
                + assumption_texts
            )

        # Deduplicate while preserving order
        seen = set()
        all_facts = []
        for f in priority_facts + retrieved_facts:
            if f not in seen:
                seen.add(f)
                all_facts.append(f)
        all_facts = all_facts[:15]   # cap at 15 facts

        # ── Step 4a: Fact sufficiency check ──────────────────────────────
        meaningful_count = self._count_meaningful_facts(all_facts)
        if meaningful_count < 3:
            fields_found = [f for f in all_facts if "Reads the" in f or "Branch at" in f]
            field_list = "; ".join(fields_found[:4]) if fields_found else "none identified"
            explanation = (
                f"INSUFFICIENT FACTS: Only {meaningful_count} semantically meaningful fact(s) "
                f"were retrieved for this query (minimum 3 required for a reliable answer).\n"
                f"Facts found about packet fields: {field_list}\n"
                f"Re-run after verifying the protocol resolver covers the fields accessed by "
                f"this program, or rephrase the query to match available fact types."
            )
            print(f"[Analyzer] Insufficient facts ({meaningful_count} meaningful) — skipping LLM")
            return QueryAnswer(
                query=user_query,
                verdict=Verdict.UNKNOWN,
                confidence=0.1,
                explanation=explanation,
                evidence=all_facts[:5],
                caveats=["Too few semantic facts extracted for this query to be answered reliably."],
                latency_ms=(time.time() - t0) * 1000,
            )

        # ── Step 4: Generate answer ───────────────────────────────────────────
        if not all_facts:
            return QueryAnswer(
                query=user_query,
                verdict=Verdict.UNKNOWN,
                confidence=0.0,
                explanation="No indexed program found. Please run 'index' first.",
                evidence=[],
                caveats=[],
                latency_ms=(time.time() - t0) * 1000,
            )

        facts_text = "\n".join(f"• {f}" for f in all_facts)

        llm_answer = ""
        if self.llm.backend != "template":
            prompt = RAG_SYSTEM_PROMPT.format(facts=facts_text, query=user_query)
            llm_answer = self.llm.generate(prompt, max_tokens=512)
        else:
            llm_answer = self._template_answer(intent, all_facts, assumption_texts, role_hits, stats_hits, flow_hits)

        # ── Step 5: Parse verdict and enforce consistency ─────────────────────
        verdict, confidence, explanation, caveats = self._parse_answer(llm_answer, all_facts, assumption_texts)

        # Consistency check: if LLM said Yes/No but issued UNKNOWN verdict,
        # the answer was hallucinated — override and flag it explicitly.
        if verdict == Verdict.UNKNOWN:
            a_upper = llm_answer.upper()
            # LLM may emit "DIRECT ANSWER: No" or "DIRECT ANSWER:\nNo" (multi-line)
            direct_ans = ""
            for line in llm_answer.splitlines():
                if line.strip().upper().startswith("DIRECT ANSWER"):
                    # grab same line or next non-empty line
                    rest = line.split(":", 1)[-1].strip().upper()
                    if rest:
                        direct_ans = rest
                    break
            if not direct_ans:
                # value was on the next line
                lines = llm_answer.splitlines()
                for i, line in enumerate(lines):
                    if "DIRECT ANSWER" in line.upper() and i + 1 < len(lines):
                        direct_ans = lines[i + 1].strip().upper()
                        break
            if direct_ans in ("YES", "NO"):
                explanation = (
                    "[CONSISTENCY OVERRIDE] LLM direct answer (" + direct_ans.capitalize() +
                    ") contradicted its own UNKNOWN verdict — the LLM reasoned from "
                    "insufficient context rather than the provided facts.\n\n" + llm_answer
                )
                caveats = list(caveats) + [
                    "Answer overridden: LLM Yes/No answer was inconsistent with UNKNOWN verdict."
                ]

        return QueryAnswer(
            query=user_query,
            verdict=verdict,
            confidence=confidence,
            explanation=explanation,
            evidence=all_facts[:5],
            caveats=caveats,
            z3_checked=False,
            latency_ms=(time.time() - t0) * 1000,
        )

    def _template_answer(self, intent, all_facts, assumption_texts, role_hits, stats_hits, flow_hits) -> str:
        """Fallback template answer when no LLM is available."""
        parts = []
        if stats_hits:
            parts.append(f"Program overview: {stats_hits[0][0]}")
        if role_hits:
            parts.append(f"Role: {role_hits[0][0]}")
        if flow_hits:
            parts.append(f"Flow key: {flow_hits[0][0]}")
        if assumption_texts:
            parts.append("Runtime assumptions:\n" + "\n".join(f"  - {a}" for a in assumption_texts))
        parts.append("\nRelevant facts found:")
        for f in all_facts[:8]:
            parts.append(f"  • {f}")
        parts.append("\nVERDICT: CONDITIONAL")
        return "\n".join(parts)

    def _count_meaningful_facts(self, facts: List[str]) -> int:
        """Count facts that have semantic content beyond generic metadata."""
        skip_prefixes = (
            "eBPF program ",        # stats fact
            "This eBPF program is classified",  # role fact
        )
        meaningful = 0
        for f in facts:
            if any(f.startswith(p) for p in skip_prefixes):
                continue
            # Branch facts are only meaningful if they carry a named field or action
            if "Branch at" in f:
                if "UNKNOWN_CHECK" in f and "packet bounds" not in f:
                    continue  # raw UNKNOWN_CHECK branches add no signal
            meaningful += 1
        return meaningful

    def _parse_answer(self, text: str, facts: List[str], assumptions: List[str]):
        """Extract verdict, confidence, explanation, caveats from LLM output."""
        text_upper = text.upper()
        verdict = Verdict.UNKNOWN
        confidence = 0.5

        if "VERDICT: PROVEN" in text_upper:
            verdict = Verdict.PROVEN
            confidence = 0.95
        elif "VERDICT: VIOLATED" in text_upper:
            verdict = Verdict.VIOLATED
            confidence = 0.95
        elif "VERDICT: CONDITIONAL" in text_upper:
            verdict = Verdict.CONDITIONAL
            confidence = 0.75
        elif "VERDICT: UNKNOWN" in text_upper or "INSUFFICIENT FACTS" in text_upper:
            verdict = Verdict.UNKNOWN
            confidence = 0.3

        return verdict, confidence, text, assumptions
