"""
analyzer.py — Single-File eBPF RAG Analyzer

The REAL use case:
    python3 cli.py analyze <file.o> "your question"

Flow:
    1. Parse the .o file (ELF → bytecode → instructions)
    2. Extract ALL semantic facts from THAT file only
    3. Embed the facts (fresh, in-memory — no stored index needed)
    4. Embed the user query
    5. Retrieve the top-k most relevant facts
    6. Send to LLM with grounded context
    7. Return a structured answer with evidence + proof trail

The LLM ONLY sees facts extracted from the provided bytecode.
It cannot hallucinate fields, maps, or helpers that don't exist in this program.
"""
from __future__ import annotations
import time
from pathlib import Path
from typing import List, Tuple, Optional

from semantic_ir import SemanticIR, QueryAnswer, Verdict, Source, NFRoleAnnotation, NFRole
from layer1.elf_parser import parse_elf, get_primary_section
from layer1.insn_decoder import decode, is_jump, is_call, is_exit
from layer1.cfg_builder import build_cfg
from layer2.semantic_extractor import SemanticExtractor
from rag.fact_converter import convert_to_facts
from rag.embedder import Embedder
from rag.store import FactStore
from rag.llm_client import LLMClient
from rag.query_engine import _classify_intent, RAG_SYSTEM_PROMPT


# ── Inline role classifier (same as pipeline._infer_nf_role) ─────────────────

def _infer_role(ir: SemanticIR) -> NFRoleAnnotation:
    helpers    = {h.helper_name for h in ir.helper_calls}
    map_cls    = {ms.semantic_class.value for ms in ir.map_semantics}
    has_redir_map = "bpf_redirect_map" in helpers
    has_redir     = "bpf_redirect" in helpers
    has_flow      = "flow_table" in map_cls
    has_routing   = "routing_table" in map_cls
    has_blacklist = "blacklist" in map_cls
    has_counter   = "counter" in map_cls
    has_flow_key  = ir.flow_key is not None
    branch_meanings = {bs.semantic_meaning for bs in ir.branch_semantics}

    if has_redir_map and has_flow_key:
        return NFRoleAnnotation(NFRole.LOAD_BALANCER, "cpu_load_balancer", 0.90, False, Source.SYMBOLIC)
    if has_routing:
        return NFRoleAnnotation(NFRole.ROUTER, "ip_router", 0.88, False, Source.SYMBOLIC)
    if has_flow:
        if has_redir or has_redir_map:
            return NFRoleAnnotation(NFRole.CONNTRACK, "stateful_lb", 0.83, False, Source.SYMBOLIC)
        return NFRoleAnnotation(NFRole.FIREWALL, "stateful_firewall", 0.80, False, Source.SYMBOLIC)
    if has_blacklist:
        return NFRoleAnnotation(NFRole.FIREWALL, "acl_firewall", 0.85, False, Source.SYMBOLIC)
    if has_counter and not has_redir_map:
        return NFRoleAnnotation(NFRole.MONITOR, "packet_monitor", 0.78, False, Source.SYMBOLIC)
    if any("ETHERTYPE_CHECK" in m or "IP_PROTOCOL_CHECK" in m for m in branch_meanings):
        return NFRoleAnnotation(NFRole.FIREWALL, "stateless_filter", 0.72, False, Source.SYMBOLIC)
    return NFRoleAnnotation(NFRole.UNKNOWN, "unknown", 0.5, False, Source.SYMBOLIC)


# ── Structured analysis prompt ────────────────────────────────────────────────

ANALYZE_PROMPT = """\
You are an expert eBPF/XDP bytecode analyst. A user has provided an eBPF object file and a question.
Below are ALL verified semantic facts extracted deterministically from that bytecode.
Every fact is ground truth — derived from actual instruction decoding, register tracking, and map inspection.

═══════════════════════════════════════════════════
 PROGRAM: {filename}  |  Section: {section}
 Instructions: {insn_count}  |  Role: {role} ({role_conf:.0%} confidence)
═══════════════════════════════════════════════════

VERIFIED SEMANTIC FACTS (extracted from bytecode):
{facts}

═══════════════════════════════════════════════════
USER QUESTION: {query}
═══════════════════════════════════════════════════

Answer using ONLY the facts above. Structure your answer as:

DIRECT ANSWER:
[Yes/No/Conditional — 1-2 sentences]

REASONING:
[Step-by-step explanation referencing specific facts]

EVIDENCE:
[List the exact facts that prove your answer]

CAVEATS:
[Any runtime assumptions, traffic-dependent behaviors, or deploy-time requirements]

VERDICT: [PROVEN | VIOLATED | CONDITIONAL | UNKNOWN]
"""


# ── Fact relevance scorer for template mode ──────────────────────────────────

_DROP_KEYWORDS = {"drop", "block", "filter", "deny", "discard", "pass", "allow",
                  "forward", "ipv6", "ipv4", "arp", "vlan", "protocol",
                  "ethertype", "traffic", "packet", "permit"}


def _score_fact_for_template(fact_text: str, query: str) -> int:
    """Relevance score for ranking facts in template/evidence section."""
    score = 0
    ql = set(query.lower().split())
    fl = fact_text.lower()
    # Direct word overlap
    score += len(ql & set(fl.split())) * 2
    # Semantic meaning boosts
    if "ETHERTYPE_CHECK" in fact_text:      score += 5
    if "IP_PROTOCOL_CHECK" in fact_text:    score += 5
    if "PACKET_BOUNDS_CHECK" in fact_text:  score += 1
    if "XDP_DROP" in fact_text:             score += 3
    if "XDP_ABORTED" in fact_text:          score += 2
    if "ETH_P_IP" in fact_text:             score += 4
    if "ETH_P_IPV6" in fact_text:           score += 4
    if "IPPROTO_" in fact_text:             score += 3
    # Penalise generic metadata
    if "instructions" in fl and "maps" in fl: score -= 3
    if "classified as" in fl:               score -= 1
    return score


def _is_drop_query(query: str) -> bool:
    """Return True if the query is about filtering/dropping/allowing packets."""
    return bool(_DROP_KEYWORDS & set(query.lower().split()))


# ── Main Analyzer ─────────────────────────────────────────────────────────────

class BytecodeAnalyzer:
    """
    Analyzes a single .o file and answers questions about it.
    Completely self-contained — no pre-built index needed.
    """

    def __init__(self, llm: Optional[LLMClient] = None):
        self.llm = llm or LLMClient()
        self._embedder = Embedder()

    def analyze(self, elf_path: str, query: str,
                top_k: int = 15, verbose: bool = True) -> "AnalysisResult":
        """
        Parse the .o file, extract facts, answer the query.
        Returns an AnalysisResult with full evidence trail.
        """
        t0 = time.time()

        # ── Stage 1: Parse ELF ────────────────────────────────────────────────
        if verbose:
            print(f"\n[Analyzer] Parsing: {Path(elf_path).name}")

        parsed = parse_elf(elf_path)
        section_info = get_primary_section(parsed)
        if section_info is None:
            raise ValueError(f"No eBPF program section found in {elf_path}")

        section_name, bytecode, sha256 = section_info
        instructions = decode(bytecode)
        cfg = build_cfg(instructions)

        branch_count = sum(1 for i in instructions if is_jump(i))
        helper_count = sum(1 for i in instructions if is_call(i))

        if verbose:
            print(f"[Analyzer] Section: {section_name} | "
                  f"{len(instructions)} insns | {len(cfg.blocks)} blocks | "
                  f"{helper_count} helpers | {len(parsed['maps'])} maps")

        # ── Stage 2: Build Semantic IR ────────────────────────────────────────
        ir = SemanticIR(
            program_id=sha256,
            filename=Path(elf_path).name,
            section_name=section_name,
            instructions=instructions,
            cfg=cfg,
            maps=parsed["maps"],
            instruction_count=len(instructions),
            branch_count=branch_count,
            helper_call_count=helper_count,
            map_access_count=0,
        )

        extractor = SemanticExtractor(parsed["maps"])
        layer2 = extractor.extract(instructions)

        ir.packet_accesses      = layer2["packet_accesses"]
        ir.map_accesses         = layer2["map_accesses"]
        ir.map_semantics        = layer2["map_semantics"]
        ir.helper_calls         = layer2["helper_calls"]
        ir.branch_semantics     = layer2["branch_semantics"]
        ir.flow_key             = layer2["flow_key"]
        ir.runtime_assumptions  = layer2["runtime_assumptions"]
        ir.map_access_count     = len(ir.map_accesses)
        ir.nf_role              = _infer_role(ir)

        if verbose:
            print(f"[Analyzer] Extracted: "
                  f"{len(ir.packet_accesses)} packet fields | "
                  f"{len(ir.branch_semantics)} branches | "
                  f"{len(ir.helper_calls)} helpers | "
                  f"{len(ir.runtime_assumptions)} assumptions")
            print(f"[Analyzer] Role: {ir.nf_role.role.value} "
                  f"({ir.nf_role.confidence:.0%})")

        # ── Stage 3: Convert IR → natural language facts ──────────────────────
        fact_tuples = convert_to_facts(ir)
        all_fact_texts = [text for _, text, _ in fact_tuples]

        if verbose:
            print(f"[Analyzer] Generated {len(all_fact_texts)} semantic facts")

        # ── Stage 4: Embed + retrieve relevant facts ──────────────────────────
        self._embedder.fit(all_fact_texts)
        fact_vectors = self._embedder.embed(all_fact_texts)

        # Build an in-memory store just for this file
        store = FactStore()
        for i, (ft, text, meta) in enumerate(fact_tuples):
            store.add(ft, text, meta, fact_vectors[i])

        query_vec = self._embedder.embed_one(query)
        hits = store.search(query_vec, top_k=min(top_k, len(all_fact_texts)))

        # For drop/filter queries TF-IDF can't bridge semantic gap
        # ("IPv6" ↔ "ETH_P_IP" have zero token overlap) — inject ALL branch
        # and packet facts so the LLM sees the ethertype-check branches.
        if _is_drop_query(query):
            priority_types = {"nf_role", "program_stats", "runtime_assumption",
                              "behavioral_contract", "branch_condition",
                              "packet_access", "helper_call"}
        else:
            priority_types = {"nf_role", "program_stats", "runtime_assumption",
                              "behavioral_contract"}

        priority_facts = [t for _, t, m in fact_tuples
                          if m.get("fact_type", "") in priority_types]

        # Merge: priority facts first, then vector-retrieved, deduplicated
        seen = set()
        final_facts = []
        for f in priority_facts + [t for _, t, _ in hits]:
            if f not in seen:
                seen.add(f)
                final_facts.append(f)
        final_facts = final_facts[:top_k]

        # Sort by relevance score so the most diagnostic facts come first
        # (matters for template mode and LLM context positioning)
        final_facts.sort(
            key=lambda f: _score_fact_for_template(f, query), reverse=True
        )

        if verbose:
            print(f"[Analyzer] Retrieved {len(final_facts)} relevant facts for query")

        # ── Stage 5: Generate grounded answer ────────────────────────────────
        facts_text = "\n".join(f"  [{i+1:02d}] {f}" for i, f in enumerate(final_facts))

        if self.llm.backend == "template":
            llm_text = self._template_answer(ir, query, final_facts)
        else:
            prompt = ANALYZE_PROMPT.format(
                filename=ir.filename,
                section=ir.section_name,
                insn_count=ir.instruction_count,
                role=ir.nf_role.role.value,
                role_conf=ir.nf_role.confidence,
                facts=facts_text,
                query=query,
            )
            if verbose:
                print(f"[Analyzer] Sending to {self.llm.model_name}...")
            llm_text = self.llm.generate(prompt, max_tokens=700)

        latency = (time.time() - t0) * 1000

        return AnalysisResult(
            filename=ir.filename,
            section=ir.section_name,
            query=query,
            role=ir.nf_role.role.value,
            role_confidence=ir.nf_role.confidence,
            instruction_count=ir.instruction_count,
            all_facts=all_fact_texts,
            retrieved_facts=final_facts,
            llm_answer=llm_text,
            runtime_assumptions=[ra.describe() for ra in ir.runtime_assumptions],
            latency_ms=latency,
            sha256=sha256,
        )

    def _template_answer(self, ir: SemanticIR, query: str, facts: List[str]) -> str:
        """Structured template answer when no LLM is available."""
        # Sort facts by relevance so evidence section shows diagnostic facts first
        sorted_facts = sorted(
            facts, key=lambda f: _score_fact_for_template(f, query), reverse=True
        )
        lines = [
            f"PROGRAM: {ir.filename}  [{ir.section_name}]",
            f"ROLE: {ir.nf_role.role.value} ({ir.nf_role.confidence:.0%} confidence)",
            f"SIZE: {ir.instruction_count} instructions | "
            f"{len(ir.packet_accesses)} packet fields read | "
            f"{len(ir.helper_calls)} helper calls | "
            f"{len(ir.runtime_assumptions)} runtime assumptions",
            "",
            "DIRECT ANSWER:",
            f"  Based on bytecode analysis, this program is classified as: "
            f"{ir.nf_role.role.value}.",
            "",
            "EVIDENCE (extracted from bytecode):",
        ]
        for i, f in enumerate(sorted_facts[:10], 1):
            lines.append(f"  [{i:02d}] {f}")

        if ir.runtime_assumptions:
            lines.append("")
            lines.append("CAVEATS (runtime assumptions):")
            for ra in ir.runtime_assumptions:
                lines.append(f"  ⚠️  {ra.describe()}")

        lines += ["", "VERDICT: CONDITIONAL",
                  "",
                  "NOTE: Connect Ollama (qwen2.5-coder:7b) for full LLM-powered analysis."]
        return "\n".join(lines)


# ── Result container ──────────────────────────────────────────────────────────

class AnalysisResult:
    def __init__(self, filename, section, query, role, role_confidence,
                 instruction_count, all_facts, retrieved_facts, llm_answer,
                 runtime_assumptions, latency_ms, sha256):
        self.filename = filename
        self.section = section
        self.query = query
        self.role = role
        self.role_confidence = role_confidence
        self.instruction_count = instruction_count
        self.all_facts = all_facts          # every fact from this file
        self.retrieved_facts = retrieved_facts  # facts used to answer
        self.llm_answer = llm_answer
        self.runtime_assumptions = runtime_assumptions
        self.latency_ms = latency_ms
        self.sha256 = sha256

    def print_report(self):
        """Print a clean, structured report."""
        sep = "═" * 65
        print(f"\n{sep}")
        print(f"  eBPF BYTECODE ANALYSIS REPORT")
        print(f"{sep}")
        print(f"  File    : {self.filename}")
        print(f"  Section : {self.section}")
        print(f"  SHA256  : {self.sha256[:20]}...")
        print(f"  Role    : {self.role} ({self.role_confidence:.0%} confidence)")
        print(f"  Size    : {self.instruction_count} instructions")
        print(f"  Facts   : {len(self.all_facts)} total extracted from bytecode")
        print(f"{sep}")
        print(f"\n❓ QUERY: {self.query}\n")
        print("─" * 65)
        print(self.llm_answer)
        print("─" * 65)
        print(f"\n📋 ALL FACTS EXTRACTED FROM THIS BYTECODE ({len(self.all_facts)} total):")
        for i, f in enumerate(self.all_facts, 1):
            print(f"  [{i:02d}] {f}")
        if self.runtime_assumptions:
            print(f"\n⚠️  RUNTIME ASSUMPTIONS DETECTED:")
            for ra in self.runtime_assumptions:
                print(f"  • {ra}")
        print(f"\n⏱  Total analysis time: {self.latency_ms:.0f}ms")
        print(sep)
