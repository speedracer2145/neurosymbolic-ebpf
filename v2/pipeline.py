"""
pipeline.py — 5-Stage Pipeline Orchestrator

Stage 0: Cache check
Stage 1: Structural extraction (ELF → instructions → CFG)
Stage 2: Semantic annotation (Layer 2 facts)
Stage 3: Intent classification (Layer 3, NF role)
Stage 4: Embedding + indexing
Stage 5: Query processing (on demand)
"""
from __future__ import annotations
import sys
import os
import hashlib
from pathlib import Path
from typing import Optional

sys.path.insert(0, str(Path(__file__).parent))

from semantic_ir import (
    SemanticIR, NFRoleAnnotation, NFRole, BehavioralContract, Verdict, Source
)
from layer1.elf_parser import parse_elf, get_primary_section
from layer1.insn_decoder import decode, is_jump, is_call, is_exit
from layer1.cfg_builder import build_cfg
from layer2.semantic_extractor import SemanticExtractor
from rag.fact_converter import convert_to_facts
from rag.embedder import Embedder
from rag.store import FactStore
from rag.llm_client import LLMClient
from rag.query_engine import QueryEngine


CACHE_DIR = Path(__file__).parent / ".cache"


def _infer_nf_role(ir: SemanticIR) -> NFRoleAnnotation:
    """Heuristic NF role classification from Layer 2 facts."""
    helpers = {h.helper_name for h in ir.helper_calls}
    map_classes = {ms.semantic_class.value for ms in ir.map_semantics}
    has_redirect_map = "bpf_redirect_map" in helpers
    has_redirect     = "bpf_redirect" in helpers
    has_flow_table   = "flow_table" in map_classes
    has_routing      = "routing_table" in map_classes
    has_blacklist    = "blacklist" in map_classes
    has_counter      = "counter" in map_classes
    has_flow_key     = ir.flow_key is not None

    if has_redirect_map and has_flow_key:
        return NFRoleAnnotation(NFRole.LOAD_BALANCER, "cpu_load_balancer", 0.90, False, Source.SYMBOLIC)
    if has_routing:
        return NFRoleAnnotation(NFRole.ROUTER, "ip_router", 0.88, False, Source.SYMBOLIC)
    if has_flow_table:
        if has_redirect or has_redirect_map:
            return NFRoleAnnotation(NFRole.CONNTRACK, "stateful_lb", 0.83, False, Source.SYMBOLIC)
        return NFRoleAnnotation(NFRole.FIREWALL, "stateful_firewall", 0.80, False, Source.SYMBOLIC)
    if has_blacklist:
        return NFRoleAnnotation(NFRole.FIREWALL, "acl_firewall", 0.85, False, Source.SYMBOLIC)
    if has_counter and not has_redirect_map:
        return NFRoleAnnotation(NFRole.MONITOR, "packet_monitor", 0.78, False, Source.SYMBOLIC)
    # Fallback: check branch semantics for ethertype/TTL → firewall-like
    branch_meanings = {bs.semantic_meaning for bs in ir.branch_semantics}
    if any("ETHERTYPE_CHECK" in m or "IP_PROTOCOL_CHECK" in m for m in branch_meanings):
        return NFRoleAnnotation(NFRole.FIREWALL, "stateless_filter", 0.72, False, Source.SYMBOLIC)
    return NFRoleAnnotation(NFRole.UNKNOWN, "unknown", 0.5, False, Source.SYMBOLIC)


def _infer_behavioral_contracts(ir: SemanticIR):
    contracts = []
    branch_meanings = {bs.semantic_meaning for bs in ir.branch_semantics}

    # Contract: drops non-IPv4
    drops_non_ipv4 = any("ETHERTYPE_CHECK (IPv4)" in m for m in branch_meanings)
    if drops_non_ipv4:
        from semantic_ir import BehavioralContract
        contracts.append(BehavioralContract(
            name="DROPS_NON_IPV4",
            description="Non-IPv4 packets (ARP, IPv6, etc.) are dropped",
            confidence=0.95,
            z3_verified=False,
            verdict=Verdict.CONDITIONAL,
            runtime_assumptions=[],
            source=Source.SYMBOLIC,
        ))

    # Contract: flow affinity
    if ir.flow_key:
        from semantic_ir import BehavioralContract, CPUSelectionType
        affinity = ir.flow_key.cpu_selection_type.value != "constant"
        contracts.append(BehavioralContract(
            name="FLOW_AFFINITY",
            description=f"Packets with same flow key go to same CPU (key: {ir.flow_key.cpu_selection_type.value})",
            confidence=ir.flow_key.confidence,
            z3_verified=False,
            verdict=Verdict.CONDITIONAL,
            runtime_assumptions=["CPUMAP_FULLY_POPULATED"],
            source=Source.SYMBOLIC,
        ))

    return contracts


class Pipeline:
    def __init__(self, store_path: str = None):
        self.store_path = store_path or str(CACHE_DIR / "fact_store.pkl")
        self.embedder = Embedder()
        self.llm = LLMClient()
        self._store: Optional[FactStore] = None
        self._engine: Optional[QueryEngine] = None
        self._all_facts_corpus = []   # for embedder fitting

    def _load_or_create_store(self) -> FactStore:
        if self._store is not None:
            return self._store
        if Path(self.store_path).exists():
            self._store = FactStore.load(self.store_path)
        else:
            self._store = FactStore()
        return self._store

    def _already_indexed(self, sha256: str) -> bool:
        """Return True if this bytecode SHA256 is already in the store."""
        store = self._load_or_create_store()
        return any(m.get("program_id") == sha256 for m in store._meta)

    def index(self, elf_path: str, verbose: bool = True) -> SemanticIR:
        """
        Full indexing pipeline for one .o file.
        Returns the populated SemanticIR.
        """
        if verbose:
            print(f"\n[Pipeline] Indexing: {elf_path}")

        # ── Stage 1: Structural extraction ───────────────────────────────────
        parsed = parse_elf(elf_path)
        section_info = get_primary_section(parsed)
        if section_info is None:
            raise ValueError(f"No eBPF program sections found in {elf_path}")

        section_name, bytecode, sha256 = section_info

        # ── Stage 0: Deduplication check ─────────────────────────────────────
        if self._already_indexed(sha256):
            if verbose:
                print(f"[Pipeline] Already indexed (SHA256 match): {Path(elf_path).name} — skip")
            return None
        if verbose:
            print(f"[Stage 1] Section: {section_name} | {len(bytecode)//8} instructions")

        instructions = decode(bytecode)
        cfg = build_cfg(instructions)

        branch_count = sum(1 for i in instructions if is_jump(i))
        helper_count = sum(1 for i in instructions if is_call(i))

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

        if verbose:
            print(f"[Stage 1] {len(instructions)} insns | {len(cfg.blocks)} blocks | "
                  f"{branch_count} branches | {helper_count} helpers | {len(parsed['maps'])} maps")

        # ── Stage 2: Semantic annotation ─────────────────────────────────────
        extractor = SemanticExtractor(parsed["maps"])
        layer2 = extractor.extract(instructions)

        ir.packet_accesses   = layer2["packet_accesses"]
        ir.map_accesses      = layer2["map_accesses"]
        ir.map_semantics     = layer2["map_semantics"]
        ir.helper_calls      = layer2["helper_calls"]
        ir.branch_semantics  = layer2["branch_semantics"]
        ir.flow_key          = layer2["flow_key"]
        ir.runtime_assumptions = layer2["runtime_assumptions"]
        ir.map_access_count  = len(ir.map_accesses)

        if verbose:
            print(f"[Stage 2] {len(ir.packet_accesses)} packet accesses | "
                  f"{len(ir.map_semantics)} map semantics | "
                  f"{len(ir.branch_semantics)} branches annotated | "
                  f"{len(ir.runtime_assumptions)} runtime assumptions")

        # ── Stage 3: Intent classification (NF role) ──────────────────────────
        ir.nf_role = _infer_nf_role(ir)
        ir.behavioral_contracts = _infer_behavioral_contracts(ir)

        if verbose:
            print(f"[Stage 3] Role: {ir.nf_role.role.value} "
                  f"(confidence={ir.nf_role.confidence:.0%}) | "
                  f"{len(ir.behavioral_contracts)} behavioral contracts")

        # ── Stage 4: Convert to facts + embed + index ─────────────────────────
        fact_tuples = convert_to_facts(ir)
        fact_types  = [ft for ft, _, _ in fact_tuples]
        fact_texts  = [t  for _, t, _ in fact_tuples]
        fact_metas  = [m  for _, _, m in fact_tuples]

        # Fit/update embedder
        self._all_facts_corpus.extend(fact_texts)
        self.embedder.fit(self._all_facts_corpus)

        vectors = self.embedder.embed(fact_texts)

        store = self._load_or_create_store()
        store.add_batch(fact_types, fact_texts, fact_metas, vectors)

        if verbose:
            print(f"[Stage 4] Indexed {len(fact_texts)} semantic facts | "
                  f"Embedding dim: {self.embedder.dim}")

        # Save store
        CACHE_DIR.mkdir(exist_ok=True)
        store.save(self.store_path)

        if verbose:
            print(f"\n✅ Done: {ir.summary()}\n")

        return ir

    def index_corpus(self, elf_paths: list, verbose: bool = True) -> int:
        """Index multiple .o files, skipping already-indexed ones."""
        count = 0
        skipped = 0
        failed = 0
        total = len(elf_paths)
        for i, p in enumerate(elf_paths, 1):
            try:
                ir = self.index(p, verbose=False)
                if ir is None:
                    skipped += 1
                    continue
                count += 1
                if verbose:
                    role = ir.nf_role.role.value if ir.nf_role else 'unknown'
                    print(f"  [{i:3d}/{total}] ✓ {Path(p).name:50s} → {role}")
            except Exception as e:
                failed += 1
                if verbose:
                    print(f"  [{i:3d}/{total}] ✗ {Path(p).name:50s}   {str(e)[:50]}")
        if verbose:
            print(f"\n  ✅ Indexed: {count}  |  ⏭  Skipped (dup): {skipped}  |  ❌ Failed: {failed}")
        return count

    def get_engine(self) -> QueryEngine:
        if self._engine is None:
            store = self._load_or_create_store()
            self._engine = QueryEngine(store, self.embedder, self.llm)
        return self._engine

    def query(self, user_query: str, top_k: int = 10):
        # Refit embedder on existing store texts if needed
        store = self._load_or_create_store()
        if store._vectors is not None and not self.embedder._fitted:
            all_texts = store._texts
            if all_texts:
                self.embedder.fit(all_texts)
        engine = self.get_engine()
        return engine.query(user_query, top_k=top_k)
