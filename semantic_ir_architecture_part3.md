# Neuro-Symbolic Semantic Reasoning Engine for eBPF: Deep Architectural Redesign
### Part 3 of 3 — Clean Architecture, Caching, Scalability, Explainability, Research Agenda

---

## Section 11 — The Clean End-to-End Architecture

### 11.1 The Complete System Diagram

```
USER QUERY: "Can this cause CPU hotspots?"
UPLOAD: xdp_redirect_cpu_kern.o
         │
         ▼
┌──────────────────────────────────────────────────────────────────────┐
│  STAGE 0: Semantic Cache Lookup                                        │
│  Key: SHA256(bytecode section)                                         │
│  Hit: skip to STAGE 4 with cached Semantic IR                          │
│  Miss: continue to STAGE 1                                             │
└────────────────────────────┬─────────────────────────────────────────┘
                             │ cache miss
┌────────────────────────────▼─────────────────────────────────────────┐
│  STAGE 1: Structural Extraction (deterministic, O(N))                  │
│  Components:                                                            │
│    - ELF parser → section bytes                                        │
│    - eBPF instruction decoder → List[Insn]                             │
│    - CFG builder → BasicBlocks + edges (back-edge detection for loops) │
│    - SSA constructor → SSA-form instructions + def-use chains          │
│    - BTF parser → map type annotations, loop bounds, struct layouts    │
│    - Protocol field resolver → offset→FieldRef resolution              │
│  Output: SemanticIR.Layer1 (complete, confidence=1.0)                  │
└────────────────────────────┬─────────────────────────────────────────┘
                             │
┌────────────────────────────▼─────────────────────────────────────────┐
│  STAGE 2: Semantic Annotation (symbolic + neural, O(M) where M<<N)     │
│  Symbolic extractors (deterministic):                                   │
│    - PacketAccess extractor: offset + protocol field resolution         │
│    - HelperSemantic extractor: arg tracing via SSA def-use chains       │
│    - BranchSemantic extractor: condition → protocol field annotation    │
│    - MapSemantic structural extractor: key_size, value_size, map_type   │
│    - FlowKey reconstructor: SSA trace of redirect_map key argument      │
│    - RuntimeAssumption detector: pattern matching on helper+map combos  │
│                                                                          │
│  Neural classifiers (on Layer 2 facts, not raw bytecode):              │
│    - MapSemantic classifier → semantic_class (FLOW_TABLE, ROUTING, ...) │
│    - BehavioralContract predictor → candidate contracts                  │
│    - NF role classifier → NFRoleAnnotation                              │
│  Output: SemanticIR.Layer2 + SemanticIR.Layer3 (with pending Z3 flags)  │
└────────────────────────────┬─────────────────────────────────────────┘
                             │
┌────────────────────────────▼─────────────────────────────────────────┐
│  STAGE 3: Symbolic Verification of Neural Annotations                   │
│  For each Layer3 annotation with z3_verified=False:                     │
│    - Retrieve Z3 verification template from ontology                    │
│    - Parameterize template with Layer2 SSA expressions                  │
│    - Run Z3 with property-directed timeout                              │
│    - Accept, reject, or defer (timeout → mark as UNVERIFIED)            │
│  Concurrent: all non-dependent annotations verified in parallel          │
│                                                                          │
│  Skeletal Z3 encoding (always performed):                               │
│    - CFG paths annotated with symbolic path conditions                  │
│    - Terminal actions (DROP/PASS/REDIRECT) annotated per path           │
│    - Stored as PathConditionIndex: path_id → (Z3_conditions, action)    │
│  Full Z3 encoding: DEFERRED until a specific query requests it           │
│  Output: SemanticIR complete, PathConditionIndex, Z3FormulaCache        │
└────────────────────────────┬─────────────────────────────────────────┘
                             │
┌────────────────────────────▼─────────────────────────────────────────┐
│  STAGE 4: Semantic Embedding Generation                                  │
│  - Encode Layer2 facts → per-fact 64-dim vectors                        │
│  - Cross-fact attention transformer → 128-dim semantic vector           │
│  - GNN over CFG → 128-dim structural vector                             │
│  - Fused 256-dim program embedding                                       │
│  - Store in HNSW dense index                                             │
│  - Store in Semantic Fact inverted index (Layer2 + Layer3 facts)        │
│  Output: program_embedding, updated indices                              │
└────────────────────────────┬─────────────────────────────────────────┘
                             │
┌────────────────────────────▼─────────────────────────────────────────┐
│  STAGE 5: Query Processing (per query, uses cached Semantic IR)          │
│                                                                          │
│  5a. Query Intent Classification                                         │
│      → Structural / Semantic / Property / Behavioral / Similarity /     │
│        Compositional                                                      │
│                                                                          │
│  5b. Query Routing (by intent type):                                     │
│      Structural → direct Semantic IR lookup                              │
│      Semantic → ontology concept lookup + optional verification          │
│      Property → property-directed Z3 (expand only relevant paths)       │
│      Behavioral → verifiability check → Z3 or RuntimeAssumption surface  │
│      Similarity → HNSW k-NN search over embedding index                  │
│                                                                          │
│  5c. RAG Context Injection (for LLM-assisted encoding):                  │
│      → Retrieve top-k relevant Semantic IR facts                         │
│      → Retrieve top-k similar programs + their verified properties       │
│      → Build structured context for LLM                                  │
│                                                                          │
│  5d. LLM Query Translation (if property/behavioral):                     │
│      → LLM with RAG context → Z3 constraint candidate                   │
│      → Grammar-constrained decoding over Z3 expression DSL               │
│                                                                          │
│  5e. Z3 Solving (property-directed, bounded):                            │
│      → Identify relevant paths from PathConditionIndex                   │
│      → Expand only those paths to full SMT                               │
│      → Solve with timeout; return model or UNSAT certificate             │
│                                                                          │
│  5f. CEGIS Loop (if Z3 SAT when UNSAT expected):                         │
│      → Translate Z3 model back to semantic counterexample                │
│      → Feed to LLM with semantic annotation                              │
│      → LLM refines Z3 constraints                                        │
│      → Repeat until UNSAT or max iterations                              │
│                                                                          │
│  Output: Structured answer with provenance + explainability              │
└──────────────────────────────────────────────────────────────────────┘
```

### 11.2 The Answer Structure

Every answer from the system must have this structure:

```python
@dataclass
class QueryAnswer:
    query: str
    verdict: Verdict              # PROVEN / VIOLATED / CONDITIONAL / UNKNOWN
    confidence: float             # 1.0 for PROVEN/VIOLATED, <1.0 for CONDITIONAL
    
    # For PROVEN: the Z3 certificate (UNSAT trace)
    # For VIOLATED: the semantic counterexample
    # For CONDITIONAL: the runtime assumption required
    # For UNKNOWN: the reason (timeout / dynamic property / insufficient facts)
    evidence: Evidence
    
    # Which Semantic IR facts were used to answer this
    provenance: List[SemanticIRRef]
    
    # Which paths in the CFG were relevant
    relevant_paths: List[PathId]
    
    # Human-readable explanation
    explanation: str
    
    # Runtime assumptions that, if violated, would change the verdict
    caveats: List[RuntimeAssumption]
    
    # Performance
    latency_ms: float
    z3_calls: int
    cache_hit: bool
```

---

## Section 12 — Caching and Incremental Reasoning

### 12.1 Three Levels of Caching

**Level 1: Bytecode-level deduplication**

Key: SHA256(bytecode section bytes)
Value: Complete Semantic IR (all three layers) + PathConditionIndex

This handles the common case where the same eBPF program appears in multiple `.o` files (e.g., same Katran version deployed across a cluster).

**Level 2: Z3 formula caching with semantic parameterization**

Key: (semantic_ir_hash, query_template_id, query_parameters)
Value: Z3 result (SAT/UNSAT) + optional model

`semantic_ir_hash` is a hash of the Layer 2 facts (not the raw bytecode). This means: if two programs have identical semantic Layer 2 facts (same protocol accesses, same map structure, same helper pattern), their Z3 query results are reused.

This is a critical optimization: many XDP programs differ only in constants (port numbers, IP addresses). Their Layer 2 facts are identical in structure, differing only in parameter values. The Z3 query can be parameterized and the result reused.

**Level 3: Interpolant cache**

For each pair (path, property), if we have proven that the property holds on the path via Craig interpolation, the interpolant is stored. Future queries that cover the same path can reuse the interpolant rather than re-solving.

### 12.2 Incremental Solving

When a program is updated (e.g., a new version of Katran is deployed), the semantic cache should be updated incrementally:

1. Compute the diff between old and new bytecode at the instruction level
2. Identify which basic blocks changed
3. Recompute Layer 2 semantic facts only for changed blocks
4. Re-verify only neural annotations that depend on changed facts
5. Invalidate Z3 query cache entries only for queries that touched changed paths

This is possible because the Semantic IR is structured hierarchically — changes are local to basic blocks and propagate upward only through explicit dependencies.

---

## Section 13 — Explainability

### 13.1 The Explainability Requirements

A query answer is only useful to a kernel engineer or network operator if it explains **why** the verdict holds, not just **that** it holds. The system must produce explanations at three granularities:

**Granularity 1: Semantic summary (for operators)**
"This program redirects packets to CPUs based on a hash of the destination IP address only (not the full 5-tuple). If traffic is dominated by a single destination (e.g., a DDoS target), all packets will map to one CPU, causing a hotspot."

**Granularity 2: Semantic IR trace (for engineers)**
"CPU selection: `cpu_id = (ipv4.dst_ip * 2654435761) >> 28 & 0x3`
 This is a Fibonacci hash of destination IP only.
 Flow affinity: PARTIAL (src IP not included → reverse-direction packets may differ).
 Queue imbalance risk: HIGH for single-destination traffic patterns."

**Granularity 3: Z3 counterexample (for formal verification)**
"Z3 SAT model: {src_ip=10.0.0.1, dst_ip=192.168.1.1, src_port=1234, dst_port=80, proto=6} → cpu=2; {src_ip=10.0.0.2, dst_ip=192.168.1.1, src_port=5678, dst_port=80, proto=6} → cpu=2. Different 5-tuples, same CPU. No hotspot if traffic varies by src_ip; hotspot if traffic is single src_ip, single dst_ip."

### 13.2 Counterexample Semanticization

The current system surfaces raw Z3 models. The proposed system must semanticize counterexamples through the Semantic IR:

```
Z3 raw model:
  p_r3_v2 = 0xc0a80101
  p_r4_v1 = 0x0a000001
  final_result = 0x2  (XDP_REDIRECT)

Semanticized:
  packet.ipv4.dst_ip = 192.168.1.1 (via PacketAccess annotation)
  packet.ipv4.src_ip = 10.0.0.1 (via PacketAccess annotation)  
  action = XDP_REDIRECT → CPU 2 (via HelperSemantic annotation)
  
  Natural language:
  "Packet from 10.0.0.1 to 192.168.1.1 is redirected to CPU 2.
   The CPU is determined only by the destination IP (192.168.1.1).
   Any packet to 192.168.1.1, regardless of source, goes to CPU 2."
```

---

## Section 14 — Answering Each Query Type from the Original Prompt

Working through the 13 example queries against the proposed architecture:

| Query | Answer Method | Static? | Runtime assumption needed? |
|---|---|---|---|
| "Can this overload a CPU?" | Z3: is cpu_selection constant or monotone? + queue type classification | Partial | Traffic distribution |
| "Does this preserve flow affinity?" | Z3: ∀P1,P2: 5tuple(P1)=5tuple(P2) → cpu(P1)=cpu(P2) | YES (Z3) | cpumap stability |
| "Can this cause packet reordering?" | Z3: ∃P1,P2 same 5-tuple, different CPU | YES (Z3) | RSS symmetry |
| "Is this implementing conntrack?" | Layer3: FlowStateTracking.ConnectionTracking annotation + Z3 verification | YES | LRU not overflowing |
| "Can malformed packets bypass filtering?" | Z3: ∃ packet with malformed headers that reaches PASS | YES (Z3) | Correct header bounds |
| "Does this behave like a load balancer?" | Embedding similarity to known LBs + NF_ROLE annotation | YES (neural+Z3) | None |
| "What runtime assumptions does this depend on?" | Surface all RuntimeAssumption objects in Semantic IR | YES (symbolic) | N/A |
| "Can this create queue imbalance?" | Z3: cpu_selection type → queue distribution analysis | Partial | Traffic distribution |
| "Does this depend on RSS behavior?" | Check if any RuntimeAssumption = RSS_SYMMETRIC | YES (symbolic) | None |
| "Can this violate temporal consistency?" | Z3: concurrent map access analysis | Partial | Concurrency model |
| "Can this trigger verifier edge cases?" | Pattern match against known verifier edge case signatures | YES (symbolic) | None |
| "Can this break under skewed traffic?" | Z3 type of hash + risk model annotation | Partial | Traffic skew model |
| "What hidden assumptions does this NF rely on?" | Full RuntimeAssumption list from Semantic IR | YES (symbolic) | N/A |

---

## Section 15 — Benchmark Design

### 15.1 Required Benchmark Suites

**Benchmark 1: Semantic IR Correctness**
- Corpus: 50 manually annotated XDP programs (ground truth Layer 2/3 facts by expert)
- Metrics: precision/recall of neural semantic annotations before and after Z3 verification
- Baseline: current 9-feature MLP classifier

**Benchmark 2: Query Coverage**
- All 13 query types from the original prompt + the 24 properties from Yaksha-Prashna paper
- Metric: % of queries answered with a definite verdict (PROVEN/VIOLATED/CONDITIONAL) vs. UNKNOWN
- Target: > 80% definite verdicts (vs. current ~30%)

**Benchmark 3: Verification Correctness**
- Ground truth: manually verified properties of known programs (Katran, Cilium, kernel XDP samples)
- Metric: false positive rate (system says PROVEN but property actually fails), false negative rate
- Critical: false positives are catastrophic for a security tool; target FP = 0

**Benchmark 4: Scalability**
- Programs ranging from 50 instructions to 4,000 instructions (current Yaksha-Prashna evaluation range)
- Metrics: Semantic IR extraction time, Z3 encoding time (property-directed), end-to-end query latency
- Target: < 500ms for 95th percentile query on programs up to 500 instructions

**Benchmark 5: Embedding Quality**
- Zero-shot NF classification: train on 4 NF classes, test on held-out programs
- Behavioral similarity: verify that two compilations of the same source embed within ε distance
- Cross-program retrieval: given a query program, does the top-1 retrieved program share all verified properties?

**Benchmark 6: Counterexample Quality**
- For each VIOLATED verdict, evaluate if the counterexample is (a) correct (Z3 guarantee) and (b) semantically meaningful (human evaluation)
- Metric: % of counterexamples that an operator could act on without further explanation

---

## Section 16 — Fundamental Unsolved Research Problems

These are problems the proposed architecture cannot currently solve, and where genuine research is required:

### 16.1 Map Content Abstraction

**Problem**: BPF maps are opaque to static analysis. The most important behavioral questions (does the conntrack table have the right state?) require knowing map contents.

**Current state**: Z3 models maps as unconstrained symbolic arrays. This is sound but maximally imprecise.

**Research direction**: Domain-specific abstract interpretation for BPF maps. Key insight: most BPF maps have structured invariants that can be expressed as abstract domains:
- Conntrack map: entries are 5-tuple → state where state ∈ {NEW, ESTABLISHED, CLOSING}
- Rate limiter map: entries are flow_id → counter where counter ≤ max_entries × bucket_rate
- LPM routing table: entries form a valid prefix-free set

Abstracting these invariants allows symbolic queries like "under all valid conntrack states, does the program correctly pass established flows?" This is a fixpoint problem over the abstract domain.

### 16.2 Concurrent eBPF Semantics

**Problem**: eBPF programs run concurrently on multiple CPUs. The Linux kernel guarantees per-element locking for HASH maps but NOT for LRU maps. Reasoning about concurrent eBPF requires a formal model of the concurrency semantics.

**Research direction**: Extend the Semantic IR with a concurrent execution model using separation logic or rely-guarantee reasoning. The key invariants to formalize:
- Which map operations are linearizable (atomic lookup+update)?
- Which map operations can observe stale data (lockless LRU)?
- What are the memory ordering guarantees (eBPF uses `smp_wmb()` implicitly for some helpers)?

### 16.3 Compositional Verification of NF Chains

**Problem**: XDP programs can be chained via BPF tail calls or dispatcher programs. Reasoning about a chain of N programs requires composing their Semantic IRs. The composition is not simply sequential — the output packet of program 1 becomes the input packet of program 2, but maps may be shared.

**Research direction**: A compositional semantics for eBPF NF chains based on rely-guarantee compositionality. Program 1's guarantee must imply program 2's rely condition.

### 16.4 Ontology Learning from Bytecode Corpora

**Problem**: The behavioral ontology in Section 4 is manually designed. As new NF classes emerge (e.g., eBPF-based SRv6 segment routing, eBPF-based QUIC offload), the ontology must grow. Manual curation is a bottleneck.

**Research direction**: Ontology induction from a corpus of (eBPF program, operator description) pairs using concept clustering over the embedding space. Programs that embed similarly should cluster into ontology nodes. The challenge is ensuring learned concepts are grounded in verifiable properties.

### 16.5 Verifier Semantic Integration

**Problem**: The Linux eBPF verifier enforces its own type system and safety properties. Some programs are accepted by the verifier only because of specific pointer-arithmetic patterns that are hard to reverse-engineer from bytecode. The system should understand verifier semantics to answer "can this trigger verifier edge cases?"

**Research direction**: Model the eBPF verifier's type lattice as a domain in the Semantic IR. Key verifier concepts to formalize:
- PTR_TO_MAP_VALUE and its offset bounds
- Spill/fill tracking for pointer types
- Range tracking for bounded integers
- The scalar evolution analysis for loop bound proofs

---

## Section 17 — The Realistic Implementation Roadmap

### Phase 1 (Weeks 1-6): Build the Semantic IR Layer 2

**Goal**: Replace the 9-feature histogram with a real Layer 2 Semantic IR.

**Deliverables**:
- Protocol field resolver (offset → FieldRef lookup table, covering Ethernet/IP/TCP/UDP)
- PacketAccess extractor (from existing `state.packet_reads`)
- HelperSemantic extractor with SSA def-use tracing for arguments
- BranchSemantic extractor with protocol field annotation
- MapSemantic structural extractor (from BTF + helper call patterns)
- RuntimeAssumption detector (pattern matching: `redirect_map without cpumap fullness check` etc.)

**Complexity**: Moderate. All deterministic. The SSA def-use tracing is the hardest part but the current `z3_encoder.py` already maintains `state.regs` as SSA expressions — tracing them backwards is feasible.

**Key test**: Run on `xdp_redirect_cpu_kern.o` and verify that `bpf_redirect_map(cpumap, r2, 0)` is annotated with: `cpu_selection_expr = f(packet fields)`, `cpu_selection_type = HASH_BASED`, and `RuntimeAssumption(CPUMAP_FULLY_POPULATED)`.

### Phase 2 (Weeks 7-12): Neural Semantic Classifiers

**Goal**: Train MapSemantic classifier and NF role classifier on Layer 2 features.

**Deliverables**:
- Dataset: 100+ XDP programs from kernel samples + Katran + Cilium + L3AF, annotated with ground-truth Layer 2 facts
- MapSemantic classifier: input = (map_type, key_fields_bitmap, access_pattern_vector), output = semantic class
- NF role classifier: input = complete Layer 2 fact set, output = NF role label
- Z3 verification loop for neural annotations (Integration Points 1 and 2 from Section 10)

**Complexity**: Moderate. The dataset construction is the hard part (annotation quality). The models themselves are small classifiers, not large language models.

### Phase 3 (Weeks 13-18): Property-Directed Z3 Encoding

**Goal**: Replace the eager monolithic Z3 encoding with property-directed path-based encoding.

**Deliverables**:
- PathConditionIndex: basic block → entry condition
- Property-directed path selection: given a query template, identify relevant paths
- Z3 encoding of only relevant paths
- Semantic counterexample generation (Z3 model → human-readable via Semantic IR)

**Complexity**: High. Requires significant refactoring of `z3_encoder.py`. The path relevance criterion must be defined per ontology concept.

### Phase 4 (Weeks 19-24): Embedding + Retrieval

**Goal**: Generate semantic embeddings and build retrieval indices.

**Deliverables**:
- Embedding model: per-fact encoders + cross-fact attention + GNN
- Training: contrastive + property-prediction objectives on Phase 1-2 data
- HNSW dense index + semantic fact inverted index
- Retrieval-augmented query answering (RAG context injection for LLM)

**Complexity**: High (model training). The training data from Phase 2 directly feeds this phase.

### Phase 5 (Weeks 25-30): Ontology + Query Routing

**Goal**: Build the behavioral ontology with Z3 templates and the query routing layer.

**Deliverables**:
- Ontology implementation (Python dataclasses with Z3 template methods)
- Query intent classifier (fine-tuned small LLM or structured classifier over intent types)
- Full query routing pipeline
- Answer structure with explainability at 3 granularities

---

## Section 18 — Summary: The 30 Questions Answered Directly

| # | Question | Answer (One Sentence) |
|---|---|---|
| 1 | What should the Semantic IR look like? | Three layers: Structural (deterministic), Semantic-Annotated (symbolic+neural), Intent (neural+Z3-verified), with typed schema and explicit confidence/provenance |
| 2 | Graph, logic, hybrid, or layered? | Layered hybrid: deterministic base, annotated operational semantics in the middle, ontological intent at top |
| 3 | How should symbolic and neural layers interact? | Three integration points: Neural→Symbolic annotation injection, Symbolic→Neural verification/rejection, bidirectional CEGIS with semanticized counterexamples |
| 4 | What represented symbolically vs neurally? | Symbolic: instruction semantics, path conditions, Z3-verifiable properties; Neural: map semantic classification, NF role, behavioral contract prediction |
| 5 | What runtime semantics are impossible statically? | Map contents, RSS behavior, scheduler fairness, NUMA effects, LRU eviction order, concurrent interleaving patterns |
| 6 | How to model temporal behavior? | Three scopes: intra-program (SSA), inter-invocation (concurrent model + map concurrency semantics), NF-chain (XDP dispatcher CFG) |
| 7 | How to model flow affinity and packet ordering? | Z3: ∀P1,P2: 5tuple(P1)=5tuple(P2) → cpu_selection(P1)=cpu_selection(P2); reordering follows from affinity violation |
| 8 | How to model cpumap and scheduler semantics? | Runtime assumption objects (CPUMAP_FULLY_POPULATED, NAPI_FAIR_SCHEDULE) annotated on the Semantic IR; Z3 handles the conditional |
| 9 | How to represent map state evolution? | Abstract interpretation over map-specific domains (conntrack: 5-tuple→state machine; rate limiter: flow→bounded counter) |
| 10 | How to generate semantic embeddings? | Per-fact encoders (64-dim) + cross-fact attention (128-dim) + GNN over CFG (128-dim) → fused 256-dim program embedding |
| 11 | How should semantic retrieval work? | HNSW for similarity; inverted fact index for property lookup; both augmented with Z3-verified property annotations |
| 12 | Retrieval over bytecode, IR, symbolic facts, traces, or embeddings? | Over Semantic IR Layer 2 facts (not raw bytecode); dense embeddings for similarity; inverted index for exact property lookup |
| 13 | How to scale to large programs? | Semantic IR extraction is O(N); Z3 encoding is property-directed (touches only relevant paths); skeletal CFG encoding is always O(N) |
| 14 | How to handle path explosion? | Property-directed symbolic execution: only expand paths relevant to the query property; Craig interpolation for reusable path invariants |
| 15 | What should Z3's role actually be? | Verification of neural annotations, property-directed path analysis, counterexample generation, action determinism checking |
| 16 | What should NOT be encoded into SMT? | Runtime map contents, RSS/scheduler/NUMA behavior, LRU eviction order, NF behavioral contracts (ontological concepts, not logical formulas) |
| 17 | How to support arbitrary NL queries safely? | Intent classification → query routing → ontology template lookup → RAG-grounded LLM translation → CEGIS verification |
| 18 | How should semantic grounding happen? | LLM receives only facts from the Semantic IR (Layer 2 ground truth) as context; cannot hallucinate maps or helpers that don't exist |
| 19 | How should ontology learning happen? | Initially manual; Phase 2+ via concept clustering over embedding space with Z3-verified property alignment |
| 20 | How to integrate verifier semantics? | Model verifier's type lattice (PTR_TO_MAP_VALUE, bounded integers) as a domain in Semantic IR; flag verifier-sensitive patterns |
| 21 | How to remain FAST and PRECISE simultaneously? | Fast via semantic cache (SHA256 key) + property-directed Z3 (relevant paths only); Precise via Z3 formal verification as final arbiter |
| 22 | How should caching and incremental reasoning work? | Three-level cache: bytecode-level (Semantic IR), semantic-level (Z3 results by fact hash), interpolant-level (per-path invariants) |
| 23 | What parts should be precomputed? | Complete Semantic IR, skeletal Z3 path index, semantic embedding, verified static properties |
| 24 | What parts should be demand-driven? | Full Z3 formula expansion for specific paths, CEGIS loop, RAG context retrieval |
| 25 | What architecture minimizes latency while maximizing correctness? | Precompute everything static; demand-drive only query-specific Z3 path expansion; cache at semantic level not bytecode level |
| 26 | How should explainability work? | Three granularities: operator summary → Semantic IR trace → Z3 model; always with provenance (which Layer 2 facts contributed) |
| 27 | How should counterexamples be surfaced? | Z3 model translated back through Semantic IR to named protocol fields + human-readable natural language description |
| 28 | What evaluation benchmarks should exist? | Semantic IR correctness, query coverage, verification FP/FN rate, scalability, embedding quality, counterexample utility |
| 29 | What are the fundamental unsolved research problems? | Map content abstraction, concurrent eBPF semantics, compositional NF chain verification, ontology learning, verifier semantic integration |
| 30 | What is the cleanest end-to-end architecture? | 5-stage pipeline: Structural Extraction → Semantic Annotation → Symbolic Verification → Embedding → Query Processing; with semantic cache across all stages |
