# Neuro-Symbolic Semantic Reasoning Engine for eBPF: Deep Architectural Redesign
### Part 2 of 3 — Neural Semantics, Retrieval, Z3's Correct Role, Runtime Modeling

---

## Section 5 — Semantic Embeddings: What Should Be Embedded and How

### 5.1 The Wrong Way to Embed eBPF Programs

The current system embeds 9 histogram features. Prior CLAP-style work embeds raw bytecode token sequences. Both are wrong for this problem domain for different reasons:

**Histogram features** collapse all structural information. Two programs with identical histograms but completely different control-flow structure (a firewall with stateful tracking vs. a policer with a counter) become identical vectors.

**Raw bytecode token embeddings** treat `0x61 0x12 0x0c 0x00` (LDX r1, [r2+12]) as a token sequence. This encoding has no concept that offset 12 is the Ethernet ethertype field. Without semantic grounding, the model must learn protocol field positions from training data — a massive, brittle inductive bias.

### 5.2 The Correct Embedding Target: Semantic IR Layer 2

Embeddings should be generated from **Semantic IR Layer 2 facts**, not from raw bytecode. This is because:

1. Layer 2 facts are already symbolic — they have named protocol fields, named map roles, named helper semantics
2. Layer 2 is much shorter than bytecode (a 200-instruction program becomes ~20-40 Layer 2 facts)
3. Layer 2 is compositional — embeddings of sub-facts can be composed into program-level embeddings
4. Layer 2 is stable under compilation variation — the same program compiled with different LLVM flags produces different bytecode but the same Layer 2 facts (protocol accesses, map usage patterns, control flow semantics)

### 5.3 The Embedding Architecture

**Step 1: Encode individual Semantic IR facts as dense vectors**

Each fact type has its own encoder:

```
PacketAccess → encode(protocol_layer, field_name, direction, semantic_role)
              → 64-dim dense vector via learned embedding table

MapSemantic  → encode(map_type, key_structure, value_structure,
                       access_pattern, semantic_class)
              → 64-dim dense vector

HelperSemantic → encode(helper_name, semantic_role, cpu_selection_type)
               → 64-dim dense vector

BranchSemantic → encode(protocol_field, comparison_op, semantic_meaning,
                         true_action, false_action)
               → 64-dim dense vector
```

These are shallow embedding lookups over categorical features, not transformers. The vocabulary is small and closed (known protocol fields, known helper names, known semantic roles from the ontology).

**Step 2: Cross-fact attention over the full Semantic IR**

A small transformer (4 heads, 2 layers, 128-dim) performs cross-fact attention. This captures:
- "If a program reads both TCP flags AND has an LRU map, it's likely stateful"
- "If redirect_map is called with a hash of 5-tuple, flow affinity exists"
- "If TTL decrement occurs before redirect, this is a router"

The attention is over the *set* of facts (not a sequence), using a set-based positional encoding that is permutation-invariant (fact ordering should not matter).

**Step 3: Graph-augmented pooling over CFG structure**

The CFG provides structural context that the attention layer cannot capture: which facts appear on which paths, which branches are taken more frequently (estimated from back-edge structure), which facts are in loops.

A 2-layer GNN (Graph Isomorphism Network) operates over the CFG where:
- Nodes = basic blocks, node features = aggregated Semantic IR facts for that block
- Edges = CFG edges (with type: conditional/unconditional/call/return)
- Output = per-node embeddings

The GNN output is pooled with a learned graph-level readout (sum of transformed node vectors, following GIN paper).

**Step 4: Fusion**

```
z_semantic = Attention(Semantic IR facts)         # 128-dim
z_structural = GNN(CFG + basic block facts)       # 128-dim
z_fused = MLP([z_semantic ‖ z_structural])        # 256-dim program embedding
```

This 256-dim vector is the program's semantic embedding. It is stored in the semantic cache after first computation.

### 5.4 Training the Embedding Model

**The training signal problem**: We cannot train with arbitrary (program, description) pairs because descriptions may hallucinate semantics. The supervision must come from verified Layer 2 facts.

**Proposed training objectives (in order of importance)**:

1. **Semantic IR reconstruction loss**: Given only the embedding, can we recover the set of Layer 2 semantic facts? This is a multi-label prediction loss over the ontology vocabulary. This ensures the embedding is information-dense about actual semantics.

2. **Contrastive pairing via CFG-NC equivalence**: Two programs are "semantically equivalent" if they produce identical Semantic IR Layer 2 facts (modulo register naming and SSA versioning). These form positive pairs. Programs with different Layer 2 facts form negatives. Use InfoNCE with these pairs.

3. **Property-prediction loss**: Given the embedding, predict which behavioral contracts hold (from the ontology in Section 4). This is multi-label binary classification over ~30 behavioral properties. Critically, **only use Z3-verified properties** as ground truth — never neural annotations alone.

4. **Bytecode variant invariance**: Same semantic program, different compilation artifacts. LLVM `-O0` vs `-O2` of the same source should embed identically. This is a contrastive term that penalizes distance between variants.

**The dataset**: The training corpus must be the collection of all open-source XDP/TC programs (Katran, Cilium, Suricata, kernel samples, L3AF marketplace), compiled with multiple LLVM flags, with Layer 2 Semantic IR extracted and Z3-verified properties computed. Estimated size: ~500 unique program semantics × 6 compilation variants = 3,000 training instances. This is small but the embedding space is low-dimensional relative to the supervision signal.

---

## Section 6 — Semantic Retrieval: Architecture and Query Routing

### 6.1 What Retrieval Is For

Retrieval in this system serves three distinct purposes:

1. **Semantic similarity search**: "Find programs that behave like this one" → retrieve by embedding distance
2. **Property-based lookup**: "Find all programs that implement conntrack" → retrieve by Layer 3 fact index
3. **Counterexample seeding**: "Find a program similar to this where property P fails" → retrieve candidates for Z3-guided comparison
4. **RAG context injection**: When answering an NL query, retrieve relevant Semantic IR facts from a corpus to ground the LLM's query translation

### 6.2 The Retrieval Index Architecture

The retrieval system maintains three parallel indices:

```
┌─────────────────────────────────────────────────────────┐
│  Index 1: Dense Embedding Index (HNSW)                   │
│  Key: program_id                                         │
│  Value: 256-dim semantic embedding                       │
│  Query: k-NN search, cosine similarity                   │
│  Use: similarity queries, clustering, RAG seed retrieval  │
└─────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────┐
│  Index 2: Semantic Fact Index (Inverted)                 │
│  Key: (fact_type, fact_value) e.g., (NF_ROLE, FIREWALL) │
│  Value: list of program_ids + confidence                 │
│  Query: exact or range lookup                            │
│  Use: property-based queries, filtering before dense search │
└─────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────┐
│  Index 3: Z3 Formula Cache (Hash Map)                    │
│  Key: SHA256(bytecode section)                           │
│  Value: (Z3 formula, Semantic IR, verified properties)   │
│  Query: exact hash match                                 │
│  Use: deduplication, incremental solving, caching        │
└─────────────────────────────────────────────────────────┘
```

### 6.3 Query Routing: What Goes Where

The query routing layer is the interface between NL queries and the reasoning subsystems. This is where the current system is most broken: `QueryTranslator` uses regex matching against a fixed set of query templates. The proposed system routes queries based on **semantic type classification**, not regex.

```
NL Query
   │
   ▼
Query Intent Classifier (small LLM or fine-tuned classifier)
   │
   ├── STRUCTURAL query → Semantic IR Layer 1/2 lookup
   │   "How many branches?" "What fields are read?"
   │   → Answer directly from Semantic IR (no Z3 needed)
   │
   ├── SEMANTIC query → Ontology concept lookup + optional Z3
   │   "Is this a firewall?" "Does it track connections?"
   │   → Look up Layer 3 facts; if confidence < threshold, verify with Z3
   │
   ├── PROPERTY query → Z3 verification via ontology template
   │   "Does it drop non-IPv4?" "Is TTL checked?"
   │   → Retrieve Z3 template for property; encode + solve
   │
   ├── BEHAVIORAL query → Conditional Z3 + runtime assumption check
   │   "Can this cause CPU hotspot?" "Does it preserve affinity?"
   │   → Z3 for static conditions + runtime assumption annotation
   │
   ├── SIMILARITY query → Dense retrieval
   │   "Does this behave like Katran?" "Find similar programs"
   │   → Embedding similarity search
   │
   └── COMPOSITIONAL query → Multi-program Z3 + dependency analysis
       "Can this break if placed after a NAT?"
       → Cross-program Semantic IR composition + Z3 chain analysis
```

### 6.4 The RAG Layer: Grounding LLM Query Translation

The LLM (used for NL → Z3 constraint translation) is prone to hallucination. The grounding mechanism works as follows:

1. **Encode the NL query** using the text encoder (same one used for embedding)
2. **Retrieve top-k Semantic IR facts** from the current program most relevant to the query
3. **Retrieve top-k similar programs** from the corpus, along with their verified properties
4. **Inject both into the LLM context** as structured facts

```
Context: [Program semantic facts]
  - Reads: ethernet.ethertype, ipv4.ttl, ipv4.dst_ip
  - Map 0: LRU_HASH, key=5-tuple, class=FLOW_TABLE (Z3-verified)
  - Helper: bpf_redirect_map(cpumap, hash(5-tuple), 0)
  - Verified: non-IPv4 always dropped, TTL=0 always dropped

Similar programs: [top-3 retrieved]
  - Katran (similarity=0.94): LOAD_BALANCER, FLOW_AFFINITY verified
  - xdp_router (similarity=0.71): ROUTER, no conntrack

Query: "Does this preserve flow affinity?"

LLM output (constrained by context):
  Z3 encoding: ∀P1,P2: five_tuple(P1)=five_tuple(P2) → hash(P1)=hash(P2)
  Requires runtime assumption: cpumap stable
```

The LLM **cannot hallucinate** a map type or helper that isn't in the context. The retrieved facts are ground truth from the Semantic IR.

---

## Section 7 — Z3's Correct Role: What to Encode and What NOT to Encode

### 7.1 Z3 Should Encode

The Z3 encoder should remain responsible for exactly what it is mathematically equipped for:

| What to Encode | Why Z3 Is Correct Here |
|---|---|
| Packet field implication chains | "if eth.ethertype ≠ 0x0800 then return XDP_DROP" — pure bitvector arithmetic |
| Branch reachability | "can a packet reach instruction 47?" — path condition accumulation |
| Register data flow | "what value is in r3 when we call bpf_redirect_map?" — SSA + bitvector |
| Cross-field consistency | "if proto=17 (UDP), is src_port ever read?" — symbolic execution |
| Action determinism | "is there any packet that neither drops nor passes?" — conflict detection |
| 5-tuple hash injectivity | "can two packets with different 5-tuples hash to the same CPU?" — arithmetic |
| Map access conditions | "under what conditions is map_update_elem called?" — path conditions |
| Temporal within-program ordering | "is field X always read before it's written?" — SSA def-use |

### 7.2 Z3 Should NOT Encode

This is the critical list that the current system violates:

| What NOT to Encode | Why Z3 Is Wrong Here | Alternative |
|---|---|---|
| **Runtime map contents** | Map state is external; Z3 models it as unconstrained symbolic array, making all map-dependent queries trivially satisfiable | Model as universal quantification over all possible map states; use separate abstraction for known invariants |
| **RSS behavior** | RSS hash function is NIC firmware; Z3 cannot model it | Model as runtime assumption annotation on the Semantic IR |
| **CPU scheduling fairness** | NAPI scheduling is a probabilistic OS property | Model as probabilistic annotation (not Z3) |
| **LRU eviction order** | Which entry gets evicted is traffic-pattern-dependent | Model as non-deterministic: Z3 should allow any entry to be evicted |
| **bpf_ktime_get_ns global monotonicity** | Cross-CPU TSC inconsistency is hardware-specific | Flag as runtime assumption in Semantic IR |
| **NF behavioral contracts** | "This is a load balancer" is not a Z3-expressible property; it's an ontological classification | Neural classification + ontology matching, then Z3 verifies specific sub-properties |
| **"Can this overload a CPU?"** (in general) | CPU load is traffic-distribution-dependent | Split: (a) Z3 checks if CPU selection can be constant → if yes, hotspot risk is definite; (b) Otherwise, annotate as traffic-dependent |

### 7.3 The Z3 Query Encoding Protocol (Corrected)

Every query that reaches Z3 must:

1. **Come from the ontology**, not from regex matching. The query `"Can this overload a CPU?"` maps to ontology concept `ResourceBehavior.CPUHotspot`, which has a registered Z3 template (Section 4.3).

2. **Be parameterized by the Semantic IR**, not directly by the formula. The template says: "create symbolic packets P1, P2; get cpu_selection expressions from `HelperSemantic.bpf_redirect_map.cpu_selection_expr`; check if they can be equal for different 5-tuples." The template does not know the concrete Z3 variables — those come from the Semantic IR Layer 2.

3. **Declare its verifiability class** (Static/Conditional/Dynamic) before encoding. If it's Dynamic, Z3 is not invoked; instead, the runtime assumption is surfaced.

4. **Have a bounded timeout** with a meaningful partial result. Current system uses `s.set("timeout", 8000)` and returns `UNKNOWN` on timeout. Proposed: on timeout, return the current partial model (the longest satisfying path found so far) with confidence annotation.

---

## Section 8 — Path Explosion: The Right Engineering Solution

### 8.1 Why the Current Approach Fails at Scale

The current `_encode_from` in `z3_encoder.py` builds the entire program as one nested `If(cond, taken, fallthrough)` expression. For a program with N branches, this creates a Z3 expression with up to 2^N leaves. With `MAX_DEPTH=500`, the system silently substitutes `BitVec("unknown_N", 64)` for entire sub-trees — meaning large programs have **quietly wrong formulas**.

### 8.2 The Correct Solution: Demand-Driven Path Merging with Lazy Expansion

Replace the eager recursive encoding with three-stage demand-driven analysis:

**Stage A: Skeletal encoding (always done, O(N))**

Encode only the control-flow structure: which basic blocks exist, what are their entry/exit conditions, what are the terminal actions (DROP/PASS/REDIRECT). Do NOT expand into full bitvector arithmetic.

Result: A CFG annotated with symbolic path conditions. Each path from entry to exit is represented as a conjunction of branch conditions.

This is O(N) time and always succeeds regardless of program size.

**Stage B: Property-directed symbolic execution (demand-driven)**

When a Z3 query arrives with target property P:

1. Identify which paths are *relevant* to P (paths that reach a terminal action relevant to P, or paths that touch the Semantic IR facts involved in P).
2. Encode **only those paths** into full bitvector SMT formulas.
3. Solve.

For most properties, only a small subset of paths are relevant. A query about "is TTL=0 always dropped?" only needs the paths that either (a) check TTL and drop, or (b) don't check TTL and pass/redirect. Not all 2^N paths.

**Stage C: Interpolant-based path merging (for repeated queries)**

When multiple queries touch the same paths, use Craig interpolation to extract reusable path invariants. These invariants are stored in the semantic cache and do not need to be recomputed.

### 8.3 Loop Handling

eBPF programs have a bounded iteration count guaranteed by the verifier (no unbounded loops since Linux 5.3 with BPF bounded loops). This means:
- Back edges always have a bounded trip count annotation in the BTF
- The Z3 encoder can unroll loops by the BTF-declared bound
- For programs without BTF, use widening: abstract the loop body as a fixed-point relation

---

## Section 9 — Runtime Semantics: Modeling What Cannot Be Statically Known

### 9.1 The Runtime Assumption Graph

Runtime assumptions must be first-class objects in the Semantic IR, not silently omitted. Every runtime assumption has:

```python
@dataclass
class RuntimeAssumption:
    name: str                           # "CPUMAP_FULLY_POPULATED"
    description: str                    # Human-readable
    condition: str                      # Formal condition string
    affected_properties: List[str]      # Which behavioral contracts depend on this
    failure_mode: str                   # What happens if assumption is violated
    verifiable_at_deploy: bool          # Can this be checked at deployment time?
    runtime_detection: str              # How to detect violation at runtime
```

**Catalog of eBPF-specific runtime assumptions**:

| Assumption | Affected Properties | Failure Mode |
|---|---|---|
| `CPUMAP_FULLY_POPULATED` | FlowAffinity, CPUFairness | Packets silently dropped when targeting unpopulated CPU |
| `RSS_SYMMETRIC` | IntraFlowOrdering (for reverse flows) | Reverse-direction packets may go to different CPU |
| `LRU_MAP_NOPRESSURE` | ConnectionTracking correctness | Active connections evicted, treated as new flows |
| `PACKET_MONOLITHIC` | PacketAccess correctness | Fragmented packets have wrong field values at fixed offsets |
| `TSC_GLOBAL_MONOTONIC` | Temporal invariants using ktime | Timestamps non-monotonic across NUMA nodes |
| `PERCPU_COUNTER_ACCURATE` | RateLimiting correctness | Per-CPU counters sum ≠ actual packet count |
| `NAPI_FAIR_SCHEDULE` | CPUFairness | One NIC can starve softirq budget on a CPU |

### 9.2 Temporal Behavior Modeling

Temporal behavior in eBPF programs has two distinct scopes that are currently conflated in the existing system:

**Scope 1: Intra-program temporal ordering** (instruction-level, fully static)

Within a single XDP program invocation, instructions execute sequentially (no concurrency). The SSA form already captures intra-program ordering precisely. Temporal queries like "is field X read before it's written?" are answered by SSA def-use chain analysis — no Z3 needed.

**Scope 2: Inter-invocation temporal behavior** (program-to-program, partially static)

Across separate packet invocations, BPF programs may share state via maps. This creates temporal dependencies:
- Invocation N updates conntrack state → invocation N+1 reads it
- If invocations N and N+1 run concurrently on different CPUs, is the state consistent?

This scope requires a **concurrent execution model**, not just SSA. The correct abstraction is:

```
Concurrent Semantic Model:
  - Each CPU has an independent SSA execution trace
  - Shared maps are annotated with their concurrency semantics:
    - BPF_MAP_TYPE_HASH: linearizable (per-element spinlock)
    - BPF_MAP_TYPE_LRU_HASH: eventually consistent (lockless LRU)
    - BPF_MAP_TYPE_PERCPU_ARRAY: CPU-isolated (no sharing)
    - BPF_MAP_TYPE_QUEUE: FIFO with atomic pop (lock-free)
  - Z3 can reason about single-invocation consistency
  - Concurrent properties require a separate model (TLA+ or separation logic)
```

**Scope 3: NF-chain temporal ordering** (inter-program, partially static)

When multiple XDP programs are chained (using BPF tail calls or XDP program chaining), the relative execution order matters. The existing system's `NF_SEQ` temporal variables are correct conceptually but ungrounded — they are Z3 variables without attachment to actual instruction ordering.

The correct approach: extract NF ordering from the XDP dispatcher program's control flow, not from abstract time variables.

### 9.3 Flow Affinity and Packet Reordering

**Flow affinity** (Section 4.2) is partially statically provable:
- The hash function in the eBPF program is deterministic → same 5-tuple always hashes to same index → Z3-provable
- Whether that index maps to the same CPU is runtime-dependent → runtime assumption

**Packet reordering** is subtler:

Within a single CPU, packets are processed in FIFO order by NAPI. No reordering possible.

Across CPUs, if two packets of the same flow are processed by different CPUs (because flow affinity is broken), reordering is possible. The question "Can this cause packet reordering?" decomposes into:

1. **Static**: Can two packets of the same flow be assigned to different CPUs?
   - Z3: ∃ P1, P2 with same 5-tuple but different cpu_selection(P1) ≠ cpu_selection(P2)
   - If SAT: reordering is possible → explain why affinity is broken
   - If UNSAT: no reordering (within this program's control)

2. **Runtime-conditioned**: Is the RSS indirection table stable?
   - If RSS hardware is used upstream → affinity depends on NIC configuration
   - Annotate as `RUNTIME_ASSUMPTION: RSS_SYMMETRIC`

### 9.4 Queue Semantics

Queue semantics are the most complex static reasoning target. The current system has zero queue semantic modeling. Here is what can and cannot be statically determined:

**Statically determinable**:
- Which queue (cpumap index) a packet is assigned to → Z3 via cpu_selection expression
- Whether the queue assignment is a function of (src_ip only), (dst_ip only), (5-tuple) → affects distribution properties
- Whether the assignment can produce a constant (all traffic → one queue) → definite imbalance

**Not statically determinable** (requires traffic model):
- Expected queue depth under a given traffic distribution
- Probability of queue overflow given arrival rate λ
- Expected waiting time (requires queueing theory: M/M/1, etc.)

**The correct engineering answer**: For queue semantic questions, the system should:
1. Run Z3 to determine the *type* of queue assignment (constant / src-only / dst-only / 5-tuple / other)
2. Map the type to a known risk model from queueing theory
3. Surface the risk with the traffic distribution assumption explicit

```
Query: "Can this create queue imbalance?"
Analysis:
  cpu_selection(P) = hash(P.dst_ip) & 0x3  # Z3-derived
  Type: DESTINATION_ONLY_HASH
  Risk: HIGH if traffic is dominated by few destination IPs
        LOW if destination IPs are uniformly distributed
  
  Static verdict: CONDITIONALLY IMBALANCED
  Condition: "Imbalanced if traffic is destination-skewed"
  Runtime signal: "Monitor queue depths per CPU; alert if ratio > 3:1"
```

---

## Section 10 — The Neuro-Symbolic Interaction Protocol

### 10.1 Three Integration Points (Precisely Defined)

The existing system documentation vaguely says "neural proposes, symbolic verifies." This section defines the interaction protocol precisely.

**Integration Point 1: Neural → Symbolic (Semantic Annotation Generation)**

Neural models generate Layer 3 semantic annotations with confidence scores. These are injected into the Semantic IR as "pending verification" facts.

```
Input:  Semantic IR Layer 2 (deterministic, ground truth)
Neural: MapSemantic classifier → {FLOW_TABLE: 0.94, ...}
Output: SemanticIR.map_semantics[0].semantic_class = FLOW_TABLE
        SemanticIR.map_semantics[0].confidence = 0.94
        SemanticIR.map_semantics[0].source = NEURAL
        SemanticIR.map_semantics[0].z3_verified = False   ← pending
```

**Integration Point 2: Symbolic → Neural (Verification and Correction)**

Z3 is used to verify or reject neural annotations. The Z3 query is generated from the annotation's ontological definition.

```
Input:  SemanticIR.map_semantics[0].semantic_class = FLOW_TABLE (neural, unverified)
Ontology: FLOW_TABLE is defined as:
  - map_lookup result controls DROP/PASS action
  - map_update is called (new connections inserted)
  - NULL result → DROP
Z3 checks these three conditions against the symbolic formula.
If all SAT/UNSAT as expected:
  SemanticIR.map_semantics[0].z3_verified = True
  SemanticIR.map_semantics[0].confidence = 1.0  ← now certain
Else:
  SemanticIR.map_semantics[0].semantic_class = UNKNOWN
  Trigger: ask neural model for second-best prediction
  Loop until Z3 verifies or confidence falls below threshold
```

**Integration Point 3: Neural ↔ Symbolic (CEGIS for Query Translation)**

When the LLM translates an NL query to Z3 constraints and Z3 finds a counterexample, the counterexample is fed back to the LLM for refinement.

The critical fix vs. the current system: The CEGIS loop feeds back **semantically annotated counterexamples**, not raw Z3 models.

Current (broken):
```
Z3 model: {r3_v2: 0x0806, r1_v0: 0x1, ...}
LLM sees: raw register values → cannot interpret
```

Proposed (correct):
```
Z3 model translated back through Semantic IR:
{
  "packet.ethernet.ethertype": "0x0806 (ARP)",
  "packet.ipv4.ttl": None (not present in ARP packet),
  "program_action": "XDP_PASS",
  "violated_property": "non-IPv4 packets should be dropped"
}
LLM sees: "Counterexample: ARP packet (ethertype=0x0806) was passed.
           Your constraint only checked for IPv4 (0x0800), not ARP."
```

The LLM can now correct the Z3 encoding meaningfully.

### 10.2 The Confidence Propagation Rule

Every fact in the Semantic IR has a confidence score and a provenance tag. The confidence propagation rule is:

```
If fact A is derived from fact B:
  confidence(A) ≤ confidence(B)

If fact A is derived from neural model:
  confidence(A) = neural_output_probability (before Z3 verification)
  confidence(A) = 1.0 after Z3 verification (binary)
  confidence(A) = 0.0 if Z3 rejects the annotation

If fact A is a runtime assumption:
  confidence(A) is NOT a probability — it is a BOOLEAN conditioned on runtime state
  It must be annotated as CONDITIONAL, not as a probability
```

**The critical rule**: Probabilistic confidence NEVER appears in a final answer to a user query. Every answer must either be:
- **PROVEN** (Z3 UNSAT for the negation): certain
- **VIOLATED** (Z3 SAT with counterexample): certain with witness
- **CONDITIONAL** (Z3 UNSAT under runtime assumption R): "Yes, IF R holds"
- **UNKNOWN** (Z3 timeout or dynamic property): surface the reason explicitly

The current system's `"holds": True/False` with no confidence annotation is correct for binary verdicts but fails for conditional ones.
