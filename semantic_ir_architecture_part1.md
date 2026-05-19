# Neuro-Symbolic Semantic Reasoning Engine for eBPF: Deep Architectural Redesign
### Part 1 of 3 — Critique, Semantic IR, and Symbolic Reasoning Architecture

---

> **Document scope:** Research-level systems analysis. Not a tutorial. Every claim is grounded in the actual codebase (`z3_encoder.py`, `pipeline.py`, `master_pipeline.py`, `neural_classifier.py`) and the specific semantic gaps documented in the existing research notes.

---

## Section 1 — Honest Diagnosis of the Current System

### 1.1 What the System Actually Is

Reading the code directly, the current system is a **symbolic executor with a shallow neural wrapper**. The architecture is:

```
ELF → Bytecode Decode → Z3State (SSA registers + symbolic arrays)
     → EBPFtoZ3 (recursive If-Then-Else formula)
     → MLP classifier (9 hand-crafted features → 5 role labels)
     → QueryTranslator (regex → Z3 constraints)
     → Solver.check() → SAT/UNSAT
```

The neural component (`MLPClassifier` in `neural_classifier.py`) operates on 9 features:
```
[insn_count, branch_count, map_access_count, redirect_calls,
 drop_ratio, pass_ratio, helper_diversity, packet_read_count,
 unique_offsets]
```

This is not neural semantic understanding. It is **logistic regression on histograms**. The 9 features are structurally opaque: they cannot distinguish between "a firewall that drops non-established TCP" and "a firewall that drops all ICMP" — both have identical histogram signatures.

The Z3 encoder (`z3_encoder.py`) is genuinely sophisticated — it does bitvector-precise SSA encoding with symbolic branching via `If(cond, taken, fallthrough)`. This is real symbolic execution. But it models:

- `bpf_map_lookup_elem` → `Select(symbolic_array, key)` (returns symbolic value)
- `bpf_redirect_map` → `XDP_REDIRECT` constant (loses the CPU target!)
- `bpf_ktime_get_ns` → fresh unconstrained symbolic variable
- All unknown helpers → unconstrained symbolic variables

**Critical flaw**: The Z3 formula is **semantically blind**. `Select(map0, key32)` is not "flow table lookup." `BitVec("prog_helper5_ret", 64)` is not "a monotonically increasing nanosecond timestamp." The symbolic variables are correct but have no semantic identity attached.

### 1.2 Architectural Flaws, Catalogued

| Layer | Flaw | Consequence |
|---|---|---|
| **Neural layer** | 9 histogram features, MLP with 2 hidden layers | Cannot generalize; different NFs with same histograms are indistinguishable |
| **Semantic grounding** | None — SMT formula has no concept of "conntrack" or "affinity" | Queries about NF intent cannot be answered |
| **Query routing** | Regex-based dispatch in `QueryTranslator` | Adding a new query class requires writing a new regex + Z3 encoding by hand |
| **Semantic IR** | Does not exist | Z3 formula and neural features are parallel, disconnected representations |
| **Helper modeling** | `bpf_redirect_map` → constant `XDP_REDIRECT` | Loses CPU selection logic entirely; CPU hotspot queries are unanswerable |
| **Map state** | `Maps = symbolic Array(key → value)` | No distinction between LRU_HASH conntrack vs PERCPU_ARRAY counter vs LPM_TRIE routing |
| **Temporal semantics** | `master_pipeline.py`: `first_time < second_time` over symbolic Z3 NF_SEQ variables | These are fake temporal variables, not grounded in instruction-level ordering |
| **Path explosion** | `EBPFtoZ3._encode_from` recurses unboundedly, then caps at `MAX_DEPTH=500` | Large programs silently return `BitVec("unknown_N", 64)` — wrong, not incomplete |
| **Caching** | None — every query re-encodes the full program | 5-15s overhead per query on large programs |
| **Runtime semantics** | None — RSS behavior, scheduler, NUMA topology are completely absent | "Can this cause CPU hotspots?" is unanswerable by construction |

### 1.3 The Core Semantic Gap (Precisely Stated)

The Z3 formula for `bpf_redirect_map(cpu_map, cpu_id, 0)` is:
```python
self.state.regs[0] = BitVecVal(XDP_REDIRECT, 64)  # line 466, z3_encoder.py
```

This says: "the program returns `XDP_REDIRECT`."

What it does NOT say:
- The CPU target is determined by a hash of packet fields
- The hash function is a variant of RSS
- If all flows hash to one CPU, that CPU will be overloaded
- The CPU selection depends on the cpumap configuration at runtime
- If cpumap has N entries and N < actual CPU count, some CPUs are never used

**The formula is correct. It is not semantic.** Semantic meaning requires:
1. A name for what each symbolic variable *represents* (not just its Z3 identifier)
2. A relationship between symbolic variables and runtime system state
3. An ontology of eBPF behavioral concepts (conntrack, affinity, ordering, etc.)
4. A mapping from instruction patterns to those ontological concepts

This missing layer is the **Semantic Intermediate Representation (Semantic IR)**.

---

## Section 2 — The Semantic IR: Design Specification

### 2.1 Design Principles

The Semantic IR must satisfy five constraints that are in tension with each other:

1. **Symbolic completeness** — Every fact in the Semantic IR must be derivable from, or falsifiable against, the bytecode. No hallucinated facts.
2. **Neural consumability** — The IR must be representable as dense vectors for embedding, retrieval, and similarity.
3. **Z3 injectability** — Every IR node must map to a Z3 constraint or annotation.
4. **Runtime expressiveness** — The IR must be able to express "this fact holds conditionally on runtime state X."
5. **Ontological structure** — IR nodes must be typed members of a concept hierarchy (protocol → IP → IPv4 → TTL), not flat key-value stores.

These constraints eliminate several naive approaches:

- **Pure AST/CFG**: Satisfies (1) but fails (2), (4), (5).
- **Pure embedding vector**: Satisfies (2) but fails (1), (3), (5).
- **Pure Prolog KB**: Satisfies (1), (3), (5) but fails (2) and is hard to extend with (4).
- **Pure knowledge graph**: Satisfies (2), (5) but generating it from bytecode without hallucination is unsolved.

The correct answer is a **layered hybrid IR** with strict separation between what is *statically derivable*, what is *neurally inferred*, and what is *runtime-conditioned*.

### 2.2 The Three-Layer Semantic IR

```
┌──────────────────────────────────────────────────────────────────┐
│  LAYER 3: Intent Layer (Ontological)                              │
│  What network function behavior does this implement?             │
│                                                                  │
│  Entities: NF_Role, Behavioral_Contract, Flow_Policy,           │
│            Temporal_Invariant, Performance_Model                 │
│                                                                  │
│  Source: NEURAL (inferred) + SYMBOLIC (verified)                 │
│  Confidence: explicit per-fact                                   │
│  Z3 mapping: behavioral predicates (conntrack, affinity, ...)    │
└──────────────────────────┬───────────────────────────────────────┘
                           │ grounded in
┌──────────────────────────▼───────────────────────────────────────┐
│  LAYER 2: Semantic Layer (Annotated Operational)                  │
│  What are the named operations and their semantic roles?         │
│                                                                  │
│  Entities: PacketField, MapAccess, HelperCall,                  │
│            BranchCondition, FlowKey, StateMutation               │
│                                                                  │
│  Source: SYMBOLIC (derived from bytecode, Z3-verified)           │
│  Confidence: deterministic                                       │
│  Z3 mapping: annotated Z3 variables                              │
└──────────────────────────┬───────────────────────────────────────┘
                           │ extracted from
┌──────────────────────────▼───────────────────────────────────────┐
│  LAYER 1: Structural Layer (Syntactic)                            │
│  What instructions execute and in what order?                    │
│                                                                  │
│  Entities: Instruction, BasicBlock, CFGEdge,                    │
│            SSARegister, MemoryAccess, HelperID                   │
│                                                                  │
│  Source: DETERMINISTIC (ELF parse + decode)                      │
│  Confidence: 1.0 always                                          │
│  Z3 mapping: direct (current z3_encoder.py)                      │
└──────────────────────────────────────────────────────────────────┘
```

**The key invariant**: Layer 2 facts are only created when they can be grounded in Layer 1 facts. Layer 3 facts are created when they can be grounded in Layer 2 facts AND either (a) verified by Z3 or (b) have explicit confidence < 1.0 with neural provenance.

### 2.3 Layer 2: The Semantic Annotation Schema

This is the most important layer — it is what currently does not exist. Here is its full typed schema:

```python
@dataclass
class SemanticIR:
    program_id: str
    
    # Structural substrate (Layer 1)
    instructions: List[Insn]
    cfg: ControlFlowGraph       # basic blocks + edges
    ssa_form: SSAProgram        # SSA-converted instructions
    
    # ── Semantic Layer (Layer 2) ──────────────────────────────────
    
    # Packet field accesses with protocol annotation
    packet_accesses: List[PacketAccess]
    # Example:
    # PacketAccess(offset=12, size=2, direction=READ,
    #   protocol_layer=ETHERNET, field_name="ethertype",
    #   semantic_role=PROTOCOL_DISCRIMINATOR,
    #   ssa_var="prog_r3_v2", confidence=1.0)
    
    # Map accesses with semantic classification
    map_semantics: List[MapSemantic]
    # Example:
    # MapSemantic(map_id=0, bpf_map_type=LRU_HASH,
    #   key_structure=FIVE_TUPLE, value_structure=STATE_RECORD,
    #   access_pattern=LOOKUP_THEN_CONDITIONAL_DROP,
    #   semantic_class=FLOW_TABLE,        # neural, confidence=0.94
    #   z3_var="prog_map0",               # the Z3 Array variable
    #   confidence=0.94, source=NEURAL)
    
    # Helper call semantics
    helper_semantics: List[HelperSemantic]
    # Example:
    # HelperSemantic(helper_id=51, name="bpf_redirect_map",
    #   call_site_pc=47,
    #   args={
    #     "map": MapRef(map_id=2, semantic_class=CPU_MAP),
    #     "index": SSAExpr("prog_r2_v5"),  # symbolic CPU selection
    #     "flags": 0
    #   },
    #   semantic_role=CPU_REDIRECT,
    #   cpu_selection_expr=SSAExpr("prog_r2_v5"),  # THE KEY MISSING PIECE
    #   confidence=1.0, source=SYMBOLIC)
    
    # Branch conditions with semantic annotation
    branch_semantics: List[BranchSemantic]
    # Example:
    # BranchSemantic(pc=12, condition_ssa="prog_r1_v3 != 0x0800",
    #   semantic_meaning=ETHERTYPE_CHECK,
    #   true_branch_action=DROP,
    #   false_branch_action=CONTINUE,
    #   protocol_field=PacketField(ETHERNET, "ethertype"),
    #   confidence=1.0, source=SYMBOLIC)
    
    # Flow key construction
    flow_key: Optional[FlowKey]
    # Example:
    # FlowKey(components=[
    #   PacketField(IPv4, "src_ip"),
    #   PacketField(IPv4, "dst_ip"),
    #   PacketField(TCP, "src_port"),
    #   PacketField(TCP, "dst_port"),
    #   PacketField(IPv4, "protocol")
    # ], hash_function=SYMMETRIC_JHASH, confidence=0.88, source=NEURAL)
    
    # State mutations (what the program changes)
    state_mutations: List[StateMutation]
    # Example:
    # StateMutation(target=PACKET_FIELD, field=IPv4.dst_ip,
    #   mutation_type=REWRITE, new_value_ssa="prog_r4_v7",
    #   semantic_role=NAT_TRANSLATION, confidence=0.91, source=NEURAL)
    
    # ── Intent Layer (Layer 3) ────────────────────────────────────
    
    # High-level NF role
    nf_role: NFRoleAnnotation
    # Example:
    # NFRoleAnnotation(role=LOAD_BALANCER, sub_role=CONSISTENT_HASH_LB,
    #   confidence=0.96, source=NEURAL, z3_verified=True)
    
    # Behavioral contracts (what properties this NF guarantees)
    behavioral_contracts: List[BehavioralContract]
    # Example:
    # BehavioralContract(contract=FLOW_AFFINITY,
    #   description="Same 5-tuple always maps to same CPU",
    #   confidence=0.89, z3_verified=False,  # runtime-dependent
    #   runtime_assumptions=[RSS_CONSISTENT, CPUMAP_STABLE])
    
    # Runtime assumptions (what must be true for NF to work correctly)
    runtime_assumptions: List[RuntimeAssumption]
    # Example:
    # RuntimeAssumption(assumption=CPUMAP_FULLY_POPULATED,
    #   description="bpf_redirect_map requires all CPU entries populated",
    #   source=SYMBOLIC, falsification_condition=CPUMAP_SPARSE)
    
    # Temporal invariants
    temporal_invariants: List[TemporalInvariant]
    # Example:
    # TemporalInvariant(invariant=ACL_BEFORE_NAT,
    #   description="ACL drop check precedes any address rewriting",
    #   confidence=1.0, z3_verified=True)
```

### 2.4 The Critical New Entities (What the Current System Completely Lacks)

**`FlowKey`**: Reconstructing what constitutes a "flow" in this program. If the program hashes `(src_ip, dst_ip, src_port, dst_port, proto)` → CPU index, then "flow affinity" means "same 5-tuple → same hash → same CPU." This is derivable from:
- Which packet offsets are read before the redirect call
- Whether those offsets match protocol field positions
- Whether they are combined via a hash function (recognizable as XOR + multiply + shift patterns)

**`RuntimeAssumption`**: Facts about the *execution environment* that the eBPF program relies on but cannot verify internally:
- `bpf_redirect_map(cpumap, idx, 0)` silently drops the packet if `cpumap[idx]` is not populated
- `bpf_map_lookup_elem` on an LRU map can evict entries under concurrent load
- `bpf_ktime_get_ns` is not guaranteed monotonic across CPUs without memory barriers

**`TemporalInvariant`**: Within a single eBPF program execution, what ordering relationships hold between semantic operations? This is NOT the same as NF-chain ordering. It is intra-program: "field X is always read before field Y is written."

**`BehavioralContract`**: High-level properties that the program asserts about its own behavior. Some are Z3-verifiable (statically: "non-IPv4 always dropped"). Some are runtime-conditioned (dynamically: "flow affinity holds IF cpumap is stable").

---

## Section 3 — The Extraction Pipeline for the Semantic IR

### 3.1 Layer 1 → Layer 2: Deterministic Symbolic Extraction

This is the part the current system partially does. What it misses:

**Protocol field resolution**: The current encoder records `packet_reads: [{offset: 12, size: 2}]`. It does NOT resolve offset 12 to `ethernet.ethertype`. The complete resolution table is static knowledge (protocol headers are fixed-format). This must be a lookup table embedded in the extraction pipeline.

```python
PROTOCOL_FIELD_MAP = {
    # Ethernet (assumes no VLAN)
    (0,  6, READ):  FieldRef(ETHERNET, "dst_mac"),
    (6,  6, READ):  FieldRef(ETHERNET, "src_mac"),
    (12, 2, READ):  FieldRef(ETHERNET, "ethertype"),
    # IPv4 (after Ethernet: base offset 14)
    (14, 1, READ):  FieldRef(IPv4, "version_ihl"),
    (15, 1, READ):  FieldRef(IPv4, "dscp_ecn"),
    (16, 2, READ):  FieldRef(IPv4, "total_length"),
    (20, 2, READ):  FieldRef(IPv4, "frag_offset"),
    (22, 1, READ):  FieldRef(IPv4, "ttl"),
    (23, 1, READ):  FieldRef(IPv4, "protocol"),
    (26, 4, READ):  FieldRef(IPv4, "src_ip"),
    (30, 4, READ):  FieldRef(IPv4, "dst_ip"),
    # TCP (after IPv4 with no options: base 34)
    (34, 2, READ):  FieldRef(TCP, "src_port"),
    (36, 2, READ):  FieldRef(TCP, "dst_port"),
    (46, 1, READ):  FieldRef(TCP, "flags"),
    # UDP
    (34, 2, READ):  FieldRef(UDP, "src_port"),  # same offset as TCP
    (36, 2, READ):  FieldRef(UDP, "dst_port"),
    # ... etc
}
```

This table is extended dynamically when the eBPF program reads `xdp_md->data` and uses BTF information to resolve struct member offsets.

**Map type semantic inference**: When `bpf_map_lookup_elem` is called on `map_id=0`, the current system records `helper_id=1` and nothing else. The semantic extractor must additionally:

1. Retrieve the map's BTF-declared type (key_size, value_size, max_entries, map_type)
2. Correlate the key construction instructions before the call
3. Determine if the result is used in a conditional branch (lookup-then-drop vs lookup-then-redirect)
4. Classify the map semantically

Steps 1-3 are fully deterministic (structural). Step 4 is a classification problem — neural for unseen patterns, heuristic-rule for known patterns.

**Helper call argument reconstruction**: For `bpf_redirect_map(map_fd, key, flags)`, the arguments are in `r1, r2, r3` at the call site. The current encoder reads these from `state.regs[1..3]` which are symbolic SSA expressions. We need to:
1. Trace `r2` backwards through SSA definitions to find its origin
2. Determine: is `r2` a constant? A hash of packet fields? A lookup result?
3. Annotate with the appropriate semantic: `CONSTANT_CPU`, `HASH_BASED_CPU`, `MAP_LOOKUP_CPU`

This is purely symbolic (SSA def-use chain tracing) and must be done before the Z3 encoding.

### 3.2 Layer 2 → Layer 3: Neural Inference with Symbolic Grounding

The neural models operate on Layer 2 facts, not on raw bytecode. This is the architectural fix the current system needs most. The current MLP operates on histogram features of raw instructions. The proposed neural models operate on structured Semantic IR Layer 2 facts.

**Model 1: MapSemantic Classifier**

Input: `[map_type, key_size, value_size, max_entries, key_field_bitmap, access_pattern_vector, result_use_bitmap]`

The `key_field_bitmap` is a 64-bit vector where bit `i` is set if packet field `i` (from the protocol field map) contributes to the map key. This is rich semantic information absent from the current 9-feature histogram.

Output: `{FLOW_TABLE: 0.94, ROUTING_TABLE: 0.03, RATE_LIMITER: 0.02, CONFIG_STORE: 0.01}`

**Model 2: FlowKey Reconstructor**

This is a sequence model, not a classifier. It reads the SSA def-use chain of `r2` (the key argument to `bpf_redirect_map`) and reconstructs the set of packet fields that contribute to the CPU selection.

Input: SSA def-use chain as a sequence of (opcode, field_annotation) pairs
Output: Set of contributing packet fields + estimated hash function family

This is important because:
- If the flow key is `(src_ip, dst_ip)` → symmetric LB, breaks TCP connection affinity for asymmetric routing
- If the flow key is `(src_ip, dst_ip, src_port, dst_port)` → connection-level affinity, correct for stateful NFs
- If the flow key is `dst_ip` only → destination-only affinity, vulnerable to hotspots from single-destination floods

**Model 3: BehavioralContract Predictor**

Input: Complete Layer 2 semantic facts (PacketAccesses + MapSemantics + HelperSemantics + BranchSemantics)
Output: Predicted behavioral contracts with confidence scores

The behavioral contracts form a fixed ontology (described in Section 4). The predictor is a multi-label classifier over this ontology.

### 3.3 What Can NEVER Be Extracted Statically

This must be stated precisely, not hand-waved:

| Property | Why Statically Impossible | What Can Be Done Instead |
|---|---|---|
| **Map contents at runtime** | BPF maps are external state; static analysis sees only access patterns | Model as universally quantified: "for ALL possible map states, does property hold?" |
| **RSS behavior** | RSS hash function and indirection table are NIC-specific | Model as runtime assumption; flag queries that depend on it |
| **Scheduler fairness** | NAPI polling + softirq scheduling is OS-level | Model as probabilistic runtime assumption with known failure modes |
| **NUMA effects** | Memory access latency depends on physical topology | Flag as topology-sensitive; require deployment annotation |
| **LRU eviction order** | LRU maps evict "least recently used" — which entry depends on traffic pattern | Model as non-deterministic: any entry may be evicted |
| **Concurrent map access** | BPF programs run in parallel; map operations are not transactional | Use concurrent semantics: model as interleaved execution |
| **bpf_ktime_get_ns monotonicity** | On multi-socket systems, TSC is not globally monotonic without sync | Flag as CPU-local timestamp; warn if used for cross-CPU ordering |
| **cpumap population** | Whether cpumap[i] has a registered CPU is a runtime fact | Model as: "if cpumap fully populated, then..." |

---

## Section 4 — The Behavioral Ontology

### 4.1 Why an Ontology Is Required

Without an ontology, "does this preserve flow affinity?" cannot be answered. "Flow affinity" is a semantic concept with a precise definition that the system must know:

> **Flow affinity**: For any two packets P1, P2 with identical 5-tuple (src_ip, dst_ip, src_port, dst_port, proto), the program assigns them to the same processing unit (CPU, queue, or backend server).

This definition has:
- A quantification scope ("any two packets")
- A key definition ("identical 5-tuple")
- A target resource ("same processing unit")
- An implicit temporal scope ("within a stable system state")

The ontology encodes these definitions formally so that:
1. The query engine can match user NL queries to ontology concepts
2. The Z3 encoder can generate constraints that test the definition
3. The retrieval system can find programs that implement the same concept

### 4.2 The Core Ontology (Abridged)

```
NetworkFunctionConcept
├── PacketDisposition
│   ├── Drop (XDP_DROP)
│   ├── Pass (XDP_PASS)
│   ├── Redirect (XDP_REDIRECT → ifindex)
│   └── CPURedirect (bpf_redirect_map → cpu_id)
│
├── FlowBehavior
│   ├── FlowAffinity
│   │   ├── PerFlowAffinity (5-tuple → same CPU)
│   │   ├── PerSourceAffinity (src_ip → same CPU)
│   │   └── PerDestAffinity (dst_ip → same CPU)
│   ├── FlowStateTracking
│   │   ├── ConnectionTracking (5-tuple state machine)
│   │   ├── SessionTracking (application-layer session)
│   │   └── PacketCountTracking (per-flow counter)
│   └── FlowOrdering
│       ├── IntraFlowOrdering (within-flow packet order)
│       └── InterFlowFairness (across-flow resource allocation)
│
├── ResourceBehavior
│   ├── CPUBehavior
│   │   ├── CPUHotspot (imbalanced CPU load)
│   │   ├── CPUFairness (balanced CPU load)
│   │   └── CPUAffinity (packet→CPU mapping stability)
│   ├── MemoryBehavior
│   │   ├── MapOverflow (map at max_entries)
│   │   ├── LRUEviction (LRU map under pressure)
│   │   └── PercpuIsolation (per-CPU map semantics)
│   └── QueueBehavior
│       ├── QueueFairness (balanced queue depth)
│       ├── QueueHotspot (skewed queue depth)
│       └── HOLBlocking (head-of-line blocking risk)
│
├── SecurityBehavior
│   ├── FilteringCompleteness (no packet class bypasses filter)
│   ├── FilteringCorrectness (only intended packets are dropped)
│   ├── SpoofingResistance (IP source validation)
│   └── AmplificationRisk (small input → large state)
│
├── ProtocolBehavior
│   ├── IPv4Handling
│   ├── IPv6Handling
│   ├── TCPHandling (flag-sensitive processing)
│   ├── UDPHandling
│   └── VLANHandling
│
└── CompositionBehavior
    ├── TemporalOrdering (ACL before NAT)
    ├── ReadAfterWrite (WAR dependency)
    ├── WriteAfterWrite (WAW conflict)
    └── ReadAfterRead (benign sharing)
```

### 4.3 Ontology-to-Z3 Mapping

Each leaf concept in the ontology has:
1. A **Z3 encoding template** — how to express it as constraints given a Semantic IR
2. A **verifiability class** — Static (Z3-provable), Conditional (provable given runtime assumption), or Dynamic (unprovable statically)

**Example: `FlowAffinity.PerFlowAffinity`**

```
Z3 Template:
  ∀ P1, P2:
    five_tuple(P1) = five_tuple(P2) →
    cpu_selection(P1) = cpu_selection(P2)

Where:
  five_tuple(P) = (P.src_ip, P.dst_ip, P.src_port, P.dst_port, P.proto)
  cpu_selection(P) = the Z3 expression for r2 at bpf_redirect_map call site

Verifiability: CONDITIONAL
  Condition: hash function is deterministic (it always is for eBPF)
  Runtime assumption: cpumap indices are stable (cannot verify statically)
  
Z3 Encoding:
  P1_5t = (Extract from symbolic packet 1 at offsets [26:30, 30:34, 34:36, 36:38, 23])
  P2_5t = (Extract from symbolic packet 2 at offsets same)
  P1_cpu = <traced SSA expression for r2 at redirect_map call, packet=P1>
  P2_cpu = <traced SSA expression for r2 at redirect_map call, packet=P2>
  
  Solver.add(P1_5t == P2_5t)     # same 5-tuple
  Solver.add(P1_cpu != P2_cpu)   # but different CPU
  
  If UNSAT: affinity holds
  If SAT: counterexample shows which field difference breaks affinity
```

**Example: `ResourceBehavior.CPUHotspot`**

```
Z3 Template:
  ∃ traffic_distribution D such that:
    ∃ CPU c: E[packets assigned to c | D] >> E[packets assigned to c' | D] for all c' ≠ c

Verifiability: DYNAMIC (requires probabilistic traffic model)

What CAN be verified statically:
  - If cpu_selection(P) = constant → ALWAYS hotspot (one CPU gets everything)
  - If cpu_selection(P) depends only on dst_ip → hotspot if traffic is single-destination
  - If cpu_selection(P) is a function of full 5-tuple → low hotspot risk for diverse traffic

Z3 Encoding for "is cpu_selection constant?":
  P1, P2 = two arbitrary symbolic packets
  Solver.add(P1_cpu != P2_cpu)  # ask: can two packets go to different CPUs?
  If UNSAT: cpu_selection is constant → definite hotspot
  If SAT: cpu_selection varies → hotspot depends on traffic distribution
```

This is the precise way in which the ontology guides Z3 to ask the *right* questions.
