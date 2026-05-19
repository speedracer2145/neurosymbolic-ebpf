# The General-Purpose eBPF Query System: A Neurosymbolic Architecture for Arbitrary Queries

> **The real problem:** We don't want to hardcode support for specific queries. We want a system where ANY question about eBPF bytecode can be asked and answered correctly. `queries.xlsx` contains examples — the system must generalize beyond them.

---

## 1. Why the Current Approach Fails for Arbitrary Queries

### The Fundamental Limitation of Pre-Computed Facts

Yaksha-Prashna v1 works like this:
```
Bytecode → [Extract ALL facts upfront] → Fixed Fact Database → [Query the facts]
```

The problem: **you can only query what you extracted.** If the static analyzer doesn't have a rule for "TCP flag checking," then no query about TCP flags can ever be answered. Every new query type requires a new extraction rule to be manually written.

This is like building a search engine that can only find pages it has already indexed. If the page wasn't crawled, it doesn't exist.

### What "Any Query" Actually Means

When an operator asks a question about eBPF bytecode, they could ask about:

| Category | Example Question | Information Needed |
|---|---|---|
| **Structural** | "How many branches does this program have?" | Control flow graph |
| **Dataflow** | "Which registers carry the packet pointer?" | Data flow analysis |
| **Semantic** | "Is this program a load balancer?" | High-level behavioral understanding |
| **Property** | "Does this program drop non-IPv4 packets?" | Conditional path analysis |
| **Behavioral** | "What happens to a TCP SYN packet from 10.0.0.1?" | Specific input simulation |
| **Comparative** | "Does this NF behave like Katran?" | Behavioral similarity |
| **Compositional** | "If ACL runs before this, can packets leak?" | Cross-NF reasoning |
| **Temporal** | "Is field X updated before it's read?" | Instruction ordering |
| **Map-semantic** | "Does this map store connection state?" | Map usage pattern analysis |
| **Invariant** | "Is there any input that causes both DROP and PASS?" | Path conflict detection |

No fixed set of 6, 15, or even 50 pre-computed fact types can cover all of these. **The system must extract information ON DEMAND based on the query.**

---

## 2. The Paradigm Shift: From Pre-Computed Facts to Demand-Driven Analysis

### The Old Model (Yaksha v1): Exhaustive Extraction
```
Step 1: Run ALL rules R1-R15 on bytecode → extract ALL facts
Step 2: Store facts in Prolog KB
Step 3: User asks query → search the fixed facts
```
**Limitation:** If the answer requires a fact type that R1-R15 doesn't produce, the system is blind.

### The New Model: Query-Driven Extraction
```
Step 1: User asks ANY question in natural language
Step 2: System UNDERSTANDS what information is needed to answer it
Step 3: System EXTRACTS that specific information from the bytecode
Step 4: System VERIFIES the answer formally
```

**This is where neurosymbolic programming becomes essential — not as a nice-to-have, but as the only viable architecture.**

---

## 3. The Architecture: Three Layers of Understanding

```mermaid
graph TD
    classDef neural fill:#f9d0c4,stroke:#c0392b,stroke-width:2px,color:black
    classDef symbolic fill:#c4e3f3,stroke:#2980b9,stroke-width:2px,color:black
    classDef hybrid fill:#d4c4f9,stroke:#8e44ad,stroke-width:3px,color:black
    classDef data fill:#e8e8e8,stroke:#555,stroke-width:1px,color:black

    Q[Any NL Query]:::data

    subgraph Layer1 ["Layer 1: Query Understanding (NEURAL)"]
        A[LLM Query Analyzer]:::neural
        B[Decompose into sub-questions]:::neural
        C[Identify required bytecode properties]:::neural
        A --> B --> C
    end

    subgraph Layer2 ["Layer 2: Demand-Driven Extraction (NEURO-SYMBOLIC)"]
        D[Static Rules R1-R15<br/>for known patterns]:::symbolic
        E[Neural Pattern Classifier<br/>for semantic patterns]:::neural
        F[Targeted Symbolic Execution<br/>for specific paths]:::symbolic
        G[eBPF-CLAP Embedding<br/>for similarity queries]:::neural
    end

    subgraph Layer3 ["Layer 3: Formal Verification (SYMBOLIC)"]
        H[Z3 SMT Solver]:::symbolic
        I[CEGIS Feedback Loop]:::hybrid
    end

    Q --> A
    C -->|"needs dataflow?"| D
    C -->|"needs map semantics?"| E
    C -->|"needs path analysis?"| F
    C -->|"needs similarity?"| G

    D --> H
    E --> H
    F --> H
    G --> H
    H --> I
    I -->|counter-example| A
```

### Layer 1: Query Understanding (Neural)

The LLM doesn't just translate the query — it **decomposes** it into sub-questions and identifies what type of bytecode information is needed.

**Example:**
```
Query: "Does this firewall drop packets unless there is a matching flow in state?"

LLM Decomposition:
  Sub-Q1: "Does this program use a map for connection tracking?"     → needs: map semantic analysis
  Sub-Q2: "Does a drop action exist?"                                → needs: dataflow (dropsPacket)
  Sub-Q3: "Is the drop conditioned on the map lookup result?"        → needs: conditional path analysis
  Sub-Q4: "Does 'no matching flow' → 'map lookup returns NULL'?"     → needs: map semantic + path
  
  Required extractors: [static_dataflow, neural_map_classifier, path_condition_analyzer]
```

The LLM acts as a **query planner** — it determines which extraction tools to invoke, not unlike how a database optimizer chooses which indexes to use.

### Layer 2: Demand-Driven Extraction (Neuro-Symbolic)

Instead of one monolithic analyzer, we have a **toolkit of extractors** that are invoked on demand:

| Extractor | Type | What it provides | When invoked |
|---|---|---|---|
| **Static Dataflow (R1-R15)** | Symbolic | reads, writes, drops, passes, protocol access | Always (cheap baseline) |
| **Neural Map Classifier** | Neural | Map type classification (conntrack, routing, config, rate-limit) | When query involves maps or state |
| **Path Condition Analyzer** | Symbolic | "Under what conditions does path P execute?" | When query involves conditional behavior |
| **NF Role Classifier** | Neural | Is this an ACL, NAT, router, firewall, load balancer? | When query involves NF identity or ordering |
| **TCP/Protocol Pattern Detector** | Neural | Does this code check TCP flags? VLAN tags? MPLS labels? | When query involves specific protocol behavior |
| **eBPF-CLAP Embeddings** | Neural | Behavioral similarity vector | When query is comparative ("like Katran?") |
| **Cross-NF Chain Analyzer** | Hybrid | How do two NFs interact when chained? | When query involves multi-NF pipelines |
| **Targeted Symbolic Executor** | Symbolic | Concrete execution of a specific path | When query asks "what happens to packet X?" |

**Key insight:** Each extractor produces facts in a common format that the Z3 compiler can consume. The neural extractors and symbolic extractors both output the same type of structured facts — the difference is HOW they derive them.

### Layer 3: Formal Verification (Symbolic + CEGIS)

Once the demand-driven extractors have produced the relevant facts, Z3 verifies the composed property exactly as before. The CEGIS loop corrects errors.

**But now with a critical addition:** if Z3's counter-example reveals that the extractors missed something (e.g., a path that wasn't analyzed), the CEGIS loop can **trigger additional extraction** — asking for more facts about the specific failing case.

```
CEGIS Loop (Enhanced):
  
  Iteration 1:
    LLM generates query → Z3 verifies → SAT (counter-example found)
    
  Analysis: Counter-example involves a code path that wasn't extracted
    
  Iteration 2:
    CEGIS triggers Path Condition Analyzer on the specific path
    New facts added to C_prog
    Z3 re-verifies → UNSAT ✅
```

---

## 4. Why This Architecture Handles ANY Query

The power of this architecture is that it is **open-ended by construction:**

1. **New query types** don't require new hardcoded rules. The LLM understands the intent and routes to the right extractors.

2. **New extractors** can be added to the toolkit without changing the architecture. Want to handle VXLAN queries? Add a VXLAN protocol detector. The rest of the pipeline doesn't change.

3. **Neural extractors generalize.** A neural map classifier trained on conntrack maps can recognize a new, unseen type of stateful map that no R1-R15 rule was written for. This is the fundamental advantage of learning over hardcoding.

4. **Z3 handles arbitrary Boolean logic.** Any property that can be expressed as a logical formula over extracted facts can be verified. No limitation on query complexity.

5. **CEGIS ensures correctness.** Even when neural extractors make mistakes, the SAT solver catches them mathematically and triggers correction.

### Comparison: Fixed Facts vs. Demand-Driven

| Dimension | Fixed CFG-NC (Yaksha v1) | Demand-Driven (Proposed) |
|---|---|---|
| Query types | Only what R1-R15 extract | Any question the LLM can decompose |
| Adding new query support | Write new static rule | Train/add new extractor (or LLM generalizes) |
| Unused extraction work | Extracts everything always | Only extracts what's needed |
| Neural contribution | None | Classifies semantics, detects patterns, embeds behavior |
| Formal guarantee | On supported queries only | On any query where extractors produce facts |
| Handles unseen bytecode patterns | ❌ (new rule needed) | ✅ (neural generalization) |

---

## 5. Concrete Example: Handling a Never-Before-Seen Query

Suppose an operator asks a query that has NEVER appeared in `queries.xlsx`:

> **"Does this program rate-limit packets from a specific subnet?"**

### How the Fixed Fact System Fails
Yaksha v1 has no `rateLimit` fact type. No rule in R1-R15 detects rate limiting. Query cannot be answered. Dead end.

### How the Demand-Driven System Handles It

```
Layer 1 (LLM Decomposition):
  Sub-Q1: "Does this program check source IP against a subnet?"
    → Needs: dataflow analysis for ip_src reads + mask operations
  Sub-Q2: "Does this program use a map as a counter/rate tracker?"
    → Needs: neural map classifier (counter vs conntrack vs routing)
  Sub-Q3: "Is there a drop action conditioned on the counter exceeding a threshold?"
    → Needs: path condition analysis

Layer 2 (Demand-Driven Extraction):
  Static Dataflow → finds: readsField(nf, ip_src), readsFromMap(nf, token_bucket)
  Neural Map Classifier → classifies token_bucket as "rate_limiter" (0.91 confidence)
  Path Condition Analyzer → finds: if map_value > threshold → DROP

Layer 3 (Z3 Verification):
  C_prog: Implies(And(ip_src_in_subnet, map_value > threshold), action == DROP)
  C_query: Implies(ip_src_in_subnet, rate_limited)
  Z3 → UNSAT ✅ (confirmed: subnet traffic is rate-limited)
```

No new rule was written. No new fact type was hardcoded. The system generalized.

---

## 6. The Neurosymbolic Contribution (Why ML Is Essential)

The neural components are not optional add-ons. They are **structurally necessary** for generalization:

| Without Neural | With Neural |
|---|---|
| Can only answer queries about 6 pre-defined fact types | Can answer queries about ANY bytecode behavior |
| Every new query type needs a new handwritten rule | New query types are handled by LLM decomposition |
| Fails on unseen map usage patterns | Neural classifier generalizes to unseen patterns |
| No behavioral similarity | eBPF-CLAP enables "find similar NFs" |
| Expert must know Prolog to ask questions | Natural language interface |

| Without Symbolic | With Symbolic |
|---|---|
| Answers are probabilistic ("maybe safe") | Answers are mathematically proven (UNSAT) |
| LLM can hallucinate wrong answers | Z3 catches every error with a counter-example |
| No guarantee on unseen inputs | Proven for ALL possible packets |
| Cannot detect conflicting paths | Z3 finds conflicts instantly |

**Neither alone is sufficient. Both together create a general-purpose system.**

---

## 7. Summary: The Research Thesis

> **"We propose a demand-driven neurosymbolic architecture for eBPF bytecode verification that can handle arbitrary operator queries — not just pre-defined fact types. The neural layer generalizes query understanding and bytecode pattern recognition beyond fixed static rules. The symbolic layer ensures every answer is mathematically verified. The CEGIS loop bridges both, using formal counter-examples to correct neural mistakes. This transforms Yaksha-Prashna from a fixed-query tool into a general-purpose eBPF verification engine."**

This is a fundamentally stronger thesis than "we added 9 more fact types to CFG-NC." It claims — and demonstrates — that the architecture scales to queries that were never anticipated at design time.
