# Neuro-Symbolic Programming for Yaksha-Prashna: A Research Study

> **Goal:** Build a neuro-symbolic eBPF bytecode understanding pipeline — analogous to bin2summary, but for the eBPF world — by synthesizing lessons from three foundational papers and mapping them to neuro-symbolic research strategies.

---

## 1. Paper Summaries

### 1.1 Yaksha-Prashna (arXiv:2602.11232, Feb 2026 — IIT Hyderabad)

**Problem:** Cloud operators receive third-party eBPF network functions (NFs) only as bytecodes (e.g., F5, Palo Alto, Cilium). They have *no way* to verify functional correctness or detect unintended NF-chain interactions without source code.

**System Design:** Two-component pipeline:
1. **Analyzer** — Classic dataflow analysis on eBPF bytecode. Builds a CFG-NC (Control Flow Graph annotated with Network Context). Tracks register/memory state (R, M) and context state (C) using 15 transfer function rules (R1–R15).
2. **Query Engine (QE)** — Translates CFG-NC → Prolog facts (Knowledge Base). Users write queries in the Yaksha-Prashna DSL (Prolog-inspired syntax) to assert/retrieve network behavior.

**Key Capabilities:**
- Extracts: packet header reads/writes, protocols processed, eBPF maps accessed, helper functions invoked, packet actions (DROP/PASS/REDIRECT)
- Supports: 3 query categories — individual NF conformance, unintended NF-chain interactions (RAW/WAR/WAW), behavior understanding
- **Speed:** 200–1000× faster than Klint (symbolic execution baseline); 4K-path NF analyzed in 300ms / <50MB RAM
- **Expressiveness:** 24 properties, 2 retrieval queries covering standard NFs (Router, Firewall, LB, NAT, Bridge, Policer) and real production NFs (Katran, Suricata, CRAB, Fluvia)

**Current Limitations (the Gaps):**
- Static analysis only — no runtime properties
- Assumes structured protocol parsing (next-protocol check + memory-bound check)
- Only XDP hookpoint currently supported
- No map compliance checking (wildcard rules)
- Query language requires eBPF expertise; not accessible to non-experts
- No natural language interface

---

### 1.2 Bin2Summary (FSE 2024 — CUHK)

**Problem:** Stripped binaries dominate; function names (from Debin, NFRE, SymLM) are fragmented abbreviations. Need full NL summaries.

**Pipeline:**
1. **Function Embedding** — CFG → FCFG (with callee expansion) → **Functionality-Specific Embedding (FSE)**: static dataflow slicing using function arguments identifies *functionality-relevant blocks* → weighted instruction embeddings
2. **Functionality Description Embedding** — NLP (Stanford CoreNLP) extracts main clause + conditional clauses from source comments → Word2vec embeddings
3. **Model Training** — GRU-based seq2seq with Bahdanau attention; maps binary embeddings → NL word sequences
4. **Transfer Learning** — Fine-tune encoder lower layers for cross-architecture/environment generalization

**Results:** 0.728 precision / 0.729 recall; FSE module improves baseline up to 109.5%; works cross-arch (x64/x86) and cross-env (Cygwin/MSYS2)

**Key Insight for Yaksha-Prashna:** The *functionality-specific slicing* idea (focus on argument data flow = functionality) directly maps to *network-context-specific slicing* in eBPF (focus on packet data flow = network behavior).

---

### 1.3 CLAP (ISSTA 2024 — Tsinghua University)

**Problem:** Binary code representation models (jTrans, Trex, PalmTree) lack transferability — poor in zero-shot/few-shot scenarios.

**Pipeline (CLIP for assembly code):**
1. **Dataset Engine** — Ubuntu repo → compile with 6 compilers × 5 opt levels → 195M (assembly, NL explanation) pairs; GPT-3.5 generates source-level explanations; LLaMA 13B fine-tuned as shadow model for scale
2. **CLAP-ASM Encoder** — RoBERTa-base (110M params) with: address rebasing (preserves jump distances), WordPiece tokenizer (lossless, no normalization), instruction embeddings (mark boundaries), shared jump symbol/target embeddings
3. **Two-Stage Pre-training:** (i) MLM + Jump Target Prediction on assembly; (ii) Contrastive learning (InfoNCE, batch=65536) aligning assembly encoder with pre-trained text encoder

**Results:** Zero-shot BCSD Recall@1 = 83.6% (vs. 57.1% for jTrans fine-tuned); crypto identification surpasses baselines with just 1% training data

**Key Insight for Yaksha-Prashna:** CLAP proves that *contrastive alignment between code and natural language* creates rich, transferable embeddings. The same principle can align eBPF bytecode with NL behavior descriptions.

---

## 2. The Neuro-Symbolic Programming Landscape

### 2.1 What is Neuro-Symbolic Programming?

Neuro-symbolic programming combines:
- **Neural** components: pattern recognition, embedding, generalization, natural language understanding
- **Symbolic** components: formal logic, structured reasoning, verifiable correctness, DSLs, theorem proving

**Three canonical integration patterns:**

| Pattern | Neural Role | Symbolic Role | Example |
|---|---|---|---|
| **Neural → Symbolic** | Perceive/embed raw input | Reason/verify with formal rules | LLM → SAT solver |
| **Symbolic → Neural** | Provide structured scaffolding | Constrain/guide generation | Prolog facts → LLM context |
| **Neural ↔ Symbolic (tight)** | End-to-end differentiable logic | Differentiable unification | DeepProbLog, NTP |

### 2.2 Key Foundational Works

| Paper | Contribution | Relevance to Yaksha-Prashna |
|---|---|---|
| **DeepProbLog** (Manhaeve et al., NeurIPS 2018) | Neural predicates inside ProbLog; end-to-end differentiable probabilistic logic | Yaksha-Prashna uses Prolog — can extend predicates with neural scoring |
| **NS-CL** (Mao et al., ICLR 2019) | Neuro-symbolic concept learner; perception → symbolic program execution | Maps to: embedding → query predicate matching |
| **End-to-End Differentiable Proving** (Rocktäschel & Riedel, NeurIPS 2017) | Differentiable backward chaining | Can make Yaksha-Prashna's Prolog QE differentiable |
| **CLIP** (Radford et al., 2021) | Contrastive image-text alignment | CLAP applies this to assembly — extend to eBPF |
| **SymBa** (2024) | Symbolic top-down solver + LLM for fact generation | Directly applicable: Prolog solver + LLM for property specification |
| **Codex / Code LLMs** (2022–2024) | LLMs for code understanding | NL → Yaksha-Prashna DSL query generation |

### 2.3 Three Integration Strategies Taxonomy (2024–2025)

1. **LLM → Symbolic:** NL requirement → formal DSL query (e.g., user says "does the firewall drop ICMP?" → system generates Yaksha-Prashna assertion automatically)
2. **Symbolic → LLM:** Prolog KB + CFG-NC facts → LLM context for richer behavioral explanation
3. **LLM + Symbolic (Tool Use):** LLM proposes properties; Yaksha-Prashna Analyzer verifies them; LLM iterates

---

## 3. Gap Analysis: Where Neuro-Symbolic Fits in Yaksha-Prashna

### 3.1 Current Pipeline Gaps

```
eBPF Bytecode → [Dataflow Analyzer] → CFG-NC → [Prolog QE] → Query Results
                      ↑ PURE SYMBOLIC                ↑ PURE SYMBOLIC
```

**Gap 1 — NL Query Interface:** Users must know eBPF + Prolog syntax. No natural language interface.

**Gap 2 — Property Discovery:** System verifies given assertions but cannot *discover* what properties to check. 

**Gap 3 — Semantic Similarity:** Cannot answer "find NFs similar to this one" or "cluster NFs by behavior pattern."

**Gap 4 — Unseen Constructs:** Rule-based analysis (R1–R15) fails on non-standard parsing patterns (e.g., NF12 UDP case).

**Gap 5 — Specification Generation:** Operators cannot auto-generate a specification for a new NF category.

**Gap 6 — Cross-Bytecode Reasoning:** No semantic embedding of the full NF behavior for retrieval/clustering.

### 3.2 Where bin2summary Illuminates the Path

Bin2Summary maps: `stripped binary function → NL summary`

The analog for Yaksha-Prashna is:  
`eBPF bytecode → NL behavioral summary`

bin2summary's FSE insight (argument data flow = functionality) maps to:  
Yaksha-Prashna's network context (packet data flow = network behavior) — which is *already extracted* by the Analyzer as CFG-NC. **This means Yaksha-Prashna already has the "ground truth" that bin2summary had to learn!**

### 3.3 Where CLAP Illuminates the Path

CLAP maps: `assembly code ↔ NL explanation` via contrastive pre-training

The analog: `eBPF bytecode ↔ NL behavioral description` — but we can do better because Yaksha-Prashna's CFG-NC is a *structured symbolic representation* richer than raw assembly. We can align:
- `CFG-NC (structured facts)` ↔ `NL behavioral description`
- `eBPF bytecode embedding` ↔ `Prolog query embedding`

---

## 4. Five Neuro-Symbolic Strategies for Yaksha-Prashna

### Strategy 1: Neural Query Generation (NL → DSL)
**The Idea:** Train a model to translate natural language behavioral questions into Yaksha-Prashna DSL queries.

**Example:**
- Input: *"Does this firewall allow ICMP traffic through?"*
- Output: `passes(nf_id, xdp, [(var, var)]), accessesProtocol(nf_id, "ipv4.proto", "icmp").`

**Technical Approach:**
- Dataset: 24 existing properties (Table 3 in Yaksha-Prashna) → NL paraphrases (data augment with GPT-4)
- Model: Fine-tune LLaMA / Mistral on (NL question, DSL query) pairs
- Architecture: **Symbolic → Neural → Symbolic** — Prolog grammar constrains the LLM decoder (constrained generation)
- Evaluation: Execution accuracy (does the generated query produce correct results on CFG-NC?)

**Novelty:** No existing work does NL → Prolog predicate generation for eBPF network behavior. This opens the system to network operators without eBPF expertise.

---

### Strategy 2: eBPF-CLAP — Contrastive eBPF Behavior Embedding
**The Idea:** Extend CLAP to eBPF bytecode. Align (eBPF bytecode, NL behavioral description) pairs using contrastive learning. The NL descriptions can be *automatically generated* from CFG-NC facts — this is the key advantage over CLAP.

**Dataset Engine (eBPF-specific):**
1. Compile open-source XDP/TC programs (Katran, Suricata, Cilium, etc.) with multiple LLVM optimization flags
2. Run Yaksha-Prashna Analyzer → extract CFG-NC facts for each program
3. Auto-generate NL descriptions from facts: e.g., `reads(eth.type), writes(ipv4.dst), drops(icmp)` → *"A network function that reads Ethernet type and destination IP, modifies the destination IP address, and drops ICMP traffic"*
4. Augment with LLM paraphrases

**Model Architecture:**
- Assembly encoder: CLAP-ASM backbone adapted for eBPF instruction set (11 registers, BPF-specific opcodes, helper IDs)
- Text encoder: pre-trained sentence-transformers
- Training: InfoNCE contrastive loss, large batch size (16K+)

**Downstream Tasks:**
- Zero-shot NF classification (firewall/LB/router/NAT)
- Few-shot behavioral similarity search ("find NFs similar to Katran")
- Zero-shot specification conformance ("does this NF behave like a standard firewall?")

**Novelty:** CFG-NC facts provide *structured, correct* NL descriptions (unlike CLAP which relies on LLM hallucinations for assembly). This is a cleaner supervision signal.

---

### Strategy 3: Neural Property Discovery (Symbolic → Neural → Symbolic)
**The Idea:** Instead of requiring users to write assertions, *automatically discover* what behavioral properties of an NF class are interesting to check.

**Approach:**
1. **Symbolic Phase:** Run Yaksha-Prashna Analyzer on a corpus of known NFs (Katran, Cilium, Suricata instances). Extract CFG-NC facts.
2. **Neural Phase:** Train a property induction model (inspired by program synthesis / inductive logic programming):
   - Input: set of CFG-NC facts for NFs of same class
   - Output: candidate Yaksha-Prashna assertions that are *consistently true* for positive examples and *falsifiable* for negative examples
   - Architecture: Differentiable ILP (Neural LP or similar) over the Prolog fact structure
3. **Symbolic Phase:** Verify induced properties on held-out NFs using the QE

**Connection to DeepProbLog:** Neural predicates can assign soft probabilities to candidate properties, which the Prolog engine can then verify with hard logic.

**Novelty:** Property-driven eBPF specification mining. Operators get automatically generated specifications for NF categories, replacing the manual RFC-reading process.

---

### Strategy 4: LLM-Guided Counterexample-Driven Refinement
**The Idea:** LLM + Yaksha-Prashna in a feedback loop. LLM proposes an assertion → Analyzer verifies → if it fails, LLM receives the counterexample (the specific path/field that violated) and refines the assertion.

**Loop:**
```
User NL Requirement
        ↓
   LLM (GPT-4 / Llama)
        ↓ generates
   Yaksha-Prashna Assertion
        ↓ run on QE
   Result: PASS / FAIL + counterexample
        ↓ if FAIL
   LLM receives: failing path, field, context
        ↓ refines assertion
   Loop until PASS or user accepts
```

**Implementation:**
- Prompt engineering: include grammar (Figure 1 of Yaksha-Prashna), predicate semantics (Table 2), and counterexample in context
- Few-shot examples: the 24 properties in Table 3 serve as demonstrations
- Termination: max iterations or assertion proven correct on test NF suite

**Connection to Program Synthesis:** This is essentially *neural-guided enumerative program synthesis* over the Yaksha-Prashna DSL grammar.

**Novelty:** Interactive specification refinement for eBPF — no previous work in this space.

---

### Strategy 5: CFG-NC as Structured Knowledge for RAG-based NF Understanding
**The Idea:** Use CFG-NC facts as a structured retrieval corpus. Build a Retrieval-Augmented Generation (RAG) system where:
- **Retrieval:** Semantic search over CFG-NC facts (using eBPF-CLAP embeddings from Strategy 2)
- **Generation:** LLM generates human-readable behavioral explanations, bug reports, or specification documents

**Architecture:**
```
Operator Query (NL)
        ↓
   eBPF-CLAP Text Encoder → query embedding
        ↓ ANN search
   CFG-NC Fact Store (indexed by eBPF-CLAP Assembly Encoder)
        ↓ top-k retrieved facts
   LLM (with retrieved facts as context)
        ↓
   NL Behavioral Report / Bug Explanation / Spec Document
```

**Use Cases:**
1. *"Explain what this NF does"* → auto-generate NF documentation
2. *"Why did assertion A3 fail?"* → LLM explains RAW dependency using retrieved facts
3. *"Generate a spec document for this NF class"* → structured NL spec from inferred properties
4. *"Is this NF safe to deploy before my Cilium chain?"* → cross-NF RAG over chain facts

**Connection to Yaksha-Prashna's Limitation:** The paper notes retrieval queries are powerful but require expertise. This strategy democratizes access via NL.

---

## 5. Proposed Research Pipeline: "eBPF-NeuroSym"

```
                    ┌─────────────────────────────────────────────────────┐
                    │              eBPF-NeuroSym Pipeline                 │
                    └─────────────────────────────────────────────────────┘

eBPF Bytecode
     │
     ▼
┌─────────────────────┐
│  Yaksha-Prashna     │  ← SYMBOLIC (existing)
│  Analyzer           │
│  (Dataflow, CFG-NC) │
└──────────┬──────────┘
           │ CFG-NC Facts
           │
     ┌─────┴──────┐
     │            │
     ▼            ▼
┌──────────┐  ┌──────────────────────────────┐
│ Prolog   │  │  eBPF-CLAP Encoder           │  ← NEURAL (Strategy 2)
│ Knowledge│  │  (eBPF bytecode embedding)   │
│ Base     │  └──────────────┬───────────────┘
└──────────┘                 │
     │                       │ semantic embedding
     │                       ▼
     │              ┌─────────────────────┐
     │              │  Embedding Store    │
     │              │  (FAISS / pgvector) │
     │              └──────────┬──────────┘
     │                         │
     ▼                         ▼
┌────────────────────────────────────────────────────┐
│              NL Interface Layer (Strategies 1,4,5) │
│                                                    │
│  NL Query → DSL (Strategy 1: LLM fine-tuned)       │
│  LLM Assertion Refinement Loop (Strategy 4)        │
│  RAG-based NF Explanation (Strategy 5)             │
└────────────────────────────────────────────────────┘
     │
     ▼
┌───────────────────────┐
│  Property Discovery   │  ← NEURAL+SYMBOLIC (Strategy 3)
│  (Neural ILP over KB) │
└───────────────────────┘
```

---

## 6. Comparison: Yaksha-Prashna vs. bin2summary vs. Proposed eBPF-NeuroSym

| Dimension | Yaksha-Prashna (existing) | bin2summary | eBPF-NeuroSym (proposed) |
|---|---|---|---|
| **Input** | eBPF bytecode | Stripped binary | eBPF bytecode |
| **Analysis** | Dataflow (symbolic) | CFG + neural embedding | Dataflow + neural embedding |
| **Output** | Prolog facts + query results | NL function summary | NL behavioral summary + assertions + embeddings |
| **User Interface** | DSL (Prolog-like) | None (automated) | Natural language |
| **Transferability** | Fixed rule set | Transfer learning | Zero/few-shot via contrastive |
| **Property Discovery** | Manual (user writes) | N/A | Automated (neural ILP) |
| **Similarity Search** | None | None | Semantic search (CLAP-style) |
| **Spec Generation** | None | None | RAG + LLM |

---

## 7. Key Research Questions

1. **RQ1 (Strategy 1):** Can an LLM fine-tuned on Yaksha-Prashna's 24 properties generalize to novel NL queries with correct DSL translation?
2. **RQ2 (Strategy 2):** Do CFG-NC-derived NL descriptions provide cleaner supervision for contrastive eBPF embedding than raw LLM-generated descriptions?
3. **RQ3 (Strategy 3):** Can neural ILP over Prolog KB facts discover useful NF-class properties that match RFC-derived specifications?
4. **RQ4 (Strategy 4):** Does counterexample-guided LLM refinement converge to valid assertions faster than human experts writing assertions from scratch?
5. **RQ5 (Strategy 5):** Does RAG over CFG-NC facts produce behavioral explanations that operators rate as more accurate than pure LLM generation?

---

## 8. Connections to Foundational Neuro-Symbolic Works

| Strategy | Foundational Connection |
|---|---|
| NL → DSL (S1) | Semantic parsing (Zelle & Mooney 1996), ATIS/GeoQuery, code generation LLMs |
| eBPF-CLAP (S2) | CLIP (Radford 2021), CLAP (Wang 2024), contrastive representation learning |
| Property Discovery (S3) | DeepProbLog (Manhaeve 2018), Neural LP, differentiable ILP, Meta-Interpretive Learning |
| Counterexample Refinement (S4) | CEGIS (Solar-Lezama 2006), LLM-based program synthesis (AlphaCode, Codex) |
| RAG for NF Understanding (S5) | RAG (Lewis 2020), ToolFormer, LLM + knowledge graph |

---

## 9. Immediate Next Steps

### Phase 1: Data Collection (Weeks 1–4)
- [ ] Collect 100+ open-source XDP/TC eBPF programs (Katran, Suricata, Cilium, L3AF marketplace)
- [ ] Run Yaksha-Prashna Analyzer on all programs → extract CFG-NC facts
- [ ] Auto-generate NL descriptions from facts using template + GPT-4 augmentation
- [ ] Build (bytecode, CFG-NC facts, NL description) triple dataset

### Phase 2: eBPF-CLAP Prototype (Weeks 5–10)
- [ ] Adapt CLAP-ASM tokenizer for eBPF instruction set (BPF opcodes, register set)
- [ ] Pre-train assembly encoder with MLM + Jump Target Prediction on eBPF corpus
- [ ] Contrastive fine-tuning with CFG-NC-derived NL descriptions
- [ ] Evaluate: zero-shot NF classification (firewall/LB/router/NAT/policer)

### Phase 3: NL Query Interface (Weeks 8–12)
- [ ] Fine-tune Llama-3 / Mistral on (NL, DSL query) pairs from 24 properties
- [ ] Grammar-constrained decoding using Yaksha-Prashna grammar (Figure 1)
- [ ] Human evaluation: network operators write NL queries, measure DSL accuracy

### Phase 4: Integration & Evaluation (Weeks 13–16)
- [ ] Integrate eBPF-CLAP + NL interface + Prolog QE
- [ ] Evaluate end-to-end: NL query → correct Yaksha-Prashna result
- [ ] Compare with baseline (expert writing DSL manually)

---

## 10. Positioning & Novelty Statement

> **"Yaksha-Prashna establishes the symbolic foundation — the CFG-NC, the formal dataflow rules, the Prolog knowledge base. Neuro-Symbolic Programming asks: what happens when we add a neural layer on top of and below this symbolic core? Below: an eBPF-CLAP encoder that learns semantic embeddings of bytecode behavior. Above: an LLM-powered interface that speaks the language of network operators, not Prolog. Together, they form the first neuro-symbolic pipeline for eBPF network function understanding."**

---

*References:*
- Yaksha-Prashna: arXiv:2602.11232 (Singh et al., IIT Hyderabad, CMU, IBM, Walmart, 2026)
- Bin2Summary: FSE 2024, DOI:10.1145/3643729 (Song, Chen, Zhang — CUHK)
- CLAP: ISSTA 2024 (Wang, Gao, Zhang et al. — Tsinghua)
- DeepProbLog: NeurIPS 2018 (Manhaeve et al. — KU Leuven)
- NS-CL: ICLR 2019 (Mao et al. — MIT)
- End-to-End Differentiable Proving: NeurIPS 2017 (Rocktäschel & Riedel)
- CLIP: ICML 2021 (Radford et al. — OpenAI)
- RAG: NeurIPS 2020 (Lewis et al. — Meta)
