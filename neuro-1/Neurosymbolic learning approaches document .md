Neurosymbolic learning approaches document 

Approach B: Neuro-Symbolic GraphRAG (Pattern: Pipeline Integration)  
This approach is specifically targeted at **Temporal and Ordering Queries** (like successorNF(ACL, NAT)).

1. **Graph Construction:** Instead of storing CFG-NC as flat Prolog facts, we load them into a Graph Database (like Neo4j) to form a code Knowledge Graph.  
2. **Neural Indexing:** We use a Graph Neural Network (GNN) to generate embeddings for nodes (representing tables, actions, protocols).  
3. **Querying:** When asked about sequences, an LLM generates a Cypher query (e.g., MATCH (acl:Function)-\[\*\]-\>(nat:Function) RETURN path). The graph database traverses this exponentially faster than Prolog.  
* **Pros:** Highly optimized for path-finding and dependency tracking across multiple Network Functions.

### Approach C: DeepProbLog Differentiable Discovery

###  (Pattern: Neural ↔↔ Symbolic)

This approach focuses on **Stateful and Flow-Based Queries**, where pure static analysis fails because of kernel abstraction limits.

1. **Neural Predicates:** We integrate PyTorch with the Yaksha engine. We write rules that combine hard symbolic facts (from the existing Analyzer) with neural guesses.

**Example Logic:**  
is\_safe\_firewall(NF) :-   
    nn(flow\_classifier, NF, has\_flow\_state), *% Neural probability*  
    \\+ dropsPacket(NF, \_, \[ipv4.dst\_addr, 10.0.0.99\]). *% Strict Symbolic*

2.   
3. **Execution:** The system calculates the probability that the firewall is safe. If it is mathematically proven to drop the wrong packet, the probability is 0%. If it passes the hard checks, the probability relies on the neural classifier's confidence that it tracks state correctly.  
* **Pros:** Unlocks the ability to handle opaque stateful behaviors (like conntrack) without writing 10,000 lines of new static analysis rules.

Some Other approaches 

### Strategy 1.: eBPF-CLAP — Contrastive eBPF Behavior Embedding

**The Idea:** Extend CLAP to eBPF bytecode. Align (eBPF bytecode, NL behavioral description) pairs using contrastive learning. The NL descriptions can be *automatically generated* from CFG-NC facts — this is the key advantage over CLAP.

**Dataset Engine (eBPF-specific):**

1. Compile open-source XDP/TC programs (Katran, Suricata, Cilium, etc.) with multiple LLVM optimization flags  
2. Run Yaksha-Prashna Analyzer → extract CFG-NC facts for each program  
3. Auto-generate NL descriptions from facts: e.g., reads(eth.type), writes(ipv4.dst), drops(icmp) → *"A network function that reads Ethernet type and destination IP, modifies the destination IP address, and drops ICMP traffic"*  
4. Augment with LLM paraphrases

**Model Architecture:**

* Assembly encoder: CLAP-ASM backbone adapted for eBPF instruction set (11 registers, BPF-specific opcodes, helper IDs)  
* Text encoder: pre-trained sentence-transformers  
* Training: InfoNCE contrastive loss, large batch size (16K+)

**Downstream Tasks:**

* Zero-shot NF classification (firewall/LB/router/NAT)  
* Few-shot behavioral similarity search ("find NFs similar to Katran")  
* Zero-shot specification conformance ("does this NF behave like a standard firewall?")

**Novelty:** CFG-NC facts provide *structured, correct* NL descriptions (unlike CLAP which relies on LLM hallucinations for assembly). This is a cleaner supervision signal.

        2\.             eBPF-NeuroSym Pipeline                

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
│ Prolog   │  │  eBPF-CLAP Encoder           │  ← NEURAL (Strategy 2\)  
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
│  LLM Assertion Refinement Loop (Strategy 4\)        │  
│  RAG-based NF Explanation (Strategy 5\)             │  
└────────────────────────────────────────────────────┘  
     │  
     ▼  
┌───────────────────────┐  
│  Property Discovery   │  ← NEURAL+SYMBOLIC (Strategy 3\)  
│  (Neural ILP over KB) │  
└───────────────────────┘

### Strategy 2 The Proposed Pipeline: Neuro-Symbolic SAT Architecture

We propose a three-phase pipeline that marries the semantic understanding of neural networks with the mathematical rigor of SAT solvers to address complex, stateful queries.

#### Phase 1: Neural Feature Extraction (System 1\)

Instead of forcing the Yaksha Analyzer to statically prove complex semantics (which is impossible for opaque maps like conntrack), we use a neural embedding model (eBPF-CLAP architecture).

* **Action:** The model analyzes the bytecode and outputs probabilistic logical facts.  
* *Example Output:*   
* P(Map1\_is\_conntrack)=0.98  
* *P*(Map1\_is\_conntrack)=0.98

#### Phase 2: SAT Formula Generation (The Bridge)

We take the concrete CFG-NC facts extracted by Yaksha, combine them with the high-confidence neural facts, and compile them into an SMT-LIB formula (the language used by solvers like Z3).

* **CFG-NC Fact:** Instruction 5 reads IP.dst  
* **SAT Encoding:**   
* R5val==Packet\[IPoffset\]  
* *R*5  
* *val*  
* ​  
* \==Packet\[*IP*  
* *offset*  
* ​  
* \]

#### Phase 3: The LLM-CEGIS SAT Loop (System 2\)

To answer a complex user query, we employ the Counter-Example Guided Inductive Synthesis (CEGIS) loop using an LLM and the Z3 SAT solver.

1. **Human Query:** *"NAT must only drop packets if they are not IP or TCP/UDP."* (From queries.xlsx).

**LLM Translation:** An LLM translates this human intent into Z3 constraints.  
*\# LLM Generated Z3 Constraint*  
is\_ip \= Or(packet.proto \== IPv4, packet.proto \== IPv6)  
is\_tcp\_udp \= Or(packet.l4 \== TCP, packet.l4 \== UDP)  
valid\_drop \= Implies(action \== DROP, Not(Or(is\_ip, is\_tcp\_udp)))

2.   
3. **SAT Verification:** Z3 evaluates the valid\_drop formula against the mathematical encoding of the CFG-NC.  
4. **Feedback:** If Z3 says UNSAT (Unsatisfiable), it means the NAT drops a packet it shouldn't. Z3 provides the exact mathematical packet that caused the failure. The LLM reads this counter-example to either refine the query or format a highly technical bug report for the user.

![][image1]

[image1]: <data:image/png;base64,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>