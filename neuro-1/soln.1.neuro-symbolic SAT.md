# Master Study: Neuro-Symbolic Verification of eBPF Networks via SAT Solvers

> **Objective:** To provide a comprehensive, deep-technical overview of Neuro-Symbolic Artificial Intelligence, review state-of-the-art literature in network function (NF) verification, and propose a definitive architectural pipeline that scales the query capabilities of Yaksha-Prashna using **SAT Solvers** as the foundational logic engine.

---

## 1. Core Understanding: What is Neuro-Symbolic AI?

Historically, AI has been divided into two incompatible paradigms, commonly mapped to Daniel Kahneman's cognitive framework:
*   **System 1 (Neural/Deep Learning):** Fast, pattern-matching, and fuzzy. Excellent at "perception" (e.g., categorizing unseen eBPF code) but terrible at strict math and prone to hallucination.
*   **System 2 (Symbolic/Logic):** Slow, rigid, and provably correct. Excellent at strict reasoning (e.g., checking if `X < Y`) but incapable of understanding ambiguity or natural language.

**Neuro-Symbolic Programming (NSP)** is the synthesis of both. It creates systems where a neural network handles the messy, ambiguous "perception" of the real world (or raw, opaque bytecode), and translates it into discrete structures that a symbolic engine can formally, mathematically verify.

### 1.1 The Three Technical Patterns of Integration

The field categorizes NSP by how information flows between the neural and symbolic components:

#### Pattern A: Symbolic $\rightarrow$ Neural (Scaffolding & Constraints)
*   **Concept:** The system runs as a neural network, but symbolic logic is used to guide its training, acting as a "scaffold." 
*   **Technique (Semantic Loss):** You train a neural network to predict network paths, but you add a mathematical penalty (Semantic Loss) to the loss function if the predicted path violates a known network topology rule.
*   **eBPF Application:** Training an eBPF embedding model where the loss function forces the neural network to mathematically separate `DROP` paths from `PASS` paths in the vector space.

#### Pattern B: Neural $\rightarrow$ Symbolic (Perception feeds Deduction)
*   **Concept:** A neural network observes messy input and extracts structured facts. A totally separate logic solver then processes those facts to find an answer.
*   **Technique (CEGIS Loop):** An LLM generates a logic constraint. A formal verifier checks it. If it fails, the verifier hands a strict counter-example back to the LLM to learn from.
*   **eBPF Application:** An LLM translates a human's natural language query ("Is this NAT safe?") into a strict SAT formula. The SAT solver verifies the formula against the eBPF bytecode.

#### Pattern C: Neural $\leftrightarrow$ Symbolic (Tight Differentiable Logic)
*   **Concept:** The Holy Grail. The logic solver exists *inside* the neural network. Logic gates (AND, OR) are relaxed into continuous mathematical functions (like T-norms) so gradients can backpropagate through them.
*   **Technique (SATNet):** A differentiable SAT solver. The neural network learns the logical rules of a domain simply by looking at inputs and outputs, optimizing a continuous relaxation of the MAXSAT problem.

---

## 2. State-of-the-Art Literature Review

To build our pipeline, we draw upon several critical breakthroughs in binary analysis, verification, and neuro-symbolic AI.

### 2.1 eBPF & Network Verification Papers
*   **Yaksha-Prashna (Singh et al., 2026):** *Our foundation.* Decouples static analysis from querying by extracting a Control Flow Graph with Network Context (CFG-NC). Currently relies on Prolog for querying, which is fast but limits expressiveness for stateful or temporal queries.
*   **Klint:** A framework that uses pure Symbolic Execution to verify eBPF network functions. 
    *   *Accomplishment:* Proved that you can use SMT/SAT solvers (like Z3) to mathematically prove the correctness of complex NF data structures.
    *   *Limitation:* Suffers from catastrophic "path explosion" on loops and complex branches, taking hours to run.
*   **Prevail:** The standard-bearer for eBPF abstract interpretation.
    *   *Accomplishment:* Super-fast in-kernel verification.
    *   *Limitation:* Only checks safety (memory bounds). Cannot answer behavioral queries ("Does this parse HTTP?").

### 2.2 Neural Code Understanding Papers
*   **Bin2Summary (FSE 2024):** 
    *   *Accomplishment:* Proved that you can generate Functionality-Specific Embeddings (FSE) from the dataflow of stripped binaries. It maps the flow of arguments to human-readable summaries.
*   **CLAP (ISSTA 2024):** 
    *   *Accomplishment:* Achieved 83.6% zero-shot retrieval accuracy by using contrastive learning to align assembly code vectors with natural language vectors.

---

## 3. The Paradigm Shift: From Prolog to SAT Solvers

Yaksha-Prashna currently uses Prolog. Prolog is a logic programming language that uses **top-down search (SLD resolution)**. If you ask Prolog "Is A connected to D?", it blindly explores A $\rightarrow$ B $\rightarrow$ C, backtracking every time it hits a dead end. On massive control flow graphs, this is highly inefficient.

**The shift to SAT Solvers (e.g., Z3):**
A SAT (Boolean Satisfiability) or SMT (Satisfiability Modulo Theories) solver approaches logic differently. You provide the entire system as a giant mathematical formula. You ask: *"Is there any possible state of the universe where this formula is TRUE?"* 

*   **Why SAT is better for Complex eBPF Queries:**
    1.  **Stateful Reasoning:** SAT solvers easily handle mathematical relationships over time (e.g., `TCP_State_T1 == SYN` $\implies$ `TCP_State_T2 == ESTABLISHED`).
    2.  **Equivalence Checking:** You can encode two different NFs as SAT formulas and ask the solver if they are mathematically equivalent under all inputs.
    3.  **Counter-Examples:** If a SAT solver fails to prove a property, it mathematically guarantees a concrete counter-example (e.g., "This fails when Packet Offset = 14 and R1 = 0"), which is perfect for feeding back into an LLM.

---

## 4. The Proposed Pipeline: Neuro-Symbolic SAT Architecture

We propose a three-phase pipeline that marries the semantic understanding of neural networks with the mathematical rigor of SAT solvers to address complex, stateful queries.

### Phase 1: Neural Feature Extraction (System 1)
Instead of forcing the Yaksha Analyzer to statically prove complex semantics (which is impossible for opaque maps like `conntrack`), we use a neural embedding model (eBPF-CLAP architecture).
*   **Action:** The model analyzes the bytecode and outputs probabilistic logical facts.
*   *Example Output:* $P(\text{Map1\_is\_conntrack}) = 0.98$

### Phase 2: SAT Formula Generation (The Bridge)
We take the concrete CFG-NC facts extracted by Yaksha, combine them with the high-confidence neural facts, and compile them into an SMT-LIB formula (the language used by solvers like Z3).

*   **CFG-NC Fact:** `Instruction 5 reads IP.dst`
*   **SAT Encoding:** $R5_{val} == \text{Packet}[IP_{offset}]$

### Phase 3: The LLM-CEGIS SAT Loop (System 2)
To answer a complex user query, we employ the Counter-Example Guided Inductive Synthesis (CEGIS) loop using an LLM and the Z3 SAT solver.

1.  **Human Query:** *"NAT must only drop packets if they are not IP or TCP/UDP."* (From `queries.xlsx`).
2.  **LLM Translation:** An LLM translates this human intent into Z3 constraints.
    ```python
    # LLM Generated Z3 Constraint
    is_ip = Or(packet.proto == IPv4, packet.proto == IPv6)
    is_tcp_udp = Or(packet.l4 == TCP, packet.l4 == UDP)
    valid_drop = Implies(action == DROP, Not(Or(is_ip, is_tcp_udp)))
    ```
3.  **SAT Verification:** Z3 evaluates the `valid_drop` formula against the mathematical encoding of the CFG-NC.
4.  **Feedback:** If Z3 says `UNSAT` (Unsatisfiable), it means the NAT drops a packet it shouldn't. Z3 provides the exact mathematical packet that caused the failure. The LLM reads this counter-example to either refine the query or format a highly technical bug report for the user.

---

## 5. Addressing the Target Queries

How this pipeline solves the specific complex challenges from `queries.xlsx`:

| Query Category | The Yaksha Limitation | The Neuro-Symbolic SAT Solution |
| :--- | :--- | :--- |
| **Stateful Updates** *(e.g., Firewall matching flow)* | Cannot statically prove if an eBPF map represents a "flow state." | **Phase 1:** Neural network classifies the map with 99% confidence. **Phase 3:** SAT solver verifies the `if/else` logic surrounding that map access. |
| **Temporal Ordering** *(e.g., NAT after ACL)* | Prolog struggles with deep, transitive graph traversals. | **Phase 2:** Encode the entire NF chain as a sequential SAT formula. SMT solvers are optimized to solve sequential constraints instantly. |
| **Equivalence** *(e.g., Does this drop the same packets as Katran?)* | Impossible in pure dataflow analysis. | **Phase 3:** SAT solver proves `NF1_Action == NF2_Action` for all possible inputs. |

## Conclusion

By shifting the query backend from Prolog to a **SAT/SMT Solver (Z3)**, and wrapping it in a **Neural CEGIS loop**, Yaksha-Prashna evolves from a fast dataflow extractor into a mathematically rigorous, natural-language-driven formal verification suite. The neural layers handle the semantic ambiguity of binary code and human language, while the SAT solver guarantees absolute, unhallucinated correctness for mission-critical network functions.
