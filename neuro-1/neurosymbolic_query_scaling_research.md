# Research Study: Scaling Yaksha-Prashna for Complex Queries via Neuro-Symbolic Integration

> **Context:** This research document provides a comprehensive exploration of how to expand the query capabilities of Yaksha-Prashna. It maps the sample queries from the `queries.xlsx` dataset to state-of-the-art neuro-symbolic paradigms, explaining relevant literature and proposing three practical pipelines for implementation.

---

## 1. Analysis of Target Queries (`queries.xlsx`)

The limitation of Yaksha-Prashna currently is its restriction to 6 simple dataflow fields (e.g., `reads`, `writes`). The sample queries provided in the dataset require significantly more advanced expressiveness. We can categorize the required query capabilities into four distinct groups:

### 1.1 Temporal and Ordering Queries
*   **Dataset Examples:**
    *   *Assert if NAT is applied after ACL: `filter(.*T_ACL@A_allow.*) ∼ assert(.*T_NAT@A_rewrite.*)` or `successorNF(T_ACL, T_NAT)`*
    *   *Populate the table with non-wildcard rules only when ether_type is 0x800.*
*   **The Symbolic Limitation:** Static dataflow rules struggle to track sequential dependencies across entirely different network functions (e.g., checking if one NF modifies state that another NF reads).

### 1.2 Stateful and Flow-Based Queries
*   **Dataset Examples:**
    *   *(Firewall) Does not modify packet contents and does not drop packets unless they are incoming packets with no matching flow in the state.*
    *   *(NAT) Packets must only be dropped... if they come from the external network but do not belong to a known flow.*
*   **The Symbolic Limitation:** Requires relational tracking of state machines (like `conntrack`). Simple interval abstract domains cannot prove state-transition correctness.

### 1.3 Conditional Logic & Equivalence Queries
*   **Dataset Examples:**
    *   *(Router) Non-ethernet and non-ipv4 packets must not be forwarded.*
    *   *Assert each packet has a deterministic path (e.g., cannot be both passed and dropped).*
*   **The Symbolic Limitation:** Requires deep boolean satisfiability (SAT) over multiple branches, which leads to path explosion in pure symbolic execution (like Klint).

### 1.4 Granular Packet Inspection Queries
*   **Dataset Examples:**
    *   *Check if the values of header/buffer fields are matching with the provided value (e.g., `assert ipv4.dst_addr == 10.0.0.99 => drop`).*
    *   *Whether "table a" in the egress scheduler is only hit by a specified packet.*

---

## 2. Foundational Neuro-Symbolic Literature

To solve these queries, we turn to Neuro-Symbolic Programming (NSP), which bridges deep learning (System 1) with logical reasoning (System 2). 

### 2.1 DeepProbLog (Probabilistic Logic Programming)
*   **Reference:** *DeepProbLog: Neural Probabilistic Logic Programming (Manhaeve et al., NeurIPS 2018)*
*   **Core Concept:** DeepProbLog extends Prolog by allowing Neural Networks to evaluate specific facts. It introduces the `nn` predicate. 
*   **How it works:** Instead of hardcoding `is_flow_table(Map1).`, a neural network examines the bytecode of `Map1` and outputs a probability: `nn(classifier, Map1, true) :: is_flow_table(Map1).` The ProbLog engine then uses this probability mathematically in its final proof.
*   **Application to Yaksha:** We can use this to handle the **Stateful Queries**. If standard static analysis cannot prove a map is used for connection tracking, a neural network can classify it with high probability, allowing the symbolic engine to proceed with safety assertions.

### 2.2 Neuro-Symbolic Concept Learner (NS-CL)
*   **Reference:** *The Neuro-Symbolic Concept Learner (Mao et al., ICLR 2019)*
*   **Core Concept:** A perception-to-logic pipeline. A neural network converts messy, unstructured input into a strict semantic table (a Knowledge Graph), and a symbolic engine queries that table.
*   **Application to Yaksha:** This is perfect for **Temporal and Ordering Queries**. An LLM parses natural language specifications ("NAT must happen after ACL") into a structured DSL sequence, and the Yaksha engine queries the CFG-NC.

### 2.3 Logic Tensor Networks (LTNs)
*   **Reference:** *Logic Tensor Networks: Deep Learning and Logical Reasoning from Data and Knowledge (Badreddine et al., 2022)*
*   **Core Concept:** Translates logical rules into differentiable loss functions. It forces a neural network's embedding space to obey strict logic (e.g., if $A \rightarrow B$, the vector space of $A$ must be bounded by $B$).
*   **Application to Yaksha:** We can use LTNs to train eBPF embeddings (like eBPF-CLAP) that inherently group "safe" and "malicious" network functions correctly in vector space.

---

## 3. Practical Pipelines for Yaksha-Prashna

Based on the research above, here are three highly efficient, implementable architectural pipelines to process the queries from the dataset.

### Approach A: The LLM-CEGIS Translation Pipeline (Pattern: Neural $\rightarrow$ Symbolic)

This approach uses an LLM to bridge the gap between natural language requirements and complex Prolog queries.

1.  **Input:** User provides a complex query: *"Are non-IPv4 packets forwarded?"*
2.  **Neural Translation:** An LLM (fine-tuned on Yaksha syntax) translates this into a composed Prolog query combining primitives: 
    ```prolog
    query(NF) :- 
        passesPacket(NF, xdp, _), 
        \+ accessesProtocol(NF, eth.hproto, ipv4).
    ```
3.  **Symbolic Execution:** The Yaksha Query Engine executes this against the CFG-NC.
4.  **CEGIS Loop:** (Counter-Example Guided Inductive Synthesis). If the query fails syntax or returns an illogical result, the error trace is fed back to the LLM to auto-refine the query.
*   **Pros:** Extremely fast execution (since querying remains symbolic). Solves the "expert-only" barrier.

### Approach B: Neuro-Symbolic GraphRAG (Pattern: Pipeline Integration)

This approach is specifically targeted at **Temporal and Ordering Queries** (like `successorNF(ACL, NAT)`).

1.  **Graph Construction:** Instead of storing CFG-NC as flat Prolog facts, we load them into a Graph Database (like Neo4j) to form a code Knowledge Graph.
2.  **Neural Indexing:** We use a Graph Neural Network (GNN) to generate embeddings for nodes (representing tables, actions, protocols).
3.  **Querying:** When asked about sequences, an LLM generates a Cypher query (e.g., `MATCH (acl:Function)-[*]->(nat:Function) RETURN path`). The graph database traverses this exponentially faster than Prolog.
*   **Pros:** Highly optimized for path-finding and dependency tracking across multiple Network Functions.

### Approach C: DeepProbLog Differentiable Discovery (Pattern: Neural $\leftrightarrow$ Symbolic)

This approach focuses on **Stateful and Flow-Based Queries**, where pure static analysis fails because of kernel abstraction limits.

1.  **Neural Predicates:** We integrate PyTorch with the Yaksha engine. We write rules that combine hard symbolic facts (from the existing Analyzer) with neural guesses.
2.  **Example Logic:**
    ```prolog
    is_safe_firewall(NF) :- 
        nn(flow_classifier, NF, has_flow_state), % Neural probability
        \+ dropsPacket(NF, _, [ipv4.dst_addr, 10.0.0.99]). % Strict Symbolic
    ```
3.  **Execution:** The system calculates the probability that the firewall is safe. If it is mathematically proven to drop the wrong packet, the probability is 0%. If it passes the hard checks, the probability relies on the neural classifier's confidence that it tracks state correctly.
*   **Pros:** Unlocks the ability to handle opaque stateful behaviors (like `conntrack`) without writing 10,000 lines of new static analysis rules.

---

## 4. Conclusion & Next Steps for Implementation

The most immediate path to increasing Yaksha's query capability is **Approach A (The LLM-CEGIS Pipeline)**. It requires no changes to the underlying verified static analyzer, but unlocks massive expressiveness by allowing an LLM to compose deep, chained Prolog queries that would be too complex for a human operator to write.

For deeper architectural improvements, moving the CFG-NC to a Graph Database (**Approach B**) will permanently solve the speed limitations associated with deep temporal tracing (`successorNF`) queries.
