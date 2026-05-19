# Neuro-Symbolic eBPF Reasoning Engine (v2)

**A Deterministic Retrieval-Augmented Generation (RAG) Pipeline for Verifiable Bytecode Analysis**

The Neuro-Symbolic eBPF Reasoning Engine bridges the gap between low-level eBPF compiled bytecode and Large Language Models (LLMs). LLMs suffer from "semantic blindness" when attempting to interpret raw bytecode or decompiled C—often hallucinating execution paths based on file names or metadata. This project solves that problem by introducing a **deterministic symbolic analysis layer** that extracts verified semantic facts (Semantic IR) *before* prompting the LLM, restricting the model to a closed universe of ground truth.

---

## 🌟 Key Features

* **Zero-Hallucination Pipeline**: The LLM never sees the raw bytecode. It reasons strictly over deterministic Semantic IR facts extracted from register tracking and protocol resolution.
* **Deterministic Semantic Extraction (Layer 2)**: Tracks pointer arithmetic and memory accesses to identify exactly which protocol fields (e.g., `ethernet.ethertype`, `ipv6.flow_label`) are read or branched upon.
* **Domain-Boosted TF-IDF Retrieval**: Features a custom-built, local vector engine with domain-specific term boosting. High-signal eBPF terms (`xdp_drop`, `ipv6`, `ethertype`) are dynamically up-weighted to ensure protocol-level queries retrieve the right bytecode math.
* **Zero External Dependencies**: Engineered for air-gapped security environments. Core extraction requires **only Python standard libraries**. (Optionally uses `numpy` for faster vector embedding).
* **Local Inference**: Native integration with `Ollama` (best with `qwen2.5-coder:7b`).

---

## 🏗 System Architecture

Our engine utilizes a strictly structured 4-layer architecture:

1. **Layer 1: Structural Extraction (Deterministic)**
   - Parses the ELF object file (`.o`).
   - Decodes eBPF bytecodes into instructions.
   - Builds a structural Control Flow Graph (CFG).
   
2. **Layer 2: Semantic Extraction (Deterministic)**
   - Tracks CPU registers via a state machine.
   - Solves raw offsets (e.g., `offset 12`) to human-readable network fields (`ethernet.ethertype`).
   - Extracts semantic meanings of branch conditions, helper calls, and map accesses.

3. **Layer 3: RAG Engine (Vector Space)**
   - Translates Layer 2 objects into natural language facts.
   - Embeds them into a vector space using a custom TF-IDF embedder.
   - Applies Domain-Specific Boosts for network and eBPF terminology.

4. **Layer 4: Neuro-Symbolic LLM**
   - Retrieves Top-K facts based on user query similarity.
   - Formats a strictly constrained prompt.
   - LLM generates a grounded answer containing direct evidence and verdicts (PROVEN, CONDITIONAL, UNKNOWN).

---

## ⚙️ Installation

Because the pipeline is built primarily on the Python standard library, setup is extremely simple.

```bash
git clone https://github.com/yourusername/ebpf-neurosymbolic-rag.git
cd ebpf-neurosymbolic-rag/v2

# (Optional) Install numpy for faster vector embeddings in Layer 3
pip install numpy
```

**LLM Backend Setup:**
The engine is designed to run entirely locally using [Ollama](https://ollama.ai).

1. Install Ollama.
2. Pull a high-tier reasoning/coding model:
   ```bash
   ollama run qwen2.5-coder:7b
   ```
3. *(Alternative)* If Ollama is not available, the system will fall back to Gemini via REST if `GOOGLE_API_KEY` is exported in the environment.

---

## 🚀 Usage

The primary interaction point is `cli.py`.

### 1. Instant Single-File Analysis (`analyze`)
You can ask a natural language question about an unseen `.o` file instantly. The system will parse the file, extract the semantics, embed the facts in-memory, and prompt the LLM.

```bash
python3 cli.py analyze ../data/xdp_ddos01_blacklist_kern.o "does this drop IPv6 traffic?"
```
**Example Output:**
> **Verdict**: CONDITIONAL
> **Evidence**: `[Fact 15] Branch at instruction 38: if r2 != ETH_P_IP (IPv4) [LE] (0x0008) → continue.`
> **Reasoning**: The program explicitly checks for IPv4. Non-IPv4 traffic (including IPv6) fails this branch and follows a separate path.

### 2. Multi-Program Corpus Search (`index` & `query`)
Build a searchable vector database from multiple programs to find behaviors across your entire infrastructure.

```bash
# Index a single file
python3 cli.py index ../data/xdp_redirect_cpu_kern.o

# Index a whole directory
python3 cli.py index-dir ../data/

# Query across the entire indexed corpus
python3 cli.py query "which programs can cause CPU hotspots?"
python3 cli.py query "is there a program that acts as a stateless firewall?"
```

### 3. Debugging & Tools
```bash
# View the local Ollama models ranked by their capabilities for eBPF analysis
python3 cli.py models

# Dump the full deterministic Semantic IR of a file (No LLM involvement)
python3 cli.py inspect ../data/xdp_router_ipv4_kern.o

# Clear the cached RAG index
python3 cli.py clear
```

---

## 🔮 Future Work: Formal Verification (Z3)
Currently, our facts are deterministic, but the LLM performs the final logical deduction. Our immediate next milestone is integration with the **Z3 SMT Solver**. 

Instead of an LLM verifying paths, the Semantic IR will be translated into Z3 formulas to mathematically prove properties (e.g., proving that a specific path to `XDP_DROP` is strictly reachable under `ethertype == 0x86DD`). The LLM will then be utilized exclusively to translate mathematical proofs back into human-readable text.

---

## 📜 License
MIT License
