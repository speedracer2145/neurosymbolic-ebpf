# Complete Pipeline Walkthrough: eBPF Neuro-Symbolic RAG Engine

> Traced through the **concrete example** from your terminal:
> ```
> python3 cli.py analyze ../data/xdp_ddos01_blacklist_kern.o "does this drop IPv6 traffic?"
> ```

---

## The Big Picture: Architecture Doc → Code Mapping

The architecture doc defines a **5-stage pipeline** and a **3-layer Semantic IR**. Here's how your code maps to it:

```
Architecture Doc                    Your Code (v2/)
─────────────────────────────────   ──────────────────────────────────
Stage 1: Structural Extraction      layer1/elf_parser.py
                                    layer1/insn_decoder.py
                                    layer1/cfg_builder.py

Stage 2: Semantic Annotation        layer2/semantic_extractor.py
                                    layer2/protocol_resolver.py

Stage 3: Symbolic Verification      (NOT YET IMPLEMENTED — no Z3)
                                    analyzer.py → _infer_role() is a
                                    heuristic stand-in for neural+Z3

Stage 4: Embedding Generation       rag/embedder.py (TF-IDF)
                                    rag/store.py (in-memory vector store)
                                    rag/fact_converter.py (IR → NL text)

Stage 5: Query Processing           rag/query_engine.py (corpus mode)
                                    analyzer.py (single-file mode) ← YOU USE THIS
                                    rag/llm_client.py (Ollama/Gemini)

Entry Point                         cli.py → cmd_analyze()
Data Model                          semantic_ir.py (all dataclasses)
```

The **3-layer Semantic IR** maps as:

| Layer | Architecture Doc | Your Code | Confidence |
|-------|-----------------|-----------|------------|
| **Layer 1** (Structural) | Instructions, CFG, SSA registers | `Instruction`, `BasicBlock`, `CFG` in `semantic_ir.py` | 1.0 always |
| **Layer 2** (Semantic) | PacketAccess, BranchSemantic, HelperCall, MapSemantic, FlowKey | Extracted by `SemanticExtractor` | 1.0 (deterministic) |
| **Layer 3** (Intent) | NFRole, BehavioralContract, RuntimeAssumption | `_infer_role()` in `analyzer.py` | 0.5–0.9 (heuristic) |

---

## Stage-by-Stage Trace Through Your Terminal Output

### STAGE 0: CLI Entry — `cli.py` lines 49–88

```
python3 cli.py analyze ../data/xdp_ddos01_blacklist_kern.o "does this drop IPv6 traffic?"
```

`cli.py:main()` (line 323) parses `sys.argv`:
- `cmd = "analyze"` → dispatches to `cmd_analyze()` (line 49)
- `elf_path = "../data/xdp_ddos01_blacklist_kern.o"`
- `query = "does this drop IPv6 traffic?"`

`cmd_analyze()` creates a `BytecodeAnalyzer()` (line 77) and calls `analyzer.analyze()` (line 79).

> **Architecture mapping**: This is the user-facing entry point. The architecture doc shows the query entering at Stage 5, but since we do single-file analysis, Stages 1–4 run inline first.

---

### STAGE 1: Structural Extraction — `analyzer.py` lines 124–143

Terminal output:
```
[Analyzer] Parsing: xdp_ddos01_blacklist_kern.o
[Analyzer] Section: xdp_prog | 113 insns | 31 blocks | 4 helpers | 6 maps
```

#### Step 1a: ELF Parsing — `layer1/elf_parser.py`

`parse_elf(elf_path)` (line 38) reads the raw `.o` file:

1. **Reads ELF64 header** (line 54): extracts `e_shoff` (section header offset), `e_shnum` (number of sections), `e_shstrndx` (string table index)
2. **Iterates all sections** (line 82): for each section header, reads `sh_name`, `sh_type`, `sh_offset`, `sh_size`
3. **Identifies program section**: `_is_program_section("xdp_prog")` returns `True` because `"xdp"` is in `PROGRAM_SECTION_HINTS`
4. **Extracts bytecode**: raw bytes from the `xdp_prog` section (113 × 8 = 904 bytes)
5. **SHA256 hash**: `55618d73af3924c6aa21...` — used as `program_id`
6. **Parses maps section** (`_parse_maps`, line 114): reads 20-byte `bpf_map_def` structs → 6 maps found

**What this produces** (Layer 1 output):
```python
parsed = {
    "sections": {"xdp_prog": {"bytecode": b"...", "sha256": "55618d..."}},
    "maps": [MapInfo(map_id=0, ...), ..., MapInfo(map_id=5, ...)],
}
```

> **Architecture mapping**: This is Stage 1 "ELF parser → section bytes" from Part 3, Section 11.1.

#### Step 1b: Instruction Decoding — `layer1/insn_decoder.py`

`decode(bytecode)` converts raw bytes into `Instruction` objects:

Each eBPF instruction is 8 bytes:
```
[opcode:8][dst_reg:4|src_reg:4][offset:16][imm:32]
```

For the 113 instructions, the decoder produces objects like:
```python
Instruction(pc=0, opcode=0xb7, dst_reg=0, src_reg=0, offset=0, imm=2, mnemonic="mov r0, #2")
Instruction(pc=1, opcode=0x61, dst_reg=2, src_reg=1, offset=0, imm=0, mnemonic="ldxw r2, [r1+0]")
```

Key decoder functions used later:
- `is_jump(insn)`: checks if opcode class is 0x05 (JMP)
- `is_call(insn)`: checks for `opcode == 0x85` (BPF_CALL)
- `is_exit(insn)`: checks for `opcode == 0x95` (BPF_EXIT)
- `jump_target(insn)`: computes `pc + offset + 1`
- `get_load_size(op)`: extracts byte count from load opcode (1/2/4/8)

> **Architecture mapping**: "eBPF instruction decoder → List[Insn]"

#### Step 1c: CFG Building — `layer1/cfg_builder.py`

`build_cfg(instructions)` → `CFG` with 31 basic blocks:

1. **Find leaders** (line 24): First instruction + every jump target + every instruction after a jump/exit
2. **Build basic blocks** (line 44): Group consecutive instructions between leaders
3. **Connect edges** (line 78): For each block's last instruction:
   - Conditional jump → two successors (taken + fallthrough)
   - Unconditional jump → one successor (target)
   - Call → one successor (fallthrough, since helpers return)
   - Exit → no successors (exit block)
4. **Detect back edges** (line 106): if `target_pc <= block.start_pc` → back edge (loop)

Result: `CFG(blocks={0: BasicBlock(...), ..., 30: BasicBlock(...)}, exit_blocks=[...], back_edges=[...])`

> **Architecture mapping**: "CFG builder → BasicBlocks + edges"

---

### STAGE 2: Semantic Annotation — `analyzer.py` lines 145–179

Terminal output:
```
[Analyzer] Extracted: 7 packet fields | 22 branches | 4 helpers | 0 assumptions
[Analyzer] Role: firewall (72%)
```

This is the **most important stage** — it's what the architecture doc calls "the layer that currently does not exist" (Part 1, Section 2.3). Your code **does** implement it.

#### Step 2a: SemanticExtractor — `layer2/semantic_extractor.py`

`SemanticExtractor(parsed["maps"]).extract(instructions)` walks every instruction sequentially, maintaining a **register file** (`self._regs`) that tracks what each register holds.

**The register tracking model** (lines 36, 51):

```python
self._regs = {}  # reg_num → {type, value, field, map_id, ...}
# Initial state (XDP calling convention):
self._regs[1] = {"type": "xdp_md_ptr"}  # r1 = pointer to xdp_md struct
```

As each instruction executes, the register file updates:

| Instruction Pattern | Register Update | What It Means |
|---|---|---|
| `ldxw r2, [r1+0]` (r1=xdp_md) | `r2 = {type: "data_ptr"}` | r2 now points to packet start |
| `ldxw r3, [r1+4]` (r1=xdp_md) | `r3 = {type: "data_end_ptr"}` | r3 points to packet end |
| `ldxb r4, [r2+12]` (r2=data_ptr) | `r4 = {type: "pkt_field", field: FieldRef(ETHERNET, "ethertype_hi")}` | r4 holds the ethertype high byte |
| `mov r5, #0x0008` | `r5 = {type: "imm", value: 0x0008}` | r5 is a constant |
| `call bpf_map_lookup_elem` | `r0 = {type: "call_ret", helper: "bpf_map_lookup_elem"}`, r1-r5 clobbered | Return value in r0 |

**How each fact type is extracted:**

##### Packet Accesses (7 found) — lines 72–109

When `bpf_class == LDX` and source register is a `data_ptr` or `pkt_derived`:

```python
field = self.resolver.resolve(insn.offset, size)  # → FieldRef or None
```

This calls `ProtocolResolver.resolve()` which looks up `(offset, size)` in `_BASE_FIELDS`:
- `(12, 1)` → `FieldRef(ETHERNET, "ethertype_hi")` → **Fact [03]**
- `(13, 1)` → `FieldRef(ETHERNET, "ethertype_lo")` → **Fact [04]**
- `(16, 2)` → `FieldRef(IPV4, "total_length")` → **Fact [05]**
- `(12, 4)` → `FieldRef(ETHERNET, "ethertype")` → **Fact [07]**
- `(9, 1)` → `None` (no match in table) → **Fact [08]** "unknown protocol field"

> **Architecture mapping**: This is exactly "Protocol field resolution: offset 12 → ethernet.ethertype" from Part 1, Section 3.1. The `_BASE_FIELDS` table IS the `PROTOCOL_FIELD_MAP` from the architecture doc.

##### Helper Calls (4 found) — lines 128–163

When `is_call(insn)`:
- `insn.imm` = helper ID (1 = `bpf_map_lookup_elem`)
- `_snapshot_call_args()` captures r1–r5 state at call site
- `_classify_helper()` assigns semantic role: `"MAP_LOOKUP"`

All 4 calls are `bpf_map_lookup_elem` → **Facts [11]–[14]**

> **Architecture mapping**: "Helper call semantics" from Part 1, Section 2.3

##### Branch Semantics (22 found) — lines 174–269

For every conditional jump instruction, the extractor:

1. **Gets the LHS** from register file:
   - If `dst_info.type == "pkt_field"` → use field name (`ethernet.ethertype_lo`)
   - If `dst_info.type == "data_ptr"` → use `"packet_data_ptr"`
   - Else → raw register name (`r2`, `r7`)

2. **Detects bounds checks** (lines 196–205):
   - If both operands are packet pointers (`data_ptr` vs `data_end_ptr`) → `PACKET_BOUNDS_CHECK`
   - This produces **Facts [15], [19], [22], [24], [29], [30]**

3. **Classifies the branch** via `_classify_branch()` (line 365):
   - If `field` is known → look up value in the appropriate constant table
   - If `field` is `None` but `value` matches `ETHERTYPE_NAMES` → infer `ETHERTYPE_CHECK`
   - Example: value `0x0008` matches `"ETH_P_IP (IPv4) [LE]"` → **Fact [23]**: `ETHERTYPE_CHECK`

4. **Resolves the immediate value** via `resolve_immediate()` (line 221):
   - If field is known → look up only in field's own table
   - If field is `None` → global lookup across all constant tables
   - `0xa888` with field=`ethertype_lo` → `"ETH_P_8021AD (QinQ) [LE]"` → **Fact [17]**
   - `0x0008` with field=`None` → `"ETH_P_IP (IPv4) [LE]"` → **Fact [23]**

5. **Predicts branch actions** via `_predict_branch_actions()`:
   - Looks at the taken path: if it leads to `mov r0, #0; exit` → `XDP_ABORTED`
   - Looks at the fallthrough path: if it continues → `continue`

> **Architecture mapping**: This is "BranchSemantic extractor: condition → protocol field annotation" from Part 3, Section 11.1 Stage 2.

##### Why Fact [23] Is THE Critical Fact

```
[23] Branch at instruction 38: if r2 != ETH_P_IP (IPv4) [LE] (0x0008) → continue. Else → continue.
     Semantic meaning: ETHERTYPE_CHECK (ETH_P_IP (IPv4) [LE]).
```

This says: **"at instruction 38, the program checks if the ethertype is IPv4 (0x0800, stored as 0x0008 in little-endian). If it's NOT IPv4, execution continues (to a different path). If it IS IPv4, execution continues (to process IPv4)."**

The "continue → continue" is a limitation — we don't trace deep enough to see that the NOT-IPv4 path leads to an exit/drop. But the fact itself tells the LLM: **"this program only processes IPv4 packets."** IPv6 is `ethertype 0x86DD` — it's not `0x0800` — so it takes the "not equal" branch. If that branch leads to exit without further processing, IPv6 is effectively dropped.

#### Step 2b: Role Classification — `analyzer.py` lines 38–64

`_infer_role(ir)` is a **heuristic classifier** (not neural — the architecture doc's Phase 2 neural classifiers aren't built yet):

```python
if any("ETHERTYPE_CHECK" in m or "IP_PROTOCOL_CHECK" in m for m in branch_meanings):
    return NFRoleAnnotation(NFRole.FIREWALL, "stateless_filter", 0.72, ...)
```

Since the branch semantics include `ETHERTYPE_CHECK`, the program is classified as `firewall (72% confidence)` → **Fact [02]**.

> **Architecture mapping**: This is a simplified version of "Model 3: BehavioralContract Predictor" from Part 1, Section 3.2. The architecture doc envisions a neural multi-label classifier over Layer 2 facts. Your code uses pattern matching instead.

---

### STAGE 3: Symbolic Verification — NOT IMPLEMENTED

The architecture doc's Stage 3 uses Z3 to verify neural annotations:
- "For each Layer3 annotation with z3_verified=False: retrieve Z3 verification template"
- "Skeletal Z3 encoding: CFG paths annotated with symbolic path conditions"

Your code **skips this entirely**. The `z3_verified` field on `BehavioralContract` is never set to `True`. This is fine for now — the architecture doc says Phase 3 is weeks 13–18.

---

### STAGE 4: Embedding + Retrieval — `analyzer.py` lines 188–216

Terminal output:
```
[Analyzer] Generated 36 semantic facts
[Analyzer] Retrieved 2 relevant facts for query
```

#### Step 4a: IR → Natural Language Facts — `rag/fact_converter.py`

`convert_to_facts(ir)` converts each Layer 2 semantic object into a `(fact_type, fact_text, metadata)` tuple:

| Fact # | Source Object | fact_type | Generated Text |
|--------|-------------|-----------|----------------|
| [01] | Program stats | `program_stats` | "eBPF program '...' in section 'xdp_prog': 113 instructions..." |
| [02] | NFRoleAnnotation | `nf_role` | "This eBPF program is classified as a 'firewall'..." |
| [03]–[09] | PacketAccess objects | `packet_access` | "Reads the ethernet field 'ethertype_hi'..." |
| [10] | MapSemantic | `map_semantic` | "Uses a unknown map..." |
| [11]–[14] | HelperCall objects | `helper_call` | "Calls kernel helper 'bpf_map_lookup_elem'..." |
| [15]–[36] | BranchSemantic objects | `branch_condition` | "Branch at instruction 6: if packet bounds check..." |

Total: **36 facts** — these are the "documents" in the RAG system.

> **Architecture mapping**: This step doesn't exist in the architecture doc's pipeline — the doc assumes embeddings are generated directly from Layer 2 typed objects. Your code adds an intermediate NL representation, which is necessary because you use TF-IDF (text-based) rather than learned per-fact encoders.

#### Step 4b: TF-IDF Embedding — `rag/embedder.py`

`self._embedder.fit(all_fact_texts)` builds a vocabulary from all 36 facts:

1. **Tokenize** each fact (line 24): split on whitespace/punctuation, add bigrams
   - `"Branch at instruction 38: if r2 != ETH_P_IP..."` → `["branch", "at", "instruction", "38", "if", "r2", "eth_p_ip", "ipv4", ..., "branch_at", "at_instruction", ...]`

2. **Compute IDF** (line 87): `log((N+1)/(df+1)) + 1` where N=36
   - Rare terms (appear in 1 fact) get high IDF
   - Common terms ("instruction", "branch") get low IDF

3. **Apply domain boost** (line 92): multiply by `DOMAIN_BOOST_TERMS`
   - `"eth_p_ip"` → 3.0× boost (protocol constant)
   - `"drop"` → 3.0× boost (XDP action)
   - `"instructions"` → 0.3× downweight (generic metadata)

4. **Embed each fact** as a TF-IDF vector (line 116): `tf × idf × boost`

5. **L2-normalize** all vectors (line 103)

#### Step 4c: Query Embedding + Retrieval — `analyzer.py` lines 197–216

`query_vec = self._embedder.embed_one("does this drop IPv6 traffic?")`

Tokenizes query: `["does", "this", "drop", "ipv6", "traffic", "does_this", "this_drop", "drop_ipv6", "ipv6_traffic"]`

Then `store.search(query_vec, top_k=15)` computes cosine similarity between query vector and all 36 fact vectors.

### 🔴 THE ROOT CAUSE OF THE BUG: WHY ONLY 2 FACTS ARE RETRIEVED

The query tokens are: `["does", "drop", "ipv6", "traffic", ...]`

The fact tokens for Fact [23] are: `["branch", "instruction", "38", "r2", "eth_p_ip", "ipv4", "le", "0x0008", "ethertype_check", ...]`

**There is ZERO token overlap between the query and Fact [23].**

- The query says "IPv6" — the facts say "ETH_P_IP", "IPv4", "ethertype"
- The query says "drop" — the facts say "XDP_ABORTED", "continue"
- TF-IDF computes **cosine similarity** — with no shared tokens, the score is 0.0

The only facts that match are:
- **Fact [01]** (program_stats): contains "instructions" — marginal overlap with query
- **Fact [02]** (nf_role): contains "firewall" — the domain boost gives "firewall" 2.0×, and `_classify_intent` might boost it

So the retrieval returns **only 2 facts** — the stats and role metadata. ALL the branch/packet/helper facts score 0.0 against "does this drop IPv6 traffic?" because TF-IDF has no semantic understanding.

> **Architecture mapping**: The doc says (Part 2, Section 5.1): "Raw bytecode token embeddings treat instruction bytes as tokens... Without semantic grounding, the model must learn protocol field positions from training data — a massive, brittle inductive bias." Your TF-IDF has exactly this problem but at the NL fact level.

### The Fix (Already Applied in query_engine.py but NOT in analyzer.py)

The `query_engine.py` fix injects ALL branch and packet facts for "drop"/"general" queries:
```python
elif intent in ("drop", "packet_fields", "general"):
    branch_hits = self.store.get_all_by_type("branch_condition")
    packet_hits = self.store.get_all_by_type("packet_access")
    priority_facts = [t for t, _ in role_hits] + [t for t, _ in stats_hits]
                   + [t for t, _ in packet_hits] + [t for t, _ in branch_hits]
```

**BUT** — `analyzer.py` has its **own** retrieval logic (lines 200–213) that does NOT call `query_engine.py`. The `analyze` command goes through `analyzer.py`, not `query_engine.py`. **This is the actual bug.**

The fix in `query_engine.py` only applies to `python3 cli.py query "..."` (corpus mode). The `python3 cli.py analyze file.o "..."` path goes through `analyzer.py` which has hardcoded priority types:

```python
# analyzer.py line 201 — THIS is what runs
priority_types = {"nf_role", "program_stats", "runtime_assumption", "behavioral_contract"}
```

It does NOT include `"branch_condition"` or `"packet_access"` — so those 34 branch/packet facts never reach the LLM.

---

### STAGE 5: Query Processing — `analyzer.py` lines 218–251

Terminal output:
```
[LLM] Ollama → deepseek-r1:7b (Tier 1 ⭐, 5 models available)
[Analyzer] Sending to deepseek-r1:7b...
```

#### Step 5a: LLM Prompt Construction — `analyzer.py` lines 219–235

The prompt template `ANALYZE_PROMPT` (line 69) is filled with:
- `filename`: `xdp_ddos01_blacklist_kern.o`
- `section`: `xdp_prog`
- `insn_count`: 113
- `role`: `firewall` (72%)
- `facts`: the **2 retrieved facts** (stats + role only!)
- `query`: `"does this drop IPv6 traffic?"`

So the LLM receives:
```
VERIFIED SEMANTIC FACTS (extracted from bytecode):
  [01] eBPF program '...' 113 instructions, 6 maps...
  [02] This eBPF program is classified as a 'firewall'...

USER QUESTION: does this drop IPv6 traffic?
```

**The LLM has NO ethertype checks, NO branch conditions, NO packet field accesses.** It can only reason from "it's a firewall with 113 instructions" — which is insufficient to answer whether IPv6 is dropped.

#### Step 5b: LLM Response — DeepSeek-R1

DeepSeek-R1 correctly reasons within its `<think>` block:
> "I don't see any facts here that mention IPv6 specifically... Without more information, like specific rules for IPv6 addresses or flows, I can't confirm whether it drops IPv6."

And returns:
```
DIRECT ANSWER: Conditional
VERDICT: CONDITIONAL
```

This is actually a **reasonable** answer given the facts it received. The LLM is NOT hallucinating — it's correctly saying "I can't answer this from 2 facts."

#### Step 5c: Report Printing — `analyzer.py` lines 304–329

`result.print_report()` renders the structured output to terminal.

---

## The Fix That's Needed

The problem is clear: **`analyzer.py` needs the same fact injection logic as `query_engine.py`**.

In `analyzer.py` around line 200, the priority types need to include branch and packet facts for drop/filter queries. The LLM needs to see Facts [15]–[36] (all the branch conditions including the critical Fact [23]) to reason about IPv6 dropping.

---

## Summary: What Each File Does

| File | Role | Architecture Stage | Lines |
|------|------|-------------------|-------|
| `cli.py` | Entry point, argument parsing, output formatting | User interface | 356 |
| `semantic_ir.py` | All dataclasses (Instruction, CFG, PacketAccess, BranchSemantic, etc.) | Data model | ~400 |
| `layer1/elf_parser.py` | Reads ELF64 binary → sections + maps | Stage 1 | 151 |
| `layer1/insn_decoder.py` | Decodes 8-byte eBPF instructions → Instruction objects | Stage 1 | ~200 |
| `layer1/cfg_builder.py` | Builds control flow graph from instruction list | Stage 1 | 161 |
| `layer2/protocol_resolver.py` | Maps packet offsets to protocol field names + named constants | Stage 2 | 223 |
| `layer2/semantic_extractor.py` | Walks instructions, tracks registers, extracts all Layer 2 facts | Stage 2 | 586 |
| `rag/fact_converter.py` | Converts typed IR objects to natural language strings | Stage 4 | 203 |
| `rag/embedder.py` | TF-IDF vectorizer with domain boost terms | Stage 4 | 135 |
| `rag/store.py` | In-memory vector store with cosine similarity search | Stage 4 | 141 |
| `rag/llm_client.py` | Ollama/Gemini/template backend selection and generation | Stage 5 | 210 |
| `rag/query_engine.py` | Corpus-mode query engine (NOT used by `analyze` command) | Stage 5 | ~280 |
| `analyzer.py` | Single-file analyze: runs Stages 1–5 inline | All stages | 330 |
| `pipeline.py` | Corpus-mode: index multiple files, query across them | All stages | ~250 |
