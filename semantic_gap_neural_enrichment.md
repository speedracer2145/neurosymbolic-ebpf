# The Semantic Gap: Why Z3 Encoding Alone Is Not Enough, and How Neural Networks Fill It

> **The problem you identified:** Even if we encode the ENTIRE bytecode as a Z3 formula, the formula captures SYNTAX (what instructions execute) but not SEMANTICS (what those instructions MEAN). We need to understand patterns, roles, and intent — not just instruction sequences.

---

## 1. The Gap: Syntax vs. Semantics

### What the Z3 formula knows (SYNTAX):
```
"Instruction 5 loads 2 bytes from packet offset 12 and compares to 0x0800"
"Instruction 8 calls bpf_map_lookup_elem with a 4-byte key"
"If the map lookup returns NULL, the program returns 1 (XDP_DROP)"
```

### What the Z3 formula does NOT know (SEMANTICS):
```
"This program is a firewall"
"This map is used for connection tracking"
"This code pattern implements rate limiting"
"Offset 12 is the EtherType field"
"Comparing to 0x0800 means checking for IPv4"
"This NF behaves like Katran load balancer"
```

### Why this matters for queries:

An operator asks: *"Does this firewall track connection state?"*

The Z3 formula has no concept of "firewall" or "connection state." It only knows bytes, offsets, and branches. It cannot answer this question.

**This is the semantic gap. And this is precisely where neural networks are not optional — they are essential.**

---

## 2. The Solution: Neural Semantic Enrichment + Symbolic Verification

The architecture has two layers working together:

```
┌────────────────────────────────────────────────────────────┐
│  LAYER 1: Neural Semantic Layer                             │
│  "WHAT does this program MEAN?"                             │
│                                                             │
│  Input:  Raw bytecode or Z3 formula structure               │
│  Output: Semantic annotations (hypotheses)                  │
│                                                             │
│  • NF Role: "This is a firewall" (confidence: 0.94)        │
│  • Map Type: "This map is conntrack" (confidence: 0.91)    │
│  • Pattern: "This code checks TCP SYN flags" (conf: 0.87)  │
│  • Behavior: "Drops non-IP traffic" (confidence: 0.96)     │
└───────────────────────┬────────────────────────────────────┘
                        │ hypotheses
                        ▼
┌────────────────────────────────────────────────────────────┐
│  LAYER 2: Symbolic Verification Layer                       │
│  "Is that hypothesis ACTUALLY TRUE in the bytecode?"        │
│                                                             │
│  Z3 checks: is the semantic annotation consistent           │
│  with the actual bytecode behavior?                         │
│                                                             │
│  • "This is conntrack" → verify: does the map have          │
│    5-tuple key structure AND condition-dependent drop/pass? │
│    Z3: SAT ✅ → annotation confirmed                       │
│                                                             │
│  • "Drops non-IP" → verify: eth_type ≠ 0x0800 → DROP?     │
│    Z3: UNSAT ✅ → annotation confirmed                     │
└────────────────────────────────────────────────────────────┘
```

**The neural network proposes. Z3 verifies. No probability in the final answer.**

---

## 3. What Semantic Patterns Need to Be Recognized

### A. NF Role Classification
*"What KIND of network function is this?"*

| Role | Bytecode Patterns the Neural Network Learns |
|---|---|
| **Router** | Reads `ip_dst`, does LPM lookup in a map, decrements `ip_ttl`, calls `bpf_redirect` |
| **Firewall** | Uses LRU_HASH map with 5-tuple key, drops based on map lookup result (NULL = drop) |
| **NAT** | Reads `ip_src/ip_dst`, writes to `ip_src/ip_dst` (modifies addresses), updates checksum |
| **Load Balancer** | Hashes 5-tuple, looks up backend in map, calls `bpf_redirect` to different interfaces |
| **ACL** | Reads specific fields, compares against constants/ranges, drops or passes — no map writes |
| **Rate Limiter** | Uses PERCPU_ARRAY map as counter, increments per packet, drops when counter > threshold |

The neural network sees the INSTRUCTION SEQUENCE and learns which role it corresponds to. Z3 then verifies the role is consistent with actual behavior.

### B. Map Semantic Classification
*"What is this BPF_MAP used for?"*

| Map Semantic | Feature Pattern |
|---|---|
| **Connection Tracking** | map_type=LRU_HASH, key_size=12-16 (5-tuple hash), value has timeout/state fields, lookup result controls drop/pass |
| **Routing Table** | map_type=LPM_TRIE or HASH, key=IP prefix, value=interface index, result feeds `bpf_redirect` |
| **Rate Limit Counter** | map_type=PERCPU_ARRAY, value=integer counter, incremented per packet, compared to threshold |
| **Configuration Store** | map_type=ARRAY, read-only (no update calls), values used as thresholds/parameters |
| **Session Cache** | map_type=HASH, key=session ID, value=session state, both read and written |

### C. Protocol Pattern Detection
*"What protocol-level behaviors does this code implement?"*

| Pattern | How the Neural Network Detects It |
|---|---|
| **IPv4 check** | Reads 2 bytes at offset 12, compares to 0x0800 |
| **TTL check** | Reads 1 byte at offset 22 (in IPv4 header), compares to 0 |
| **TCP flag check** | Reads 1 byte at offset 33 (TCP flags byte), masks with SYN/ACK/FIN bits |
| **VLAN handling** | Reads/writes at offset 14-17 (VLAN tag position) |
| **Encapsulation** | Calls `bpf_xdp_adjust_head` to prepend/remove headers |
| **Checksum update** | Calls `bpf_l3_csum_replace` or `bpf_l4_csum_replace` |

---

## 4. How the Neural Network Learns These Patterns

### Training Data
We compile known open-source eBPF programs with labels:

```
Katran (Facebook)     → label: load_balancer
Cilium (firewall)     → label: firewall + conntrack_map
xdp_router_ipv4       → label: router
simple_xdp_drop       → label: acl
tc_nat                → label: nat
```

### Input Representation
The neural network sees the bytecode as a SEQUENCE of instruction encodings:

```
Each instruction → 5 features:
  [opcode_class, dst_reg, src_reg, offset, immediate]

Program → sequence of N instruction vectors → shape (N, 5)
```

### Model Architecture Options

**Option A: 1D-CNN over instruction sequence**
```
Instructions (N, 5) → Conv1D → Conv1D → GlobalPool → Dense → Softmax
Output: [p_router, p_firewall, p_nat, p_lb, p_acl, p_rate_limiter]
```

**Option B: GNN over CFG**
```
CFG nodes (basic blocks) → GNN message passing → Graph-level readout → Dense → Softmax
Advantage: captures control flow structure, not just instruction sequence
```

**Option C: Transformer over instruction sequence**
```
Instructions (N, 5) → Positional Encoding → Self-Attention → Classification head
Advantage: captures long-range dependencies (e.g., map lookup in block 1, drop in block 50)
```

### The Output
The neural network produces semantic annotations WITH confidence scores:

```python
annotations = {
    "nf_role":    {"class": "firewall",   "confidence": 0.94},
    "map_0_type": {"class": "conntrack",  "confidence": 0.91},
    "map_1_type": {"class": "config",     "confidence": 0.88},
    "patterns":   ["ipv4_check", "tcp_flag_check", "stateful_drop"],
}
```

---

## 5. How Z3 Verifies Neural Annotations (Removing Probability)

Here's the critical step. The neural network says "this map is conntrack with 91% confidence." We don't accept 91%. We verify with Z3.

### Verification of "this map is conntrack"

What defines a conntrack map?
1. Lookup result controls whether packet is dropped or passed
2. The map is written to (new connections are inserted)
3. The drop happens when lookup returns NULL

We encode these as Z3 checks against the bytecode formula:

```python
# Check 1: Does map lookup result control the action?
solver = Solver()
solver.add(program_formula)
# Find two packets: same everything, but one has map hit, one doesn't
solver.add(map_lookup_result_1 != BitVecVal(0, 64))   # map hit
solver.add(action_1 == XDP_PASS)                       # passes
solver.add(map_lookup_result_2 == BitVecVal(0, 64))    # map miss
solver.add(action_2 == XDP_DROP)                        # drops
result = solver.check()
# If SAT → confirmed: map lookup controls action → conntrack pattern ✅

# Check 2: Does the program write to the map?
# (Look for bpf_map_update_elem calls referencing the same map)
has_map_write = map_id in map_update_instructions
# This is a syntactic check — no Z3 needed, just scan the instructions

# Check 3: Does NULL → DROP?
solver2 = Solver()
solver2.add(program_formula)
solver2.add(map_lookup_result == BitVecVal(0, 64))  # NULL
solver2.add(action != XDP_DROP)                       # but NOT dropped
result2 = solver2.check()
# If UNSAT → confirmed: NULL always causes DROP ✅
```

**Result:** The neural network's 91% confidence is replaced by a binary Z3 proof.

```
Neural: "conntrack with 91% confidence"
Z3:     "conntrack: VERIFIED ✅" (or "REJECTED ❌")

No probability in the final output.
```

---

## 6. The Full Architecture (Revised)

```
eBPF Bytecode
     │
     ├─────────────────────────────────┐
     │                                 │
     ▼ (Symbolic — one pass)           ▼ (Neural — one pass)
┌─────────────────┐           ┌──────────────────────┐
│ SSA-SMT Encoder │           │ Semantic Classifier   │
│ Bytecode → Z3   │           │ (CNN/GNN/Transformer) │
│ formula          │           │                      │
│ (ALL behavior)  │           │ Learns: NF role,     │
│                  │           │ map types, protocol  │
│                  │           │ patterns             │
└────────┬────────┘           └──────────┬───────────┘
         │                               │
         │ Z3 Formula                    │ Semantic Annotations
         │ (deterministic)               │ (probabilistic)
         │                               │
         └───────────┬───────────────────┘
                     │
                     ▼
         ┌───────────────────────┐
         │  Annotation Verifier  │
         │  Z3 checks: is each  │
         │  neural annotation    │
         │  consistent with the  │
         │  actual bytecode?     │
         │                       │
         │  IN:  "conntrack 91%" │
         │  OUT: "conntrack ✅"  │
         │  (or "REJECTED ❌")   │
         └───────────┬───────────┘
                     │
                     ▼
         ┌───────────────────────┐
         │  VERIFIED Knowledge   │
         │  Base                 │
         │                       │
         │  Z3 formula           │
         │  + verified semantic  │
         │  annotations          │
         │                       │
         │  = COMPLETE picture   │
         │    of the program     │
         │    (syntax + meaning) │
         └───────────┬───────────┘
                     │
                     ▼
              Any NL Query
              (LLM → Z3 constraints → CEGIS)
              → Answered with mathematical certainty
```

---

## 7. Why This Is Genuinely Neurosymbolic

| Component | Role | Pattern |
|---|---|---|
| **Neural Semantic Classifier** | Understands WHAT the bytecode means | Neural → Symbolic (generates hypotheses) |
| **Z3 Bytecode Formula** | Captures ALL syntactic behavior | Purely symbolic |
| **Annotation Verifier** | Removes probability from neural output | Symbolic verifies Neural |
| **LLM Query Translator** | Understands WHAT the human asks | Neural → Symbolic |
| **CEGIS Loop** | Corrects LLM errors with Z3 counter-examples | Symbolic corrects Neural |

All three NSP patterns are present:
- **Neural → Symbolic:** Neural classifier generates semantic annotations; LLM generates query constraints
- **Symbolic → Neural:** Z3 counter-examples correct the LLM; Z3 verification accepts/rejects neural annotations
- **Neural ↔ Symbolic:** CEGIS is a tight bidirectional loop

**The neural network adds UNDERSTANDING. Z3 adds CERTAINTY. Together they give you a complete, verified picture of any eBPF program — syntax AND semantics — with zero probability in the output.**
