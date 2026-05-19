# One Data Structure to Rule Them All: Full SMT Encoding of eBPF

> **The insight:** Instead of extracting different fact types for different queries, we encode the ENTIRE eBPF program as ONE Z3 formula. Any query becomes: add a constraint, check SAT/UNSAT. No probability. No multiple extractors. One pass. One structure.

---

## 1. The Problem with Multiple Extractors

In the demand-driven architecture, we had:
```
Query about maps       → run Neural Map Classifier      → probabilistic output
Query about ordering   → run Path Condition Analyzer     → separate analysis
Query about protocols  → run Static Dataflow Rules       → separate analysis
Query about similarity → run eBPF-CLAP                   → probabilistic output
```

Problems:
- **Multiple passes** over the bytecode for different query types
- **Probabilistic outputs** from neural classifiers (p=0.91 is not certainty)
- **Information loss** — each extractor sees only its slice of the program
- **Engineering complexity** — maintaining a toolkit of extractors

Your question is: **can we capture everything in ONE structure?**

**Yes. And eBPF is uniquely suited for this.**

---

## 2. The Key Insight: eBPF Programs Are Bounded

Most programs can't be fully encoded as SMT formulas because they have:
- Infinite loops (unbounded execution)
- Unbounded memory (dynamic allocation)
- Unbounded recursion

**eBPF has NONE of these problems.** The Linux kernel verifier guarantees:
- ✅ No infinite loops (bounded execution, max ~1M instructions)
- ✅ Fixed memory (512-byte stack, 11 registers)
- ✅ No recursion
- ✅ Finite, bounded maps (max_entries is known at load time)
- ✅ Small programs (typically <4096 instructions)

This means we can encode the **ENTIRE** eBPF program as a single SMT formula. No approximation. No probability. The formula IS the program, mathematically.

---

## 3. The Data Structure: SSA-SMT Formula

We convert every instruction into **Static Single Assignment (SSA)** form, where each register assignment creates a new Z3 variable. The result is one massive formula.

### How It Works

**eBPF bytecode:**
```
0: r6 = r1                    // save context pointer
1: r0 = *(u16*)(r6 + 12)      // read eth_type
2: if r0 != 0x0800 goto 5     // check IPv4
3: r0 = *(u8*)(r6 + 23)       // read ip_ttl
4: if r0 == 0 goto 5          // check TTL
   r0 = XDP_PASS; exit        // pass
5: r0 = XDP_DROP; exit        // drop
```

**SSA-SMT Encoding (one formula, one pass):**
```python
from z3 import *

# The entire packet is ONE symbolic BitVector
packet = BitVec("packet", 1500 * 8)  # up to 1500 bytes

# Every register at every program point is a Z3 variable
r0_0 = BitVec("r0_0", 64)  # r0 at instruction 0
r6_0 = BitVec("r6_0", 64)  # r6 at instruction 0

# Instruction 0: r6 = r1 (context pointer)
ctx_ptr = BitVec("ctx_ptr", 64)
r6_1 = ctx_ptr

# Instruction 1: r0 = *(u16*)(r6 + 12) → read eth_type from packet
eth_type = Extract(111, 96, packet)  # bytes 12-13, big-endian

# Instruction 2: branch on eth_type
is_ipv4 = (eth_type == BitVecVal(0x0800, 16))

# Instruction 3: r0 = *(u8*)(r6 + 23) → read ip_ttl
ip_ttl = Extract(191, 184, packet)  # byte 23

# Instruction 4: branch on TTL
ttl_zero = (ip_ttl == BitVecVal(0, 8))

# Final action — THE KEY: encodes ALL paths in one formula
action = If(Not(is_ipv4), 
            BitVecVal(1, 32),           # DROP (XDP_DROP = 1)
            If(ttl_zero,
               BitVecVal(1, 32),        # DROP
               BitVecVal(2, 32)))       # PASS (XDP_PASS = 2)
```

**That's it.** `action` is now a single Z3 expression that captures the behavior of the ENTIRE program for ALL possible input packets. No probability. No approximation. Pure math.

---

## 4. Answering ANY Query: Just Add Constraints

Now ANY query becomes trivial: express what you want to check, add it as a constraint, and ask Z3.

### Query: "Non-IPv4 packets must not be forwarded"
```python
solver = Solver()
# Can a non-IPv4 packet be PASSED?
solver.add(eth_type != 0x0800)    # non-IPv4
solver.add(action == 2)            # but somehow passed
result = solver.check()            # → UNSAT ✅ (impossible)
```

### Query: "Zero TTL must be dropped"
```python
solver = Solver()
solver.add(ip_ttl == 0)           # zero TTL
solver.add(action != 1)            # but NOT dropped
result = solver.check()            # → UNSAT ✅ (always dropped)
```

### Query: "Is there any packet that causes conflicting actions?"
```python
solver = Solver()
# This is automatically impossible in our encoding because `action`
# is a deterministic function of the packet bits — by construction,
# every packet maps to exactly one action. No conflicts possible.
```

### Query: "Does this program check TCP flags?"
```python
# The formula already contains every byte of the packet that is read.
# We just check: does the formula reference bits 33*8 to 33*8+7 (TCP flags offset)?
# This is a SYNTACTIC check on the Z3 formula — no neural network needed.
tcp_flags_byte = Extract(271, 264, packet)
# If tcp_flags_byte appears in the formula's dependency tree → YES
```

### Query: "What packet is dropped but shouldn't be?" (finding bugs)
```python
solver = Solver()
solver.add(action == 1)            # packet is dropped
solver.add(eth_type == 0x0800)     # but it's valid IPv4
solver.add(ip_ttl > 0)             # with valid TTL
result = solver.check()
if result == sat:
    model = solver.model()
    print("BUG: This packet is wrongly dropped:", model)
```

**Every single query is the same pattern:** add constraints → check SAT/UNSAT. No different extractors. No probability. One data structure.

---

## 5. Where Does Neural/ML Fit?

In this architecture, the neural network has ONE job: **translate the human's natural language into Z3 constraints.**

```
"Non-IPv4 must not be forwarded"
        │
        ▼ (LLM)
solver.add(eth_type != 0x0800)
solver.add(action == XDP_PASS)
        │
        ▼ (Z3)
UNSAT ✅
```

The neural network **never touches the bytecode analysis.** The bytecode is encoded purely symbolically. The only "neural" part is understanding what the human is asking.

**And even this neural step is constrained:**
- Grammar-constrained JSON output (LLM can't generate invalid Z3)
- CEGIS loop catches errors (Z3 counter-examples correct the LLM)

**Zero probability in the verification path. 100% deterministic.**

---

## 6. Efficiency Comparison

| Approach | Bytecode Analysis | Per Query | Probability? | Handles Any Query? |
|---|---|---|---|---|
| Yaksha v1 (Prolog) | One pass, 6 fact types | ~ms | No | ❌ Only 6 types |
| Demand-Driven (prev.) | Per-query, multiple extractors | ~2-8s | ⚠️ Yes (neural classifiers) | ✅ Yes |
| **Full SMT Encoding** | **One pass, complete** | **~ms** | **No** | **✅ Yes** |

The full SMT encoding is:
- **One pass** over the bytecode (build the formula once)
- **Millisecond queries** (Z3 just checks satisfiability)
- **Zero probability** (everything is SAT/UNSAT)
- **Any query** (just add constraints)

---

## 7. Why eBPF Makes This Feasible (But x86 Doesn't)

This approach would be infeasible for general x86 binaries (unbounded loops, dynamic memory). But eBPF's constraints make it practical:

| eBPF Property | Why It Helps SMT Encoding |
|---|---|
| Max ~1M instructions | Bounded formula size |
| 11 registers only | Small symbolic state |
| 512-byte stack | Bounded memory model |
| No loops (verifier enforced) | No loop unrolling needed |
| Known map sizes | Bounded symbolic arrays |
| ~100 BPF helpers | Finite function summaries |

**eBPF is arguably the BEST target in the world for full SMT encoding.** The Linux verifier already guarantees all the properties that make SMT tractable.

---

## 8. The Architecture (Simplified)

```
eBPF Bytecode
     │
     ▼ (ONE PASS — purely symbolic, no neural network)
┌─────────────────────────────────┐
│  SSA-SMT Encoder                │
│  Every instruction → Z3 expr   │
│  Result: ONE formula = program  │
└─────────────────┬───────────────┘
                  │
                  ▼
         ┌────────────────┐
         │  Z3 Formula    │ ← The ONE data structure
         │  (cached)      │    Contains ALL information
         └────────┬───────┘    about the program
                  │
    ┌─────────────┼─────────────┐
    │             │             │
    ▼             ▼             ▼
  Query 1      Query 2      Query N
  (add constraints, check SAT/UNSAT — milliseconds each)
    ▲             ▲             ▲
    │             │             │
    └─────────────┼─────────────┘
                  │
         ┌────────┴───────┐
         │  LLM (CEGIS)   │ ← Only neural part:
         │  NL → Z3       │    translate human language
         └────────────────┘
```

**One data structure. One pass. No probability. Any query. Millisecond answers.**
