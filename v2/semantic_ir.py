"""
semantic_ir.py — The 3-Layer Semantic IR for eBPF Programs

Layer 1: Structural   (deterministic, confidence=1.0)
Layer 2: Semantic     (symbolic extraction, confidence=1.0)
Layer 3: Intent       (neural inferred + Z3 verified)

Every fact has: confidence, source, z3_verified.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import List, Optional, Dict, Any


# ─── Enumerations ────────────────────────────────────────────────────────────

class Source(Enum):
    SYMBOLIC = "symbolic"    # deterministically derived from bytecode
    NEURAL   = "neural"      # inferred by a classifier
    HYBRID   = "hybrid"      # symbolic base + neural annotation

class Verdict(Enum):
    PROVEN      = "PROVEN"
    VIOLATED    = "VIOLATED"
    CONDITIONAL = "CONDITIONAL"
    UNKNOWN     = "UNKNOWN"

class XDPAction(Enum):
    DROP     = 1
    PASS     = 2
    TX       = 3
    REDIRECT = 4
    ABORTED  = 0

class Protocol(Enum):
    ETHERNET = "ethernet"
    IPV4     = "ipv4"
    IPV6     = "ipv6"
    TCP      = "tcp"
    UDP      = "udp"
    ICMP     = "icmp"
    VLAN     = "vlan"
    UNKNOWN  = "unknown"

class MapType(Enum):
    HASH          = "BPF_MAP_TYPE_HASH"
    ARRAY         = "BPF_MAP_TYPE_ARRAY"
    PROG_ARRAY    = "BPF_MAP_TYPE_PROG_ARRAY"
    PERCPU_HASH   = "BPF_MAP_TYPE_PERCPU_HASH"
    PERCPU_ARRAY  = "BPF_MAP_TYPE_PERCPU_ARRAY"
    LRU_HASH      = "BPF_MAP_TYPE_LRU_HASH"
    LPM_TRIE      = "BPF_MAP_TYPE_LPM_TRIE"
    CPUMAP        = "BPF_MAP_TYPE_CPUMAP"
    XSKMAP        = "BPF_MAP_TYPE_XSKMAP"
    DEVMAP        = "BPF_MAP_TYPE_DEVMAP"
    QUEUE         = "BPF_MAP_TYPE_QUEUE"
    RINGBUF       = "BPF_MAP_TYPE_RINGBUF"
    UNKNOWN       = "unknown"

class MapSemanticClass(Enum):
    FLOW_TABLE       = "flow_table"        # conntrack / session state
    ROUTING_TABLE    = "routing_table"     # LPM prefix lookup
    CPU_MAP          = "cpu_map"           # cpumap for CPU redirect
    RATE_LIMITER     = "rate_limiter"      # per-flow counters
    CONFIG_STORE     = "config_store"      # static configuration
    COUNTER          = "counter"           # global/per-cpu counter
    BLACKLIST        = "blacklist"         # drop-list lookup
    REDIRECT_MAP     = "redirect_map"      # devmap/xskmap redirect
    UNKNOWN          = "unknown"

class NFRole(Enum):
    LOAD_BALANCER       = "load_balancer"
    FIREWALL            = "firewall"
    ROUTER              = "router"
    MONITOR             = "monitor"
    RATE_LIMITER        = "rate_limiter"
    CONNTRACK           = "conntrack"
    NAT                 = "nat"
    TUNNEL              = "tunnel"
    UNKNOWN             = "unknown"

class CPUSelectionType(Enum):
    CONSTANT       = "constant"       # always same CPU → hotspot!
    HASH_5TUPLE    = "hash_5tuple"    # full 5-tuple hash → good affinity
    HASH_SRC_IP    = "hash_src_ip"    # src IP only
    HASH_DST_IP    = "hash_dst_ip"    # dst IP only → hotspot risk
    MAP_LOOKUP     = "map_lookup"     # from a map (flow-pinned)
    UNKNOWN        = "unknown"


# ─── Layer 1: Structural ─────────────────────────────────────────────────────

@dataclass
class Instruction:
    pc: int                    # program counter (instruction index)
    opcode: int
    dst_reg: int
    src_reg: int
    offset: int                # signed 16-bit
    imm: int                   # signed 32-bit
    mnemonic: str              # human-readable: "LDX_W r1, [r2+12]"
    is_wide: bool = False      # True for LD_IMM64 (16-byte instruction)
    wide_imm: int = 0          # upper 32 bits for wide load

@dataclass
class BasicBlock:
    id: int
    start_pc: int
    end_pc: int                # inclusive
    instructions: List[int]    # list of PCs
    successors: List[int]      # list of BasicBlock ids
    predecessors: List[int]
    terminal_action: Optional[XDPAction] = None  # if this block exits

@dataclass
class CFG:
    blocks: Dict[int, BasicBlock]   # block_id → BasicBlock
    entry_block: int
    exit_blocks: List[int]
    back_edges: List[tuple]         # (src_block_id, dst_block_id)


# ─── Layer 2: Semantic ───────────────────────────────────────────────────────

@dataclass
class FieldRef:
    protocol: Protocol
    field_name: str       # e.g. "ethertype", "src_ip", "dst_port"
    offset: int           # byte offset from packet start
    size: int             # bytes
    
    def __str__(self):
        return f"{self.protocol.value}.{self.field_name}"

@dataclass
class PacketAccess:
    pc: int               # instruction PC
    offset: int
    size: int
    direction: str        # "read" or "write"
    field: Optional[FieldRef]          # None if offset not recognized
    ssa_var: str          # SSA variable name holding this value
    confidence: float = 1.0
    source: Source = Source.SYMBOLIC
    
    def describe(self) -> str:
        field_str = str(self.field) if self.field else f"packet[{self.offset}:{self.offset+self.size}]"
        return f"{self.direction.upper()} {field_str} at offset {self.offset} (size={self.size}B) → {self.ssa_var}"

@dataclass
class MapInfo:
    map_id: int           # internal map index (0-based)
    map_type: MapType
    key_size: int
    value_size: int
    max_entries: int
    name: str = ""        # from BTF or map section

@dataclass
class MapAccess:
    pc: int               # instruction PC of the helper call
    map_id: int
    helper_name: str      # bpf_map_lookup_elem / bpf_map_update_elem / etc.
    result_used_in_branch: bool   # is the return value checked (NULL check)?
    result_action_if_null: Optional[XDPAction]  # what happens on NULL
    key_fields: List[FieldRef]    # which packet fields build the key
    confidence: float = 1.0
    source: Source = Source.SYMBOLIC
    
    def describe(self) -> str:
        key_str = ", ".join(str(f) for f in self.key_fields) or "unknown"
        action = f" → {self.result_action_if_null.name} on miss" if self.result_action_if_null else ""
        return f"{self.helper_name}(map_{self.map_id}, key=[{key_str}]){action}"

@dataclass
class MapSemantic:
    map_id: int
    map_info: MapInfo
    access_pattern: str       # e.g. "lookup_then_drop", "lookup_update", "counter_increment"
    key_fields: List[FieldRef]
    semantic_class: MapSemanticClass
    semantic_class_confidence: float
    z3_verified: bool = False
    source: Source = Source.SYMBOLIC

    def describe(self) -> str:
        fields = ", ".join(str(f) for f in self.key_fields) or "unknown key"
        return (f"Map {self.map_id} ({self.map_info.map_type.value}): "
                f"class={self.semantic_class.value} "
                f"[key: {fields}] pattern={self.access_pattern}")

@dataclass
class HelperCall:
    pc: int
    helper_id: int
    helper_name: str
    args: Dict[str, Any]      # arg_name → value/ssa_var
    return_ssa: str
    semantic_role: str        # human-readable role
    confidence: float = 1.0
    source: Source = Source.SYMBOLIC

@dataclass
class BranchSemantic:
    pc: int
    condition_ssa: str        # e.g. "r1_v2 != 0x0800"
    condition_value: int      # the immediate being compared
    comparison: str           # "==", "!=", ">", "<", etc.
    field: Optional[FieldRef] # what protocol field is being checked
    true_action: Optional[XDPAction]    # what happens if condition is true
    false_action: Optional[XDPAction]   # what happens if condition is false
    semantic_meaning: str     # e.g. "ETHERTYPE_CHECK", "TTL_ZERO_CHECK"
    confidence: float = 1.0
    source: Source = Source.SYMBOLIC

    def describe(self) -> str:
        field_str = str(self.field) if self.field else "unknown_field"
        t = self.true_action.name if self.true_action else "continue"
        f_ = self.false_action.name if self.false_action else "continue"
        return (f"Branch@{self.pc}: if {field_str} {self.comparison} 0x{self.condition_value:x} "
                f"→ true:{t}, false:{f_} [{self.semantic_meaning}]")

@dataclass
class FlowKey:
    components: List[FieldRef]
    hash_type: str            # "symmetric_jhash", "fibonacci", "crc32", "unknown"
    cpu_selection_type: CPUSelectionType
    confidence: float = 1.0
    source: Source = Source.SYMBOLIC

    def describe(self) -> str:
        fields = ", ".join(str(f) for f in self.components) or "none"
        return f"FlowKey({fields}) via {self.hash_type} → {self.cpu_selection_type.value}"

@dataclass
class RuntimeAssumption:
    name: str
    description: str
    affected_properties: List[str]
    failure_mode: str
    verifiable_at_deploy: bool

    def describe(self) -> str:
        return f"RUNTIME_ASSUMPTION[{self.name}]: {self.description}. Failure: {self.failure_mode}"


# ─── Layer 3: Intent ─────────────────────────────────────────────────────────

@dataclass
class NFRoleAnnotation:
    role: NFRole
    sub_role: str
    confidence: float
    z3_verified: bool
    source: Source

@dataclass
class BehavioralContract:
    name: str             # e.g. "FLOW_AFFINITY", "CONNTRACK", "DROPS_NON_IPV4"
    description: str
    confidence: float
    z3_verified: bool
    verdict: Verdict
    runtime_assumptions: List[str]  # names of RuntimeAssumptions this depends on
    source: Source = Source.SYMBOLIC


# ─── Master SemanticIR ────────────────────────────────────────────────────────

@dataclass
class SemanticIR:
    program_id: str           # SHA256(bytecode) or filename
    filename: str
    section_name: str         # ELF section ("xdp", ".text", etc.)
    
    # Layer 1
    instructions: List[Instruction] = field(default_factory=list)
    cfg: Optional[CFG] = None
    maps: List[MapInfo] = field(default_factory=list)
    
    # Layer 2
    packet_accesses: List[PacketAccess] = field(default_factory=list)
    map_accesses: List[MapAccess] = field(default_factory=list)
    map_semantics: List[MapSemantic] = field(default_factory=list)
    helper_calls: List[HelperCall] = field(default_factory=list)
    branch_semantics: List[BranchSemantic] = field(default_factory=list)
    flow_key: Optional[FlowKey] = None
    runtime_assumptions: List[RuntimeAssumption] = field(default_factory=list)
    
    # Layer 3
    nf_role: Optional[NFRoleAnnotation] = None
    behavioral_contracts: List[BehavioralContract] = field(default_factory=list)
    
    # Stats
    instruction_count: int = 0
    branch_count: int = 0
    helper_call_count: int = 0
    map_access_count: int = 0

    def summary(self) -> str:
        role = self.nf_role.role.value if self.nf_role else "unknown"
        maps = len(self.maps)
        helpers = set(h.helper_name for h in self.helper_calls)
        return (
            f"Program: {self.filename} | Role: {role} | "
            f"{self.instruction_count} insns | {maps} maps | "
            f"helpers: {', '.join(helpers) or 'none'}"
        )


# ─── Query Answer ─────────────────────────────────────────────────────────────

@dataclass
class QueryAnswer:
    query: str
    verdict: Verdict
    confidence: float
    explanation: str
    evidence: List[str]           # semantic fact strings used
    caveats: List[str]            # runtime assumptions that matter
    z3_checked: bool = False
    latency_ms: float = 0.0
