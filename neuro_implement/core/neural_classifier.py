"""
neural_classifier.py — Neural Semantic Classifier for eBPF Programs
====================================================================
Trained on the data/ folder with labels from dataset_metadata.json.

Architecture: Feature-based MLP (no GPU needed, pure numpy).
Input features (per program):
  - Opcode histogram (frequency of each instruction class)
  - Packet offset bitmask (which offsets are read)
  - Helper call vector (which helpers are called)
  - Structural counts (branches, exits, loads, stores)

Output: probability distribution over NF roles:
  [router, firewall, load_balancer, nat, rate_limiter, monitor, other]

After training, the neural predictions are VERIFIED by Z3 (removing probability).
"""
import json, os, struct
import numpy as np
from typing import Optional

# ── Labels ────────────────────────────────────────────────────────────────────
ROLES = ["router", "firewall", "load_balancer", "nat",
         "rate_limiter", "monitor", "other"]

# Map dataset program_type → role label
PROG_TYPE_TO_ROLE = {
    "XDP Hook":          None,   # refined by structural analysis
    "TC Hook":           None,
    "Socket/Networking": "other",
    "Kprobe":            "monitor",
    "Tracepoint":        "monitor",
    "Other eBPF":        "other",
}

# Map filename hints → role label (overrides program_type)
NAME_HINTS = {
    "router": "router",   "fwd": "router",       "redirect": "router",
    "firewall": "firewall", "filter": "firewall", "acl": "firewall",
    "ddos": "firewall",   "blacklist": "firewall",
    "lb": "load_balancer", "load_balanc": "load_balancer",
    "flow_hash": "load_balancer", "cpu_map": "load_balancer",
    "nat": "nat",  "snat": "nat", "dnat": "nat",
    "iptunnel": "nat",
    "rate": "rate_limiter", "ratelimit": "rate_limiter",
    "monitor": "monitor", "trace": "monitor",
    "kprobe": "monitor",  "tracepoint": "monitor",
}


# ── Feature Extraction ────────────────────────────────────────────────────────
def extract_features(insns: list) -> np.ndarray:
    """
    Extract a fixed-length feature vector from a decoded eBPF program.
    Features are designed to be discriminative across NF roles.
    """
    # 1. Instruction class histogram (8 classes × 1 = 8 features)
    class_counts = np.zeros(8, dtype=np.float32)
    for ins in insns:
        cls = ins.opcode & 0x07
        if 0 <= cls < 8:
            class_counts[cls] += 1

    # 2. ALU operation histogram (14 ops × 1 = 14 features)
    alu_ops = np.zeros(14, dtype=np.float32)
    alu_names = [0x00,0x10,0x20,0x30,0x40,0x50,0x60,0x70,
                 0x80,0x90,0xA0,0xB0,0xC0,0xD0]
    for ins in insns:
        if (ins.opcode & 0x07) in (4, 7):  # BPF_ALU or BPF_ALU64
            op = ins.opcode & 0xF0
            if op in alu_names:
                alu_ops[alu_names.index(op)] += 1

    # 3. Packet offset read bitmask (offsets 0-63 = 64 features)
    pkt_reads = np.zeros(64, dtype=np.float32)
    for ins in insns:
        if (ins.opcode & 0x07) == 0x01:  # BPF_LDX
            off = ins.off
            if 0 <= off < 64:
                pkt_reads[off] = 1.0

    # 4. Helper call vector (helpers 0-60 = 61 features, sparse)
    helper_vec = np.zeros(61, dtype=np.float32)
    for ins in insns:
        if ins.opcode == 0x85:  # CALL
            h = ins.imm
            if 0 <= h < 61:
                helper_vec[h] = 1.0

    # 5. Structural counts (8 features)
    n_insns   = len(insns)
    n_branch  = sum(1 for i in insns if (i.opcode & 0x07) == 5)   # BPF_JMP
    n_exit    = sum(1 for i in insns if i.opcode == 0x95)
    n_load    = sum(1 for i in insns if (i.opcode & 0x07) == 1)   # BPF_LDX
    n_store   = sum(1 for i in insns if (i.opcode & 0x07) == 3)   # BPF_STX
    n_call    = sum(1 for i in insns if i.opcode == 0x85)
    has_hash  = float(any((i.opcode & 0xF0) in (0xA0, 0x50, 0x60, 0x70)
                          for i in insns))
    branch_ratio = n_branch / max(n_insns, 1)

    structural = np.array([
        min(n_insns / 1000, 1.0),   # normalized instruction count
        min(n_branch / 50, 1.0),    # normalized branch count
        float(n_exit > 1),           # multiple exits
        min(n_load / 20, 1.0),      # normalized load count
        min(n_store / 20, 1.0),     # normalized store count
        min(n_call / 10, 1.0),      # normalized call count
        has_hash,                    # has XOR/AND/LSH ops (hash indicator)
        branch_ratio,                # branch density
    ], dtype=np.float32)

    return np.concatenate([class_counts, alu_ops, pkt_reads,
                            helper_vec, structural])  # total: 155 features


FEATURE_DIM = 155


# ── MLP Classifier ────────────────────────────────────────────────────────────
class MLPClassifier:
    """
    Simple 3-layer MLP: 155 → 64 → 32 → 7
    Trained via cross-entropy with Adam optimizer (numpy only).
    """
    def __init__(self):
        rng = np.random.default_rng(42)
        self.W1 = rng.standard_normal((FEATURE_DIM, 64)).astype(np.float32) * 0.01
        self.b1 = np.zeros(64, dtype=np.float32)
        self.W2 = rng.standard_normal((64, 32)).astype(np.float32) * 0.01
        self.b2 = np.zeros(32, dtype=np.float32)
        self.W3 = rng.standard_normal((32, len(ROLES))).astype(np.float32) * 0.01
        self.b3 = np.zeros(len(ROLES), dtype=np.float32)

    def _relu(self, x):    return np.maximum(0, x)
    def _softmax(self, x): e = np.exp(x - x.max()); return e / e.sum()

    def forward(self, x: np.ndarray) -> np.ndarray:
        h1 = self._relu(x @ self.W1 + self.b1)
        h2 = self._relu(h1 @ self.W2 + self.b2)
        return self._softmax(h2 @ self.W3 + self.b3)

    def predict(self, x: np.ndarray) -> tuple[str, float]:
        probs = self.forward(x)
        idx   = int(probs.argmax())
        return ROLES[idx], float(probs[idx])

    def train(self, X: np.ndarray, Y: np.ndarray,
              epochs: int = 200, lr: float = 0.01):
        """Train with cross-entropy loss + Adam optimizer."""
        # Adam state
        params = [self.W1, self.b1, self.W2, self.b2, self.W3, self.b3]
        m = [np.zeros_like(p) for p in params]
        v = [np.zeros_like(p) for p in params]
        b1, b2, eps = 0.9, 0.999, 1e-8
        t = 0

        n = len(X)
        for epoch in range(epochs):
            # Shuffle
            idx = np.random.permutation(n)
            X, Y = X[idx], Y[idx]
            total_loss = 0.0

            for xi, yi in zip(X, Y):
                t += 1
                # Forward
                h1 = self._relu(xi @ self.W1 + self.b1)
                h2 = self._relu(h1 @ self.W2 + self.b2)
                logits = h2 @ self.W3 + self.b3
                probs  = self._softmax(logits)
                loss   = -np.log(probs[yi] + 1e-10)
                total_loss += loss

                # Backward
                dlogits = probs.copy(); dlogits[yi] -= 1
                dW3 = h2[:, None] * dlogits[None, :]
                db3 = dlogits
                dh2 = dlogits @ self.W3.T
                dh2 *= (h2 > 0)
                dW2 = h1[:, None] * dh2[None, :]
                db2 = dh2
                dh1 = dh2 @ self.W2.T
                dh1 *= (h1 > 0)
                dW1 = xi[:, None] * dh1[None, :]
                db1 = dh1

                grads = [dW1, db1, dW2, db2, dW3, db3]
                for i, (p, g) in enumerate(zip(params, grads)):
                    m[i] = b1*m[i] + (1-b1)*g
                    v[i] = b2*v[i] + (1-b2)*(g**2)
                    m_hat = m[i] / (1 - b1**t)
                    v_hat = v[i] / (1 - b2**t)
                    p -= lr * m_hat / (np.sqrt(v_hat) + eps)

            if (epoch+1) % 50 == 0:
                acc = self.accuracy(X, Y)
                print(f"  Epoch {epoch+1}/{epochs}: "
                      f"loss={total_loss/n:.4f} acc={acc:.2%}")

    def accuracy(self, X, Y):
        correct = sum(self.forward(x).argmax() == y for x, y in zip(X, Y))
        return correct / len(X)

    def save(self, path: str):
        np.savez(path,
                 W1=self.W1, b1=self.b1, W2=self.W2,
                 b2=self.b2, W3=self.W3, b3=self.b3)
        print(f"  Model saved → {path}")

    def load(self, path: str):
        d = np.load(path + ".npz")
        self.W1, self.b1 = d["W1"], d["b1"]
        self.W2, self.b2 = d["W2"], d["b2"]
        self.W3, self.b3 = d["W3"], d["b3"]
        print(f"  Model loaded ← {path}")


# ── Label inference from filename + metadata ──────────────────────────────────
def infer_label(filename: str, metadata: dict) -> Optional[str]:
    """Infer the NF role label for a file."""
    fname = filename.lower()
    # Check filename hints first
    for hint, role in NAME_HINTS.items():
        if hint in fname:
            return role
    # Fall back to program_type from metadata
    info = metadata.get(filename, {})
    ptype = info.get("program_type", "")
    return PROG_TYPE_TO_ROLE.get(ptype, "other")


# ── Training Pipeline ─────────────────────────────────────────────────────────
def build_training_data(data_dir: str, metadata: dict) -> tuple:
    """
    Scan data_dir for .o files, decode them, extract features + labels.
    Returns (X, Y, filenames).
    """
    import sys
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
    from core.ebpf_decoder import decode_program

    X, Y, names = [], [], []

    for fname in sorted(os.listdir(data_dir)):
        if not fname.endswith(".o"):
            continue
        fpath = os.path.join(data_dir, fname)
        try:
            raw = open(fpath, "rb").read()
            # Try to get eBPF section from ELF
            insns = _extract_any_code_section(raw, fpath)
            if not insns:
                continue
            feats = extract_features(insns)
            label = infer_label(fname, metadata)
            if label and label in ROLES:
                X.append(feats)
                Y.append(ROLES.index(label))
                names.append(fname)
        except Exception as e:
            pass  # skip corrupt files

    return np.array(X, dtype=np.float32), np.array(Y, dtype=np.int64), names


def _extract_any_code_section(raw: bytes, fpath: str) -> list:
    """Try ELF parsing; fall back to raw decode."""
    from core.ebpf_decoder import decode_program
    if len(raw) < 64 or raw[:4] != b'\x7fELF':
        return []
    try:
        import struct as _s
        e_shoff     = _s.unpack_from('<Q', raw, 40)[0]
        e_shentsize = _s.unpack_from('<H', raw, 58)[0]
        e_shnum     = _s.unpack_from('<H', raw, 60)[0]
        e_shstrndx  = _s.unpack_from('<H', raw, 62)[0]
        strtab_off  = _s.unpack_from('<Q', raw,
                      e_shoff + e_shstrndx * e_shentsize + 24)[0]

        best = b''
        for i in range(e_shnum):
            base   = e_shoff + i * e_shentsize
            sh_type = _s.unpack_from('<I', raw, base + 4)[0]
            sh_off  = _s.unpack_from('<Q', raw, base + 24)[0]
            sh_size = _s.unpack_from('<Q', raw, base + 32)[0]
            sh_name = _s.unpack_from('<I', raw, base)[0]
            name_end = raw.index(b'\x00', strtab_off + sh_name)
            name = raw[strtab_off + sh_name:name_end].decode('utf-8', errors='replace')
            if sh_type == 1 and sh_size >= 8 and sh_size % 8 == 0:
                if not any(s in name for s in ['.', 'maps', 'license', 'eh_frame']):
                    if sh_size > len(best):
                        best = raw[sh_off:sh_off + sh_size]
        if best:
            return decode_program(best)
    except Exception:
        pass
    return []
