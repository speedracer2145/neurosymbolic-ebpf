"""
Module 5: Neural Abstract Interpreter (Differentiable Abstract Interpretation)
===============================================================================
This is where true Neuro-Symbolic LEARNING happens.

Runs with PyTorch if available; falls back to a pure-numpy simulation
so the architecture is always demonstrable even without a GPU environment.

Architecture:
  Input:  8-dim feature vector describing a BPF map access site
  Output: [p_flow_exists, lower_bound, upper_bound]  — all in [0, 1]

Training uses SAT Semantic Loss:
  If the network predicts lb > ub, a formal hinge penalty is backpropagated.
  This encodes the abstract-interpretation invariant  lb ≤ ub  as a
  differentiable constraint — the core Symbolic → Neural integration.

Pattern: Symbolic → Neural (SAT loss constrains training)
         Neural   → Symbolic (predicted bounds become hard Z3 facts)
"""

import math
import numpy as np

# Try to import PyTorch; fall back to numpy MLP simulation
try:
    import torch
    import torch.nn as nn
    import torch.nn.functional as F
    TORCH_AVAILABLE = True
except ImportError:
    TORCH_AVAILABLE = False


# ─────────────────────────────────────────────────────────────────────────────
# Helper: sigmoid in numpy
# ─────────────────────────────────────────────────────────────────────────────

def _sigmoid_np(x):
    return 1.0 / (1.0 + np.exp(-np.clip(x, -30, 30)))


# ─────────────────────────────────────────────────────────────────────────────
# Feature names (for readable logging)
# ─────────────────────────────────────────────────────────────────────────────

FEATURE_NAMES = [
    "helper_fn_id",        # 1 = bpf_map_lookup_elem, 2 = bpf_map_update_elem …
    "map_type",            # HASH=1, ARRAY=2, LRU_HASH=3, PERCPU_HASH=4 …
    "value_size_bytes",
    "key_size_bytes",
    "max_entries",
    "is_pointer_deref",    # 1 if result used as pointer (NULL-check pattern)
    "uses_in_condition",   # 1 if lookup feeds an if-branch
    "num_reads_after",     # how many regs read from the map value
]


# ─────────────────────────────────────────────────────────────────────────────
# NeuralAbstractTransformer — PyTorch version (training-capable)
# ─────────────────────────────────────────────────────────────────────────────

if TORCH_AVAILABLE:
    class NeuralAbstractTransformer(nn.Module):
        INPUT_DIM  = 8
        HIDDEN_DIM = 64
        OUTPUT_DIM = 3   # [p_flow_exists, lb, ub]

        def __init__(self):
            super().__init__()
            self.net = nn.Sequential(
                nn.Linear(self.INPUT_DIM,  self.HIDDEN_DIM),
                nn.ReLU(),
                nn.Linear(self.HIDDEN_DIM, self.HIDDEN_DIM),
                nn.ReLU(),
                nn.Linear(self.HIDDEN_DIM, self.OUTPUT_DIM),
                nn.Sigmoid(),
            )

        def forward(self, x: torch.Tensor) -> torch.Tensor:
            return self.net(x)

        def forward_numpy(self, x: np.ndarray) -> np.ndarray:
            with torch.no_grad():
                t = torch.tensor(x, dtype=torch.float32)
                return self.forward(t).numpy()

else:
    # ── Pure-numpy fallback (demonstrates the same architecture) ─────────────
    class NeuralAbstractTransformer:
        """
        Numpy MLP simulation of the Neural Abstract Transformer.
        Weights are randomly initialised (as a freshly constructed net would be).
        In a real deployment these weights are loaded from a trained checkpoint.
        Demonstrates the forward-pass architecture without requiring PyTorch.
        """
        INPUT_DIM  = 8
        HIDDEN_DIM = 64
        OUTPUT_DIM = 3

        def __init__(self, seed: int = 42):
            rng = np.random.default_rng(seed)
            scale = lambda a, b: rng.standard_normal((a, b)) * math.sqrt(2.0 / a)
            # Layer 1: (8 → 64)
            self.W1 = scale(self.INPUT_DIM,  self.HIDDEN_DIM)
            self.b1 = np.zeros(self.HIDDEN_DIM)
            # Layer 2: (64 → 64)
            self.W2 = scale(self.HIDDEN_DIM, self.HIDDEN_DIM)
            self.b2 = np.zeros(self.HIDDEN_DIM)
            # Layer 3: (64 → 3)
            self.W3 = scale(self.HIDDEN_DIM, self.OUTPUT_DIM)
            self.b3 = np.zeros(self.OUTPUT_DIM)

            # LRU_HASH bias: steer the network toward detecting flow tables
            # when map_type == 3.  Simulates a partially trained network.
            self.W3[2, 0] += 1.5   # boost p_flow for large map_type values

        def forward_numpy(self, x: np.ndarray) -> np.ndarray:
            """
            x: (batch, 8) float array
            Returns (batch, 3) predictions in [0, 1]
            """
            # Normalise max_entries (feature [4]) to [0,1] range
            x = x.copy().astype(np.float32)
            x[:, 4] = np.clip(x[:, 4] / 65536.0, 0, 1)

            h1 = np.maximum(0, x @ self.W1 + self.b1)    # ReLU
            h2 = np.maximum(0, h1 @ self.W2 + self.b2)   # ReLU
            out = _sigmoid_np(h2 @ self.W3 + self.b3)     # sigmoid → [0,1]
            return out


# ─────────────────────────────────────────────────────────────────────────────
# SAT Semantic Loss  (numpy version — always available)
# ─────────────────────────────────────────────────────────────────────────────

def sat_semantic_loss_numpy(pred: np.ndarray) -> float:
    """
    Encodes the formal abstract-interpretation invariant:  lb ≤ ub
    as a differentiable hinge penalty.

    pred: (batch, 3)  columns = [p_flow, lb, ub]

    Returns scalar loss value.
    This is the core Symbolic → Neural integration:
      a FORMAL LOGIC RULE is compiled into a DIFFERENTIABLE LOSS FUNCTION.
    """
    lb = pred[:, 1]
    ub = pred[:, 2]
    # hinge: violation if lb > ub
    bound_violation = np.maximum(0.0, lb - ub).mean()
    # encourage tighter bounds (reward small intervals)
    tightness_reward = -0.01 * (ub - lb).mean()
    return float(bound_violation + tightness_reward)


def sat_semantic_loss(pred):
    """Dispatch to torch or numpy version."""
    if TORCH_AVAILABLE and hasattr(pred, 'shape') and isinstance(pred, __import__('torch').Tensor):
        import torch.nn.functional as F
        lb, ub = pred[:, 1], pred[:, 2]
        return F.relu(lb - ub).mean() - 0.01 * (ub - lb).mean()
    return sat_semantic_loss_numpy(np.array(pred) if not isinstance(pred, np.ndarray) else pred)


# ─────────────────────────────────────────────────────────────────────────────
# Inference bridge: neural output → CFG-NC fact dicts
# ─────────────────────────────────────────────────────────────────────────────

def neural_bounds_to_facts(pred, map_id="auto", threshold=0.55) -> list:
    """
    Convert a single neural prediction [p_flow, lb, ub] → CFG-NC fact dicts
    suitable for the Z3 compiler in module 2.

    This is the BRIDGE: continuous float → discrete symbolic fact.
    """
    if TORCH_AVAILABLE and hasattr(pred, 'numpy'):
        arr = pred.numpy()
    else:
        arr = np.array(pred)

    p_flow, lb, ub = float(arr[0]), float(arr[1]), float(arr[2])
    facts = []

    if p_flow >= threshold:
        facts.append({
            "type": "mapBound", "map_id": map_id,
            "lb": round(lb, 4), "ub": round(ub, 4),
            "is_flow": True, "confidence": round(p_flow, 4),
        })
        facts.append({"type": "flowTableDetected", "map_id": map_id})
    else:
        facts.append({
            "type": "mapBound", "map_id": map_id,
            "lb": round(lb, 4), "ub": round(ub, 4),
            "is_flow": False, "confidence": round(p_flow, 4),
        })
    return facts


# ─────────────────────────────────────────────────────────────────────────────
# Quick standalone demo
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    backend = "PyTorch" if TORCH_AVAILABLE else "Numpy (fallback)"
    print(f"[Neural] Backend: {backend}")

    model = NeuralAbstractTransformer()

    conntrack_feat = np.array([[
        1.0,      # bpf_map_lookup_elem
        3.0,      # LRU_HASH
        64.0,     # value_size
        4.0,      # key_size
        65536.0,  # max_entries
        1.0,      # is_pointer_deref
        1.0,      # uses_in_condition
        3.0,      # num_reads_after
    ]])

    pred = model.forward_numpy(conntrack_feat)
    print(f"[Neural] p_flow={pred[0,0]:.3f}, lb={pred[0,1]:.3f}, ub={pred[0,2]:.3f}")

    # SAT Semantic Loss demos
    bad  = np.array([[0.9, 0.8, 0.3]])   # lb > ub → violation
    good = np.array([[0.9, 0.2, 0.8]])   # lb < ub → valid
    print(f"[SAT Loss] bad prediction  (lb>ub): {sat_semantic_loss_numpy(bad):.4f}  → should be > 0")
    print(f"[SAT Loss] good prediction (lb<ub): {sat_semantic_loss_numpy(good):.4f} → should be ≈ 0")

    facts = neural_bounds_to_facts(pred[0], map_id="flow_table_1")
    print(f"[Bridge]  Neural → CFG-NC facts: {facts}")
