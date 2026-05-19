"""
rag/store.py — Vector Store for Semantic Facts

Stores embedded semantic facts and supports cosine similarity retrieval.
Works with or without numpy.
"""
from __future__ import annotations
import math
import pickle
from pathlib import Path
from typing import List, Tuple, Dict, Any

try:
    import numpy as np
    HAS_NUMPY = True
except ImportError:
    HAS_NUMPY = False


class FactStore:
    """
    Vector store for semantic facts.
    
    Each entry: (fact_type, fact_text, metadata, embedding_vector)
    """

    def __init__(self):
        self._texts: List[str] = []
        self._types: List[str] = []
        self._meta: List[Dict[str, Any]] = []
        self._vectors = None   # shape (N, dim) or list of lists
        self._dim: int = 0

    def add(self, fact_type: str, text: str, meta: dict, vector):
        self._texts.append(text)
        self._types.append(fact_type)
        self._meta.append(meta)

        if HAS_NUMPY:
            import numpy as np
            vec = np.array(vector, dtype=np.float32).reshape(1, -1)
            if self._vectors is None:
                self._vectors = vec
                self._dim = vec.shape[1]
            else:
                self._vectors = np.vstack([self._vectors, vec])
        else:
            vec = list(vector)
            if self._vectors is None:
                self._vectors = [vec]
                self._dim = len(vec)
            else:
                self._vectors.append(vec)

    def add_batch(self, fact_types: List[str], texts: List[str],
                  metas: List[dict], vectors):
        for i, (ft, t, m) in enumerate(zip(fact_types, texts, metas)):
            self.add(ft, t, m, vectors[i])

    def search(self, query_vec, top_k: int = 15,
               filter_type: str = None,
               min_score: float = 0.05) -> List[Tuple[float, str, dict]]:
        """Return top-k facts by cosine similarity, discarding low-signal results.

        Args:
            query_vec:   Embedded query vector (L2-normalised).
            top_k:       Maximum number of results to return (default 15).
            filter_type: If set, only return facts of this type.
            min_score:   Minimum cosine similarity threshold. Facts below this
                         are discarded as near-zero noise (default 0.05).
        """
        if self._vectors is None or len(self._texts) == 0:
            return []

        if HAS_NUMPY:
            import numpy as np
            q = np.array(query_vec, dtype=np.float32).reshape(1, -1)
            scores = (self._vectors @ q.T).flatten().tolist()
        else:
            q = list(query_vec)
            scores = [self._dot(v, q) for v in self._vectors]

        if filter_type:
            scores = [s if self._types[i] == filter_type else -1.0
                      for i, s in enumerate(scores)]

        top_k = min(top_k, len(self._texts))
        indexed = sorted(enumerate(scores), key=lambda x: x[1], reverse=True)[:top_k]

        return [
            (float(sc), self._texts[i], self._meta[i])
            for i, sc in indexed if sc >= min_score
        ]

    @staticmethod
    def _dot(a, b) -> float:
        return sum(x * y for x, y in zip(a, b))

    def get_all_by_type(self, fact_type: str) -> List[Tuple[str, dict]]:
        return [
            (t, m) for t, ft, m in zip(self._texts, self._types, self._meta)
            if ft == fact_type
        ]

    def get_all_for_program(self, program_id: str) -> List[Tuple[str, str, dict]]:
        return [
            (ft, t, m)
            for ft, t, m in zip(self._types, self._texts, self._meta)
            if m.get("program_id") == program_id
        ]

    def __len__(self):
        return len(self._texts)

    def save(self, path: str):
        """Persist the store to disk."""
        data = {
            "texts": self._texts,
            "types": self._types,
            "meta": self._meta,
            "vectors": self._vectors,
            "dim": self._dim,
        }
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with open(path, "wb") as f:
            pickle.dump(data, f)
        print(f"[Store] Saved {len(self._texts)} facts to {path}")

    @classmethod
    def load(cls, path: str) -> "FactStore":
        with open(path, "rb") as f:
            data = pickle.load(f)
        store = cls()
        store._texts = data["texts"]
        store._types = data["types"]
        store._meta = data["meta"]
        store._vectors = data["vectors"]
        store._dim = data["dim"]
        print(f"[Store] Loaded {len(store._texts)} facts from {path}")
        return store
