"""
rag/embedder.py — Dependency-free TF-IDF Embedder with Domain Boost

Uses only Python stdlib + numpy (if available) OR pure Python math.
Implements TF-IDF with cosine similarity and a domain-specific term boost
that amplifies protocol/action terms and downweights generic metadata terms.
No external models needed.
"""
from __future__ import annotations
import math
import re
from collections import Counter
from typing import List, Dict

# Try numpy — much faster, but fall back to pure Python
try:
    import numpy as np
    HAS_NUMPY = True
except ImportError:
    import array as _array
    HAS_NUMPY = False


def _tokenize(text: str) -> List[str]:
    """Simple whitespace + punctuation tokenizer with bigrams."""
    tokens = re.findall(r"[a-z0-9_]+", text.lower())
    bigrams = [f"{tokens[i]}_{tokens[i+1]}" for i in range(len(tokens)-1)]
    return tokens + bigrams


# ─── Domain-specific term boost table ────────────────────────────────────────
# Terms are matched against the token vocabulary after tokenization.
# Values > 1.0 amplify signal; values < 1.0 downweight noise.
DOMAIN_BOOST_TERMS: Dict[str, float] = {
    # Protocol layer fields — 3x boost
    "ethernet":   3.0, "ethertype":  3.0, "ethertype_hi": 3.0, "ethertype_lo": 3.0,
    "ipv4":       3.0, "ipv6":       3.0,
    "tcp":        3.0, "udp":        3.0,
    "src_ip":     3.0, "dst_ip":     3.0,
    "src_port":   3.0, "dst_port":   3.0,
    "ttl":        3.0, "protocol":   3.0, "flags":      3.0,
    "mac":        2.5, "dst_mac":    2.5, "src_mac":    2.5,
    "next_header":3.0, "hop_limit":  3.0,
    # XDP actions — 3x boost
    "drop":       3.0, "pass":       3.0, "redirect":   3.0, "aborted":    3.0,
    "xdp_drop":   3.0, "xdp_pass":   3.0, "xdp_redirect":3.0, "xdp_aborted":3.0,
    "xdp_tx":     3.0,
    # Named protocol constants — 3x boost
    "eth_p_ip":   3.0, "eth_p_ipv6": 3.0, "eth_p_arp":  3.0,
    "eth_p_8021q":3.0, "ipproto_tcp":3.0, "ipproto_udp":3.0,
    "ipproto_icmp":3.0,"ipproto_icmpv6":3.0,
    # Semantic roles — 2x boost
    "firewall":   2.0, "blacklist":  2.0, "filter":     2.0,
    "map_lookup": 2.0, "conntrack":  2.0, "flow":       2.0,
    "branch":     2.0, "check":      2.0, "packet":     2.0,
    # Generic metadata — 0.3x downweight (these dominate IDF in small corpora)
    "instructions":0.3, "blocks":   0.3, "helpers":    0.3,
    "maps":        0.3, "confidence":0.3, "classified": 0.3,
    "total":       0.5, "count":     0.5,
}


class Embedder:
    """TF-IDF vectorizer with domain-specific boost and optional numpy acceleration."""

    def __init__(self, max_features: int = 4096):
        self.max_features = max_features
        self._vocab: Dict[str, int] = {}     # token → index
        self._idf: List[float] = []          # per-token IDF weights
        self._boost: List[float] = []        # per-token domain boost factors
        self._fitted = False
        self._dim = 0

    def fit(self, texts: List[str]):
        """Build vocabulary and IDF weights from corpus."""
        if not texts:
            return
        N = len(texts)
        df: Counter = Counter()   # document frequency per token
        for text in texts:
            tokens = set(_tokenize(text))
            df.update(tokens)

        # Keep top-N by document frequency
        top_tokens = [tok for tok, _ in df.most_common(self.max_features)]
        self._vocab = {tok: i for i, tok in enumerate(top_tokens)}
        self._idf = [
            math.log((N + 1) / (df[tok] + 1)) + 1.0
            for tok in top_tokens
        ]
        # Build per-token boost vector (default 1.0, overridden by DOMAIN_BOOST_TERMS)
        self._boost = [DOMAIN_BOOST_TERMS.get(tok, 1.0) for tok in top_tokens]
        self._dim = len(self._vocab)
        self._fitted = True

    def embed(self, texts: List[str]):
        """Return L2-normalized embedding matrix. Shape (N, dim)."""
        if not self._fitted:
            self.fit(texts)
        vecs = [self._tfidf_vec(t) for t in texts]
        if HAS_NUMPY:
            mat = np.array(vecs, dtype=np.float32)
            norms = np.linalg.norm(mat, axis=1, keepdims=True)
            norms = np.where(norms == 0, 1.0, norms)
            return mat / norms
        # Pure Python: return list of lists
        result = []
        for v in vecs:
            norm = math.sqrt(sum(x*x for x in v)) or 1.0
            result.append([x / norm for x in v])
        return result

    def embed_one(self, text: str):
        return self.embed([text])[0]

    def _tfidf_vec(self, text: str) -> list:
        tokens = _tokenize(text)
        tf = Counter(tokens)
        total = len(tokens) or 1
        vec = [0.0] * self._dim
        for tok, cnt in tf.items():
            idx = self._vocab.get(tok)
            if idx is not None:
                # TF-IDF × domain boost
                vec[idx] = (cnt / total) * self._idf[idx] * self._boost[idx]
        return vec

    @property
    def dim(self) -> int:
        return self._dim

    @property
    def _backend(self) -> str:
        return "tfidf_numpy_boosted" if HAS_NUMPY else "tfidf_pure_python_boosted"
