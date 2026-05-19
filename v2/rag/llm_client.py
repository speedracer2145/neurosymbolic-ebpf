"""
rag/llm_client.py — LLM Backend

Priority order:
1. Ollama (local — primary, uses urllib, no extra packages)
2. Google Gemini REST API (urllib, needs GOOGLE_API_KEY)
3. Template fallback (no LLM, structured answer from facts)

Model selection for Ollama — ranked by suitability for technical reasoning:
  Tier 1 (best): qwen2.5-coder, deepseek-coder, codestral, llama3.1:70b, qwen2.5:72b
  Tier 2 (good): llama3.1, llama3, mistral, phi3, gemma2, qwen2.5:7b
  Tier 3 (ok):   any other available model
"""
from __future__ import annotations
import os
import json
import urllib.request
import urllib.error
from typing import Optional, List

OLLAMA_BASE = "http://127.0.0.1:11434"

# Model preference ranking — index 0 = most preferred
# Exact name matching: "qwen3" matches "qwen3:14b", "qwen3:8b", etc.
MODEL_PREFERENCE = [
    # Tier 1 — best reasoning + structured output (ideal for PROVEN/VIOLATED verdicts)
    "qwen3:32b", "qwen3:14b", "qwen3:8b", "qwen3:4b", "qwen3",
    "deepseek-r1:32b", "deepseek-r1:14b", "deepseek-r1:8b", "deepseek-r1:7b", "deepseek-r1",
    "deepseek-coder-v2:16b", "deepseek-coder-v2",
    "qwen2.5-coder:32b", "qwen2.5-coder:14b", "qwen2.5-coder:7b",
    "codestral", "llama3.1:70b", "qwen2.5:72b",
    # Tier 2 — general reasoning
    "llama3.2:90b", "llama3.1:8b", "llama3.2:3b",
    "qwen2.5:14b", "qwen2.5:7b", "qwen2.5:32b",
    "mistral", "phi3", "phi4", "gemma2", "gemma3",
    "llama3", "llama3.1",
    # Tier 3 — fallback
    "qwen", "llama2", "llama", "phi", "gemma", "vicuna", "orca",
]


def _score_model(name: str) -> int:
    """Lower score = higher priority."""
    name_lower = name.lower()
    for i, pref in enumerate(MODEL_PREFERENCE):
        if name_lower.startswith(pref.lower()) or pref.lower() in name_lower:
            return i
    return len(MODEL_PREFERENCE)  # unknown = lowest priority


def _pick_best_model(models: List[str]) -> Optional[str]:
    if not models:
        return None
    return min(models, key=_score_model)


def _ollama_request(path: str, body: dict = None, timeout: int = 5) -> dict:
    """Make a request to Ollama REST API using only urllib."""
    url = OLLAMA_BASE + path
    if body is not None:
        data = json.dumps(body).encode()
        req = urllib.request.Request(url, data=data,
                                     headers={"Content-Type": "application/json"},
                                     method="POST")
    else:
        req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read())


class LLMClient:

    def __init__(self, preferred: str = "ollama"):
        self._backend: Optional[str] = None
        self._ollama_model: Optional[str] = None
        self._api_key: Optional[str] = None
        self._preferred = preferred

    # ── Backend detection ─────────────────────────────────────────────────────

    def _try_ollama(self) -> bool:
        """Connect to local Ollama and pick the best available model."""
        try:
            data = _ollama_request("/api/tags", timeout=3)
            models = [m["name"] for m in data.get("models", [])]
            if not models:
                return False
            best = _pick_best_model(models)
            self._ollama_model = best
            self._backend = "ollama"
            # Calculate model tier for display
            score = _score_model(best)
            tier = "Tier 1 ⭐" if score < 10 else "Tier 2" if score < 20 else "Tier 3"
            print(f"[LLM] Ollama → {best} ({tier}, {len(models)} models available)")
            return True
        except Exception as e:
            return False

    def _try_gemini(self) -> bool:
        """Use Gemini REST API via urllib (no SDK needed)."""
        api_key = os.environ.get("GOOGLE_API_KEY") or os.environ.get("GEMINI_API_KEY")
        if not api_key:
            return False
        try:
            # Quick validation ping
            # pyrefly: ignore [missing-import]
            import google.generativeai as genai
            genai.configure(api_key=api_key)
            self._gemini_model_obj = genai.GenerativeModel("gemini-2.0-flash")
            self._api_key = api_key
            self._backend = "gemini_sdk"
            print("[LLM] Google Gemini (SDK)")
            return True
        except ImportError:
            pass
        # SDK not available — use raw urllib
        self._api_key = api_key
        self._backend = "gemini_rest"
        print("[LLM] Google Gemini (REST, urllib)")
        return True

    def _setup(self):
        ok = self._try_ollama()
        if not ok:
            ok = self._try_gemini()
        if not ok:
            self._backend = "template"
            print("[LLM] No LLM backend available — using template mode")
            print("[LLM] To enable: start Ollama and run any model, or set GOOGLE_API_KEY")

    # ── Generate ──────────────────────────────────────────────────────────────

    def generate(self, prompt: str, max_tokens: int = 1024) -> str:
        if self._backend is None:
            self._setup()

        if self._backend == "ollama":
            return self._ollama_generate(prompt, max_tokens)
        elif self._backend == "gemini_sdk":
            return self._gemini_sdk_generate(prompt, max_tokens)
        elif self._backend == "gemini_rest":
            return self._gemini_rest_generate(prompt, max_tokens)
        return ""  # template fallback — handled in query_engine

    def _ollama_generate(self, prompt: str, max_tokens: int) -> str:
        try:
            data = _ollama_request("/api/generate", body={
                "model": self._ollama_model,
                "prompt": prompt,
                "stream": False,
                "options": {
                    "num_predict": max_tokens,
                    "temperature": 0.1,
                    "top_p": 0.9,
                }
            }, timeout=120)
            return data.get("response", "").strip()
        except Exception as e:
            return f"[Ollama error: {e}]"

    def _gemini_sdk_generate(self, prompt: str, max_tokens: int) -> str:
        try:
            resp = self._gemini_model_obj.generate_content(
                prompt,
                generation_config={"max_output_tokens": max_tokens, "temperature": 0.1}
            )
            return resp.text.strip()
        except Exception as e:
            return f"[Gemini SDK error: {e}]"

    def _gemini_rest_generate(self, prompt: str, max_tokens: int) -> str:
        try:
            url = ("https://generativelanguage.googleapis.com/v1beta/models/"
                   f"gemini-2.0-flash:generateContent?key={self._api_key}")
            body = json.dumps({
                "contents": [{"parts": [{"text": prompt}]}],
                "generationConfig": {"maxOutputTokens": max_tokens, "temperature": 0.1}
            }).encode()
            req = urllib.request.Request(url, data=body,
                                         headers={"Content-Type": "application/json"},
                                         method="POST")
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read())
                return data["candidates"][0]["content"]["parts"][0]["text"].strip()
        except urllib.error.HTTPError as e:
            return f"[Gemini HTTP {e.code}]"
        except Exception as e:
            return f"[Gemini REST error: {e}]"

    # ── Utility ───────────────────────────────────────────────────────────────

    @property
    def backend(self) -> str:
        if self._backend is None:
            self._setup()
        return self._backend

    @property
    def model_name(self) -> str:
        if self._backend == "ollama":
            return self._ollama_model or "unknown"
        if self._backend in ("gemini_sdk", "gemini_rest"):
            return "gemini-2.0-flash"
        return "template"

    def list_ollama_models(self) -> List[str]:
        """List all available Ollama models, ranked by suitability."""
        try:
            data = _ollama_request("/api/tags", timeout=3)
            models = [m["name"] for m in data.get("models", [])]
            return sorted(models, key=_score_model)
        except Exception:
            return []
