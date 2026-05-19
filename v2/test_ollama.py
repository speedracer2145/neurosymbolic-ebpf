#!/usr/bin/env python3
"""
Quick test — run this DIRECTLY in your terminal to verify Ollama works:
    python3 test_ollama.py
"""
import sys, json
sys.path.insert(0, __file__.rsplit('/', 1)[0])

from rag.llm_client import LLMClient, _ollama_request

print("Testing Ollama connection...")
try:
    data = _ollama_request("/api/tags", timeout=3)
    models = [m["name"] for m in data.get("models", [])]
    print(f"✅ Ollama connected! {len(models)} models available:")
    for m in models:
        print(f"   - {m}")
except Exception as e:
    print(f"❌ Cannot reach Ollama: {e}")
    print("   Make sure Ollama is running: ollama serve")
    sys.exit(1)

# Test generation
from rag.llm_client import LLMClient
llm = LLMClient()
print(f"\n[Using: {llm.model_name}]")
print("Generating test response...")
resp = llm.generate(
    "In one sentence: what is eBPF and what does XDP_DROP mean?",
    max_tokens=100
)
print(f"\n✅ Response: {resp}")
