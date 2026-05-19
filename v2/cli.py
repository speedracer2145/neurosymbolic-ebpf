#!/usr/bin/env python3
"""
cli.py — eBPF Bytecode RAG System v2

Usage:
  python cli.py analyze <file.o> "<question>"   ← PRIMARY: analyze any .o file
  python cli.py index <file.o>                  Add to searchable corpus
  python cli.py index-dir <directory>           Index all .o files in a dir
  python cli.py query "<question>"              Search across indexed corpus
  python cli.py inspect <file.o>               Show full Semantic IR
  python cli.py models                          List available Ollama models
  python cli.py clear                           Clear the corpus index

Examples:
  python cli.py analyze myprogram.o "does this drop IPv6 traffic?"
  python cli.py analyze myprogram.o "what runtime assumptions does this make?"
  python cli.py analyze myprogram.o "can this cause CPU hotspots?"
  python cli.py analyze myprogram.o "what packet fields does this read?"
  python cli.py analyze myprogram.o "is this stateful or stateless?"
"""
import sys
import os
import time
from pathlib import Path

# Make sure v2/ is on the path
sys.path.insert(0, str(Path(__file__).parent))

def _print_banner():
    print("""
╔═══════════════════════════════════════════════════════════════╗
║     eBPF Bytecode RAG  —  Semantic IR v2                      ║
║     Query your eBPF programs in natural language              ║
╚═══════════════════════════════════════════════════════════════╝
""")

def _require_deps():
    """Check optional deps and warn — but don't block (we have pure-Python fallbacks)."""
    warnings = []
    try:
        import numpy
    except ImportError:
        warnings.append("numpy (install for faster embeddings: pip install numpy)")
    if warnings:
        for w in warnings:
            print(f"[WARN] Optional: {w}")


def cmd_analyze(args):
    """
    PRIMARY COMMAND — Analyze any .o file and answer a natural language question.
    No prior indexing needed. Works on any eBPF object file.

    Usage:
        python cli.py analyze <file.o> "<your question>"
    """
    _require_deps()
    if len(args) < 2:
        print("Usage: python cli.py analyze <file.o> \"<question>\"")
        print()
        print("Examples:")
        print('  python cli.py analyze myprogram.o "does this drop IPv6 traffic?"')
        print('  python cli.py analyze myprogram.o "can this cause CPU hotspots?"')
        print('  python cli.py analyze myprogram.o "what packet fields does this read?"')
        print('  python cli.py analyze myprogram.o "what runtime assumptions does this make?"')
        print('  python cli.py analyze myprogram.o "is this stateful or stateless?"')
        sys.exit(1)

    elf_path = args[0]
    query    = " ".join(args[1:]).strip('"').strip("'")

    if not Path(elf_path).exists():
        print(f"[ERROR] File not found: {elf_path}")
        sys.exit(1)

    from analyzer import BytecodeAnalyzer
    analyzer = BytecodeAnalyzer()
    try:
        result = analyzer.analyze(elf_path, query, verbose=True)
        result.print_report()
    except ValueError as e:
        print(f"[ERROR] {e}")
        sys.exit(1)
    except Exception as e:
        import traceback
        print(f"[ERROR] Analysis failed: {e}")
        traceback.print_exc()
        sys.exit(1)

def cmd_index(args):
    _require_deps()
    from pipeline import Pipeline
    path = args[0] if args else None
    if not path:
        print("Usage: python cli.py index <file.o>")
        sys.exit(1)
    if not Path(path).exists():
        print(f"[ERROR] File not found: {path}")
        sys.exit(1)
    p = Pipeline()
    ir = p.index(path, verbose=True)
    if ir is not None:
        _print_ir_summary(ir)
    else:
        print("(already indexed — use 'clear' then re-index if you want to refresh)")

def cmd_index_dir(args):
    _require_deps()
    from pipeline import Pipeline
    directory = args[0] if args else "."
    elf_files = list(Path(directory).glob("*.o"))
    if not elf_files:
        print(f"[ERROR] No .o files found in {directory}")
        sys.exit(1)
    print(f"Found {len(elf_files)} .o files in {directory}")
    p = Pipeline()
    count = p.index_corpus([str(f) for f in elf_files], verbose=True)
    print(f"\n✅ Indexed {count}/{len(elf_files)} programs")

def cmd_query(args):
    _require_deps()
    from pipeline import Pipeline
    if not args:
        # Interactive mode
        _interactive_mode()
        return
    question = " ".join(args)
    p = Pipeline()
    _run_query(p, question)

def _interactive_mode():
    from pipeline import Pipeline
    _print_banner()
    print("Interactive mode. Type your question or 'exit' to quit.\n")
    p = Pipeline()
    while True:
        try:
            question = input("❯ Query: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nBye!")
            break
        if not question or question.lower() in ("exit", "quit", "q"):
            break
        _run_query(p, question)
        print()

def _run_query(pipeline, question: str):
    print(f"\n🔍 Query: {question}")
    print("─" * 60)
    answer = pipeline.query(question)
    # Show which model answered
    if hasattr(pipeline, 'llm') and pipeline.llm.backend not in ('template', None):
        print(f"[Model: {pipeline.llm.model_name}]")
    _print_answer(answer)

def _print_answer(answer):
    verdict_icons = {
        "PROVEN":      "✅",
        "VIOLATED":    "❌",
        "CONDITIONAL": "⚠️ ",
        "UNKNOWN":     "❓",
    }
    icon = verdict_icons.get(answer.verdict.value, "?")
    print(f"\n{icon} VERDICT: {answer.verdict.value}  (confidence: {answer.confidence:.0%})")
    print(f"\n📋 ANALYSIS:\n{answer.explanation}")
    if answer.evidence:
        print(f"\n📎 TOP EVIDENCE USED:")
        for i, ev in enumerate(answer.evidence[:3], 1):
            print(f"  {i}. {ev[:120]}...")
    if answer.caveats:
        print(f"\n⚠️  RUNTIME CAVEATS:")
        for c in answer.caveats[:3]:
            print(f"  • {c[:100]}...")
    print(f"\n⏱  Latency: {answer.latency_ms:.0f}ms")

def cmd_inspect(args):
    _require_deps()
    from pipeline import Pipeline
    path = args[0] if args else None
    if not path:
        print("Usage: python cli.py inspect <file.o>")
        sys.exit(1)
    from layer1.elf_parser import parse_elf, get_primary_section
    from layer1.insn_decoder import decode
    from layer1.cfg_builder import build_cfg
    from layer2.semantic_extractor import SemanticExtractor

    parsed = parse_elf(path)
    section_info = get_primary_section(parsed)
    if not section_info:
        print(f"[ERROR] No program sections found in {path}")
        sys.exit(1)
    section_name, bytecode, sha256 = section_info
    instructions = decode(bytecode)
    cfg = build_cfg(instructions)
    extractor = SemanticExtractor(parsed["maps"])
    layer2 = extractor.extract(instructions)

    print(f"\n{'═'*60}")
    print(f"  SEMANTIC IR: {Path(path).name}")
    print(f"{'═'*60}")
    print(f"Section: {section_name}")
    print(f"SHA256:  {sha256[:16]}...")
    print(f"Instructions: {len(instructions)}")
    print(f"Basic Blocks: {len(cfg.blocks)}")
    print(f"Maps:         {len(parsed['maps'])}")
    print()

    if parsed["maps"]:
        print("── MAPS ──────────────────────────────────────────────")
        for m in parsed["maps"]:
            print(f"  map_{m.map_id}: {m.map_type.value} key={m.key_size}B val={m.value_size}B max={m.max_entries}")
    print()

    pa = layer2["packet_accesses"]
    if pa:
        print("── PACKET FIELDS READ ─────────────────────────────────")
        seen = set()
        for a in pa:
            key = str(a.field) if a.field else f"offset_{a.offset}"
            if key not in seen:
                seen.add(key)
                print(f"  {a.describe()}")
    print()

    bs_list = layer2["branch_semantics"]
    if bs_list:
        print("── BRANCH CONDITIONS ──────────────────────────────────")
        for bs in bs_list:
            print(f"  {bs.describe()}")
    print()

    hc_list = layer2["helper_calls"]
    if hc_list:
        print("── HELPER CALLS ───────────────────────────────────────")
        for hc in hc_list:
            print(f"  @{hc.pc}: {hc.helper_name} — {hc.semantic_role}")
    print()

    ms_list = layer2["map_semantics"]
    if ms_list:
        print("── MAP SEMANTICS ──────────────────────────────────────")
        for ms in ms_list:
            print(f"  {ms.describe()}")
    print()

    fk = layer2["flow_key"]
    if fk:
        print("── FLOW KEY ───────────────────────────────────────────")
        print(f"  {fk.describe()}")
    print()

    ra_list = layer2["runtime_assumptions"]
    if ra_list:
        print("── RUNTIME ASSUMPTIONS ────────────────────────────────")
        for ra in ra_list:
            print(f"  ⚠️  {ra.describe()}")
    print()

    print("── DISASSEMBLY (first 20 insns) ───────────────────────")
    for insn in instructions[:20]:
        print(f"  {insn.pc:4d}: {insn.mnemonic}")
    if len(instructions) > 20:
        print(f"  ... ({len(instructions)-20} more instructions)")


def _print_ir_summary(ir):
    print(f"\n{'─'*50}")
    print(f"  Semantic IR Summary")
    print(f"{'─'*50}")
    print(f"  File:    {ir.filename}")
    print(f"  Role:    {ir.nf_role.role.value} ({ir.nf_role.confidence:.0%})")
    print(f"  Insns:   {ir.instruction_count}")
    print(f"  Maps:    {len(ir.maps)}")
    if ir.flow_key:
        print(f"  FlowKey: {ir.flow_key.cpu_selection_type.value} ({ir.flow_key.hash_type})")
    for ra in ir.runtime_assumptions:
        print(f"  ⚠️   {ra.name}")
    print()

def cmd_models(args):
    """List all available Ollama models ranked by suitability for eBPF analysis."""
    from rag.llm_client import LLMClient, _pick_best_model, _score_model
    client = LLMClient()
    models = client.list_ollama_models()
    if not models:
        print("[ERROR] Cannot reach Ollama. Make sure it's running: ollama serve")
        return
    best = _pick_best_model(models)
    print(f"\n{'─'*55}")
    print(f"  Ollama Models — Ranked for eBPF Analysis")
    print(f"{'─'*55}")
    for m in models:
        score = _score_model(m)
        tier = "⭐ Tier 1" if score < 10 else "   Tier 2" if score < 20 else "   Tier 3"
        active = " ← SELECTED" if m == best else ""
        print(f"  {tier}  {m}{active}")
    print(f"\n  Active model: {best}")
    print(f"  Run query:    python cli.py query \"your question\"")
    print()


def cmd_clear(args):
    from pipeline import CACHE_DIR
    import shutil
    if CACHE_DIR.exists():
        shutil.rmtree(CACHE_DIR)
        print(f"✅ Cleared index at {CACHE_DIR}")
    else:
        print("Nothing to clear.")


COMMANDS = {
    "analyze":   cmd_analyze,      # ← PRIMARY
    "index":     cmd_index,
    "index-dir": cmd_index_dir,
    "query":     cmd_query,
    "inspect":   cmd_inspect,
    "models":    cmd_models,
    "clear":     cmd_clear,
}

def main():
    if len(sys.argv) < 2:
        _print_banner()
        print("Commands:")
        print("  ┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓")
        print("  ┃  analyze <file.o> \"<question>\"  ← PRIMARY USE CASE  ┃")
        print("  ┗━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┛")
        print()
        print("  Corpus commands (optional, for searching across multiple programs):")
        print("  index <file.o>           Add to searchable corpus")
        print("  index-dir <dir>          Index all .o files in a directory")
        print("  query <question>         Search across indexed corpus")
        print("  inspect <file.o>         Show full Semantic IR (no LLM)")
        print("  models                   List available Ollama models")
        print("  clear                    Clear the corpus index")
        print()
        print("Quick start — analyze any .o file:")
        print('  python cli.py analyze myprogram.o "does this drop IPv6?"')
        print('  python cli.py analyze myprogram.o "can this cause CPU hotspots?"')
        print('  python cli.py analyze myprogram.o "what runtime assumptions does this make?"')
        return

    cmd = sys.argv[1].lower()
    rest = sys.argv[2:]

    if cmd in COMMANDS:
        COMMANDS[cmd](rest)
    else:
        print(f"Unknown command: {cmd}")
        print(f"Available: {', '.join(COMMANDS)}")

if __name__ == "__main__":
    main()
