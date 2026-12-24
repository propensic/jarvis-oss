"""Fragment 7: local models — Ollama runtime, per-role model selection, bench, and gated LoRA training.

Submodules are imported directly (``jarvis_oss.models.roles`` and so on); this package keeps no
eager imports so ``jarvis_oss.rag`` can depend on ``jarvis_oss.models.context`` without a cycle.
"""
