"""Known model families, footprints, RAM tiers, and what Ollama can import for training.

Sizes are the Ollama library q4 downloads (GB), rounded; they drive fit warnings, not decisions.
The import allowlist is deliberately conservative: an architecture outside it is trainable only
after the Stage C probe (``compat.py``) has imported a fused model with this exact Ollama version.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ModelSpec:
    name: str
    family: str
    params_b: float
    size_gb: float
    context_length: int
    roles: tuple[str, ...]
    thinking: bool = False


CATALOG: tuple[ModelSpec, ...] = (
    ModelSpec("qwen3:4b", "qwen3", 4.0, 2.6, 32768, ("router",), thinking=True),
    ModelSpec("qwen3:8b", "qwen3", 8.2, 5.2, 32768, ("answer", "router"), thinking=True),
    ModelSpec("qwen3:14b", "qwen3", 14.8, 9.3, 32768, ("answer",), thinking=True),
    ModelSpec("qwen3:30b-a3b", "qwen3moe", 30.5, 19.0, 32768, ("answer",), thinking=True),
    ModelSpec("qwen3:32b", "qwen3", 32.8, 20.0, 32768, ("answer",), thinking=True),
    ModelSpec("phi4-mini", "phi3", 3.8, 2.5, 131072, ("router",)),
    ModelSpec("phi4:14b", "phi3", 14.7, 9.1, 16384, ("answer", "judge")),
    ModelSpec("gemma3:4b", "gemma3", 4.3, 3.3, 131072, ("router",)),
    ModelSpec("gemma3:12b", "gemma3", 12.2, 8.1, 131072, ("judge", "answer")),
    ModelSpec("gemma3:27b", "gemma3", 27.4, 17.0, 131072, ("answer", "judge")),
    ModelSpec("mistral-small3.2:24b", "mistral3", 24.0, 15.0, 131072, ("answer", "judge")),
    ModelSpec("llama3.2:3b", "llama", 3.2, 2.0, 131072, ("router",)),
    ModelSpec("llama3.1:8b", "llama", 8.0, 4.9, 131072, ("answer", "judge")),
    ModelSpec("llama3.3:70b", "llama", 70.6, 43.0, 131072, ("answer",)),
)

# (minimum RAM GB, role -> model). The largest tier that fits wins.
RAM_TIERS: tuple[tuple[int, dict[str, str]], ...] = (
    (16, {"router": "qwen3:4b", "answer": "qwen3:8b", "judge": "gemma3:4b"}),
    (24, {"router": "qwen3:4b", "answer": "qwen3:14b", "judge": "gemma3:12b"}),
    (48, {"router": "qwen3:4b", "answer": "mistral-small3.2:24b", "judge": "gemma3:12b"}),
    (64, {"router": "qwen3:4b", "answer": "llama3.3:70b", "judge": "gemma3:27b"}),
)

# Architectures Ollama imports from safetensors, keyed by the minimum Ollama version.
IMPORTABLE_ARCHS: tuple[tuple[tuple[int, int, int], frozenset[str]], ...] = (
    ((0, 3, 0), frozenset({"LlamaForCausalLM", "MistralForCausalLM", "MixtralForCausalLM", "GemmaForCausalLM", "Gemma2ForCausalLM", "Phi3ForCausalLM"})),
    ((0, 6, 0), frozenset({"Gemma3ForCausalLM", "Gemma3ForConditionalGeneration"})),
)

# HF base repos (or their mlx-community conversions) -> the Ollama library model whose TEMPLATE serves them.
SERVING_TEMPLATES: dict[str, str] = {
    "meta-llama/llama-3.2-1b-instruct": "llama3.2:1b",
    "meta-llama/llama-3.2-3b-instruct": "llama3.2:3b",
    "meta-llama/llama-3.1-8b-instruct": "llama3.1:8b",
    "mistralai/mistral-7b-instruct-v0.3": "mistral:7b",
    "google/gemma-2-2b-it": "gemma2:2b",
    "google/gemma-2-9b-it": "gemma2:9b",
    "google/gemma-3-4b-it": "gemma3:4b",
    "google/gemma-3-12b-it": "gemma3:12b",
    "microsoft/phi-3.5-mini-instruct": "phi3.5",
    "microsoft/phi-4": "phi4:14b",
    "qwen/qwen3-4b": "qwen3:4b",
    "qwen/qwen3-8b": "qwen3:8b",
}

# Chat-template tokens per message and per conversation when a tokenizer cannot render the template.
TEMPLATE_OVERHEAD: dict[str, tuple[int, int]] = {
    "qwen3": (6, 12),
    "qwen3moe": (6, 12),
    "llama": (8, 16),
    "gemma3": (6, 8),
    "phi3": (6, 8),
    "mistral3": (6, 12),
}
DEFAULT_OVERHEAD = (10, 24)


def spec_for(model: str) -> ModelSpec | None:
    for spec in CATALOG:
        if spec.name == model:
            return spec
    base = model.split(":", 1)[0]
    return next((s for s in CATALOG if s.name.split(":", 1)[0] == base), None)


def family_hint(model: str) -> str | None:
    spec = spec_for(model)
    return spec.family if spec else None


def default_think(model: str) -> bool | None:
    """Thinking models get ``think: false`` (claims need JSON, not a reasoning trace); others omit it."""
    spec = spec_for(model)
    return False if spec and spec.thinking else None


def overhead_for(family: str | None) -> tuple[int, int]:
    return TEMPLATE_OVERHEAD.get(family or "", DEFAULT_OVERHEAD)


def recommend(ram_gb: float) -> dict[str, str]:
    pick = RAM_TIERS[0][1]
    for floor, roles in RAM_TIERS:
        if ram_gb >= floor:
            pick = roles
    return dict(pick)


def importable_archs(ollama_version: tuple[int, int, int]) -> frozenset[str]:
    out: set[str] = set()
    for floor, archs in IMPORTABLE_ARCHS:
        if ollama_version >= floor:
            out |= archs
    return frozenset(out)


def serving_template_model(base: str) -> str | None:
    key = base.casefold().rstrip("/")
    if key in SERVING_TEMPLATES:
        return SERVING_TEMPLATES[key]
    # mlx-community/Llama-3.2-3B-Instruct-4bit -> meta-llama/llama-3.2-3b-instruct
    tail = key.rsplit("/", 1)[-1]
    for suffix in ("-4bit", "-8bit", "-bf16", "-fp16", "-mlx"):
        if tail.endswith(suffix):
            tail = tail[: -len(suffix)]
    for repo, model in SERVING_TEMPLATES.items():
        if repo.rsplit("/", 1)[-1] == tail:
            return model
    return None
