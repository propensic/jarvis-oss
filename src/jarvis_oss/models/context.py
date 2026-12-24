"""Context budgeting: prevent truncation before the call, treat token counts after it as a signal only.

``prompt_eval_count`` cannot prove a prompt fit: Ollama's prefix cache reports only newly evaluated
tokens, and the chat template adds tokens the client never sees. So the budget is computed up front,
from a real tokenizer when one is available and a deliberately pessimistic estimate otherwise:

    required = ceil(prompt_tokens * safety_factor) + reply_tokens + margin
    num_ctx  = required rounded up to 256, capped at min(context_length, num_ctx_max)

A plan that does not fit is never sent. After the call, usage within ``margin`` of ``num_ctx`` (or a
reply that stopped on ``num_predict``) means the output is not trusted.
"""

from __future__ import annotations

import json
import math
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from jarvis_oss.models.catalog import overhead_for
from jarvis_oss.models.config import ContextSettings

HEURISTIC_CHARS_PER_TOKEN = 3.0
ROUND_TO = 256


class TokenizerRequiredError(ValueError):
    """``models.context.require_tokenizer`` is on and no tokenizer is available for this model."""


class TokenCounter(Protocol):
    kind: str

    def count(self, messages: list[dict[str, str]]) -> int: ...


@dataclass
class HeuristicCounter:
    """About 3 characters per token (pessimistic: typical English is ~4) plus template overhead."""

    family: str | None = None
    kind: str = "heuristic"

    def count(self, messages: list[dict[str, str]]) -> int:
        per_msg, per_conv = overhead_for(self.family)
        chars = sum(len(m.get("content") or "") for m in messages)
        return math.ceil(chars / HEURISTIC_CHARS_PER_TOKEN) + per_msg * len(messages) + per_conv


class TokenizerCounter:
    """HF ``tokenizers`` count. Renders the chat template (jinja2) when the tokenizer ships one;
    otherwise counts contents plus the family's per-message template overhead."""

    kind = "tokenizer"

    def __init__(self, tokenizer: Any, *, chat_template: str | None = None, family: str | None = None, source: str = "") -> None:
        self.tokenizer = tokenizer
        self.chat_template = chat_template
        self.family = family
        self.source = source
        self._compiled = None
        if chat_template:
            try:
                import jinja2  # noqa: PLC0415 - optional

                env = jinja2.Environment(trim_blocks=True, lstrip_blocks=True)
                env.globals["raise_exception"] = _raise
                self._compiled = env.from_string(chat_template)
            except Exception:  # noqa: BLE001 - no jinja2 or a template it cannot parse: count contents
                self._compiled = None

    def _encode_len(self, text: str) -> int:
        enc = self.tokenizer.encode(text)
        ids = getattr(enc, "ids", enc)
        return len(ids)

    def count(self, messages: list[dict[str, str]]) -> int:
        if self._compiled is not None:
            try:
                rendered = self._compiled.render(messages=messages, add_generation_prompt=True, bos_token="", eos_token="")
                return self._encode_len(rendered)
            except Exception:  # noqa: BLE001 - fall through to content + overhead
                pass
        per_msg, per_conv = overhead_for(self.family)
        return sum(self._encode_len(m.get("content") or "") for m in messages) + per_msg * len(messages) + per_conv


def _raise(message: str) -> None:
    raise ValueError(message)


def _hf_cache_dirs(repo: str) -> list[Path]:
    home = Path(os.environ.get("HF_HOME") or Path.home() / ".cache" / "huggingface")
    snapshots = home / "hub" / f"models--{repo.replace('/', '--')}" / "snapshots"
    if not snapshots.is_dir():
        return []
    return sorted((p for p in snapshots.iterdir() if p.is_dir()), key=lambda p: p.stat().st_mtime, reverse=True)


def find_tokenizer_files(spec: str, *, data_dir: Path | None = None) -> tuple[Path, Path | None] | None:
    """(tokenizer.json, tokenizer_config.json?) from a local path, the training cache, or the HF cache.
    Never downloads: ``ask`` must not reach the network to count tokens."""
    p = Path(spec).expanduser()
    if p.is_file():
        cfg = p.parent / "tokenizer_config.json"
        return p, (cfg if cfg.is_file() else None)
    candidates: list[Path] = []
    if p.is_dir():
        candidates.append(p)
    elif "/" in spec:
        if data_dir is not None:
            candidates.append(data_dir / "hf" / spec.replace("/", "--"))
        candidates.extend(_hf_cache_dirs(spec))
    for d in candidates:
        tok = d / "tokenizer.json"
        if tok.is_file():
            cfg = d / "tokenizer_config.json"
            return tok, (cfg if cfg.is_file() else None)
    return None


def load_counter(
    tokenizer_spec: str | None,
    *,
    family: str | None,
    settings: ContextSettings,
    data_dir: Path | None = None,
    model: str = "",
) -> TokenCounter:
    if tokenizer_spec:
        files = find_tokenizer_files(tokenizer_spec, data_dir=data_dir)
        if files is not None:
            try:
                from tokenizers import Tokenizer  # noqa: PLC0415 - optional extra

                tok = Tokenizer.from_file(str(files[0]))
                template = None
                if files[1] is not None:
                    template = json.loads(files[1].read_text(encoding="utf-8")).get("chat_template")
                    if isinstance(template, list):  # named templates: take "default"
                        template = next((t.get("template") for t in template if t.get("name") == "default"), None)
                return TokenizerCounter(tok, chat_template=template if isinstance(template, str) else None, family=family, source=str(files[0]))
            except ImportError:
                if settings.require_tokenizer:
                    raise TokenizerRequiredError("models.context.require_tokenizer is on but the tokenizers package is missing: pip install 'jarvis-oss[tokenizers]'")
    if settings.require_tokenizer:
        where = f"tokenizer {tokenizer_spec!r} is not cached locally" if tokenizer_spec else "no profile tokenizer is configured"
        raise TokenizerRequiredError(f"{model or 'model'}: {where}, and models.context.require_tokenizer is on")
    return HeuristicCounter(family=family)


@dataclass
class ContextPlan:
    check: str  # tokenizer | heuristic
    prompt_tokens: int
    safety_factor: float
    budgeted_prompt: int
    reply_tokens: int
    margin: int
    required: int
    num_ctx: int
    cap: int
    context_length: int | None
    fits: bool
    after: dict[str, Any] = field(default_factory=dict)

    @property
    def allowed_prompt(self) -> int:
        """Counted prompt tokens that would still fit under ``cap``."""
        return max(0, int((self.cap - self.reply_tokens - self.margin) / self.safety_factor))

    def to_json(self) -> dict[str, Any]:
        return {
            "context_check": self.check,
            "prompt_tokens": self.prompt_tokens,
            "safety_factor": self.safety_factor,
            "budgeted_prompt": self.budgeted_prompt,
            "reply_tokens": self.reply_tokens,
            "margin": self.margin,
            "required": self.required,
            "num_ctx": self.num_ctx,
            "cap": self.cap,
            "context_length": self.context_length,
            "fits": self.fits,
            "after": dict(self.after),
        }


class ContextBudget:
    def __init__(
        self,
        settings: ContextSettings,
        counter: TokenCounter,
        *,
        context_length: int | None = None,
        num_ctx_max: int | None = None,
    ) -> None:
        self.settings = settings
        self.counter = counter
        self.context_length = context_length
        self.num_ctx_max = num_ctx_max

    @property
    def safety_factor(self) -> float:
        return self.settings.safety_factor if self.counter.kind == "tokenizer" else self.settings.heuristic_safety_factor

    @property
    def cap(self) -> int:
        limits = [n for n in (self.context_length, self.num_ctx_max) if n]
        return min(limits) if limits else self.settings.default_context_length

    def plan(self, messages: list[dict[str, str]]) -> ContextPlan:
        s = self.settings
        prompt = self.counter.count(messages)
        budgeted = math.ceil(prompt * self.safety_factor)
        required = budgeted + s.reply_tokens + s.margin
        cap = self.cap
        num_ctx = min(cap, math.ceil(required / ROUND_TO) * ROUND_TO)
        return ContextPlan(
            check=self.counter.kind,
            prompt_tokens=prompt,
            safety_factor=self.safety_factor,
            budgeted_prompt=budgeted,
            reply_tokens=s.reply_tokens,
            margin=s.margin,
            required=required,
            num_ctx=num_ctx,
            cap=cap,
            context_length=self.context_length,
            fits=required <= cap,
        )

    def check_after(self, plan: ContextPlan, prompt_eval_count: int | None, eval_count: int | None, done_reason: str | None) -> str | None:
        """A reason string when the call must be treated as truncated, else None.

        Only the upper edge is evidence. A low ``prompt_eval_count`` (prefix-cache reuse) proves nothing,
        so it never clears a plan; the plan was already checked before sending."""
        plan.after = {"prompt_eval_count": prompt_eval_count, "eval_count": eval_count, "done_reason": done_reason}
        if done_reason == "length":
            plan.after["truncated"] = "reply hit num_predict"
            return f"reply stopped at num_predict={plan.reply_tokens}; output is incomplete"
        used = (prompt_eval_count or 0) + (eval_count or 0)
        if used >= plan.num_ctx - plan.margin:
            plan.after["truncated"] = "near num_ctx"
            return f"{used} tokens used of num_ctx={plan.num_ctx} (within margin {plan.margin}); treating as truncated"
        plan.after["truncated"] = None
        return None
