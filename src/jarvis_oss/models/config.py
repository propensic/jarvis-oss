"""``models:`` settings from sources YAML. Absent section -> every role falls back to ``rag.llm``."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROLES = ("router", "answer", "judge")
INDEPENDENCE = ("different_family", "different_model", "off")
ON_ERROR = ("keep", "reject")
PREFLIGHT = ("full", "metadata")
DEFAULT_BASE_URL = "http://localhost:11434"
DEFAULT_DATA_DIR = ".jarvis/models"


@dataclass
class Profile:
    num_ctx_max: int | None = None
    think: bool | None = None
    tokenizer: str | None = None
    seed: int | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any] | None) -> "Profile":
        raw = raw or {}
        think = raw.get("think")
        return cls(
            num_ctx_max=int(raw["num_ctx_max"]) if raw.get("num_ctx_max") else None,
            think=None if think is None else bool(think),
            tokenizer=str(raw["tokenizer"]) if raw.get("tokenizer") else None,
            seed=int(raw["seed"]) if raw.get("seed") is not None else None,
        )


@dataclass
class ContextSettings:
    safety_factor: float = 1.25
    heuristic_safety_factor: float = 1.5
    reply_tokens: int = 1024
    margin: int = 256
    require_tokenizer: bool = False
    default_context_length: int = 8192

    @classmethod
    def from_dict(cls, raw: dict[str, Any] | None) -> "ContextSettings":
        raw = raw or {}
        out = cls(
            safety_factor=float(raw.get("safety_factor", 1.25)),
            heuristic_safety_factor=float(raw.get("heuristic_safety_factor", 1.5)),
            reply_tokens=int(raw.get("reply_tokens", 1024)),
            margin=int(raw.get("margin", 256)),
            require_tokenizer=bool(raw.get("require_tokenizer", False)),
            default_context_length=int(raw.get("default_context_length", 8192)),
        )
        if out.safety_factor < 1.0 or out.heuristic_safety_factor < 1.0:
            raise ValueError("models.context safety factors must be >= 1.0")
        return out


@dataclass
class JudgeSettings:
    independence: str = "different_family"
    on_error: str = "keep"

    @classmethod
    def from_dict(cls, raw: dict[str, Any] | None) -> "JudgeSettings":
        raw = raw or {}
        out = cls(independence=str(raw.get("independence") or "different_family"), on_error=str(raw.get("on_error") or "keep"))
        if out.independence not in INDEPENDENCE:
            raise ValueError(f"models.judge.independence must be one of {', '.join(INDEPENDENCE)}")
        if out.on_error not in ON_ERROR:
            raise ValueError(f"models.judge.on_error must be one of {', '.join(ON_ERROR)}")
        return out


@dataclass
class TraceSettings:
    enabled: bool = False
    path: str | None = None


@dataclass
class TrainSettings:
    preflight: str = "full"
    rank: int = 8
    scale: float = 20.0
    dropout: float = 0.0
    lora_keys: list[str] = field(default_factory=lambda: ["self_attn.q_proj", "self_attn.v_proj"])
    num_layers: int = 16
    iters: int = 600
    learning_rate: float = 1e-5
    batch_size: int = 4
    max_seq_length: int = 4096
    quantize: str = "q4_K_M"
    template: str | None = None
    allow_template_mismatch: bool = False
    holdout_pct: int = 20
    teacher: str | None = None
    paraphrases: int = 3
    keep_models: int = 3
    hf_endpoint: str = "https://huggingface.co"
    bases: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, raw: dict[str, Any] | None) -> "TrainSettings":
        raw = raw or {}
        base = cls()
        out = cls(
            preflight=str(raw.get("preflight") or base.preflight),
            rank=int(raw.get("rank", base.rank)),
            scale=float(raw.get("scale", base.scale)),
            dropout=float(raw.get("dropout", base.dropout)),
            lora_keys=list(raw.get("lora_keys") or base.lora_keys),
            num_layers=int(raw.get("num_layers", base.num_layers)),
            iters=int(raw.get("iters", base.iters)),
            learning_rate=float(raw.get("learning_rate", base.learning_rate)),
            batch_size=int(raw.get("batch_size", base.batch_size)),
            max_seq_length=int(raw.get("max_seq_length", base.max_seq_length)),
            quantize=str(raw.get("quantize") or base.quantize),
            template=raw.get("template") or None,
            allow_template_mismatch=bool(raw.get("allow_template_mismatch", False)),
            holdout_pct=int(raw.get("holdout_pct", base.holdout_pct)),
            teacher=raw.get("teacher") or None,
            paraphrases=int(raw.get("paraphrases", base.paraphrases)),
            keep_models=int(raw.get("keep_models", base.keep_models)),
            hf_endpoint=str(raw.get("hf_endpoint") or base.hf_endpoint).rstrip("/"),
            bases={str(k): str(v) for k, v in (raw.get("bases") or {}).items() if v},
        )
        if out.preflight not in PREFLIGHT:
            raise ValueError(f"models.train.preflight must be one of {', '.join(PREFLIGHT)}")
        if not 0 < out.holdout_pct < 100:
            raise ValueError("models.train.holdout_pct must be between 1 and 99")
        return out


@dataclass
class GateSettings:
    latency_slack: float = 0.25
    judge_reject_max: float | None = None
    router_min_gain: float = 0.05

    @classmethod
    def from_dict(cls, raw: dict[str, Any] | None) -> "GateSettings":
        raw = raw or {}
        jmax = raw.get("judge_reject_max")
        return cls(
            latency_slack=float(raw.get("latency_slack", 0.25)),
            judge_reject_max=float(jmax) if jmax is not None else None,
            router_min_gain=float(raw.get("router_min_gain", 0.05)),
        )


@dataclass
class ModelsConfig:
    enabled: bool = False
    base_url: str = DEFAULT_BASE_URL
    keep_alive: str | None = "10m"
    timeout: float = 120.0
    allow_remote: bool = False
    roles: dict[str, str] = field(default_factory=dict)
    profiles: dict[str, Profile] = field(default_factory=dict)
    context: ContextSettings = field(default_factory=ContextSettings)
    judge: JudgeSettings = field(default_factory=JudgeSettings)
    candidates: list[str] = field(default_factory=list)
    traces: TraceSettings = field(default_factory=TraceSettings)
    train: TrainSettings = field(default_factory=TrainSettings)
    gate: GateSettings = field(default_factory=GateSettings)
    data_dir: str = DEFAULT_DATA_DIR

    @classmethod
    def from_dict(cls, raw: dict[str, Any] | None) -> "ModelsConfig":
        if raw is None:
            return cls(enabled=False)
        roles = {str(k): str(v) for k, v in (raw.get("roles") or {}).items() if v}
        unknown = set(roles) - set(ROLES)
        if unknown:
            raise ValueError(f"models.roles has unknown role(s): {', '.join(sorted(unknown))} (use {', '.join(ROLES)})")
        traces_raw = raw.get("traces") or {}
        return cls(
            enabled=True,
            base_url=str(raw.get("base_url") or DEFAULT_BASE_URL).rstrip("/"),
            keep_alive=str(raw["keep_alive"]) if raw.get("keep_alive") else "10m",
            timeout=float(raw.get("timeout") or 120.0),
            allow_remote=bool(raw.get("allow_remote", False)),
            roles=roles,
            profiles={str(k): Profile.from_dict(v) for k, v in (raw.get("profiles") or {}).items()},
            context=ContextSettings.from_dict(raw.get("context")),
            judge=JudgeSettings.from_dict(raw.get("judge")),
            candidates=[str(c) for c in (raw.get("candidates") or [])],
            traces=TraceSettings(enabled=bool(traces_raw.get("enabled", False)), path=traces_raw.get("path") or None),
            train=TrainSettings.from_dict(raw.get("train")),
            gate=GateSettings.from_dict(raw.get("gate")),
            data_dir=str(raw.get("data_dir") or DEFAULT_DATA_DIR),
        )

    def profile(self, model: str) -> Profile:
        if model in self.profiles:
            return self.profiles[model]
        base = model.split(":", 1)[0]
        return self.profiles.get(base, Profile())

    @property
    def data_path(self) -> Path:
        return Path(self.data_dir)

    @property
    def traces_path(self) -> Path:
        return Path(self.traces.path) if self.traces.path else self.data_path / "traces"

    @property
    def registry_path(self) -> Path:
        return self.data_path / "registry.json"
