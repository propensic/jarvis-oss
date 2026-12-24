"""``rag:`` settings from sources YAML."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

DEFAULT_BASE_URL = "http://localhost:11434/v1"
DEFAULT_MODEL = "qwen3:8b"
ROUTERS = ("rules", "rules+llm", "llm+rules")
# llm-only is an evaluation mode (``rag eval --router llm-only``, ``models bench``), not a config value.
ROUTER_MODES = (*ROUTERS, "llm-only")
JUDGES = ("off", "llm")


@dataclass
class LLMSettings:
    base_url: str = DEFAULT_BASE_URL
    model: str = DEFAULT_MODEL
    api_key: str | None = None
    timeout: float = 120.0
    allow_remote: bool = False


@dataclass
class SupportSettings:
    judge: str = "off"
    max_drop_ratio: float = 0.2


@dataclass
class RagConfig:
    llm: LLMSettings = field(default_factory=LLMSettings)
    support: SupportSettings = field(default_factory=SupportSettings)
    max_context_tokens: int = 3000
    router: str = "rules"
    backup_fresh_days: float = 7.0

    @classmethod
    def from_dict(cls, raw: dict[str, Any] | None) -> "RagConfig":
        raw = raw or {}
        llm_raw = raw.get("llm") or {}
        support_raw = raw.get("support") or {}
        llm = LLMSettings(
            base_url=str(llm_raw.get("base_url") or DEFAULT_BASE_URL).rstrip("/"),
            model=str(llm_raw.get("model") or DEFAULT_MODEL),
            api_key=llm_raw.get("api_key") or None,
            timeout=float(llm_raw.get("timeout") or 120.0),
            allow_remote=bool(llm_raw.get("allow_remote", raw.get("allow_remote", False))),
        )
        support = SupportSettings(
            judge=str(support_raw.get("judge") or "off"),
            max_drop_ratio=float(support_raw.get("max_drop_ratio", 0.2)),
        )
        router = str(raw.get("router") or "rules")
        if router not in ROUTERS:
            raise ValueError(f"rag.router must be one of {', '.join(ROUTERS)}")
        if support.judge not in JUDGES:
            raise ValueError(f"rag.support.judge must be one of {', '.join(JUDGES)}")
        return cls(
            llm=llm,
            support=support,
            max_context_tokens=int(raw.get("max_context_tokens") or 3000),
            router=router,
            backup_fresh_days=float(raw.get("backup_fresh_days") or 7.0),
        )
