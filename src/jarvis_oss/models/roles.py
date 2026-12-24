"""Role -> model -> client.

Resolution per role: CLI override, then the registry's promoted model, then ``models.roles``, then
``rag.llm.model``. Without a ``models:`` section nothing changes from Fragment 6: one OpenAI-compatible
``ChatClient`` serves every role.

Judge independence is checked on real metadata: the family comes from Ollama ``/api/show``, or for a
fine-tune from the base family the registry recorded, so a Qwen fine-tune still counts as Qwen.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

import httpx

from jarvis_oss.models.catalog import default_think
from jarvis_oss.models.config import ROLES, ModelsConfig
from jarvis_oss.models.context import ContextBudget, load_counter
from jarvis_oss.models.ollama import ModelInfo, OllamaAdmin, OllamaAdminError
from jarvis_oss.models.registry import FINETUNE_PREFIX, Registry
from jarvis_oss.rag.config import RagConfig
from jarvis_oss.rag.llm import ChatClient, OllamaClient


class IndependenceError(ValueError):
    """The judge and answer models violate ``models.judge.independence``."""


@dataclass
class RoleClients:
    router: Any = None
    answer: Any = None
    judge: Any = None
    models: dict[str, str] = field(default_factory=dict)
    router_mode: str = "rules"
    notes: list[str] = field(default_factory=list)
    families: dict[str, str | None] = field(default_factory=dict)

    def clients(self) -> list[Any]:
        seen: list[Any] = []
        for c in (self.router, self.answer, self.judge):
            if c is not None and all(c is not s for s in seen):
                seen.append(c)
        return seen

    def close(self) -> None:
        for c in self.clients():
            close = getattr(c, "close", None)
            if close:
                close()

    def to_json(self) -> dict[str, Any]:
        return {"models": dict(self.models), "router_mode": self.router_mode, "families": dict(self.families), "notes": list(self.notes)}


def resolve_models(
    models_cfg: ModelsConfig,
    rag_cfg: RagConfig,
    registry: Registry | None = None,
    overrides: dict[str, str] | None = None,
) -> dict[str, str]:
    overrides = overrides or {}
    out: dict[str, str] = {}
    for role in ROLES:
        promoted = registry.current(role) if registry is not None else None
        out[role] = (
            overrides.get(role)
            or (promoted.model if promoted else None)
            or (models_cfg.roles.get(role) if models_cfg.enabled else None)
            or rag_cfg.llm.model
        )
    return out


def family_of(model: str, *, admin: OllamaAdmin | None, registry: Registry | None) -> str | None:
    if registry is not None:
        fam = registry.base_family(model)
        if fam:
            return fam
    if model.startswith(FINETUNE_PREFIX):
        return None  # a fine-tune without recorded provenance has no trustworthy family
    if admin is None:
        return None
    try:
        return admin.show(model).family
    except OllamaAdminError:
        return None


def check_independence(answer: str, judge: str, setting: str, family: Callable[[str], str | None]) -> str | None:
    """Raise when the pair violates the setting; return a warning string for ``off``."""
    if setting == "off":
        return "judge independence is off: the judge may share the answer model's errors"
    if answer == judge:
        raise IndependenceError(f"judge and answer are the same model ({answer}); a model cannot vouch for itself")
    if setting == "different_model":
        return None
    fa, fj = family(answer), family(judge)
    if fa is None or fj is None:
        missing = answer if fa is None else judge
        raise IndependenceError(
            f"cannot verify the model family of {missing} (not installed, Ollama unreachable, or a fine-tune with no "
            "registry provenance); models.judge.independence is different_family"
        )
    if fa.casefold() == fj.casefold():
        raise IndependenceError(f"judge {judge} and answer {answer} are both family {fa}; set a judge from another family")
    return None


def effective_router(rag_cfg: RagConfig, registry: Registry | None) -> tuple[str, str | None]:
    mode = rag_cfg.router
    if mode == "llm+rules" and not (registry is not None and registry.router_llm_first()):
        return "rules+llm", "rag.router llm+rules needs a router model that passed the router gate; using rules+llm"
    return mode, None


def _info(admin: OllamaAdmin | None, model: str) -> ModelInfo | None:
    if admin is None:
        return None
    try:
        return admin.show(model)
    except OllamaAdminError:
        return None


def ollama_client(
    model: str,
    models_cfg: ModelsConfig,
    *,
    admin: OllamaAdmin | None = None,
    registry: Registry | None = None,
    transport: httpx.BaseTransport | None = None,
) -> OllamaClient:
    profile = models_cfg.profile(model)
    info = _info(admin, model)
    family = (registry.base_family(model) if registry else None) or (info.family if info else None)
    counter = load_counter(profile.tokenizer, family=family, settings=models_cfg.context, data_dir=models_cfg.data_path, model=model)
    budget = ContextBudget(
        models_cfg.context,
        counter,
        context_length=info.context_length if info else None,
        num_ctx_max=profile.num_ctx_max,
    )
    return OllamaClient(
        models_cfg.base_url,
        model,
        budget=budget,
        timeout=models_cfg.timeout,
        allow_remote=models_cfg.allow_remote,
        keep_alive=models_cfg.keep_alive,
        think=profile.think if profile.think is not None else default_think(model),
        seed=profile.seed if profile.seed is not None else 0,
        transport=transport,
    )


def build_role_clients(
    models_cfg: ModelsConfig,
    rag_cfg: RagConfig,
    *,
    registry: Registry | None = None,
    admin: OllamaAdmin | None = None,
    overrides: dict[str, str] | None = None,
    need_router: bool | None = None,
    need_judge: bool | None = None,
    transport: httpx.BaseTransport | None = None,
) -> RoleClients:
    models = resolve_models(models_cfg, rag_cfg, registry, overrides)
    router_mode, router_note = effective_router(rag_cfg, registry)
    if overrides and overrides.get("router_mode"):
        router_mode, router_note = overrides["router_mode"], None
    notes = [router_note] if router_note else []
    need_router = (router_mode != "rules") if need_router is None else need_router
    need_judge = (rag_cfg.support.judge == "llm") if need_judge is None else need_judge

    if not models_cfg.enabled:
        chat = ChatClient.from_settings(rag_cfg.llm, model=models["answer"], transport=transport)
        if need_judge:
            notes.append("judge shares the answer model (no models: section); add models.roles.judge for an independent judge")
        return RoleClients(chat if need_router else None, chat, chat if need_judge else None, models, router_mode, notes)

    own_admin = admin is None
    admin = admin or OllamaAdmin(models_cfg.base_url, allow_remote=models_cfg.allow_remote, transport=transport)
    try:
        families: dict[str, str | None] = {}
        if need_judge:
            fam = lambda m: family_of(m, admin=admin, registry=registry)  # noqa: E731
            warning = check_independence(models["answer"], models["judge"], models_cfg.judge.independence, fam)
            if warning:
                notes.append(warning)
            families = {"answer": fam(models["answer"]), "judge": fam(models["judge"])}
        cache: dict[str, OllamaClient] = {}

        def client(model: str) -> OllamaClient:
            if model not in cache:
                cache[model] = ollama_client(model, models_cfg, admin=admin, registry=registry, transport=transport)
            return cache[model]

        return RoleClients(
            router=client(models["router"]) if need_router else None,
            answer=client(models["answer"]),
            judge=client(models["judge"]) if need_judge else None,
            models=models,
            router_mode=router_mode,
            notes=notes,
            families=families,
        )
    finally:
        if own_admin:
            admin.close()
