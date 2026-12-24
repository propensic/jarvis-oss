from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from models_helpers import MockOllama, models_cfg
from rag_helpers import LOCAL_URL, MockLLM
from jarvis_oss.config import load_sources_config, models_settings
from jarvis_oss.models.config import ModelsConfig
from jarvis_oss.models.registry import Entry, Registry
from jarvis_oss.models.roles import build_role_clients, effective_router, resolve_models
from jarvis_oss.rag.config import RagConfig
from jarvis_oss.rag.intent import route
from jarvis_oss.rag.llm import ChatClient, OllamaClient

RAG = RagConfig.from_dict({"llm": {"base_url": LOCAL_URL, "model": "rag-default:1b"}})


def test_resolution_order_override_then_registry_then_roles_then_rag(tmp_path: Path) -> None:
    cfg = models_cfg(tmp_path, roles={"answer": "qwen3:8b"})
    reg = Registry(tmp_path / "registry.json")
    assert resolve_models(cfg, RAG, reg) == {"router": "rag-default:1b", "answer": "qwen3:8b", "judge": "rag-default:1b"}
    reg.use("answer", "gemma3:12b")
    assert resolve_models(cfg, RAG, reg)["answer"] == "gemma3:12b"
    assert resolve_models(cfg, RAG, reg, {"answer": "llama3.2:3b"})["answer"] == "llama3.2:3b"


def test_without_models_section_nothing_changes_from_fragment_6(tmp_path: Path) -> None:
    disabled = ModelsConfig.from_dict(None)
    assert not disabled.enabled
    assert resolve_models(disabled, RAG) == {"router": "rag-default:1b", "answer": "rag-default:1b", "judge": "rag-default:1b"}
    cfg = RagConfig.from_dict({"llm": {"base_url": LOCAL_URL, "model": "rag-default:1b"}, "support": {"judge": "llm"}})
    roles = build_role_clients(disabled, cfg, transport=httpx.MockTransport(MockLLM()._handle))
    assert isinstance(roles.answer, ChatClient) and roles.judge is roles.answer and roles.router is None
    assert any("judge shares the answer model" in n for n in roles.notes)


def test_sources_config_without_models_section(tmp_path: Path) -> None:
    path = tmp_path / "sources.yaml"
    path.write_text("rag:\n  router: rules\nsources: {}\n", encoding="utf-8")
    assert models_settings(load_sources_config(path)) is None
    path.write_text("models:\n  roles:\n    answer: qwen3:8b\nsources: {}\n", encoding="utf-8")
    raw = models_settings(load_sources_config(path))
    assert ModelsConfig.from_dict(raw).roles == {"answer": "qwen3:8b"}


def test_enabled_models_build_budgeted_ollama_clients(tmp_path: Path) -> None:
    cfg = models_cfg(tmp_path, profiles={"qwen3:8b": {"num_ctx_max": 8192}})
    rag = RagConfig.from_dict({"router": "rules+llm", "support": {"judge": "llm"}})
    mock = MockOllama()
    roles = build_role_clients(cfg, rag, admin=mock.admin(), transport=mock.transport())
    assert isinstance(roles.answer, OllamaClient) and roles.answer.model == "qwen3:8b"
    assert roles.answer.budget.context_length == 32768 and roles.answer.budget.cap == 8192
    assert roles.answer.think is False  # Qwen 3 thinking is off by default
    assert roles.router.model == "qwen3:4b" and roles.judge.model == "gemma3:12b"
    assert roles.families == {"answer": "qwen3", "judge": "gemma3"}
    assert roles.to_json()["router_mode"] == "rules+llm"


def test_router_is_not_built_for_rules_mode(tmp_path: Path) -> None:
    mock = MockOllama()
    roles = build_role_clients(models_cfg(tmp_path), RagConfig(), admin=mock.admin(), transport=mock.transport())
    assert roles.router is None and roles.judge is None


def test_llm_first_router_needs_a_gate_pass(tmp_path: Path) -> None:
    rag = RagConfig.from_dict({"router": "llm+rules"})
    reg = Registry(tmp_path / "registry.json")
    mode, note = effective_router(rag, reg)
    assert mode == "rules+llm" and "router gate" in note
    reg.promote("router", Entry("jarvis-router:1", source="promote", router_llm_first=True, gate={"passed": True}))
    assert effective_router(rag, reg) == ("llm+rules", None)


# ---------------------------------------------------------------- router modes


def _router(**reply: object):
    return MockLLM(jarvis_intent=[reply]).client()


def test_llm_rules_disagreement_lets_the_rules_win() -> None:
    q = "What happens if macbook-pro.local is stolen?"
    intent = route(q, chat=_router(kind="impact", scenario="compromised", mentions=["macbook-pro.local"]), mode="llm+rules")
    assert intent.scenario == "stolen" and intent.routed_by == "rules"
    assert intent.options["router_disagreement"]["scenario"] == "compromised"


def test_llm_rules_agreement_is_marked() -> None:
    q = "What happens if macbook-pro.local is stolen?"
    intent = route(q, chat=_router(kind="impact", scenario="stolen", mentions=["macbook-pro.local"]), mode="llm+rules")
    assert intent.routed_by == "llm" and intent.options["rules_agree"] is True


def test_llm_only_ignores_rules_and_falls_to_lookup() -> None:
    q = "What happens if macbook-pro.local is stolen?"
    assert route(q, chat=_router(kind="lookup", scenario=None, mentions=[]), mode="llm-only").kind == "lookup"
    invented = route(q, chat=_router(kind="neighbors", scenario=None, mentions=["imac"]), mode="llm-only")
    assert invented.kind == "lookup" and invented.routed_by != "llm"


@pytest.mark.parametrize("mode", ["rules", "rules+llm"])
def test_rule_first_modes_use_rules_when_they_match(mode: str) -> None:
    q = "What happens if macbook-pro.local is stolen?"
    assert route(q, chat=_router(kind="lookup", scenario=None, mentions=[]), mode=mode).routed_by == "rules"
