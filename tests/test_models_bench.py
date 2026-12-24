from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest

from graph_fixtures import NOW
from models_helpers import MockOllama, rules_router
from rag_helpers import ADVERSARIAL, QUESTIONS, home_engine
from jarvis_oss.models.bench import BenchResult, bench_model, format_table, load_result, rank, save_result
from jarvis_oss.rag.ask import ask
from jarvis_oss.rag.config import RagConfig
from jarvis_oss.rag.eval import load_yaml
from jarvis_oss.rag.template import template_claims


@pytest.fixture(scope="module")
def engine():
    return home_engine()


@pytest.fixture(scope="module")
def questions() -> list[dict[str, Any]]:
    return load_yaml(QUESTIONS)


@pytest.fixture(scope="module")
def adversarial() -> list[dict[str, Any]]:
    return load_yaml(ADVERSARIAL)


def grounded_answer(engine):
    """An answer model that always writes the template's (supported) claims for the asked question."""

    def reply(body: dict[str, Any]) -> dict[str, Any]:
        text = body["messages"][-1]["content"]
        question = re.search(r"^Question: (.*)$", text, re.M).group(1)
        pack = ask(question, engine=engine, context_only=True, now=NOW).pack
        return {"claims": [c.to_json() for c in template_claims(pack)], "gaps_mentioned": []}

    return reply


def test_answer_bench_reports_grounding_speed_and_memory(engine, questions) -> None:
    mock = MockOllama(answer=[grounded_answer(engine)])
    mock.loaded = [{"name": "qwen3:8b", "size": 6 * 1024**3, "size_vram": 6 * 1024**3}]
    res = bench_model("answer", "qwen3:8b", engine=engine, questions=questions, adversarial=None, rag_cfg=RagConfig(),
                      client_factory=mock.client, admin=mock.admin(), now=NOW, dataset_hash="abc")
    m = res.metrics
    assert m["support_rate_deterministic"] == 1.0 and m["fallback_rate"] == 0.0
    assert m["models"]["answer"] == "qwen3:8b" and m["router_mode"] == "rules"
    assert res.speed["calls"] > 0 and res.speed["tokens_per_s"] == 50.0
    assert res.speed["context_checks"] == ["heuristic"]
    assert res.memory == {"size_gb": 6.0, "vram_gb": 6.0}
    assert (res.revision, res.dataset_hash, res.questions) == (engine.revision(), "abc", len(questions))


def test_router_bench_is_llm_only_with_a_rules_baseline(engine, questions) -> None:
    mock = MockOllama(intent=[rules_router])
    res = bench_model("router", "qwen3:4b", engine=engine, questions=questions, adversarial=None, rag_cfg=RagConfig(),
                      client_factory=mock.client, now=NOW)
    m = res.metrics
    assert m["router_mode"] == "llm-only"
    assert m["routing_accuracy"] == m["rules_routing_accuracy"]
    assert m["linking_accuracy"] == m["rules_linking_accuracy"]
    assert len(mock.chats) == len(questions)


def test_router_bench_measures_the_model_not_the_rules(engine, questions) -> None:
    mock = MockOllama(intent=[{"kind": "lookup", "scenario": None, "mentions": []}])
    res = bench_model("router", "dumb:1b", engine=engine, questions=questions, adversarial=None, rag_cfg=RagConfig(),
                      client_factory=mock.client, now=NOW)
    assert res.metrics["routing_accuracy"] < res.metrics["rules_routing_accuracy"]


def test_judge_bench_counts_adversarial_and_false_rejects(engine, questions, adversarial) -> None:
    strict = MockOllama(judge=[{"entailed": False}])
    res = bench_model("judge", "gemma3:12b", engine=engine, questions=questions, adversarial=adversarial, rag_cfg=RagConfig(),
                      client_factory=strict.client, now=NOW)
    assert res.metrics["adversarial_reject_rate"] == 1.0 and res.metrics["false_reject_rate"] == 1.0
    lenient = MockOllama(judge=[{"entailed": True}])
    res = bench_model("judge", "llama3.2:3b", engine=engine, questions=questions, adversarial=adversarial, rag_cfg=RagConfig(),
                      client_factory=lenient.client, now=NOW)
    assert res.metrics["adversarial_reject_rate"] == 0.0 and res.metrics["false_reject_rate"] == 0.0


def test_unknown_role_is_refused(engine) -> None:
    with pytest.raises(ValueError):
        bench_model("teacher", "x", engine=engine, questions=[], adversarial=None, rag_cfg=RagConfig(), client_factory=MockOllama().client)


def _r(model: str, support: float, p95: float, error: str | None = None) -> BenchResult:
    return BenchResult("answer", model, {"support_rate_deterministic": support, "fallback_rate": 0.0, "wording_violations": 0},
                       {"latency_p50_s": p95 / 2, "latency_p95_s": p95, "tokens_per_s": 30.0}, error=error)


def test_rank_orders_by_grounding_then_latency_and_errors_last() -> None:
    results = [_r("slow-good", 1.0, 9.0), _r("broken", 1.0, 1.0, error="timeout"), _r("fast-good", 1.0, 2.0), _r("weak", 0.7, 1.0)]
    assert [r.model for r in rank(results)] == ["fast-good", "slow-good", "weak", "broken"]
    table = format_table(results)
    assert table.splitlines()[0].startswith(" 1. fast-good") and "ERROR timeout" in table.splitlines()[-1]


def test_results_round_trip(tmp_path: Path) -> None:
    res = _r("qwen3:8b", 1.0, 2.0)
    path = save_result(tmp_path, res)
    assert path == tmp_path / "bench" / "answer" / "qwen3_8b.json"
    assert load_result(tmp_path, "answer", "qwen3:8b").metrics == res.metrics
    assert load_result(tmp_path, "answer", "missing") is None
