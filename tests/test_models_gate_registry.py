from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from graph_fixtures import NOW
from models_helpers import MockOllama, models_cfg, rules_router
from rag_helpers import QUESTIONS, home_engine, home_store
from jarvis_oss.cli import main
from jarvis_oss.graph.persist import dump_store
from jarvis_oss.models.bench import BenchResult, save_result
from jarvis_oss.models.compat import PreflightReport
from jarvis_oss.models.config import GateSettings
from jarvis_oss.models.cycle import cycle
from jarvis_oss.models.dataset import load_manifest
from jarvis_oss.models.gate import compare
from jarvis_oss.models.registry import Entry, Registry
from jarvis_oss.models.train import TrainRun
from jarvis_oss.rag.config import RagConfig
from jarvis_oss.rag.eval import load_yaml

GATE = GateSettings()


def _answer(model: str, **metrics: Any) -> BenchResult:
    base = {"support_rate_deterministic": 1.0, "citation_validity": 1.0, "fallback_rate": 0.0, "wording_violations": 0, "unsupported_by_check": {}}
    speed = {"latency_p95_s": metrics.pop("p95", 2.0)}
    return BenchResult("answer", model, {**base, **metrics}, speed, revision=5, questions=12)


# ---------------------------------------------------------------- gate


def test_equal_candidate_passes() -> None:
    assert compare("answer", _answer("cand"), _answer("cur"), GATE).passed


@pytest.mark.parametrize(
    ("metrics", "needle"),
    [
        ({"support_rate_deterministic": 0.9}, "support_rate_deterministic"),
        ({"citation_validity": 0.95}, "citation_validity"),
        ({"fallback_rate": 0.1}, "fallback_rate"),
        ({"wording_violations": 1}, "wording_violations"),
        ({"unsupported_by_check": {"basis_upgrade": 1}}, "basis_upgrade"),
        ({"p95": 3.0}, "p95 latency"),
    ],
)
def test_any_regression_blocks(metrics: dict[str, Any], needle: str) -> None:
    gate = compare("answer", _answer("cand", **metrics), _answer("cur"), GATE)
    assert not gate.passed and any(needle in r for r in gate.reasons)


def test_basis_upgrade_blocks_even_without_a_current_model() -> None:
    gate = compare("answer", _answer("cand", unsupported_by_check={"basis_upgrade": 2}), None, GATE)
    assert not gate.passed
    alone = compare("answer", _answer("cand"), None, GATE)
    assert alone.passed and "absolute checks only" in alone.reasons[0]


def test_results_must_share_revision_and_question_count() -> None:
    cand, cur = _answer("cand"), _answer("cur")
    cur.revision = 6
    gate = compare("answer", cand, cur, GATE)
    assert not gate.passed and "not comparable" in gate.reasons[0]


def test_failed_bench_blocks() -> None:
    broken = _answer("cand")
    broken.error = "timeout"
    assert not compare("answer", broken, _answer("cur"), GATE).passed


def _router(model: str, acc: float, link: float = 1.0, rules_acc: float = 0.8) -> BenchResult:
    m = {"routing_accuracy": acc, "linking_accuracy": link, "rules_routing_accuracy": rules_acc, "rules_linking_accuracy": 1.0}
    return BenchResult("router", model, m, {}, revision=5, questions=12)


def test_router_gate_and_llm_first() -> None:
    gate = compare("router", _router("cand", 0.9), _router("cur", 0.85), GATE)
    assert gate.passed and gate.llm_first  # 0.9 beats the rules baseline 0.8 by >= 0.05
    small = compare("router", _router("cand", 0.82), _router("cur", 0.8), GATE)
    assert small.passed and not small.llm_first
    assert not compare("router", _router("cand", 0.7), _router("cur", 0.8), GATE).passed
    assert not compare("router", _router("cand", 0.9, link=0.9), _router("cur", 0.9), GATE).passed


# ---------------------------------------------------------------- registry


def test_use_promote_rollback_and_provenance(tmp_path: Path) -> None:
    reg = Registry(tmp_path / "models" / "registry.json")
    assert reg.current("answer") is None and reg.rollback("answer") is None
    reg.use("answer", "qwen3:8b")
    reg.record_run({"role": "answer", "model": "jarvis-answer:1", "status": "ok", "base": "Qwen/Qwen3-8B", "base_family": "qwen3", "dataset_hash": "h1"})
    reg.promote("answer", Entry("jarvis-answer:1", source="promote", base_family="qwen3", gate={"passed": True}))
    reopened = Registry(tmp_path / "models" / "registry.json")
    assert reopened.current("answer").model == "jarvis-answer:1"
    assert reopened.base_family("jarvis-answer:1") == "qwen3" and reopened.last_dataset_hash("answer") == "h1"
    assert [e.model for e in reopened.history("answer")] == ["qwen3:8b"]
    assert reopened.rollback("answer").model == "qwen3:8b"
    assert Registry(tmp_path / "models" / "registry.json").current("answer").model == "qwen3:8b"
    assert ((tmp_path / "models").stat().st_mode & 0o777) == 0o700
    with pytest.raises(ValueError):
        reg.use("teacher", "x")


def test_use_carries_fine_tune_provenance(tmp_path: Path) -> None:
    reg = Registry(tmp_path / "r.json")
    reg.record_run({"role": "answer", "model": "jarvis-answer:2", "base": "b", "base_family": "llama", "adapter": "/a"})
    entry = reg.use("answer", "jarvis-answer:2")
    assert (entry.base, entry.base_family, entry.adapter) == ("b", "llama", "/a")


def test_prune_keeps_current_and_newest(tmp_path: Path) -> None:
    reg = Registry(tmp_path / "r.json")
    for n in range(1, 5):
        reg.record_run({"role": "answer", "model": f"jarvis-answer:{n}", "status": "ok"})
        reg.promote("answer", Entry(f"jarvis-answer:{n}", source="promote"))
    reg.use("answer", "jarvis-answer:1")  # an old fine-tune made current again is never pruned
    victims = reg.prunable(keep=1)
    assert "jarvis-answer:1" not in victims
    assert set(victims) == {"jarvis-answer:2", "jarvis-answer:3"}


# ---------------------------------------------------------------- cycle


class FakeTrainer:
    def __init__(self, registry: Registry) -> None:
        self.registry = registry
        self.calls: list[tuple[str, str, Path]] = []

    def train(self, role: str, base: str, dataset_dir: Path, **_: Any) -> TrainRun:
        self.calls.append((role, base, Path(dataset_dir)))
        manifest = load_manifest(dataset_dir)
        model = f"jarvis-{role}:{len(self.calls)}"
        report = PreflightReport(base, base_family="qwen3")
        self.registry.record_run({"role": role, "model": model, "status": "ok", "base_family": "qwen3", "dataset_hash": manifest["dataset_hash"]})
        return TrainRun(role, base, "ok", model=model, preflight=report, dataset_hash=manifest["dataset_hash"], revision=manifest["revision"])


@pytest.fixture(scope="module")
def engine():
    return home_engine()


def _cycle(tmp_path: Path, engine, router_reply: Any, **kw: Any):
    cfg = models_cfg(tmp_path)
    reg = Registry(cfg.registry_path)
    trainer = FakeTrainer(reg)
    mock = MockOllama(intent=[router_reply])

    def run(**extra: Any):
        return cycle("router", engine=engine, models_cfg=cfg, rag_cfg=RagConfig(), registry=reg, trainer=trainer,
                     client_factory=mock.client, golden=load_yaml(QUESTIONS), base="Qwen/Qwen3-4B", now=NOW, **{**kw, **extra})

    return run, reg, trainer


def test_cycle_promotes_through_the_gate_and_is_a_no_op_without_new_data(tmp_path: Path, engine) -> None:
    run, reg, trainer = _cycle(tmp_path, engine, rules_router)
    first = run()
    assert first.status == "promoted", first.gate
    assert reg.current("router").model == "jarvis-router:1" and reg.current("router").base_family == "qwen3"
    assert reg.current("router").router_llm_first is False  # no gain over the rules baseline
    assert first.candidate["questions"] == first.current["questions"]
    second = run()
    assert second.status == "no_new_data" and len(trainer.calls) == 1
    assert run(force=True).status in ("promoted", "gate_failed") and len(trainer.calls) == 2


def test_cycle_does_not_promote_a_regression(tmp_path: Path, engine) -> None:
    def reply(body: dict[str, Any]) -> Any:
        if body["model"].startswith("jarvis-"):
            return {"kind": "lookup", "scenario": None, "mentions": []}
        return rules_router(body)

    run, reg, _ = _cycle(tmp_path, engine, reply)
    result = run()
    assert result.status == "gate_failed" and any("routing_accuracy" in r for r in result.gate["reasons"])
    assert reg.current("router") is None


def test_cycle_needs_a_base(tmp_path: Path, engine) -> None:
    cfg = models_cfg(tmp_path)
    reg = Registry(cfg.registry_path)
    with pytest.raises(ValueError, match="base"):
        cycle("router", engine=engine, models_cfg=cfg, rag_cfg=RagConfig(), registry=reg, trainer=FakeTrainer(reg),
              client_factory=MockOllama().client, golden=[])


# ---------------------------------------------------------------- CLI


@pytest.fixture
def config(tmp_path: Path) -> Path:
    graph = tmp_path / "graph.json"
    dump_store(home_store(), graph)
    path = tmp_path / "sources.yaml"
    path.write_text(
        f"graph:\n  backend: memory\n  path: {graph}\nmodels:\n  base_url: http://127.0.0.1:9\n  timeout: 1\n  data_dir: {tmp_path / 'models'}\n",
        encoding="utf-8",
    )
    return path


def test_cli_use_rollback_promote(config: Path, tmp_path: Path, capsys) -> None:
    assert main(["models", "use", "answer", "qwen3:8b", "--config", str(config)]) == 0
    assert main(["models", "use", "answer", "gemma3:12b", "--config", str(config)]) == 0
    assert main(["models", "rollback", "answer", "--config", str(config)]) == 0
    assert "answer -> qwen3:8b (rolled back)" in capsys.readouterr().out
    assert main(["models", "promote", "answer", "jarvis-answer:1", "--config", str(config)]) == 1
    assert "no bench result" in capsys.readouterr().err
    data = tmp_path / "models"
    save_result(data, _answer("jarvis-answer:1", support_rate_deterministic=0.5))
    save_result(data, _answer("qwen3:8b"))
    assert main(["models", "promote", "answer", "jarvis-answer:1", "--config", str(config)]) == 1
    assert "gate FAILED" in capsys.readouterr().out
    assert main(["models", "promote", "answer", "jarvis-answer:1", "--force", "--config", str(config)]) == 0
    reg = json.loads((data / "registry.json").read_text(encoding="utf-8"))
    assert reg["roles"]["answer"]["current"]["source"] == "forced"
    assert main(["models", "prune", "--config", str(config)]) == 0
