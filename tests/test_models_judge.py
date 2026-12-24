from __future__ import annotations

from pathlib import Path

import pytest

from graph_fixtures import NOW
from models_helpers import MockOllama, models_cfg
from rag_helpers import STOLEN_MACBOOK, home_engine
from jarvis_oss.models.bench import BenchResult
from jarvis_oss.models.config import GateSettings
from jarvis_oss.models.gate import compare
from jarvis_oss.models.registry import Registry
from jarvis_oss.models.roles import IndependenceError, RoleClients, build_role_clients, check_independence, family_of
from jarvis_oss.rag.ask import JudgeError, _judge, ask
from jarvis_oss.rag.config import RagConfig
from jarvis_oss.rag.linker import LinkIndex
from jarvis_oss.rag.support import Claim, SupportChecker, grounding_of
from jarvis_oss.rag.template import template_claims


@pytest.fixture(scope="module")
def engine():
    return home_engine()


@pytest.fixture(scope="module")
def pack(engine):
    return ask(STOLEN_MACBOOK, engine=engine, context_only=True, now=NOW).pack


@pytest.fixture(scope="module")
def index(engine):
    return LinkIndex.for_engine(engine)


class Spy:
    def __init__(self, verdict: object = True) -> None:
        self.verdict = verdict
        self.seen: list[str] = []

    def __call__(self, claim: Claim, items: list) -> bool:
        self.seen.append(claim.text)
        if isinstance(self.verdict, Exception):
            raise self.verdict
        return self.verdict  # type: ignore[return-value]


def _facts(pack) -> list[Claim]:
    return [c for c in template_claims(pack) if c.kind == "fact"]


def _foreign(pack) -> Claim:
    address = next(c for c in template_claims(pack) if c.relation == "HAS_IP")
    return Claim.from_json({**address.to_json(), "text": "nas.local has address 192.168.1.10"})


def _bad_cite(pack) -> Claim:
    return Claim.from_json({**_facts(pack)[0].to_json(), "cites": ["E999"]})


# ---------------------------------------------------------------- the judge cannot rescue


def test_deterministically_unsupported_claims_never_reach_the_judge(pack, index) -> None:
    spy = Spy(True)
    checker = SupportChecker(pack, index, now=NOW, judge=spy)
    unsupported, invalid = checker.check(_foreign(pack)), checker.check(_bad_cite(pack))
    assert spy.seen == []
    assert unsupported.status == "unsupported" and unsupported.judge is None
    assert invalid.status == "invalid_citation" and invalid.judge is None


def test_judge_can_only_reject_supported_claims(pack, index) -> None:
    facts = _facts(pack)
    passing = SupportChecker(pack, index, now=NOW, judge=Spy(True)).check_all(facts)
    assert all(c.supported and c.judge == "passed" for c in passing)
    rejecting = SupportChecker(pack, index, now=NOW, judge=Spy(False)).check_all(facts)
    assert all(not c.supported and c.deterministic_supported and c.judge == "rejected" for c in rejecting)
    assert all(c.failed == ["judge_rejected"] for c in rejecting)
    g = grounding_of(rejecting)
    assert g.support_rate_deterministic == 1.0 and g.judge_reject_rate == 1.0


def test_judge_error_keep_vs_reject(pack, index) -> None:
    fact = _facts(pack)[0]
    kept = SupportChecker(pack, index, now=NOW, judge=Spy(RuntimeError("down")), judge_on_error="keep").check(fact)
    assert kept.supported and kept.judge == "error"
    rejected = SupportChecker(pack, index, now=NOW, judge=Spy(RuntimeError("down")), judge_on_error="reject").check(fact)
    assert not rejected.supported and rejected.failed == ["judge_error"] and rejected.deterministic_supported
    with pytest.raises(ValueError):
        SupportChecker(pack, index, judge_on_error="ignore")


def test_malformed_judge_reply_is_an_error_not_a_verdict(pack) -> None:
    judge = _judge(MockOllama(judge=[{"maybe": True}]).client("gemma3:12b"))
    with pytest.raises(JudgeError):
        judge(_facts(pack)[0], [])
    assert _judge(MockOllama(judge=[{"entailed": False}]).client("gemma3:12b"))(_facts(pack)[0], []) is False


def test_ask_records_judge_stats_with_an_ollama_judge(engine) -> None:
    good = [c.to_json() for c in template_claims(ask(STOLEN_MACBOOK, engine=engine, context_only=True, now=NOW).pack)]
    mock = MockOllama(answer=[{"claims": good}], judge=[{"entailed": False}])
    roles = RoleClients(answer=mock.client("qwen3:8b"), judge=mock.client("gemma3:12b"), models={"answer": "qwen3:8b", "judge": "gemma3:12b"})
    cfg = RagConfig.from_dict({"support": {"judge": "llm"}})
    answer = ask(STOLEN_MACBOOK, cfg=cfg, engine=engine, roles=roles, now=NOW)
    attempt = answer.attempts[0]
    assert all(c.deterministic_supported for c in attempt if c.claim.kind == "fact")
    assert any(c.judge == "rejected" for c in attempt)
    assert answer.models == {"answer": "qwen3:8b", "judge": "gemma3:12b"}


# ---------------------------------------------------------------- independence


def test_same_model_is_always_refused() -> None:
    with pytest.raises(IndependenceError, match="same model"):
        check_independence("qwen3:8b", "qwen3:8b", "different_model", lambda m: "qwen3")
    assert check_independence("qwen3:8b", "qwen3:8b", "off", lambda m: None) is not None


def test_different_family_reads_show_metadata(tmp_path: Path) -> None:
    admin = MockOllama().admin()
    fam = lambda m: family_of(m, admin=admin, registry=None)  # noqa: E731
    assert check_independence("qwen3:8b", "gemma3:12b", "different_family", fam) is None
    with pytest.raises(IndependenceError, match="both family qwen3"):
        check_independence("qwen3:8b", "qwen3:4b", "different_family", fam)
    assert check_independence("qwen3:8b", "qwen3:4b", "different_model", fam) is None
    with pytest.raises(IndependenceError, match="cannot verify"):
        check_independence("qwen3:8b", "missing:1b", "different_family", fam)


def test_a_qwen_fine_tune_is_still_qwen(tmp_path: Path) -> None:
    reg = Registry(tmp_path / "registry.json")
    reg.record_run({"role": "answer", "model": "jarvis-answer:1", "status": "ok", "base": "Qwen/Qwen3-8B", "base_family": "qwen3"})
    mock = MockOllama()
    cfg = models_cfg(tmp_path, roles={"answer": "jarvis-answer:1", "judge": "qwen3:4b"})
    rag = RagConfig.from_dict({"support": {"judge": "llm"}})
    with pytest.raises(IndependenceError, match="both family qwen3"):
        build_role_clients(cfg, rag, registry=reg, admin=mock.admin(), transport=mock.transport())
    cfg = models_cfg(tmp_path, roles={"answer": "jarvis-answer:1", "judge": "gemma3:12b"})
    roles = build_role_clients(cfg, rag, registry=reg, admin=mock.admin(), transport=mock.transport())
    assert roles.families == {"answer": "qwen3", "judge": "gemma3"}


def test_a_fine_tune_without_provenance_has_no_family(tmp_path: Path) -> None:
    assert family_of("jarvis-answer:9", admin=MockOllama().admin(), registry=Registry(tmp_path / "r.json")) is None


# ---------------------------------------------------------------- the gate ignores the judge for passing


def _answer_result(model: str, support: float, judge_reject: float | None) -> BenchResult:
    metrics = {"support_rate_deterministic": support, "citation_validity": 1.0, "fallback_rate": 0.0, "wording_violations": 0, "judge_reject_rate": judge_reject}
    return BenchResult("answer", model, metrics, {"latency_p95_s": 1.0}, revision=3, questions=10)


def test_a_clean_judge_record_cannot_make_a_regression_pass() -> None:
    gate = compare("answer", _answer_result("cand", 0.8, 0.0), _answer_result("cur", 0.9, 0.5), GateSettings())
    assert not gate.passed and any("support_rate_deterministic" in r for r in gate.reasons)


def test_judge_rejections_only_block_when_configured() -> None:
    cand, cur = _answer_result("cand", 0.9, 0.4), _answer_result("cur", 0.9, 0.0)
    assert compare("answer", cand, cur, GateSettings()).passed
    blocked = compare("answer", cand, cur, GateSettings(judge_reject_max=0.1))
    assert not blocked.passed and blocked.judge_reject_rate == 0.4
