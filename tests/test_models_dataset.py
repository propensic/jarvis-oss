from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from graph_fixtures import NOW
from models_helpers import MockOllama
from rag_helpers import home_engine
from jarvis_oss.models.dataset import build_dataset, export, held_out_subject, load_manifest, paraphrase, seeds_from_graph
from jarvis_oss.models.roles import RoleClients
from jarvis_oss.models.traces import TraceWriter, read_traces, trace_record
from jarvis_oss.rag.ask import ask
from jarvis_oss.rag.template import template_claims


@pytest.fixture(scope="module")
def engine():
    return home_engine()


@pytest.fixture(scope="module")
def seeds(engine):
    return seeds_from_graph(engine, now=NOW)


@pytest.fixture(scope="module")
def seed(seeds):
    return next(s for s in seeds if s.template == "impact:stolen:0")


def _good(engine, question: str) -> list[dict[str, Any]]:
    pack = ask(question, engine=engine, context_only=True, now=NOW).pack
    return [c.to_json() for c in template_claims(pack)]


def _foreign(claims: list[dict[str, Any]]) -> dict[str, Any]:
    address = next(c for c in claims if c["relation"] == "HAS_IP")
    return {**address, "text": "nas.local has address 192.168.1.10"}


@pytest.fixture(scope="module")
def repaired_trace(engine, seed) -> dict[str, Any]:
    """A real trace: a first attempt with an unsupported claim, then a fully grounded repair."""
    good = _good(engine, seed.question)
    mock = MockOllama(answer=[{"claims": [_foreign(good)], "gaps_mentioned": []}, {"claims": good, "gaps_mentioned": []}])
    roles = RoleClients(answer=mock.client(), models={"answer": "qwen3:8b"})
    answer = ask(seed.question, engine=engine, roles=roles, now=NOW)
    assert len(answer.attempts) == 2 and answer.grounding.status == "grounded"
    return trace_record(answer)


def _examples(ds) -> list[dict[str, Any]]:
    return [ex for split in ds.splits.values() for ex in split]


def _user(ex: dict[str, Any]) -> str:
    return next(m["content"] for m in ex["messages"] if m["role"] == "user")


# ---------------------------------------------------------------- SFT targets


def test_a_clean_trace_attempt_becomes_the_target(engine, seed, repaired_trace) -> None:
    ds = build_dataset("answer", engine, traces=[repaired_trace], holdout_pct=0, now=NOW)
    ex = next(e for e in _examples(ds) if e["meta"]["subject"] == seed.subject and e["meta"]["template"] == seed.template)
    assert ex["meta"]["source"] == "trace"
    target = json.loads(ex["messages"][-1]["content"])
    assert target["claims"] == [c["claim"] for c in repaired_trace["attempts"][1]["claims"]]


def test_judge_rejected_attempts_are_never_targets(engine, seed, repaired_trace) -> None:
    tainted = copy.deepcopy(repaired_trace)
    tainted["attempts"][1]["claims"][0]["judge"] = "rejected"
    ds = build_dataset("answer", engine, traces=[tainted], holdout_pct=0, now=NOW)
    ex = next(e for e in _examples(ds) if e["meta"]["subject"] == seed.subject and e["meta"]["template"] == seed.template)
    assert ex["meta"]["source"] == "template"


def test_every_answer_target_is_well_formed_claim_json(engine) -> None:
    ds = build_dataset("answer", engine, now=NOW)
    examples = _examples(ds)
    assert examples
    for ex in examples:
        assert ex["messages"][-1]["role"] == "assistant"
        assert json.loads(ex["messages"][-1]["content"])["claims"]
    assert "template_unsupported" not in ds.dropped


# ---------------------------------------------------------------- DPO


def test_dpo_pairs_share_the_traced_prompt(engine, repaired_trace) -> None:
    ds = build_dataset("answer", engine, traces=[repaired_trace], holdout_pct=0, now=NOW)
    assert len(ds.dpo) == 1
    pair = ds.dpo[0]
    assert pair["prompt"] == repaired_trace["prompt"]
    assert pair["rejected"] == repaired_trace["attempts"][0]["raw"]
    assert pair["chosen"] == repaired_trace["attempts"][1]["raw"]
    assert pair["failed_checks"] and "judge_rejected" not in pair["failed_checks"]


def test_dpo_respects_the_subject_holdout(engine, repaired_trace) -> None:
    ds = build_dataset("answer", engine, traces=[repaired_trace], holdout_pct=100, now=NOW)
    assert ds.dpo == [] and ds.dropped.get("dpo_held_out") == 1


# ---------------------------------------------------------------- leak control


def test_golden_questions_are_never_used(engine, seed) -> None:
    ds = build_dataset("router", engine, golden=[{"question": seed.question}], now=NOW)
    assert ds.golden_excluded >= 1
    assert all(_user(ex) != seed.question for ex in _examples(ds))


def test_split_is_by_subject_and_held_out_template(engine) -> None:
    ds = build_dataset("answer", engine, holdout_pct=20, now=NOW)
    for ex in ds.splits["train"]:
        assert not held_out_subject(ex["meta"]["subject"], 20)
        assert not ex["meta"]["template"].endswith(":2")
    held = ds.splits["valid"] + ds.splits["test"]
    assert held and all(held_out_subject(e["meta"]["subject"], 20) or e["meta"]["template"].endswith(":2") for e in held)
    train_q = {_user(e) for e in ds.splits["train"]}
    assert not train_q & {c["question"] for c in ds.holdout_questions}


def test_router_traces_join_only_when_rules_agreed(engine) -> None:
    base = {"question": "Is the printer near the router?", "routed_by": "llm", "subject": "Asset:printer",
            "intent": {"kind": "lookup", "scenario": None, "mentions": ["printer"], "options": {"rules_agree": True}}}
    agreed = build_dataset("router", engine, traces=[base], holdout_pct=0, now=NOW)
    disputed = build_dataset("router", engine, traces=[{**base, "intent": {**base["intent"], "options": {}}}], holdout_pct=0, now=NOW)
    assert any(_user(e) == base["question"] for e in _examples(agreed))
    assert not any(_user(e) == base["question"] for e in _examples(disputed))


# ---------------------------------------------------------------- paraphrases


def test_paraphrases_with_altered_mentions_are_dropped(seed) -> None:
    mention = seed.mentions[0]
    teacher = MockOllama(paraphrase=[{"paraphrases": [f"Suppose {mention} was stolen, what then?", f"What if {mention[::-1]} is stolen?", ""]}]).client("gemma3:12b")
    out = paraphrase(seed, teacher, 3)
    assert [p.question for p in out] == [f"Suppose {mention} was stolen, what then?"]
    assert out[0].source == "paraphrase" and out[0].subject == seed.subject


def test_a_failing_teacher_only_means_fewer_examples(seed) -> None:
    assert paraphrase(seed, MockOllama(paraphrase=["not json"]).client("gemma3:12b"), 2) == []


# ---------------------------------------------------------------- export and traces


def test_export_is_content_addressed(engine, tmp_path: Path) -> None:
    ds = build_dataset("router", engine, now=NOW)
    out = export(ds, tmp_path)
    assert out == export(ds, tmp_path) and out.name == ds.content_hash()[:12]
    manifest = load_manifest(out)
    assert manifest["dataset_hash"] == ds.content_hash() and manifest["counts"]["train"] == len(ds.splits["train"])
    for split in ("train", "valid", "test"):
        lines = (out / f"{split}.jsonl").read_text(encoding="utf-8").splitlines()
        assert len(lines) == len(ds.splits[split]) and all(set(json.loads(ln)) == {"messages"} for ln in lines)
    assert (out / "holdout_questions.yaml").exists()


def test_trace_writer_is_private(tmp_path: Path, repaired_trace, engine, seed) -> None:
    answer = ask(seed.question, engine=engine, no_llm=True, now=NOW)
    path = TraceWriter(tmp_path / "traces").write(answer)
    assert (path.stat().st_mode & 0o777) == 0o600 and ((tmp_path / "traces").stat().st_mode & 0o777) == 0o700
    records = list(read_traces(tmp_path / "traces"))
    assert records[0]["question"] == seed.question and records[0]["model"] == "template"
    assert TraceWriter(tmp_path / "t2").write(ask(seed.question, engine=engine, context_only=True, now=NOW)) is None
