from __future__ import annotations

import json
from pathlib import Path

import pytest

from graph_fixtures import NOW, RAHUL_KC
from rag_helpers import ADVERSARIAL, QUESTIONS, STOLEN_MACBOOK, MockLLM, home_engine, home_store
from jarvis_oss.cli import main
from jarvis_oss.graph.persist import dump_store
from jarvis_oss.graph.query import engine_for
from jarvis_oss.rag.ask import ask
from jarvis_oss.rag.config import RagConfig
from jarvis_oss.rag.eval import load_yaml, run_eval
from jarvis_oss.rag.llm import LocalOnlyError, is_local_url, parse_json_content
from jarvis_oss.rag.template import template_claims


@pytest.fixture(scope="module")
def engine():
    return home_engine()


@pytest.fixture(scope="module")
def good_claims(engine) -> list[dict]:
    pack = ask(STOLEN_MACBOOK, engine=engine, context_only=True, now=NOW).pack
    return [c.to_json() for c in template_claims(pack)]


def _upgrade(claims: list[dict]) -> dict:
    """A cited, well-formed claim that calls an inferred finding 'has access'."""
    reach = next(c for c in claims if c["relation"] == "exposed_credential_data_reach")
    return {**reach, "text": f"synology:home-nas:rahul has access to {reach['subject']} (read/write)"}


def _foreign(claims: list[dict]) -> dict:
    address = next(c for c in claims if c["relation"] == "HAS_IP")
    return {**address, "text": "nas.local has address 192.168.1.10"}


def test_grounded_model_answer(engine, good_claims) -> None:
    llm = MockLLM(jarvis_answer=[{"claims": good_claims}])
    answer = ask(STOLEN_MACBOOK, engine=engine, chat=llm.client(), now=NOW)
    assert answer.status == "answered" and answer.model == "qwen3:8b"
    g = answer.grounding
    assert (g.status, g.rounds, g.total, g.supported, g.citation_valid) == ("grounded", 1, len(good_claims), len(good_claims), len(good_claims))
    body = llm.requests[0]
    assert body["temperature"] == 0 and body["model"] == "qwen3:8b"
    assert body["response_format"]["type"] == "json_schema"
    assert "[E1]" in body["messages"][-1]["content"]
    assert "potentially exposed" in answer.text and "What the graph cannot tell" in answer.text


def test_one_unsupported_claim_is_dropped_not_rendered(engine, good_claims) -> None:
    llm = MockLLM(jarvis_answer=[{"claims": [*good_claims, _foreign(good_claims)]}])
    answer = ask(STOLEN_MACBOOK, engine=engine, chat=llm.client(), now=NOW)
    g = answer.grounding
    assert g.status == "partial" and g.rounds == 1 and g.supported == g.total - 1
    assert g.citation_valid == g.total, "the dropped claim cited real evidence"
    assert "nas.local has address" not in answer.text
    assert len(llm.requests) == 1


def test_basis_upgrade_triggers_one_repair_round(engine, good_claims) -> None:
    llm = MockLLM(jarvis_answer=[{"claims": [*good_claims, _upgrade(good_claims)]}, {"claims": good_claims}])
    answer = ask(STOLEN_MACBOOK, engine=engine, chat=llm.client(), now=NOW)
    assert answer.grounding.status == "grounded" and answer.grounding.rounds == 2
    assert len(answer.attempts) == 2 and not answer.attempts[0][-1].supported
    repair = llm.requests[1]["messages"][-1]["content"]
    assert "basis_upgrade" in repair
    assert "has access to" not in answer.text.split("## Data")[1].split("##")[0]


def test_repeated_failure_falls_back_to_the_template(engine, good_claims) -> None:
    bad = {"claims": [*good_claims[:2], _upgrade(good_claims)]}
    llm = MockLLM(jarvis_answer=[bad, bad])
    answer = ask(STOLEN_MACBOOK, engine=engine, chat=llm.client(), now=NOW)
    assert answer.model == "template" and answer.grounding.status == "fallback"
    assert answer.grounding.rounds == 2 and answer.grounding.reasons
    assert all(c.supported for c in answer.claims)
    assert "synology:home-nas:rahul has access to" not in answer.text


def test_unreachable_or_garbled_model_falls_back(engine) -> None:
    for reply in (ConnectionError("refused"), "I think the laptop is fine."):
        llm = MockLLM(jarvis_answer=[reply])
        answer = ask(STOLEN_MACBOOK, engine=engine, chat=llm.client(), now=NOW)
        assert answer.grounding.status == "fallback" and answer.model == "template"
        assert answer.text.startswith("stolen: macbook-pro.local")


def test_think_tags_and_fences_are_stripped(engine, good_claims) -> None:
    reply = "<think>reasoning</think>\n```json\n" + json.dumps({"claims": good_claims}) + "\n```"
    answer = ask(STOLEN_MACBOOK, engine=engine, chat=MockLLM(jarvis_answer=[reply]).client(), now=NOW)
    assert answer.grounding.status == "grounded"
    assert parse_json_content('noise {"a": 1} noise') == {"a": 1}


def test_llm_judge_can_reject_supported_claims(engine, good_claims) -> None:
    cfg = RagConfig.from_dict({"support": {"judge": "llm"}})
    llm = MockLLM(jarvis_answer=[{"claims": good_claims}], jarvis_judge=[{"entailed": False}])
    answer = ask(STOLEN_MACBOOK, cfg=cfg, engine=engine, chat=llm.client(), now=NOW)
    assert "jarvis_judge" in llm.names()
    assert answer.grounding.status == "fallback"
    assert all("judge_rejected" in c.failed for c in answer.attempts[0] if c.claim.kind == "fact")


def test_ambiguous_and_unknown_subjects_never_call_the_model(engine) -> None:
    llm = MockLLM(jarvis_answer=[{"claims": []}])
    ambiguous = ask("What happens if Rahul's laptop is stolen?", engine=engine, chat=llm.client(), now=NOW)
    assert ambiguous.status == "ambiguous" and "Conflict Laptop" in ambiguous.text and "macbook-pro.local" in ambiguous.text
    unknown = ask("What happens if Bob's laptop is stolen?", engine=engine, chat=llm.client(), now=NOW)
    assert unknown.status == "not_found" and "bob" in unknown.text
    assert llm.requests == []


def test_context_only_and_no_llm_never_call_the_model(engine) -> None:
    context = ask(STOLEN_MACBOOK, engine=engine, context_only=True, now=NOW)
    assert context.status == "context_only" and "[E1]" in context.text
    answer = ask(STOLEN_MACBOOK, engine=engine, no_llm=True, now=NOW)
    assert answer.model == "template" and answer.grounding.status == "grounded"


def test_llm_router_after_rule_miss(engine, good_claims) -> None:
    cfg = RagConfig.from_dict({"router": "rules+llm"})
    llm = MockLLM(jarvis_intent=[{"kind": "neighbors", "scenario": None, "mentions": ["the finance share"]}], jarvis_answer=[{"claims": []}])
    answer = ask("Tell me about the finance share", cfg=cfg, engine=engine, chat=llm.client(), now=NOW)
    assert answer.retrieval.intent.routed_by == "llm" and answer.pack.subject.name == "finance"


def test_ask_is_read_only() -> None:
    store = home_store()
    before = (store.revision, json.dumps(engine_for(store).neighbors(f"Account|{RAHUL_KC}", depth=2).to_json(), sort_keys=True, default=str))
    ask(STOLEN_MACBOOK, store, no_llm=True, now=NOW)
    ask("What if Rahul's NAS account is taken over?", store, chat=MockLLM(jarvis_answer=[{"claims": []}]).client(), now=NOW)
    after = (store.revision, json.dumps(engine_for(store).neighbors(f"Account|{RAHUL_KC}", depth=2).to_json(), sort_keys=True, default=str))
    assert before == after


@pytest.mark.parametrize(
    ("url", "local"),
    [
        ("http://localhost:11434/v1", True),
        ("http://127.0.0.1:8000/v1", True),
        ("http://192.168.1.50:1234/v1", True),
        ("http://[::1]:11434/v1", True),
        ("http://ollama:11434/v1", True),
        ("http://gpu-box.lan:8000/v1", True),
        ("https://api.openai.com/v1", False),
        ("http://8.8.8.8/v1", False),
        ("http://[2001:4860:4860::8888]/v1", False),
    ],
)
def test_local_only_guard(url: str, local: bool) -> None:
    assert is_local_url(url) is local


def test_remote_endpoint_refused_unless_allowed(engine, good_claims) -> None:
    cfg = RagConfig.from_dict({"llm": {"base_url": "https://api.openai.com/v1"}})
    with pytest.raises(LocalOnlyError):
        ask(STOLEN_MACBOOK, cfg=cfg, engine=engine, now=NOW)
    llm = MockLLM(jarvis_answer=[{"claims": good_claims}])
    answer = ask(STOLEN_MACBOOK, engine=engine, chat=llm.client(base_url="https://api.example.com/v1", allow_remote=True), now=NOW)
    assert answer.grounding.status == "grounded"
    assert RagConfig.from_dict({"allow_remote": True}).llm.allow_remote is True


def test_config_validation() -> None:
    cfg = RagConfig.from_dict({"llm": {"model": "llama3.1:8b", "base_url": "http://localhost:11434/v1/"}, "max_context_tokens": 1500})
    assert cfg.llm.model == "llama3.1:8b" and cfg.llm.base_url == "http://localhost:11434/v1" and cfg.max_context_tokens == 1500
    with pytest.raises(ValueError):
        RagConfig.from_dict({"router": "vibes"})
    with pytest.raises(ValueError):
        RagConfig.from_dict({"support": {"judge": "always"}})


def test_golden_set_and_adversarial_answers(engine) -> None:
    report = run_eval(engine, load_yaml(QUESTIONS), load_yaml(ADVERSARIAL), now=NOW)
    assert report["routing_accuracy"] == 1.0 and report["linking_accuracy"] == 1.0
    assert report["citation_validity"] == 1.0 and report["support_rate"] == 1.0
    assert report["wording_violations"] == 0 and report["fallback_rate"] == 0.0
    assert report["adversarial_caught"] == report["adversarial_cases"] == len(load_yaml(ADVERSARIAL))
    assert all(not row.get("missing_sections") for row in report["rows"])


def test_eval_with_a_model_reports_unsupported_claims_by_check(engine, good_claims) -> None:
    questions = [q for q in load_yaml(QUESTIONS) if q["id"] == "stolen-macbook"]
    llm = MockLLM(jarvis_answer=[{"claims": [*good_claims, _foreign(good_claims)]}])
    report = run_eval(engine, questions, [], chat=llm.client(), no_llm=False, now=NOW)
    assert report["citation_validity"] == 1.0 and report["support_rate"] < 1.0
    assert report["unsupported_by_check"] == {"entity_not_in_cited": 1, "entity_not_in_text": 1}


# ---------------------------------------------------------------- CLI


@pytest.fixture
def config(tmp_path: Path) -> Path:
    graph = tmp_path / "graph.json"
    dump_store(home_store(), graph)
    path = tmp_path / "sources.yaml"
    path.write_text(f"graph:\n  backend: memory\n  path: {graph}\nrag:\n  llm:\n    base_url: http://127.0.0.1:9/v1\n    timeout: 1\n", encoding="utf-8")
    return path


def test_cli_ask_no_llm(config: Path, capsys) -> None:
    assert main(["ask", STOLEN_MACBOOK, "--no-llm", "--explain", "--config", str(config)]) == 0
    out = capsys.readouterr().out
    assert "## Accounts" in out and "grounding: grounded" in out and "[supported] cites=E1 (valid)" in out


def test_cli_ask_json_and_ambiguous(config: Path, capsys) -> None:
    assert main(["ask", STOLEN_MACBOOK, "--no-llm", "--json", "--config", str(config)]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["grounding"]["citation_validity"] == 1.0 and data["grounding"]["support_rate"] == 1.0
    assert data["claims"][0]["citation_valid"] is True and data["pack"]["items"]
    assert main(["ask", "What happens if Rahul's laptop is stolen?", "--no-llm", "--config", str(config)]) == 1
    assert "Conflict Laptop" in capsys.readouterr().out


def test_cli_ask_unreachable_model_falls_back(config: Path, capsys) -> None:
    assert main(["ask", STOLEN_MACBOOK, "--explain", "--config", str(config)]) == 0
    out = capsys.readouterr().out
    assert "grounding: fallback" in out and "model=template" in out


def test_cli_ask_refuses_remote_endpoint(config: Path, capsys) -> None:
    text = config.read_text(encoding="utf-8").replace("http://127.0.0.1:9/v1", "https://api.openai.com/v1")
    config.write_text(text, encoding="utf-8")
    assert main(["ask", STOLEN_MACBOOK, "--config", str(config)]) == 1
    assert "allow_remote" in capsys.readouterr().err


def test_cli_rag_context(config: Path, capsys) -> None:
    assert main(["rag", "context", "synology:home-nas:rahul", "--scenario", "account_takeover", "--config", str(config)]) == 0
    assert "[E1] verified" in capsys.readouterr().out
    assert main(["rag", "context", "synology:home-nas:rahul", "--json", "--config", str(config)]) == 0
    assert json.loads(capsys.readouterr().out)["intent"]["kind"] == "neighbors"
    assert main(["rag", "context", "email:rahul@example.com", "--json", "--config", str(config)]) == 0
    assert json.loads(capsys.readouterr().out)["intent"]["kind"] == "footprint"


def test_cli_rag_eval_fixture(config: Path, capsys) -> None:
    assert main(["rag", "eval", "--fixture", "--no-llm", "--json", "--config", str(config)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["support_rate"] == 1.0 and report["adversarial_caught"] == report["adversarial_cases"]
