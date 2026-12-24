from __future__ import annotations

import pytest

from rag_helpers import MockLLM
from jarvis_oss.rag.intent import normalize_question, route, route_rules, validate_router_output


@pytest.mark.parametrize(
    ("question", "kind", "scenario"),
    [
        ("What happens if Rahul's laptop is stolen?", "impact", "stolen"),
        ("What if my phone gets lost?", "impact", "stolen"),
        ("What if home-nas is compromised?", "impact", "compromised"),
        ("What if the NAS gets hacked?", "impact", "compromised"),
        ("What if Rahul's NAS account is taken over?", "impact", "account_takeover"),
        ("What happens if Rahul's keycloak account is hacked?", "impact", "account_takeover"),
        ("What can Rahul access?", "footprint", None),
        ("Which accounts does Rahul have?", "footprint", None),
        ("Show me what is connected to the finance share", "neighbors", None),
        ("How is keycloak:home:kc-u-1 connected to finance?", "paths", None),
    ],
)
def test_rule_router(question: str, kind: str, scenario: str | None) -> None:
    intent = route_rules(question)
    assert intent is not None
    assert (intent.kind, intent.scenario, intent.routed_by) == (kind, scenario, "rules")


def test_impact_keeps_the_whole_question_for_the_linker() -> None:
    q = "What happens if Rahul's laptop is stolen?"
    assert route_rules(q).mentions == [normalize_question(q)]


def test_paths_extracts_both_endpoints() -> None:
    assert route_rules("How is keycloak:home:kc-u-1 connected to finance?").mentions == ["keycloak:home:kc-u-1", "finance"]


def test_unmatched_question_falls_back_to_lookup() -> None:
    intent = route("Tell me about finance")
    assert (intent.kind, intent.mentions, intent.routed_by) == ("lookup", ["Tell me about finance"], "rules")


def test_normalize_question_straightens_quotes() -> None:
    assert normalize_question("  What if Rahul\u2019s   laptop is stolen? ") == "What if Rahul's laptop is stolen?"


def test_router_output_validation() -> None:
    q = "Tell me about the finance share"
    assert validate_router_output({"kind": "neighbors", "scenario": None, "mentions": ["the finance share"]}, q).kind == "neighbors"
    assert validate_router_output({"kind": "neighbors", "scenario": None, "mentions": ["payroll"]}, q) is None
    assert validate_router_output({"kind": "teleport", "scenario": None, "mentions": []}, q) is None
    assert validate_router_output({"kind": "impact", "scenario": None, "mentions": []}, q) is None
    assert validate_router_output({"kind": "lookup", "scenario": "stolen", "mentions": []}, q) is None
    assert validate_router_output({"kind": "paths", "scenario": None, "mentions": ["finance"]}, q) is None
    assert validate_router_output("neighbors", q) is None


def test_llm_router_used_only_after_rules_miss() -> None:
    llm = MockLLM(jarvis_intent=[{"kind": "neighbors", "scenario": None, "mentions": ["the finance share"]}])
    chat = llm.client()
    intent = route("Tell me about the finance share", chat=chat)
    assert (intent.kind, intent.mentions, intent.routed_by) == ("neighbors", ["the finance share"], "llm")
    route("What can Rahul access?", chat=chat)
    assert llm.names() == ["jarvis_intent"]


def test_llm_router_invention_or_failure_degrades_to_lookup() -> None:
    invented = MockLLM(jarvis_intent=[{"kind": "neighbors", "scenario": None, "mentions": ["payroll"]}])
    assert route("Tell me about the finance share", chat=invented.client()).kind == "lookup"
    broken = MockLLM(jarvis_intent=["not json at all"])
    assert route("Tell me about the finance share", chat=broken.client()).kind == "lookup"
    down = MockLLM(jarvis_intent=[ConnectionError("down")])
    assert route("Tell me about the finance share", chat=down.client()).kind == "lookup"
