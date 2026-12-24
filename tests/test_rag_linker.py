from __future__ import annotations

import pytest

from graph_fixtures import FINANCE, RAHUL, RAHUL_KC, RAHUL_NAS
from rag_helpers import home_engine
from jarvis_oss.rag.linker import LinkIndex, alias_tokens, norm


@pytest.fixture(scope="module")
def engine():
    return home_engine()


@pytest.fixture(scope="module")
def index(engine) -> LinkIndex:
    return LinkIndex.for_engine(engine)


def test_index_is_cached_per_revision(engine, index) -> None:
    assert LinkIndex.for_engine(engine) is index


def test_norm_and_alias_tokens() -> None:
    assert norm("  Rahul\u2019s  MacBook ") == "rahul's macbook"
    assert alias_tokens("macbook-pro.local") == {"macbook", "pro"}


@pytest.mark.parametrize(
    ("mention", "labels", "name"),
    [
        ("macbook-pro.local", None, "macbook-pro.local"),
        ("macbook-pro", ["Asset"], "macbook-pro.local"),
        ("Rahul's MacBook", ["Asset"], "macbook-pro.local"),
        ("Conflict Laptop", ["Asset"], "Conflict Laptop"),
        ("the NAS", ["Asset"], "nas.local"),
        ("finance", ["Dataset"], "finance"),
    ],
)
def test_unique_links(engine, index, mention: str, labels, name: str) -> None:
    result = index.link(mention, labels=labels)
    assert result.status == "unique", result.to_json()
    assert engine.name_of(result.id) == name


def test_exact_keys(index) -> None:
    assert index.link("synology:home-nas:rahul").id == f"Account|{RAHUL_NAS}"
    assert index.link(RAHUL_KC, labels=["Account"]).id == f"Account|{RAHUL_KC}"
    assert index.link(FINANCE).id == f"Dataset|{FINANCE}"


def test_possessive_resolves_through_the_owner(index) -> None:
    assert index.link("Rahul's NAS account", labels=["Account"]).id == f"Account|{RAHUL_NAS}"
    assert index.link("Rahul's keycloak account", labels=["Account"]).id == f"Account|{RAHUL_KC}"


def test_possessive_ambiguity_returns_candidates(engine, index) -> None:
    result = index.link("Rahul's laptop", labels=["Asset"])
    assert result.status == "ambiguous"
    assert sorted(engine.name_of(c.id) for c in result.candidates) == ["Conflict Laptop", "macbook-pro.local"]
    assert all(c.how == "possessive" for c in result.candidates)


def test_unknown_owner_and_unknown_thing(index) -> None:
    assert index.link("Bob's laptop", labels=["Asset"]).status == "none"
    phone = index.link("Rahul's phone", labels=["Asset"])
    assert phone.status == "none" and "phone" in phone.note
    assert index.link("the toaster", labels=["Asset"]).status == "none"


def test_person_link(index) -> None:
    assert index.link("Rahul", labels=["Person"]).id == f"Person|{RAHUL}"


def test_spans_find_longest_aliases(index) -> None:
    phrases = [s.phrase for s in index.spans("is synology:home-nas:rahul connected to macbook-pro.local")]
    assert "synology:home-nas:rahul" in phrases and "macbook-pro.local" in phrases
