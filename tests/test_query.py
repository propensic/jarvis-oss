from __future__ import annotations

import json

import pytest

from graph_fixtures import FINANCE, LAPTOP_MAC, NAS_MAC, NOW, RAHUL, RAHUL_KC, RAHUL_NAS, build_home
from jarvis_oss.graph.impact import SCENARIOS, impact
from jarvis_oss.graph.query import CypherQueryEngine, MemoryQueryEngine, engine_for, public_props
from jarvis_oss.graph.store import InMemoryStore

FINANCE_ID = f"Dataset|{FINANCE}"


@pytest.fixture(scope="module")
def home() -> InMemoryStore:
    store = InMemoryStore()
    build_home(store)
    return store


@pytest.fixture(scope="module")
def q(home: InMemoryStore) -> MemoryQueryEngine:
    return MemoryQueryEngine(home)


def test_resolve_accepts_keys_and_node_ids(q: MemoryQueryEngine, home: InMemoryStore) -> None:
    nas = home.find_asset_by_mac(NAS_MAC)
    assert q.resolve(nas) == [f"Asset|{nas}"]
    assert q.resolve(FINANCE) == [FINANCE_ID]
    assert q.resolve(FINANCE_ID) == [FINANCE_ID]
    assert q.resolve("no-such-key") == []


def test_neighbors_depth_and_relationship_filter(q: MemoryQueryEngine) -> None:
    one = q.neighbors(FINANCE, depth=1).to_json()
    ids = {n["id"] for n in one["nodes"]}
    assert {
        FINANCE_ID,
        "DataStore|synology:home-nas:volume1",
        f"Account|{RAHUL_NAS}",
        "Account|synology:home-nas:olduser",
        "BackupJob|synology:home-nas:4",
    } <= ids
    assert all(e["evidence"] for e in one["edges"])

    only_acl = q.neighbors(FINANCE, depth=1, rels=["CAN_READ"]).to_json()
    assert {e["kind"] for e in only_acl["edges"]} == {"CAN_READ"}

    deep = q.neighbors(FINANCE, depth=99).to_json()
    assert len(deep["nodes"]) >= len(q.neighbors(FINANCE, depth=2).to_json()["nodes"])
    assert len(deep["nodes"]) == len(q.neighbors(FINANCE, depth=3).to_json()["nodes"])


def test_shortest_paths_go_through_the_person(q: MemoryQueryEngine) -> None:
    result = q.paths(RAHUL_KC, FINANCE).to_json()
    assert result["paths"] and all(len(p) == 3 for p in result["paths"])
    assert f"Person|{RAHUL}" in {n["id"] for n in result["nodes"]}
    assert {e["kind"] for e in result["edges"]} == {"HAS_ACCOUNT", "CAN_READ", "CAN_WRITE"}
    assert q.paths(RAHUL_KC, FINANCE, max_hops=2).to_json()["paths"] == []


def test_footprint_spans_identity_device_and_data(q: MemoryQueryEngine, home: InMemoryStore) -> None:
    ids = {n["id"] for n in q.footprint(RAHUL).to_json()["nodes"]}
    assert f"Account|{RAHUL_KC}" in ids and f"Account|{RAHUL_NAS}" in ids
    assert f"Asset|{home.find_asset_by_mac(LAPTOP_MAC)}" in ids
    assert FINANCE_ID in ids


def test_subgraph_exposes_only_public_props(q: MemoryQueryEngine) -> None:
    payload = json.dumps(q.neighbors(RAHUL, depth=3).to_json())
    assert "_row" not in payload and "_section" not in payload and "_rev" not in payload
    assert public_props("Dataset", {"key": "k", "name": "n", "_row": "{}", "secret": "x"}) == {"key": "k", "name": "n"}


def test_engine_for_memory_store(home: InMemoryStore) -> None:
    assert isinstance(engine_for(home), MemoryQueryEngine)


# ---------------------------------------------------------------- live parity (Neo4j + Memgraph)


def test_cypher_and_memory_engines_agree(fresh_cypher) -> None:
    store = fresh_cypher()
    build_home(store, atomic=True)
    assert isinstance(engine_for(store), CypherQueryEngine)
    assert isinstance(engine_for(store, prefer="memory"), MemoryQueryEngine)
    mem, cy = MemoryQueryEngine(store), CypherQueryEngine(store)
    laptop, nas = store.find_asset_by_mac(LAPTOP_MAC), store.find_asset_by_mac(NAS_MAC)

    assert mem.revision() == cy.revision() == store.revision
    for key in (laptop, nas, FINANCE, RAHUL):
        assert mem.resolve(key) == cy.resolve(key)
        for depth in (1, 2, 3):
            assert mem.neighbors(key, depth=depth).to_json() == cy.neighbors(key, depth=depth).to_json()
    assert mem.paths(RAHUL_KC, FINANCE).to_json() == cy.paths(RAHUL_KC, FINANCE).to_json()
    assert mem.footprint(RAHUL).to_json() == cy.footprint(RAHUL).to_json()
    subjects = {"stolen": laptop, "compromised": nas, "account_takeover": RAHUL_NAS}
    assert set(subjects) == set(SCENARIOS)
    for scenario, key in subjects.items():
        for include_stale in (False, True):
            a = impact(mem, scenario, key, now=NOW, include_stale=include_stale).to_json()
            b = impact(cy, scenario, key, now=NOW, include_stale=include_stale).to_json()
            assert a == b, scenario
