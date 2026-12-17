from __future__ import annotations

import os

import pytest

from jarvis_oss.graph.ingest import ingest_records
from jarvis_oss.graph.merge import apply_observations
from jarvis_oss.graph.store import Neo4jStore
from jarvis_oss.sources.nmap import parse_nmap_xml
from jarvis_oss.sources.zeek import parse_zeek_log
from pathlib import Path

pytest.importorskip("neo4j")

FIXTURES = Path(__file__).parent / "fixtures"


def _bolt_store() -> Neo4jStore | None:
    uri = os.environ.get("NEO4J_URI", "bolt://localhost:7687")
    user = os.environ.get("NEO4J_USER", "neo4j")
    password = os.environ.get("NEO4J_PASSWORD", "jarvis-dev")
    try:
        store = Neo4jStore(uri=uri, user=user, password=password)
        store.ensure_schema()
        with store._driver.session() as session:
            session.run("RETURN 1")
        return store
    except Exception:
        return None


@pytest.fixture
def neo4j_store():
    store = _bolt_store()
    if store is None:
        pytest.skip("Neo4j Bolt is not reachable")
    yield store
    store.close()


def test_neo4j_hydrate_visibility(neo4j_store: Neo4jStore, nmap_xml: str) -> None:
    apply_observations(neo4j_store, parse_nmap_xml(nmap_xml))
    records = parse_zeek_log("conn", (FIXTURES / "zeek" / "conn.log").read_text(encoding="utf-8"))
    ingest_records(neo4j_store, records)
    assert neo4j_store._memory.comm_with
    assert neo4j_store._memory.applied

    reloaded = Neo4jStore(
        uri=os.environ.get("NEO4J_URI", "bolt://localhost:7687"),
        user=os.environ.get("NEO4J_USER", "neo4j"),
        password=os.environ.get("NEO4J_PASSWORD", "jarvis-dev"),
    )
    reloaded.load_from_neo4j()
    assert reloaded._memory.comm_with
    assert reloaded._memory.applied
    macbook = reloaded.find_asset_by_mac("AA:BB:CC:DD:EE:01")
    assert macbook
    edges = reloaded.edges_for(macbook)
    assert any(e.kind == "HAS_IP" and e.meta.get("first_seen") for e in edges)
    reloaded.close()
