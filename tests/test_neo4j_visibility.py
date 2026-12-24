"""Visibility hydration on every Cypher backend (Neo4j and Memgraph; skipped if unreachable)."""

from __future__ import annotations

from pathlib import Path

from conftest import open_cypher_store
from jarvis_oss.graph.ingest import ingest_records
from jarvis_oss.graph.merge import apply_observations
from jarvis_oss.sources.nmap import parse_nmap_xml
from jarvis_oss.sources.zeek import parse_zeek_log

FIXTURES = Path(__file__).parent / "fixtures"


def test_cypher_hydrate_visibility(cypher_store, cypher_backend, tmp_path, nmap_xml: str) -> None:
    store = cypher_store
    store.run_atomic(lambda: apply_observations(store, parse_nmap_xml(nmap_xml)))
    records = parse_zeek_log("conn", (FIXTURES / "zeek" / "conn.log").read_text(encoding="utf-8"))
    ingest_records(store, records)
    assert store._memory.comm_with
    assert store._memory.applied

    reloaded = open_cypher_store(cypher_backend, cache_dir=tmp_path / "reload-cache")
    try:
        reloaded.load()
        assert reloaded._memory.comm_with
        assert reloaded._memory.applied
        macbook = reloaded.find_asset_by_mac("AA:BB:CC:DD:EE:01")
        assert macbook
        assert any(e.kind == "HAS_IP" and e.meta.get("first_seen") for e in reloaded.edges_for(macbook))
        assert reloaded.verify() == []
    finally:
        reloaded.close()
