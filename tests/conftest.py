from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"

CYPHER_BACKENDS = ("neo4j", "memgraph")
WIPE_ENV = "JARVIS_TEST_WIPE"


def open_cypher_store(backend: str, *, cache_dir: Path | None = None, **kwargs):
    """A connected Neo4j/Memgraph store, or pytest.skip when its Bolt endpoint is unreachable."""
    pytest.importorskip("neo4j")
    from jarvis_oss.graph.cypher_store import MemgraphStore, Neo4jStore

    try:
        if backend == "neo4j":
            store = Neo4jStore(
                uri=os.environ.get("NEO4J_URI", "bolt://localhost:7687"),
                user=os.environ.get("NEO4J_USER", "neo4j"),
                password=os.environ.get("NEO4J_PASSWORD", "jarvis-dev"),
                cache_dir=cache_dir,
                **kwargs,
            )
        else:
            store = MemgraphStore(
                uri=os.environ.get("MEMGRAPH_URI", "bolt://localhost:7688"),
                user=os.environ.get("MEMGRAPH_USER", ""),
                password=os.environ.get("MEMGRAPH_PASSWORD", ""),
                cache_dir=cache_dir,
                **kwargs,
            )
        store._driver.verify_connectivity()
    except Exception as exc:
        pytest.skip(f"{backend} Bolt not reachable: {exc}")
    return store


def wipe_cypher(backend: str) -> None:
    """Delete every node in the backend. Only with JARVIS_TEST_WIPE=1 (never on a graph you care about)."""
    if os.environ.get(WIPE_ENV) != "1":
        pytest.skip(f"set {WIPE_ENV}=1 to run tests that wipe the {backend} database")
    store = open_cypher_store(backend, cache_dir=None)
    try:
        with store._session() as session:
            session.run("MATCH (n) DETACH DELETE n").consume()
    finally:
        store._driver.close()


@pytest.fixture(params=CYPHER_BACKENDS)
def cypher_backend(request) -> str:
    return request.param


@pytest.fixture
def cypher_store(cypher_backend: str, tmp_path: Path):
    """A schema-ready store on the shared dev graph (not wiped)."""
    store = open_cypher_store(cypher_backend, cache_dir=tmp_path / "cache")
    store.ensure_schema()
    yield store
    store.close()


@pytest.fixture
def fresh_cypher(cypher_backend: str, tmp_path: Path):
    """Factory for stores on a wiped database; every store shares one cache dir."""
    wipe_cypher(cypher_backend)
    opened = []

    def make(**kwargs):
        kwargs.setdefault("cache_dir", tmp_path / "cache")
        store = open_cypher_store(cypher_backend, **kwargs)
        store.ensure_schema()
        opened.append(store)
        return store

    yield make
    for store in opened:
        try:
            store.close()
        except Exception:
            pass


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES


@pytest.fixture
def nmap_xml(fixtures_dir: Path) -> str:
    return (fixtures_dir / "nmap_sample.xml").read_text(encoding="utf-8")


@pytest.fixture
def netbox_payload(fixtures_dir: Path) -> dict:
    return json.loads((fixtures_dir / "netbox_devices.json").read_text(encoding="utf-8"))


@pytest.fixture
def openaudit_payload(fixtures_dir: Path) -> dict:
    return json.loads((fixtures_dir / "openaudit_devices.json").read_text(encoding="utf-8"))


@pytest.fixture
def zabbix_payload(fixtures_dir: Path) -> dict:
    return json.loads((fixtures_dir / "zabbix_hosts.json").read_text(encoding="utf-8"))


@pytest.fixture
def glpi_payload(fixtures_dir: Path) -> dict:
    return json.loads((fixtures_dir / "glpi_items.json").read_text(encoding="utf-8"))


@pytest.fixture
def snipeit_payload(fixtures_dir: Path) -> dict:
    return json.loads((fixtures_dir / "snipeit_hardware.json").read_text(encoding="utf-8"))
