from __future__ import annotations

from pathlib import Path

import pytest

from jarvis_oss.graph.dialect import (
    MAX_HOPS,
    MemgraphDialect,
    Neo4jDialect,
    UnsupportedStorageMode,
    dialect_for,
    render_reference,
)
from jarvis_oss.graph.ontology import META_NODE_TYPES, NODE_TYPES, REL_TYPES

SCHEMA_REFERENCE = Path(__file__).parents[1] / "src" / "jarvis_oss" / "graph" / "schema.cypher"


def test_dialect_for() -> None:
    assert isinstance(dialect_for("neo4j"), Neo4jDialect)
    assert isinstance(dialect_for("Memgraph"), MemgraphDialect)
    with pytest.raises(ValueError):
        dialect_for("arangodb")


def test_neo4j_ddl_has_one_constraint_per_label_and_rel_ident_indexes() -> None:
    statements = Neo4jDialect().schema_statements()
    constraints = [s for s in statements if s.startswith("CREATE CONSTRAINT")]
    assert len(constraints) == len(NODE_TYPES) + len(META_NODE_TYPES)
    assert all("IF NOT EXISTS" in s and "IS UNIQUE" in s for s in constraints)
    assert any("FOR (n:Dataset) REQUIRE n.key IS UNIQUE" in s for s in constraints)
    for rel in REL_TYPES:
        assert any(f"FOR ()-[r:{rel.type}]-() ON (r._ident)" in s for s in statements), rel.type


def test_memgraph_ddl_uses_memgraph_syntax() -> None:
    statements = MemgraphDialect().schema_statements()
    assert "CREATE CONSTRAINT ON (n:Dataset) ASSERT n.key IS UNIQUE" in statements
    assert "CREATE INDEX ON :Dataset(key)" in statements
    assert not any("IF NOT EXISTS" in s or "REQUIRE" in s for s in statements)


def test_catalog_and_identity_functions_differ() -> None:
    assert Neo4jDialect().rel_id("r") == "elementId(r)"
    assert MemgraphDialect().rel_id("r") == "id(r)"
    assert "db.labels" in Neo4jDialect().labels_query()
    assert "db.labels" not in MemgraphDialect().labels_query()
    assert Neo4jDialect().driver_kwargs() == {"notifications_min_severity": "OFF"}
    assert MemgraphDialect().driver_kwargs() == {}
    assert Neo4jDialect().var_length(["MEMBER_OF", "CAN_READ"], 99) == f"[:CAN_READ|MEMBER_OF*1..{MAX_HOPS}]"


class _FakeSession:
    def __init__(self, mode: str) -> None:
        self.mode = mode

    def run(self, query: str):
        class Record:
            def __init__(self, *values):
                self._values = values

            def values(self):
                return list(self._values)

        return [Record("name", "memgraph"), Record("storage_mode", self.mode)]


def test_memgraph_refuses_analytical_storage_mode() -> None:
    MemgraphDialect().verify(_FakeSession("IN_MEMORY_TRANSACTIONAL"))
    with pytest.raises(UnsupportedStorageMode):
        MemgraphDialect().verify(_FakeSession("IN_MEMORY_ANALYTICAL"))


def test_retryable_errors() -> None:
    assert MemgraphDialect().is_retryable(RuntimeError("Cannot resolve conflicting transactions"))
    assert Neo4jDialect().is_retryable(RuntimeError("ForsetiClient detected a deadlock"))
    assert not Neo4jDialect().is_retryable(RuntimeError("syntax error"))
    assert Neo4jDialect().is_already_exists(RuntimeError("An equivalent constraint already exists"))


def test_schema_reference_is_generated_from_the_ontology() -> None:
    assert SCHEMA_REFERENCE.read_text(encoding="utf-8") == render_reference(), (
        "schema.cypher is stale: python -m jarvis_oss.graph.dialect > src/jarvis_oss/graph/schema.cypher"
    )
