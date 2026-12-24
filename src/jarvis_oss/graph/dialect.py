"""Cypher dialects: the few places Neo4j 5 and Memgraph disagree."""

from __future__ import annotations

import re
from typing import Any, Iterable

from jarvis_oss.graph.ontology import META_NODE_TYPES, NODE_TYPES, REL_TYPES, NodeType

MAX_HOPS = 6

# Names already used by the hand-written Fragment 1-4 schema.cypher, kept so IF NOT EXISTS is a no-op.
_LEGACY_CONSTRAINT_NAMES = {
    "RiskScore": "risk_asset_uid",
    "SentinelScore": "sentinel_asset_uid",
}


def _snake(label: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", label).lower()


def constraint_name(node: NodeType) -> str:
    return _LEGACY_CONSTRAINT_NAMES.get(node.label) or f"{_snake(node.label)}_{node.key}"


class UnsupportedStorageMode(RuntimeError):
    pass


class Dialect:
    name = "cypher"
    supports_bookmarks = False

    def driver_kwargs(self) -> dict[str, Any]:
        return {}

    def schema_statements(self) -> list[str]:
        raise NotImplementedError

    def labels_query(self) -> str:
        raise NotImplementedError

    def rel_types_query(self) -> str:
        raise NotImplementedError

    def rel_id(self, var: str) -> str:
        raise NotImplementedError

    def verify(self, session: Any) -> None:
        return None

    def var_length(self, types: Iterable[str], max_hops: int) -> str:
        hops = max(1, min(int(max_hops), MAX_HOPS))
        joined = "|".join(sorted(types))
        return f"[:{joined}*1..{hops}]"

    def is_already_exists(self, exc: BaseException) -> bool:
        text = f"{getattr(exc, 'code', '')} {exc}".lower()
        return "already exists" in text or "equivalentschemarulealreadyexists" in text

    def is_retryable(self, exc: BaseException) -> bool:
        from neo4j.exceptions import TransientError

        if isinstance(exc, TransientError):
            return True
        code = str(getattr(exc, "code", "") or "")
        return ".TransientError." in code


class Neo4jDialect(Dialect):
    name = "neo4j"
    supports_bookmarks = True

    def driver_kwargs(self) -> dict[str, Any]:
        # Ontology-wide reads hit labels a small graph has never used; those warnings are noise.
        return {"notifications_min_severity": "OFF"}

    def schema_statements(self) -> list[str]:
        out = [
            f"CREATE CONSTRAINT {constraint_name(n)} IF NOT EXISTS FOR (n:{n.label}) REQUIRE n.{n.key} IS UNIQUE"
            for n in NODE_TYPES + META_NODE_TYPES
        ]
        out.append("CREATE INDEX tombstone_rev IF NOT EXISTS FOR (t:Tombstone) ON (t.rev)")
        for rel in REL_TYPES:
            out.append(
                f"CREATE INDEX rel_{rel.type.lower()}_ident IF NOT EXISTS FOR ()-[r:{rel.type}]-() ON (r._ident)"
            )
        return out

    def labels_query(self) -> str:
        return "CALL db.labels() YIELD label RETURN label"

    def rel_types_query(self) -> str:
        return "CALL db.relationshipTypes() YIELD relationshipType RETURN relationshipType AS type"

    def rel_id(self, var: str) -> str:
        return f"elementId({var})"

    def is_retryable(self, exc: BaseException) -> bool:
        if super().is_retryable(exc):
            return True
        return "deadlock" in str(exc).lower()


class MemgraphDialect(Dialect):
    name = "memgraph"
    supports_bookmarks = False

    def schema_statements(self) -> list[str]:
        out: list[str] = []
        for n in NODE_TYPES + META_NODE_TYPES:
            out.append(f"CREATE INDEX ON :{n.label}({n.key})")
            out.append(f"CREATE CONSTRAINT ON (n:{n.label}) ASSERT n.{n.key} IS UNIQUE")
        out.append("CREATE INDEX ON :Tombstone(rev)")
        return out

    def labels_query(self) -> str:
        return "MATCH (n) UNWIND labels(n) AS label RETURN DISTINCT label"

    def rel_types_query(self) -> str:
        return "MATCH ()-[r]->() RETURN DISTINCT type(r) AS type"

    def rel_id(self, var: str) -> str:
        return f"id({var})"

    def verify(self, session: Any) -> None:
        mode = None
        for record in session.run("SHOW STORAGE INFO"):
            values = list(record.values())
            if len(values) >= 2 and str(values[0]).lower() == "storage_mode":
                mode = str(values[1])
        if mode and mode.upper() != "IN_MEMORY_TRANSACTIONAL":
            raise UnsupportedStorageMode(
                f"Memgraph storage mode {mode} has no transactional guarantees; "
                "run with --storage-mode=IN_MEMORY_TRANSACTIONAL"
            )

    def is_retryable(self, exc: BaseException) -> bool:
        if super().is_retryable(exc):
            return True
        text = str(exc).lower()
        return "conflicting transactions" in text or "serialization" in text


def dialect_for(name: str) -> Dialect:
    key = (name or "neo4j").lower()
    if key == "memgraph":
        return MemgraphDialect()
    if key == "neo4j":
        return Neo4jDialect()
    raise ValueError(f"unknown Cypher dialect: {name}")


def render_reference(dialect: Dialect | None = None) -> str:
    from jarvis_oss.graph.ontology import schema_version

    dialect = dialect or Neo4jDialect()
    header = [
        f"// GENERATED from jarvis_oss.graph.ontology via {type(dialect).__name__}.schema_statements(); do not edit.",
        f"// schema_version: {schema_version()}",
        "// Regenerate: python -m jarvis_oss.graph.dialect > src/jarvis_oss/graph/schema.cypher",
        "",
    ]
    return "\n".join(header + [s.rstrip(";") + ";" for s in dialect.schema_statements()]) + "\n"


if __name__ == "__main__":
    import sys

    sys.stdout.write(render_reference(dialect_for(sys.argv[1]) if len(sys.argv) > 1 else None))
