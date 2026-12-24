"""Query API over the ontology — the contract Fragment 6 (RAG) calls.

Two engines answer the same primitives:

- ``CypherQueryEngine`` runs every hop inside Neo4j / Memgraph in a read-access session;
- ``MemoryQueryEngine`` answers from an adjacency index over the working set's projection.

``neighbors``, ``paths``, ``footprint`` (and ``impact.py``) are written once against those
primitives, so both engines return identical ``Subgraph`` results. Only relationship types the
ontology marks traversable are followed, internal labels are never returned, stale edges are
excluded unless asked for, and node properties are limited to the ontology's display fields.
"""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Iterable

from jarvis_oss.graph.ontology import NODES, TRAVERSABLE, node_type
from jarvis_oss.graph.projection import Projection, node_id, project, split_node_id

MAX_DEPTH = 3
MAX_HOPS = 5


@dataclass(frozen=True)
class EdgeRef:
    kind: str
    src: str  # node id "Label|key"
    dst: str
    source: str | None
    observed_at: str | None
    stale: bool
    evidence: str
    ident: str
    meta: tuple[tuple[str, Any], ...] = ()

    def other(self, nid: str) -> str:
        return self.dst if self.src == nid else self.src

    def get(self, key: str, default: Any = None) -> Any:
        return dict(self.meta).get(key, default)

    def to_json(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "src": self.src,
            "dst": self.dst,
            "source": self.source,
            "observed_at": self.observed_at,
            "stale": self.stale,
            "evidence": self.evidence,
        }


_EDGE_FIELDS = {"kind", "source", "observed_at", "stale", "evidence"}


def edge_from_props(type_: str, src: str, dst: str, props: dict[str, Any]) -> EdgeRef:
    meta = tuple(
        sorted(
            (k, tuple(v) if isinstance(v, list) else v)
            for k, v in props.items()
            if not k.startswith("_") and k not in _EDGE_FIELDS
        )
    )
    return EdgeRef(
        kind=type_,
        src=src,
        dst=dst,
        source=props.get("source"),
        observed_at=props.get("observed_at"),
        stale=bool(props.get("stale", False)),
        evidence=str(props.get("evidence") or "asserted"),
        ident=str(props.get("_ident") or json.dumps([type_, src, dst])),
        meta=meta,
    )


def public_props(label: str, props: dict[str, Any] | None) -> dict[str, Any]:
    """Key + ontology display fields (+ stale). Never internal or assertion values."""
    if not props:
        return {}
    spec = node_type(label)
    keep = (spec.key, *spec.display, "stale")
    return {k: props[k] for k in keep if k in props and props[k] is not None}


def display_name(label: str, props: dict[str, Any] | None, key: str) -> str:
    props = props or {}
    for name in ("display_name", "name"):
        if props.get(name):
            return str(props[name])
    return key


@dataclass
class SubgraphNode:
    id: str
    key: str
    label: str
    domain: str | None
    props: dict[str, Any]

    def to_json(self) -> dict[str, Any]:
        return {"id": self.id, "key": self.key, "label": self.label, "domain": self.domain, "props": self.props}


@dataclass
class Subgraph:
    nodes: dict[str, SubgraphNode] = field(default_factory=dict)
    edges: dict[str, EdgeRef] = field(default_factory=dict)

    def add_edge(self, edge: EdgeRef) -> None:
        self.edges.setdefault(edge.ident, edge)

    def to_json(self) -> dict[str, Any]:
        return {
            "nodes": [self.nodes[k].to_json() for k in sorted(self.nodes)],
            "edges": [self.edges[k].to_json() for k in sorted(self.edges)],
        }


@dataclass
class PathResult:
    subgraph: Subgraph
    paths: list[list[EdgeRef]]

    def to_json(self) -> dict[str, Any]:
        return {**self.subgraph.to_json(), "paths": [[e.ident for e in p] for p in self.paths]}


class QueryEngine(ABC):
    """Primitives + traversals. Subclasses implement the five primitives."""

    name = "query"

    # ------------------------------------------------------------------ primitives

    @abstractmethod
    def find(self, key: str) -> list[str]:
        """Node ids (non-internal labels) whose natural key equals ``key`` (or ``Label|key``)."""

    @abstractmethod
    def node(self, nid: str) -> dict[str, Any] | None:
        """Raw projected properties of a node (``_`` keys stripped)."""

    @abstractmethod
    def incident_many(
        self, nids: Iterable[str], *, types: Iterable[str] | None = None, include_stale: bool = False
    ) -> dict[str, list[EdgeRef]]:
        """Edges of the given types touching each node, both directions."""

    @abstractmethod
    def facts(self, nid: str) -> list[dict[str, Any]]:
        """Live assertion rows (field, value, source) about a node — used for mitigations only."""

    @abstractmethod
    def revision(self) -> int | None: ...

    @abstractmethod
    def iter_nodes(self) -> Iterable[tuple[str, dict[str, Any]]]:
        """Every non-internal, non-redirected node as (id, properties). Used to build entity indexes."""

    @abstractmethod
    def alias_facts(self, fields: Iterable[str]) -> dict[str, list[tuple[str, str]]]:
        """Live (field, value) assertion rows for the given fields, grouped by node id."""

    # ------------------------------------------------------------------ helpers

    def incident(self, nid: str, *, types: Iterable[str] | None = None, include_stale: bool = False) -> list[EdgeRef]:
        return self.incident_many([nid], types=types, include_stale=include_stale).get(nid, [])

    def resolve(self, key: str) -> list[str]:
        out: list[str] = []
        for nid in self.find(key):
            seen = {nid}
            props = self.node(nid) or {}
            while props.get("merged_into"):
                label, _ = split_node_id(nid)
                nxt = node_id(label, props["merged_into"])
                if nxt in seen:
                    break
                seen.add(nxt)
                nid, props = nxt, (self.node(nxt) or {})
            if nid not in out:
                out.append(nid)
        return out

    def label_of(self, nid: str) -> str:
        return split_node_id(nid)[0]

    def key_of(self, nid: str) -> str:
        return split_node_id(nid)[1]

    def name_of(self, nid: str) -> str:
        label, key = split_node_id(nid)
        return display_name(label, self.node(nid), key)

    def subgraph_node(self, nid: str) -> SubgraphNode:
        label, key = split_node_id(nid)
        return SubgraphNode(id=nid, key=key, label=label, domain=node_type(label).domain, props=public_props(label, self.node(nid)))

    def subgraph_of(self, nids: Iterable[str], edges: Iterable[EdgeRef]) -> Subgraph:
        sg = Subgraph()
        wanted = set(nids)
        for edge in edges:
            sg.add_edge(edge)
            wanted |= {edge.src, edge.dst}
        for nid in sorted(wanted):
            if self.label_of(nid) in NODES and not node_type(self.label_of(nid)).internal:
                sg.nodes.setdefault(nid, self.subgraph_node(nid))
        return sg

    @staticmethod
    def _types(rels: Iterable[str] | None) -> list[str]:
        if rels is None:
            return sorted(TRAVERSABLE)
        bad = [r for r in rels if r not in TRAVERSABLE]
        if bad:
            raise ValueError(f"not traversable: {', '.join(bad)}")
        return sorted(set(rels))

    # ------------------------------------------------------------------ traversals

    def neighbors(
        self, key: str, *, depth: int = 2, rels: Iterable[str] | None = None, include_stale: bool = False
    ) -> Subgraph:
        depth = max(1, min(int(depth), MAX_DEPTH))
        types = self._types(rels)
        start = self.resolve(key)
        seen = set(start)
        frontier = list(start)
        edges: dict[str, EdgeRef] = {}
        for _ in range(depth):
            if not frontier:
                break
            nxt: list[str] = []
            for nid, incident in sorted(self.incident_many(frontier, types=types, include_stale=include_stale).items()):
                for edge in incident:
                    edges.setdefault(edge.ident, edge)
                    other = edge.other(nid)
                    if other not in seen:
                        seen.add(other)
                        nxt.append(other)
            frontier = sorted(nxt)
        return self.subgraph_of(seen, edges.values())

    def paths(
        self,
        src: str,
        dst: str,
        *,
        max_hops: int = 4,
        rels: Iterable[str] | None = None,
        include_stale: bool = False,
        limit: int = 10,
    ) -> PathResult:
        """All shortest simple paths (up to ``limit``) between two keys, deterministic order."""
        max_hops = max(1, min(int(max_hops), MAX_HOPS))
        types = self._types(rels)
        sources, targets = self.resolve(src), set(self.resolve(dst))
        dist = {n: 0 for n in sources}
        preds: dict[str, list[EdgeRef]] = defaultdict(list)
        frontier = sorted(sources)
        found = bool(targets & set(sources))
        for hop in range(1, max_hops + 1):
            if found or not frontier:
                break
            nxt: set[str] = set()
            for nid, incident in sorted(self.incident_many(frontier, types=types, include_stale=include_stale).items()):
                for edge in incident:
                    other = edge.other(nid)
                    if other not in dist:
                        dist[other] = hop
                        nxt.add(other)
                    if dist[other] == hop:
                        preds[other].append(edge)
            found = bool(targets & nxt)
            frontier = sorted(nxt)

        results: list[list[EdgeRef]] = []

        def walk(nid: str, suffix: list[EdgeRef]) -> None:
            if len(results) >= limit:
                return
            if dist.get(nid) == 0:
                results.append(list(reversed(suffix)))
                return
            for edge in sorted(preds.get(nid, []), key=lambda e: e.ident):
                prev = edge.other(nid)
                if dist.get(prev) == dist[nid] - 1:
                    walk(prev, suffix + [edge])

        for target in sorted(t for t in targets if t in dist):
            walk(target, [])
        edges = [e for p in results for e in p]
        return PathResult(self.subgraph_of(set(sources) | {t for t in targets if t in dist}, edges), results)

    def footprint(self, person_key: str, *, include_stale: bool = False) -> Subgraph:
        """A Person's accounts, devices, groups, federated links, apps, and dataset ACLs."""
        people = [n for n in self.resolve(person_key) if self.label_of(n) == "Person"]
        nids: set[str] = set(people)
        edges: dict[str, EdgeRef] = {}

        def take(frontier: list[str], types: list[str], want: str | None = None) -> list[str]:
            out: list[str] = []
            for nid, incident in self.incident_many(frontier, types=types, include_stale=include_stale).items():
                for edge in incident:
                    other = edge.other(nid)
                    if want and self.label_of(other) != want:
                        continue
                    edges.setdefault(edge.ident, edge)
                    nids.add(other)
                    out.append(other)
            return sorted(set(out))

        accounts = take(people, ["HAS_ACCOUNT"], "Account")
        take(people, ["ASSIGNED_TO"], "Asset")
        accounts += take(accounts, ["FEDERATED_AS"], "Account")
        groups = take(accounts, ["MEMBER_OF"], "IdentityGroup")
        take(accounts, ["CAN_ACCESS"], "IdentityApp")
        take(sorted(set(accounts) | set(groups)), ["CAN_READ", "CAN_WRITE"], "Dataset")
        return self.subgraph_of(nids, edges.values())


class MemoryQueryEngine(QueryEngine):
    name = "memory"

    def __init__(self, source: Any) -> None:
        from jarvis_oss.graph.store import working_memory

        if isinstance(source, Projection):
            self._proj, self._rev = source, None
        else:
            proj = getattr(source, "projection", None)
            mem = working_memory(source)
            self._proj = proj if isinstance(proj, Projection) and proj.nodes else project(mem)
            self._rev = getattr(source, "revision", None)
        self._by_key: dict[str, list[str]] = defaultdict(list)
        for nid in self._proj.nodes:
            label, key = split_node_id(nid)
            if not node_type(label).internal:
                self._by_key[key].append(nid)
        self._adj: dict[str, list[tuple[str, dict[str, Any]]]] = defaultdict(list)
        self._about: dict[str, list[str]] = defaultdict(list)
        for props in self._proj.rels.values():
            if props["_type"] == "ABOUT":
                self._about[props["_dst"]].append(props["_src"])
                continue
            self._adj[props["_src"]].append((props["_type"], props))
            self._adj[props["_dst"]].append((props["_type"], props))

    def revision(self) -> int | None:
        return self._rev

    def find(self, key: str) -> list[str]:
        if "|" in key and key.split("|", 1)[0] in NODES:
            return [key] if key in self._proj.nodes else []
        return sorted(self._by_key.get(key, []))

    def node(self, nid: str) -> dict[str, Any] | None:
        props = self._proj.nodes.get(nid)
        return {k: v for k, v in props.items() if not k.startswith("_")} if props is not None else None

    def incident_many(self, nids, *, types=None, include_stale=False):
        allowed = set(types) if types is not None else TRAVERSABLE
        out: dict[str, list[EdgeRef]] = {}
        for nid in nids:
            edges = []
            for type_, props in self._adj.get(nid, []):
                if type_ not in allowed or (props.get("stale") and not include_stale):
                    continue
                edges.append(edge_from_props(type_, props["_src"], props["_dst"], props))
            out[nid] = sorted(edges, key=lambda e: e.ident)
        return out

    def facts(self, nid: str) -> list[dict[str, Any]]:
        rows = []
        for aid in self._about.get(nid, []):
            props = self._proj.nodes.get(aid) or {}
            if not props.get("stale"):
                rows.append({"field": props.get("field"), "value": props.get("value"), "source": props.get("source")})
        return sorted(rows, key=lambda r: (str(r["field"]), str(r["value"]), str(r["source"])))

    def iter_nodes(self):
        for nid in sorted(self._proj.nodes):
            label, _ = split_node_id(nid)
            if label not in NODES or node_type(label).internal:
                continue
            props = self.node(nid) or {}
            if not props.get("merged_into"):
                yield nid, props

    def alias_facts(self, fields):
        wanted = set(fields)
        out: dict[str, list[tuple[str, str]]] = defaultdict(list)
        for nid, aids in self._about.items():
            for aid in aids:
                props = self._proj.nodes.get(aid) or {}
                if props.get("field") in wanted and not props.get("stale") and props.get("value") is not None:
                    out[nid].append((str(props["field"]), str(props["value"])))
        return {nid: sorted(set(rows)) for nid, rows in out.items()}


class CypherQueryEngine(QueryEngine):
    """Runs each primitive in the database through a read-access session."""

    name = "cypher"

    def __init__(self, store: Any) -> None:
        self._store = store
        self._cache: dict[str, dict[str, Any] | None] = {}

    def revision(self) -> int | None:
        with self._store._session(write=False) as session:
            record = session.run("MATCH (m:GraphMeta {id: 'jarvis'}) RETURN m.revision AS r").single()
        return int(record["r"]) if record and record["r"] is not None else None

    def _run(self, cypher: str, **params: Any) -> list[Any]:
        with self._store._session(write=False) as session:
            return list(session.run(cypher, **params))

    @staticmethod
    def _primary(labels: Iterable[str]) -> str | None:
        return next((label for label in labels if label in NODES), None)

    def _remember(self, label: str, props: dict[str, Any]) -> str:
        clean = {k: v for k, v in props.items() if not k.startswith("_")}
        nid = node_id(label, props[node_type(label).key])
        self._cache[nid] = clean
        return nid

    def find(self, key: str) -> list[str]:
        if "|" in key and key.split("|", 1)[0] in NODES:
            return [key] if self.node(key) is not None else []
        parts = [
            f"MATCH (n:{spec.label} {{{spec.key}: $k}}) RETURN '{spec.label}' AS l, properties(n) AS p"
            for spec in NODES.values()
            if not spec.internal
        ]
        out = [self._remember(r["l"], dict(r["p"])) for r in self._run(" UNION ALL ".join(parts), k=key)]
        return sorted(set(out))

    def node(self, nid: str) -> dict[str, Any] | None:
        if nid not in self._cache:
            label, key = split_node_id(nid)
            spec = node_type(label)
            rows = self._run(f"MATCH (n:{label} {{{spec.key}: $k}}) RETURN properties(n) AS p", k=key)
            self._cache[nid] = {k: v for k, v in dict(rows[0]["p"]).items() if not k.startswith("_")} if rows else None
        return self._cache[nid]

    def incident_many(self, nids, *, types=None, include_stale=False):
        allowed = sorted(set(types) if types is not None else TRAVERSABLE)
        out: dict[str, list[EdgeRef]] = {nid: [] for nid in nids}
        by_label: dict[str, list[str]] = defaultdict(list)
        for nid in out:
            label, key = split_node_id(nid)
            by_label[label].append(key)
        stale_clause = "" if include_stale else " AND coalesce(r.stale, false) = false"
        for label, keys in by_label.items():
            spec = node_type(label)
            rows = self._run(
                f"""
                UNWIND $keys AS k
                MATCH (a:{label} {{{spec.key}: k}})-[r]-(b)
                WHERE type(r) IN $types{stale_clause}
                RETURN k, type(r) AS t, startNode(r) = a AS outgoing, properties(r) AS rp,
                       labels(b) AS bl, properties(b) AS bp
                """,
                keys=keys,
                types=allowed,
            )
            for row in rows:
                other_label = self._primary(row["bl"])
                if other_label is None:
                    continue
                anchor = node_id(label, row["k"])
                other = self._remember(other_label, dict(row["bp"]))
                src, dst = (anchor, other) if row["outgoing"] else (other, anchor)
                out[anchor].append(edge_from_props(row["t"], src, dst, dict(row["rp"])))
        return {nid: sorted(edges, key=lambda e: e.ident) for nid, edges in out.items()}

    def facts(self, nid: str) -> list[dict[str, Any]]:
        label, key = split_node_id(nid)
        spec = node_type(label)
        rows = self._run(
            f"""
            MATCH (x:Assertion)-[:ABOUT]->(n:{label} {{{spec.key}: $k}})
            WHERE coalesce(x.stale, false) = false
            RETURN x.field AS field, x.value AS value, x.source AS source
            """,
            k=key,
        )
        out = [{"field": r["field"], "value": r["value"], "source": r["source"]} for r in rows]
        return sorted(out, key=lambda r: (str(r["field"]), str(r["value"]), str(r["source"])))

    def iter_nodes(self):
        for spec in sorted(NODES.values(), key=lambda s: s.label):
            if spec.internal:
                continue
            for row in self._run(f"MATCH (n:{spec.label}) WHERE n.merged_into IS NULL RETURN properties(n) AS p"):
                props = dict(row["p"])
                if props.get(spec.key) is None:
                    continue
                nid = self._remember(spec.label, props)
                yield nid, self._cache[nid] or {}

    def alias_facts(self, fields):
        rows = self._run(
            """
            MATCH (x:Assertion)-[:ABOUT]->(n)
            WHERE x.field IN $fields AND coalesce(x.stale, false) = false AND x.value IS NOT NULL
            RETURN labels(n) AS l, properties(n) AS p, x.field AS f, x.value AS v
            """,
            fields=sorted(set(fields)),
        )
        out: dict[str, set[tuple[str, str]]] = defaultdict(set)
        for row in rows:
            label = self._primary(row["l"])
            if label is None or node_type(label).internal:
                continue
            key = dict(row["p"]).get(node_type(label).key)
            if key is None:
                continue
            out[node_id(label, key)].add((str(row["f"]), str(row["v"])))
        return {nid: sorted(rows_) for nid, rows_ in out.items()}


def engine_for(store: Any, *, prefer: str | None = None) -> QueryEngine:
    """Cypher engine for database-backed stores (unless ``prefer='memory'``), else memory."""
    from jarvis_oss.graph.cypher_store import CypherStore

    if isinstance(store, CypherStore) and prefer != "memory":
        return CypherQueryEngine(store)
    return MemoryQueryEngine(store)
