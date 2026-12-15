"""Graph stores: in-memory for tests, Neo4j for runtime."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

from jarvis_oss.graph.models import (
    Assertion,
    Asset,
    AssetSource,
    ChangeSet,
    ConflictPair,
    EdgeFact,
    RiskScore,
    normalize_key,
    normalize_mac,
    normalize_serial,
    utcnow,
)


class GraphStore(ABC):
    @abstractmethod
    def ensure_schema(self) -> None: ...

    @abstractmethod
    def apply(self, changeset: ChangeSet) -> None: ...

    @abstractmethod
    def get_asset(self, uid: str) -> Asset | None: ...

    @abstractmethod
    def list_assets(self) -> list[Asset]: ...

    @abstractmethod
    def asset_sources_for(self, asset_uid: str) -> list[AssetSource]: ...

    @abstractmethod
    def assertions_for(self, asset_uid: str, *, include_stale: bool = False) -> list[Assertion]: ...

    @abstractmethod
    def edges_for(self, asset_uid: str, *, include_stale: bool = False) -> list[EdgeFact]: ...

    @abstractmethod
    def conflicts_for(self, asset_uid: str) -> list[ConflictPair]: ...

    @abstractmethod
    def risk_for(self, asset_uid: str) -> RiskScore | None: ...

    @abstractmethod
    def find_asset_by_serial(self, serial: str) -> str | None: ...

    @abstractmethod
    def find_asset_by_mac(self, mac: str) -> str | None: ...

    @abstractmethod
    def find_asset_by_asset_tag(self, tag: str) -> str | None: ...

    @abstractmethod
    def find_asset_by_hostname_site(self, hostname: str, site: str | None) -> str | None: ...

    @abstractmethod
    def find_assets_by_ip(self, ip: str) -> list[str]: ...

    @abstractmethod
    def get_asset_source(self, key: str) -> AssetSource | None: ...

    @abstractmethod
    def close(self) -> None: ...


class InMemoryStore(GraphStore):
    """Pure-Python graph used by unit tests and merge logic."""

    def __init__(self) -> None:
        self.assets: dict[str, Asset] = {}
        self.asset_sources: dict[str, AssetSource] = {}
        self.assertions: dict[str, Assertion] = {}
        self.edges: dict[str, list[EdgeFact]] = defaultdict(list)
        self.conflicts: dict[str, list[ConflictPair]] = defaultdict(list)
        self.risks: dict[str, RiskScore] = {}
        self.possible_duplicates: set[tuple[str, str]] = set()
        # secondary indexes
        self._serial_index: dict[str, str] = {}
        self._mac_index: dict[str, str] = {}
        self._tag_index: dict[str, str] = {}
        self._hostname_site_index: dict[str, str] = {}
        self._ip_index: dict[str, set[str]] = defaultdict(set)

    def ensure_schema(self) -> None:
        return None

    def close(self) -> None:
        return None

    def apply(self, changeset: ChangeSet) -> None:
        for asset in changeset.assets:
            existing = self.assets.get(asset.uid)
            if existing is None:
                self.assets[asset.uid] = asset
            elif asset.display_name:
                existing.display_name = asset.display_name

        for src in changeset.asset_sources:
            self.asset_sources[src.key] = src

        for assertion in changeset.assertions:
            # upsert by source+field+asset via uid stability from merge
            self.assertions[assertion.uid] = assertion
            self._index_assertion(assertion)

        for asset_uid, edge in changeset.edges:
            self._upsert_edge(asset_uid, edge)
            if edge.kind == "HAS_IP" and not edge.stale:
                self._ip_index[edge.target_key].add(asset_uid)

        for conflict in changeset.conflicts:
            asset_uid = self._asset_uid_for_assertion(conflict.left_uid) or self._asset_uid_for_assertion(
                conflict.right_uid
            )
            if asset_uid is None:
                continue
            pairs = self.conflicts[asset_uid]
            key = tuple(sorted((conflict.left_uid, conflict.right_uid)))
            if not any(tuple(sorted((p.left_uid, p.right_uid))) == key for p in pairs):
                pairs.append(conflict)

        for left, right in changeset.possible_duplicates:
            self.possible_duplicates.add(tuple(sorted((left, right))))

        for asset_uid, risk in changeset.risks:
            self.risks[asset_uid] = risk

        self._rebuild_conflict_index_for(changeset.touched_asset_uids)

    def _rebuild_conflict_index_for(self, asset_uids: Iterable[str]) -> None:
        for asset_uid in asset_uids:
            live = [a for a in self.assertions_for(asset_uid) if not a.stale]
            by_field: dict[str, list[Assertion]] = defaultdict(list)
            for a in live:
                by_field[a.field].append(a)
            pairs: list[ConflictPair] = []
            for field, items in by_field.items():
                values = {normalize_key(i.value) or i.value for i in items}
                if len(values) <= 1:
                    continue
                for i, left in enumerate(items):
                    for right in items[i + 1 :]:
                        if (normalize_key(left.value) or left.value) != (
                            normalize_key(right.value) or right.value
                        ):
                            pairs.append(
                                ConflictPair(
                                    left_uid=left.uid,
                                    right_uid=right.uid,
                                    field=field,
                                )
                            )
            self.conflicts[asset_uid] = pairs

    def _index_assertion(self, assertion: Assertion) -> None:
        if assertion.stale:
            return
        if assertion.field == "serial":
            serial = normalize_serial(assertion.value)
            if serial:
                self._serial_index[serial] = assertion.asset_uid
        elif assertion.field == "mac":
            mac = normalize_mac(assertion.value)
            if mac:
                self._mac_index[mac] = assertion.asset_uid
        elif assertion.field == "asset_tag":
            tag = normalize_key(assertion.value)
            if tag:
                self._tag_index[tag] = assertion.asset_uid
        elif assertion.field == "name":
            site = None
            for other in self.assertions_for(assertion.asset_uid):
                if other.field == "site" and not other.stale:
                    site = other.value
                    break
            host = normalize_key(assertion.value)
            if host:
                key = f"{host}|{(normalize_key(site) or '')}"
                self._hostname_site_index[key] = assertion.asset_uid
                # also index hostname alone for lookups with site
                self._hostname_site_index.setdefault(f"{host}|", assertion.asset_uid)

    def _upsert_edge(self, asset_uid: str, edge: EdgeFact) -> None:
        edges = self.edges[asset_uid]
        for i, existing in enumerate(edges):
            if (
                existing.kind == edge.kind
                and existing.target_key == edge.target_key
                and existing.source == edge.source
            ):
                edges[i] = edge
                return
        edges.append(edge)

    def _asset_uid_for_assertion(self, assertion_uid: str) -> str | None:
        assertion = self.assertions.get(assertion_uid)
        return assertion.asset_uid if assertion else None

    def get_asset(self, uid: str) -> Asset | None:
        return self.assets.get(uid)

    def list_assets(self) -> list[Asset]:
        return list(self.assets.values())

    def asset_sources_for(self, asset_uid: str) -> list[AssetSource]:
        return [s for s in self.asset_sources.values() if s.asset_uid == asset_uid]

    def assertions_for(self, asset_uid: str, *, include_stale: bool = False) -> list[Assertion]:
        return [
            a
            for a in self.assertions.values()
            if a.asset_uid == asset_uid and (include_stale or not a.stale)
        ]

    def edges_for(self, asset_uid: str, *, include_stale: bool = False) -> list[EdgeFact]:
        return [e for e in self.edges.get(asset_uid, []) if include_stale or not e.stale]

    def conflicts_for(self, asset_uid: str) -> list[ConflictPair]:
        return list(self.conflicts.get(asset_uid, []))

    def risk_for(self, asset_uid: str) -> RiskScore | None:
        return self.risks.get(asset_uid)

    def find_asset_by_serial(self, serial: str) -> str | None:
        key = normalize_serial(serial)
        return self._serial_index.get(key) if key else None

    def find_asset_by_mac(self, mac: str) -> str | None:
        key = normalize_mac(mac)
        return self._mac_index.get(key) if key else None

    def find_asset_by_asset_tag(self, tag: str) -> str | None:
        key = normalize_key(tag)
        return self._tag_index.get(key) if key else None

    def find_asset_by_hostname_site(self, hostname: str, site: str | None) -> str | None:
        host = normalize_key(hostname)
        if not host:
            return None
        site_key = normalize_key(site) or ""
        found = self._hostname_site_index.get(f"{host}|{site_key}")
        if found:
            return found
        if site_key:
            return None
        return self._hostname_site_index.get(f"{host}|")

    def find_assets_by_ip(self, ip: str) -> list[str]:
        return sorted(self._ip_index.get(ip, set()))

    def get_asset_source(self, key: str) -> AssetSource | None:
        return self.asset_sources.get(key)

    def snapshot_view(self) -> InMemoryStore:
        """Return self — merge reads through GraphStore interface."""
        return self


class Neo4jStore(GraphStore):
    def __init__(
        self,
        uri: str = "bolt://localhost:7687",
        user: str = "neo4j",
        password: str = "jarvis-dev",
    ) -> None:
        from neo4j import GraphDatabase

        self._driver = GraphDatabase.driver(uri, auth=(user, password))
        self._memory = InMemoryStore()

    def ensure_schema(self) -> None:
        schema_path = Path(__file__).with_name("schema.cypher")
        statements = [
            s.strip()
            for s in schema_path.read_text(encoding="utf-8").split(";")
            if s.strip() and not s.strip().startswith("//")
        ]
        with self._driver.session() as session:
            for statement in statements:
                # strip leading comment lines
                lines = [ln for ln in statement.splitlines() if not ln.strip().startswith("//")]
                cypher = "\n".join(lines).strip()
                if cypher:
                    session.run(cypher)
        self._memory.ensure_schema()

    def close(self) -> None:
        self._driver.close()

    def apply(self, changeset: ChangeSet) -> None:
        self._memory.apply(changeset)
        with self._driver.session() as session:
            for asset in changeset.assets:
                session.run(
                    """
                    MERGE (a:Asset {uid: $uid})
                    ON CREATE SET a.created_at = $created_at
                    SET a.display_name = coalesce($display_name, a.display_name)
                    """,
                    uid=asset.uid,
                    created_at=asset.created_at.isoformat(),
                    display_name=asset.display_name,
                )
            for src in changeset.asset_sources:
                session.run(
                    """
                    MERGE (s:AssetSource {key: $key})
                    SET s.source = $source,
                        s.source_id = $source_id,
                        s.last_seen = $last_seen,
                        s.stale = $stale
                    WITH s
                    MATCH (a:Asset {uid: $asset_uid})
                    MERGE (s)-[:DESCRIBES]->(a)
                    """,
                    key=src.key,
                    source=src.source,
                    source_id=src.source_id,
                    last_seen=src.last_seen.isoformat(),
                    stale=src.stale,
                    asset_uid=src.asset_uid,
                )
            for assertion in changeset.assertions:
                session.run(
                    """
                    MERGE (x:Assertion {uid: $uid})
                    SET x.field = $field,
                        x.value = $value,
                        x.source = $source,
                        x.observed_at = $observed_at,
                        x.stale = $stale,
                        x.asset_source_key = $asset_source_key
                    WITH x
                    MATCH (a:Asset {uid: $asset_uid})
                    MATCH (s:AssetSource {key: $asset_source_key})
                    MERGE (x)-[:ABOUT]->(a)
                    MERGE (s)-[:ASSERTS]->(x)
                    """,
                    uid=assertion.uid,
                    field=assertion.field,
                    value=assertion.value,
                    source=assertion.source,
                    observed_at=assertion.observed_at.isoformat(),
                    stale=assertion.stale,
                    asset_source_key=assertion.asset_source_key,
                    asset_uid=assertion.asset_uid,
                )
            for asset_uid, edge in changeset.edges:
                self._write_edge(session, asset_uid, edge)
            for conflict in changeset.conflicts:
                session.run(
                    """
                    MATCH (l:Assertion {uid: $left})
                    MATCH (r:Assertion {uid: $right})
                    MERGE (l)-[c:CONFLICTS_WITH]->(r)
                    SET c.field = $field
                    """,
                    left=conflict.left_uid,
                    right=conflict.right_uid,
                    field=conflict.field,
                )
            for left, right in changeset.possible_duplicates:
                session.run(
                    """
                    MATCH (a:Asset {uid: $left})
                    MATCH (b:Asset {uid: $right})
                    MERGE (a)-[:POSSIBLE_DUPLICATE]->(b)
                    """,
                    left=left,
                    right=right,
                )
            for asset_uid, risk in changeset.risks:
                session.run(
                    """
                    MATCH (a:Asset {uid: $asset_uid})
                    MERGE (r:RiskScore {asset_uid: $asset_uid})
                    SET r.score = $score,
                        r.reasons = $reasons,
                        r.computed_at = $computed_at
                    MERGE (a)-[:HAS_RISK]->(r)
                    """,
                    asset_uid=asset_uid,
                    score=risk.score,
                    reasons=risk.reasons,
                    computed_at=risk.computed_at.isoformat(),
                )

    def _write_edge(self, session: Any, asset_uid: str, edge: EdgeFact) -> None:
        if edge.kind == "HAS_IP":
            session.run(
                """
                MATCH (a:Asset {uid: $asset_uid})
                MERGE (i:IpAddress {value: $value})
                MERGE (a)-[r:HAS_IP {source: $source}]->(i)
                SET r.observed_at = $observed_at, r.stale = $stale
                """,
                asset_uid=asset_uid,
                value=edge.target_key,
                source=edge.source,
                observed_at=edge.observed_at.isoformat(),
                stale=edge.stale,
            )
        elif edge.kind == "IN_SEGMENT":
            session.run(
                """
                MATCH (a:Asset {uid: $asset_uid})
                MERGE (n:NetworkSegment {name: $name})
                MERGE (a)-[r:IN_SEGMENT {source: $source}]->(n)
                SET r.observed_at = $observed_at, r.stale = $stale
                """,
                asset_uid=asset_uid,
                name=edge.target_key,
                source=edge.source,
                observed_at=edge.observed_at.isoformat(),
                stale=edge.stale,
            )
        elif edge.kind == "ASSIGNED_TO":
            session.run(
                """
                MATCH (a:Asset {uid: $asset_uid})
                MERGE (p:Person {key: $key})
                SET p.name = coalesce($name, p.name),
                    p.email = coalesce($email, p.email)
                MERGE (a)-[r:ASSIGNED_TO {source: $source}]->(p)
                SET r.observed_at = $observed_at, r.stale = $stale
                """,
                asset_uid=asset_uid,
                key=edge.target_key,
                name=edge.meta.get("name"),
                email=edge.meta.get("email"),
                source=edge.source,
                observed_at=edge.observed_at.isoformat(),
                stale=edge.stale,
            )
        elif edge.kind == "RUNS_APP":
            session.run(
                """
                MATCH (a:Asset {uid: $asset_uid})
                MERGE (app:Application {key: $key})
                SET app.name = $name, app.version = $version
                MERGE (a)-[r:RUNS_APP {source: $source}]->(app)
                SET r.observed_at = $observed_at, r.stale = $stale
                """,
                asset_uid=asset_uid,
                key=edge.target_key,
                name=edge.meta.get("name"),
                version=edge.meta.get("version"),
                source=edge.source,
                observed_at=edge.observed_at.isoformat(),
                stale=edge.stale,
            )
        elif edge.kind == "EXPOSES":
            session.run(
                """
                MATCH (a:Asset {uid: $asset_uid})
                MERGE (s:Service {key: $key})
                SET s.port = $port, s.proto = $proto,
                    s.product = $product, s.version = $version
                MERGE (a)-[r:EXPOSES {source: $source}]->(s)
                SET r.observed_at = $observed_at, r.stale = $stale
                """,
                asset_uid=asset_uid,
                key=edge.target_key,
                port=edge.meta.get("port"),
                proto=edge.meta.get("proto"),
                product=edge.meta.get("product"),
                version=edge.meta.get("version"),
                source=edge.source,
                observed_at=edge.observed_at.isoformat(),
                stale=edge.stale,
            )

    def get_asset(self, uid: str) -> Asset | None:
        return self._memory.get_asset(uid)

    def list_assets(self) -> list[Asset]:
        return self._memory.list_assets()

    def asset_sources_for(self, asset_uid: str) -> list[AssetSource]:
        return self._memory.asset_sources_for(asset_uid)

    def assertions_for(self, asset_uid: str, *, include_stale: bool = False) -> list[Assertion]:
        return self._memory.assertions_for(asset_uid, include_stale=include_stale)

    def edges_for(self, asset_uid: str, *, include_stale: bool = False) -> list[EdgeFact]:
        return self._memory.edges_for(asset_uid, include_stale=include_stale)

    def conflicts_for(self, asset_uid: str) -> list[ConflictPair]:
        return self._memory.conflicts_for(asset_uid)

    def risk_for(self, asset_uid: str) -> RiskScore | None:
        return self._memory.risk_for(asset_uid)

    def find_asset_by_serial(self, serial: str) -> str | None:
        return self._memory.find_asset_by_serial(serial)

    def find_asset_by_mac(self, mac: str) -> str | None:
        return self._memory.find_asset_by_mac(mac)

    def find_asset_by_asset_tag(self, tag: str) -> str | None:
        return self._memory.find_asset_by_asset_tag(tag)

    def find_asset_by_hostname_site(self, hostname: str, site: str | None) -> str | None:
        return self._memory.find_asset_by_hostname_site(hostname, site)

    def find_assets_by_ip(self, ip: str) -> list[str]:
        return self._memory.find_assets_by_ip(ip)

    def get_asset_source(self, key: str) -> AssetSource | None:
        return self._memory.get_asset_source(key)

    def load_from_neo4j(self) -> None:
        """Optional hydration for processes that restart against an existing DB."""
        mem = InMemoryStore()
        with self._driver.session() as session:
            for record in session.run(
                "MATCH (a:Asset) RETURN a.uid AS uid, a.display_name AS display_name, a.created_at AS created_at"
            ):
                created = record["created_at"]
                if isinstance(created, str):
                    created_at = datetime.fromisoformat(created)
                else:
                    created_at = utcnow()
                mem.assets[record["uid"]] = Asset(
                    uid=record["uid"],
                    display_name=record["display_name"],
                    created_at=created_at,
                )
            for record in session.run(
                """
                MATCH (s:AssetSource)-[:DESCRIBES]->(a:Asset)
                RETURN s.key AS key, s.source AS source, s.source_id AS source_id,
                       a.uid AS asset_uid, s.last_seen AS last_seen, s.stale AS stale
                """
            ):
                mem.asset_sources[record["key"]] = AssetSource(
                    key=record["key"],
                    source=record["source"],
                    source_id=record["source_id"],
                    asset_uid=record["asset_uid"],
                    last_seen=datetime.fromisoformat(record["last_seen"]),
                    stale=bool(record["stale"]),
                )
            for record in session.run(
                """
                MATCH (x:Assertion)-[:ABOUT]->(a:Asset)
                RETURN x.uid AS uid, x.field AS field, x.value AS value, x.source AS source,
                       a.uid AS asset_uid, x.asset_source_key AS asset_source_key,
                       x.observed_at AS observed_at, x.stale AS stale
                """
            ):
                assertion = Assertion(
                    uid=record["uid"],
                    field=record["field"],
                    value=record["value"],
                    source=record["source"],
                    asset_uid=record["asset_uid"],
                    asset_source_key=record["asset_source_key"],
                    observed_at=datetime.fromisoformat(record["observed_at"]),
                    stale=bool(record["stale"]),
                )
                mem.assertions[assertion.uid] = assertion
                mem._index_assertion(assertion)
            for record in session.run(
                """
                MATCH (a:Asset)-[r:HAS_IP]->(i:IpAddress)
                RETURN a.uid AS asset_uid, i.value AS value, r.source AS source,
                       r.observed_at AS observed_at, r.stale AS stale
                """
            ):
                edge = EdgeFact(
                    kind="HAS_IP",
                    target_key=record["value"],
                    source=record["source"],
                    observed_at=datetime.fromisoformat(record["observed_at"]),
                    stale=bool(record["stale"]),
                )
                mem.edges[record["asset_uid"]].append(edge)
                if not edge.stale:
                    mem._ip_index[edge.target_key].add(record["asset_uid"])
        self._memory = mem
