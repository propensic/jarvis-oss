"""Loader for graphs written before Fragment 5 (no GraphMeta, no _rev).

Only used once, by the migration in cypher_store, to read the per-fragment shapes the old
Neo4jStore wrote. Everything after migration is read through the ontology projection.
"""

from __future__ import annotations

from typing import Any

from jarvis_oss.graph.models import (
    Account,
    AppliedRecord,
    Area,
    Assertion,
    Asset,
    AssetSource,
    Automation,
    AutomationEdge,
    AutomationHub,
    AutomationScore,
    CommWith,
    ConflictPair,
    Directory,
    EdgeFact,
    Entity,
    IdentityApp,
    IdentityEdge,
    IdentityGroup,
    IdentityScore,
    IngestCheckpoint,
    Person,
    QueriedName,
    RiskScore,
    RiskSignal,
    SentinelScore,
    SignalOccurrence,
    StateChange,
)
from jarvis_oss.graph.store import InMemoryStore, _parse_dt


class LegacyNeo4jLoader:
    def __init__(self, driver: Any) -> None:
        self._driver = driver

    def _catalog(self, session: Any) -> tuple[set[str], set[str]]:
        labels = {record["label"] for record in session.run("CALL db.labels() YIELD label RETURN label")}
        rels = {
            record["relationshipType"]
            for record in session.run("CALL db.relationshipTypes() YIELD relationshipType RETURN relationshipType")
        }
        return labels, rels

    _AUTOMATION_EDGE_SPECS = {
        "HAS_ENTITY": ("Asset", "uid", "Entity", "key"),
        "MANAGED_BY": ("Entity", "key", "AutomationHub", "key"),
        "IN_AREA": ("Asset", "uid", "Area", "key"),
        "IN_HUB": ("Area", "key", "AutomationHub", "key"),
        "DEFINED_IN": ("Automation", "key", "AutomationHub", "key"),
        "TRIGGERED_BY": ("Automation", "key", "Entity", "key"),
        "READS": ("Automation", "key", "Entity", "key"),
        "ACTS_ON": ("Automation", "key", "Entity", "key"),
        "CHANGED": ("Entity", "key", "StateChange", "uid"),
        "RUNS_ON": ("AutomationHub", "key", "Asset", "uid"),
    }

    def _load_automation(self, session: Any, mem: InMemoryStore, labels: set[str], rels: set[str]) -> None:
        import json as _json

        def _meta(props: dict[str, Any]) -> dict[str, Any]:
            raw = props.get("meta_json")
            return _json.loads(raw) if raw else {}

        if "AutomationHub" in labels:
            for record in session.run("MATCH (h:AutomationHub) RETURN properties(h) AS props"):
                p = dict(record["props"] or {})
                mem.automation_hubs[p["key"]] = AutomationHub(
                    key=p["key"],
                    source=p.get("source") or "",
                    instance=p.get("instance") or "",
                    url=p.get("url"),
                    name=p.get("name"),
                    last_seen=_parse_dt(p.get("last_seen")),
                    stale=bool(p.get("stale")),
                )
        if "Area" in labels:
            for record in session.run("MATCH (a:Area) RETURN properties(a) AS props"):
                p = dict(record["props"] or {})
                mem.areas[p["key"]] = Area(
                    key=p["key"],
                    source=p.get("source") or "",
                    hub_key=p.get("hub_key") or "",
                    area_id=p.get("area_id") or "",
                    name=p.get("name"),
                    stale=bool(p.get("stale")),
                )
        if "Entity" in labels:
            for record in session.run("MATCH (e:Entity) WHERE e.entity_id IS NOT NULL RETURN properties(e) AS props"):
                p = dict(record["props"] or {})
                mem.entities[p["key"]] = Entity(
                    key=p["key"],
                    source=p.get("source") or "",
                    hub_key=p.get("hub_key") or "",
                    entity_id=p.get("entity_id") or "",
                    domain=p.get("domain") or "",
                    name=p.get("name"),
                    device_class=p.get("device_class"),
                    unit=p.get("unit"),
                    state=p.get("state"),
                    last_changed=_parse_dt(p["last_changed"]) if p.get("last_changed") else None,
                    available=bool(p.get("available", True)),
                    last_seen=_parse_dt(p.get("last_seen")),
                    stale=bool(p.get("stale")),
                    meta=_meta(p),
                )
        if "Automation" in labels:
            for record in session.run("MATCH (a:Automation) RETURN properties(a) AS props"):
                p = dict(record["props"] or {})
                mem.automations[p["key"]] = Automation(
                    key=p["key"],
                    source=p.get("source") or "",
                    hub_key=p.get("hub_key") or "",
                    automation_id=p.get("automation_id") or "",
                    name=p.get("name"),
                    enabled=bool(p.get("enabled", True)),
                    mode=p.get("mode"),
                    unresolved_refs=int(p.get("unresolved_refs") or 0),
                    last_seen=_parse_dt(p.get("last_seen")),
                    stale=bool(p.get("stale")),
                    meta=_meta(p),
                )
        if "StateChange" in labels:
            for record in session.run("MATCH (s:StateChange) RETURN properties(s) AS props"):
                p = dict(record["props"] or {})
                mem.state_changes[p["uid"]] = StateChange(
                    uid=p["uid"],
                    entity_key=p.get("entity_key") or "",
                    source=p.get("source") or "",
                    from_state=p.get("from_state"),
                    to_state=p.get("to_state"),
                    at=_parse_dt(p.get("at")),
                )
        for kind, (src_label, src_prop, dst_label, dst_prop) in self._AUTOMATION_EDGE_SPECS.items():
            if kind not in rels:
                continue
            for record in session.run(
                f"""
                MATCH (s:{src_label})-[r:{kind}]->(d:{dst_label})
                RETURN s.{src_prop} AS src_key, d.{dst_prop} AS dst_key, properties(r) AS rel
                """
            ):
                rel = dict(record["rel"] or {})
                edge = AutomationEdge(
                    kind=kind,
                    src_key=record["src_key"],
                    dst_key=record["dst_key"],
                    source=rel.get("source") or "",
                    observed_at=_parse_dt(rel.get("observed_at")),
                    stale=bool(rel.get("stale")),
                    meta=_meta(rel),
                )
                mem.automation_edges[edge.key] = edge
        if "HAS_AUTOMATION_SCORE" in rels:
            for record in session.run(
                """
                MATCH (a:Asset)-[:HAS_AUTOMATION_SCORE]->(s:AutomationScore)
                RETURN a.uid AS asset_uid, properties(s) AS props
                """
            ):
                p = dict(record["props"] or {})
                mem.automation_scores[record["asset_uid"]] = AutomationScore(
                    asset_uid=record["asset_uid"],
                    score=int(p.get("score") or 0),
                    reasons=list(p.get("reasons") or []),
                    computed_at=_parse_dt(p.get("computed_at")),
                )

    def load(self) -> InMemoryStore:
        mem = InMemoryStore()
        with self._driver.session() as session:
            labels, rels = self._catalog(session)
            if "Asset" in labels:
                for record in session.run("MATCH (a:Asset) RETURN properties(a) AS props"):
                    props = dict(record["props"] or {})
                    mem.assets[props["uid"]] = Asset(
                        uid=props["uid"],
                        display_name=props.get("display_name"),
                        created_at=_parse_dt(props.get("created_at")),
                        merged_into=props.get("merged_into"),
                    )
            if "DESCRIBES" in rels:
                for record in session.run(
                    """
                    MATCH (s:AssetSource)-[:DESCRIBES]->(a:Asset)
                    RETURN properties(s) AS src, a.uid AS asset_uid
                    """
                ):
                    src = dict(record["src"] or {})
                    mem.asset_sources[src["key"]] = AssetSource(
                        key=src["key"],
                        source=src["source"],
                        source_id=src["source_id"],
                        asset_uid=record["asset_uid"],
                        last_seen=_parse_dt(src.get("last_seen")),
                        stale=bool(src.get("stale")),
                    )
            if "ABOUT" in rels:
                for record in session.run(
                    """
                    MATCH (x:Assertion)-[:ABOUT]->(a:Asset)
                    RETURN properties(x) AS props, a.uid AS asset_uid
                    """
                ):
                    props = dict(record["props"] or {})
                    assertion = Assertion(
                        uid=props["uid"],
                        field=props["field"],
                        value=props["value"],
                        source=props["source"],
                        asset_uid=record["asset_uid"],
                        asset_source_key=props.get("asset_source_key") or "",
                        observed_at=_parse_dt(props.get("observed_at")),
                        stale=bool(props.get("stale")),
                    )
                    mem.assertions[assertion.uid] = assertion
            self._load_edges(session, mem, rels)
            mem._collapse_open_has_ip()
            if "COMM_WITH" in rels:
                for record in session.run(
                    """
                    MATCH (src:Asset)-[r:COMM_WITH]->(dst)
                    RETURN src.uid AS src_uid, properties(dst) AS dst, properties(r) AS rel
                    """
                ):
                    dst = dict(record["dst"] or {})
                    rel = dict(record["rel"] or {})
                    dst_kind = "asset" if dst.get("uid") else "ip"
                    dst_key = dst.get("uid") or dst.get("value")
                    comm = CommWith(
                        src_uid=record["src_uid"],
                        dst_key=dst_key,
                        dst_kind=dst_kind,
                        proto=rel.get("proto") or "tcp",
                        service=rel.get("service") or "",
                        dst_port=int(rel.get("dst_port") or 0),
                        source=rel.get("source"),
                        conn_count=int(rel.get("conn_count") or 0),
                        bytes_orig=int(rel.get("bytes_orig") or 0),
                        bytes_resp=int(rel.get("bytes_resp") or 0),
                        first_seen=_parse_dt(rel.get("first_seen")),
                        last_seen=_parse_dt(rel.get("last_seen")),
                        evidence=list(rel.get("evidence") or []),
                    )
                    mem.comm_with[comm.key] = comm
            if "QUERIED" in rels:
                for record in session.run(
                    """
                    MATCH (a:Asset)-[r:QUERIED]->(d:DnsName)
                    RETURN a.uid AS asset_uid, d.value AS name, properties(r) AS rel
                    """
                ):
                    rel = dict(record["rel"] or {})
                    row = QueriedName(
                        asset_uid=record["asset_uid"],
                        name=record["name"],
                        source=rel.get("source"),
                        count=int(rel.get("count") or 0),
                        first_seen=_parse_dt(rel.get("first_seen")),
                        last_seen=_parse_dt(rel.get("last_seen")),
                    )
                    mem.queried[row.key] = row
            if "HAS_SIGNAL" in rels:
                for record in session.run(
                    """
                    MATCH (a:Asset)-[:HAS_SIGNAL]->(s:RiskSignal)
                    RETURN properties(s) AS props, a.uid AS asset_uid
                    """
                ):
                    props = dict(record["props"] or {})
                    mem.signals[props["uid"]] = RiskSignal(
                        uid=props["uid"],
                        source=props.get("source"),
                        status=props.get("status") or "open",
                        opened_at=_parse_dt(props.get("opened_at")),
                        last_seen=_parse_dt(props.get("last_seen")),
                        title=props.get("title"),
                        severity=props.get("severity"),
                        high_severity=bool(props.get("high_severity")),
                        resolved_at=_parse_dt(props["resolved_at"]) if props.get("resolved_at") else None,
                        expired_at=_parse_dt(props["expired_at"]) if props.get("expired_at") else None,
                        asset_uid=record["asset_uid"],
                    )
            if "HAS_OCCURRENCE" in rels:
                for record in session.run(
                    """
                    MATCH (s:RiskSignal)-[:HAS_OCCURRENCE]->(o:SignalOccurrence)
                    RETURN properties(o) AS props, s.uid AS signal_uid
                    """
                ):
                    props = dict(record["props"] or {})
                    mem.occurrences[props["uid"]] = SignalOccurrence(
                        uid=props["uid"],
                        signal_uid=record["signal_uid"],
                        source=props.get("source"),
                        status=props.get("status") or "open",
                        observed_at=_parse_dt(props.get("observed_at")),
                        title=props.get("title"),
                    )
            if "AppliedRecord" in labels:
                for record in session.run("MATCH (r:AppliedRecord) RETURN properties(r) AS props"):
                    props = dict(record["props"] or {})
                    mem.applied[props["id"]] = AppliedRecord(
                        id=props["id"],
                        source=props.get("source"),
                        event_time=_parse_dt(props.get("event_time")),
                    )
            if "IngestCheckpoint" in labels:
                for record in session.run("MATCH (c:IngestCheckpoint) RETURN properties(c) AS props"):
                    props = dict(record["props"] or {})
                    ckpt = IngestCheckpoint(
                        source=props.get("source"),
                        stream=props.get("stream"),
                        path=props.get("path"),
                        inode=props.get("inode"),
                        offset=props.get("offset"),
                        last_event_ts=_parse_dt(props["last_event_ts"]) if props.get("last_event_ts") else None,
                        cursor=props.get("cursor"),
                        last_id=props.get("last_id"),
                    )
                    mem.checkpoints[ckpt.key] = ckpt
            if "HAS_RISK" in rels:
                for record in session.run(
                    """
                    MATCH (a:Asset)-[:HAS_RISK]->(r:RiskScore)
                    RETURN a.uid AS asset_uid, properties(r) AS props
                    """
                ):
                    props = dict(record["props"] or {})
                    mem.risks[record["asset_uid"]] = RiskScore(
                        score=int(props.get("score") or 0),
                        reasons=list(props.get("reasons") or []),
                        computed_at=_parse_dt(props.get("computed_at")),
                    )
            if "HAS_SENTINEL" in rels:
                for record in session.run(
                    """
                    MATCH (a:Asset)-[:HAS_SENTINEL]->(s:SentinelScore)
                    RETURN a.uid AS asset_uid, properties(s) AS props
                    """
                ):
                    props = dict(record["props"] or {})
                    mem.sentinels[record["asset_uid"]] = SentinelScore(
                        score=int(props.get("score") or 0),
                        reasons=list(props.get("reasons") or []),
                        computed_at=_parse_dt(props.get("computed_at")),
                    )
            if "CONFLICTS_WITH" in rels:
                for record in session.run(
                    """
                    MATCH (l:Assertion)-[c:CONFLICTS_WITH]->(r:Assertion)
                    MATCH (l)-[:ABOUT]->(a:Asset)
                    RETURN a.uid AS asset_uid, l.uid AS left_uid, r.uid AS right_uid, properties(c) AS props
                    """
                ):
                    props = dict(record["props"] or {})
                    mem.conflicts[record["asset_uid"]].append(
                        ConflictPair(
                            left_uid=record["left_uid"],
                            right_uid=record["right_uid"],
                            field=props.get("field"),
                        )
                    )
            self._load_identity(session, mem, labels, rels)
            self._load_automation(session, mem, labels, rels)
        mem.hydrate_people_from_edges()
        mem._rebuild_indexes()
        return mem

    def _load_identity(self, session: Any, mem: InMemoryStore, labels: set[str], rels: set[str]) -> None:
        if "Directory" in labels:
            for record in session.run("MATCH (d:Directory) RETURN properties(d) AS props"):
                props = dict(record["props"] or {})
                mem.directories[props["key"]] = Directory(
                    key=props["key"],
                    source=props.get("source") or "",
                    name=props.get("name"),
                )
        if "Person" in labels:
            for record in session.run("MATCH (p:Person) RETURN properties(p) AS props"):
                props = dict(record["props"] or {})
                mem.people[props["key"]] = Person(
                    key=props["key"],
                    display_name=props.get("display_name") or props.get("name"),
                    merged_into=props.get("merged_into"),
                    created_at=_parse_dt(props.get("created_at")),
                )
        if "Account" in labels:
            for record in session.run("MATCH (a:Account) RETURN properties(a) AS props"):
                props = dict(record["props"] or {})
                mem.accounts[props["key"]] = Account(
                    key=props["key"],
                    source=props.get("source") or "",
                    directory_key=props.get("directory_key"),
                    account_id=props.get("account_id") or "",
                    is_federated=bool(props.get("is_federated")),
                    provider=props.get("provider"),
                    last_seen=_parse_dt(props.get("last_seen")),
                    stale=bool(props.get("stale")),
                )
        if "IdentityGroup" in labels:
            for record in session.run("MATCH (g:IdentityGroup) RETURN properties(g) AS props"):
                props = dict(record["props"] or {})
                mem.identity_groups[props["key"]] = IdentityGroup(
                    key=props["key"],
                    source=props.get("source") or "",
                    directory_key=props.get("directory_key") or "",
                    name=props.get("name") or "",
                )
        if "IdentityApp" in labels:
            for record in session.run("MATCH (a:IdentityApp) RETURN properties(a) AS props"):
                props = dict(record["props"] or {})
                mem.identity_apps[props["key"]] = IdentityApp(
                    key=props["key"],
                    source=props.get("source") or "",
                    directory_key=props.get("directory_key") or "",
                    name=props.get("name") or "",
                    url=props.get("url"),
                    access_model=props.get("access_model") or "restricted",
                    enabled=bool(props.get("enabled", True)),
                )
        if "Assertion" in labels and "ABOUT" in rels:
            for label, kind in (("Person", "person"), ("Account", "account")):
                if label not in labels:
                    continue
                for record in session.run(
                    f"""
                    MATCH (x:Assertion)-[:ABOUT]->(t:{label})
                    RETURN properties(x) AS props, t.key AS target_key
                    """
                ):
                    props = dict(record["props"] or {})
                    uid = props["uid"]
                    mem.identity_assertions[uid] = Assertion(
                        uid=uid,
                        field=props["field"],
                        value=props["value"],
                        source=props["source"],
                        asset_uid=record["target_key"],
                        asset_source_key=props.get("asset_source_key") or "",
                        observed_at=_parse_dt(props.get("observed_at")),
                        stale=bool(props.get("stale")),
                    )
                    mem.identity_assertion_kinds[uid] = kind
        edge_specs = [
            ("IN_DIRECTORY", "Account", "key", "Directory", "key"),
            ("HAS_ACCOUNT", "Person", "key", "Account", "key"),
            ("FEDERATED_AS", "Account", "key", "Account", "key"),
            ("MEMBER_OF", "Account", "key", "IdentityGroup", "key"),
            ("CAN_ACCESS", "Account", "key", "IdentityApp", "key"),
            ("HOSTED_BY", "IdentityApp", "key", "Asset", "uid"),
        ]
        for kind, src_label, src_prop, dst_label, dst_prop in edge_specs:
            if kind not in rels:
                continue
            for record in session.run(
                f"""
                MATCH (s:{src_label})-[r:{kind}]->(d:{dst_label})
                RETURN s.{src_prop} AS src_key, d.{dst_prop} AS dst_key, properties(r) AS rel
                """
            ):
                rel = dict(record["rel"] or {})
                edge = IdentityEdge(
                    kind=kind,
                    src_key=record["src_key"],
                    dst_key=record["dst_key"],
                    source=rel.get("source") or "",
                    observed_at=_parse_dt(rel.get("observed_at")),
                    stale=bool(rel.get("stale")),
                )
                mem.identity_edges[edge.key] = edge
        if "CONFLICTS_WITH" in rels:
            for label in ("Person", "Account"):
                if label not in labels:
                    continue
                for record in session.run(
                    f"""
                    MATCH (l:Assertion)-[c:CONFLICTS_WITH]->(r:Assertion)
                    MATCH (l)-[:ABOUT]->(t:{label})
                    RETURN t.key AS target_key, l.uid AS left_uid, r.uid AS right_uid, properties(c) AS props
                    """
                ):
                    props = dict(record["props"] or {})
                    mem.identity_conflicts[record["target_key"]].append(
                        ConflictPair(
                            left_uid=record["left_uid"],
                            right_uid=record["right_uid"],
                            field=props.get("field"),
                        )
                    )
        if "HAS_IDENTITY_SCORE" in rels:
            for record in session.run(
                """
                MATCH (p:Person)-[:HAS_IDENTITY_SCORE]->(s:IdentityScore)
                RETURN p.key AS person_key, properties(s) AS props
                """
            ):
                props = dict(record["props"] or {})
                mem.identity_scores[record["person_key"]] = IdentityScore(
                    person_key=record["person_key"],
                    score=int(props.get("score") or 0),
                    reasons=list(props.get("reasons") or []),
                    computed_at=_parse_dt(props.get("computed_at")),
                )

    def _load_edges(self, session: Any, mem: InMemoryStore, rels: set[str]) -> None:
        queries = [
            (
                "HAS_IP",
                """
                MATCH (a:Asset)-[r:HAS_IP]->(i:IpAddress)
                RETURN a.uid AS asset_uid, i.value AS target, properties(r) AS rel
                """,
            ),
            (
                "IN_SEGMENT",
                """
                MATCH (a:Asset)-[r:IN_SEGMENT]->(n:NetworkSegment)
                RETURN a.uid AS asset_uid, n.name AS target, properties(r) AS rel
                """,
            ),
            (
                "ASSIGNED_TO",
                """
                MATCH (a:Asset)-[r:ASSIGNED_TO]->(p:Person)
                RETURN a.uid AS asset_uid, p.key AS target, properties(r) AS rel, properties(p) AS node
                """,
            ),
            (
                "RUNS_APP",
                """
                MATCH (a:Asset)-[r:RUNS_APP]->(app:Application)
                RETURN a.uid AS asset_uid, app.key AS target, properties(r) AS rel, properties(app) AS node
                """,
            ),
            (
                "EXPOSES",
                """
                MATCH (a:Asset)-[r:EXPOSES]->(s:Service)
                RETURN a.uid AS asset_uid, s.key AS target, properties(r) AS rel, properties(s) AS node
                """,
            ),
        ]
        for kind, cypher in queries:
            if kind not in rels:
                continue
            for record in session.run(cypher):
                rel = dict(record["rel"] or {})
                node = dict(record["node"] or {}) if "node" in record.keys() else {}
                meta: dict[str, Any] = {}
                observed = rel.get("observed_at") or rel.get("last_seen")
                if kind == "HAS_IP":
                    first = rel.get("first_seen") or observed
                    last = rel.get("last_seen") or observed
                    meta = {
                        "first_seen": _parse_dt(first).isoformat() if first else None,
                        "last_seen": _parse_dt(last).isoformat() if last else None,
                        "closed_at": _parse_dt(rel["closed_at"]).isoformat() if rel.get("closed_at") else None,
                        "mac": rel.get("mac"),
                    }
                elif kind == "ASSIGNED_TO":
                    meta = {"name": node.get("name"), "email": node.get("email")}
                elif kind == "RUNS_APP":
                    meta = {"name": node.get("name"), "version": node.get("version")}
                elif kind == "EXPOSES":
                    meta = {
                        "port": node.get("port"),
                        "proto": node.get("proto"),
                        "product": node.get("product"),
                        "version": node.get("version"),
                    }
                edge = EdgeFact(
                    kind=kind,
                    target_key=record["target"],
                    source=rel.get("source"),
                    observed_at=_parse_dt(observed),
                    stale=bool(rel.get("stale")),
                    meta=meta,
                )
                mem.edges[record["asset_uid"]].append(edge)
