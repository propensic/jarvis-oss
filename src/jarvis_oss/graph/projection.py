"""Ontology projection: the working set as labelled nodes and natural-key relationships.

A node is identified by ``Label|key``. A relationship is identified by its natural key, a
JSON list of (type, source node, target node, identity parts) — never a database id.
Rows that carry data (``_section`` + ``_row``) hydrate losslessly back into an
InMemoryStore; structural relationships and implied endpoint nodes carry none.
"""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Iterable

from jarvis_oss.graph import ontology
from jarvis_oss.graph.ontology import (
    ASSET_EDGE_TARGETS,
    AUTOMATION_EDGE_ENDPOINTS,
    IDENTITY_EDGE_ENDPOINTS,
    NODES,
    RELS,
)

SEP = "|"


class ProjectionError(ValueError):
    pass


def node_id(label: str, key: Any) -> str:
    return f"{label}{SEP}{key}"


def split_node_id(nid: str) -> tuple[str, str]:
    label, key = nid.split(SEP, 1)
    return label, key


def _dump(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _primitive(value: Any) -> bool:
    return isinstance(value, (str, int, float, bool))


def _flatten(row: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in row.items():
        if k.startswith("_") or v is None:
            continue
        if _primitive(v):
            out[k] = v
        elif isinstance(v, list) and v and all(_primitive(x) for x in v) and len({type(x) for x in v}) == 1:
            out[k] = list(v)
    return out


@dataclass
class Projection:
    nodes: dict[str, dict[str, Any]] = field(default_factory=dict)
    rels: dict[str, dict[str, Any]] = field(default_factory=dict)
    node_rev: dict[str, int] = field(default_factory=dict)
    rel_rev: dict[str, int] = field(default_factory=dict)

    def copy(self) -> Projection:
        return Projection(
            nodes={k: dict(v) for k, v in self.nodes.items()},
            rels={k: dict(v) for k, v in self.rels.items()},
            node_rev=dict(self.node_rev),
            rel_rev=dict(self.rel_rev),
        )

    def checksums(self) -> dict[str, list[int]]:
        """Per label / relationship type: [count, sum(_rev)]. Mirrors the database aggregate."""
        sums: dict[str, list[int]] = {}
        for label in NODES:
            sums[f"node:{label}"] = [0, 0]
        for type_ in RELS:
            sums[f"rel:{type_}"] = [0, 0]
        for nid in self.nodes:
            label, _ = split_node_id(nid)
            bucket = sums.setdefault(f"node:{label}", [0, 0])
            bucket[0] += 1
            bucket[1] += int(self.node_rev.get(nid, 0))
        for ident, props in self.rels.items():
            bucket = sums.setdefault(f"rel:{props['_type']}", [0, 0])
            bucket[0] += 1
            bucket[1] += int(self.rel_rev.get(ident, 0))
        return sums

    def remove_node(self, nid: str, *, before_rev: int | None = None) -> None:
        """Drop a node and every incident relationship older than ``before_rev``."""
        self.nodes.pop(nid, None)
        self.node_rev.pop(nid, None)
        for ident in [i for i, p in self.rels.items() if p.get("_src") == nid or p.get("_dst") == nid]:
            if before_rev is not None and self.rel_rev.get(ident, 0) >= before_rev:
                continue
            self.rels.pop(ident, None)
            self.rel_rev.pop(ident, None)

    def to_json(self) -> dict[str, Any]:
        return {
            "nodes": {k: [v, self.node_rev.get(k, 0)] for k, v in sorted(self.nodes.items())},
            "rels": {k: [v, self.rel_rev.get(k, 0)] for k, v in sorted(self.rels.items())},
        }

    @classmethod
    def from_json(cls, raw: dict[str, Any]) -> Projection:
        proj = cls()
        for k, (props, rev) in (raw.get("nodes") or {}).items():
            proj.nodes[k] = dict(props)
            proj.node_rev[k] = int(rev)
        for k, (props, rev) in (raw.get("rels") or {}).items():
            proj.rels[k] = dict(props)
            proj.rel_rev[k] = int(rev)
        return proj


@dataclass
class Diff:
    upsert_nodes: list[str] = field(default_factory=list)
    delete_nodes: list[str] = field(default_factory=list)
    upsert_rels: list[str] = field(default_factory=list)
    delete_rels: list[str] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return not (self.upsert_nodes or self.delete_nodes or self.upsert_rels or self.delete_rels)


def diff(old: Projection, new: Projection) -> Diff:
    out = Diff()
    for nid, props in new.nodes.items():
        if old.nodes.get(nid) != props:
            out.upsert_nodes.append(nid)
    out.delete_nodes = [nid for nid in old.nodes if nid not in new.nodes]
    for ident, props in new.rels.items():
        if old.rels.get(ident) != props:
            out.upsert_rels.append(ident)
    out.delete_rels = [ident for ident in old.rels if ident not in new.rels]
    return out


def stamp(old: Projection, new: Projection, changes: Diff, rev: int) -> None:
    """Carry unchanged revisions forward and give every changed item ``rev``."""
    changed_nodes = set(changes.upsert_nodes)
    changed_rels = set(changes.upsert_rels)
    new.node_rev = {nid: rev if nid in changed_nodes else old.node_rev.get(nid, rev) for nid in new.nodes}
    new.rel_rev = {i: rev if i in changed_rels else old.rel_rev.get(i, rev) for i in new.rels}


class _Builder:
    def __init__(self) -> None:
        self.proj = Projection()
        self._implied: dict[str, list[dict[str, Any]]] = defaultdict(list)

    def node(self, label: str, key: Any, section: str, row: dict[str, Any]) -> None:
        spec = ontology.node_type(label)
        if key in (None, ""):
            raise ProjectionError(f"{label} row without key in {section}")
        nid = node_id(label, key)
        if nid in self.proj.nodes:
            raise ProjectionError(f"two rows own {nid}")
        props = _flatten(row)
        props[spec.key] = key
        props["_section"] = section
        props["_row"] = _dump(row)
        self.proj.nodes[nid] = props

    def implied(self, label: str, key: Any, props: dict[str, Any] | None = None) -> None:
        ontology.node_type(label)
        self._implied[node_id(label, key)].append({k: v for k, v in (props or {}).items() if v is not None})

    def rel(
        self,
        type_: str,
        src: tuple[str, Any],
        dst: tuple[str, Any],
        parts: Iterable[Any] = (),
        *,
        section: str | None = None,
        row: dict[str, Any] | None = None,
        meta: dict[str, Any] | None = None,
    ) -> None:
        spec = ontology.rel_type(type_)
        if not spec.allows(src[0], dst[0]):
            raise ProjectionError(f"{type_} not declared for {src[0]} -> {dst[0]}")
        if src[1] in (None, "") or dst[1] in (None, ""):
            return
        src_nid, dst_nid = node_id(*src), node_id(*dst)
        ident = _dump([type_, src_nid, dst_nid, *[str(p) if p is not None else "" for p in parts]])
        props: dict[str, Any] = {}
        if row is not None:
            props.update(_flatten(row))
            if isinstance(row.get("meta"), dict):
                for k, v in _flatten(row["meta"]).items():
                    props.setdefault(k, v)
            props["_section"] = section
            props["_row"] = _dump(row)
        props["evidence"] = ontology.evidence_for(type_, meta)
        props.update(_type=type_, _src=src_nid, _dst=dst_nid)
        if ident in self.proj.rels and self.proj.rels[ident] != {**props, "_ident": ident}:
            ident = _dump([type_, src_nid, dst_nid, *parts, hashlib.sha1(props.get("_row", "").encode()).hexdigest()[:12]])
        props["_ident"] = ident
        self.proj.rels[ident] = props
        self.implied(*src)
        self.implied(*dst)

    def finish(self) -> Projection:
        for nid, candidates in self._implied.items():
            if nid in self.proj.nodes:
                continue
            label, key = split_node_id(nid)
            merged: dict[str, Any] = {}
            for cand in sorted(candidates, key=_dump):
                merged.update(cand)
            merged[ontology.node_type(label).key] = key
            self.proj.nodes[nid] = _flatten(merged) | {ontology.node_type(label).key: key}
        return self.proj


def _data_edge_labels(row: dict[str, Any], datasets: set[str], groups: set[str]) -> tuple[str, str]:
    kind = row["kind"]
    meta = row.get("meta") or {}
    if kind == "STORED_ON":
        return "Dataset", "DataStore"
    if kind == "HOSTED_BY":
        return "DataStore", "Asset"
    if kind == "WRITES_TO":
        return "BackupJob", "DataStore"
    if kind == "BACKS_UP":
        dst = meta.get("dst_label") or ("Dataset" if row["dst_key"] in datasets else "Asset")
        return "BackupJob", dst
    if kind in ("CAN_READ", "CAN_WRITE"):
        src = meta.get("src_label") or ("IdentityGroup" if row["src_key"] in groups else "Account")
        return src, "Dataset"
    raise ProjectionError(f"undeclared data edge kind: {kind}")


def project(mem) -> Projection:
    from jarvis_oss.graph.persist import store_to_payload

    payload = store_to_payload(mem)
    b = _Builder()

    for row in payload["assets"]:
        b.node("Asset", row["uid"], "assets", row)
    for row in payload["asset_sources"]:
        b.node("AssetSource", row["key"], "asset_sources", row)
        b.rel("DESCRIBES", ("AssetSource", row["key"]), ("Asset", row["asset_uid"]))
    for row in payload["assertions"]:
        b.node("Assertion", row["uid"], "assertions", row)
        b.rel("ABOUT", ("Assertion", row["uid"]), ("Asset", row["asset_uid"]))
        b.rel("ASSERTS", ("AssetSource", row["asset_source_key"]), ("Assertion", row["uid"]))

    ords: dict[str, int] = defaultdict(int)
    for raw in payload["edges"]:
        kind = raw["kind"]
        target = ASSET_EDGE_TARGETS.get(kind)
        if target is None:
            raise ProjectionError(f"undeclared asset edge kind: {kind}")
        row = dict(raw, ord=ords[raw["asset_uid"]])
        ords[raw["asset_uid"]] += 1
        meta = row.get("meta") or {}
        parts: list[Any] = [row["source"]]
        if kind == "HAS_IP":
            parts.append(meta.get("first_seen"))
        if target == "Application":
            b.implied(target, row["target_key"], {"name": meta.get("name"), "version": meta.get("version")})
        elif target == "Service":
            b.implied(
                target,
                row["target_key"],
                {k: meta.get(k) for k in ("port", "proto", "product", "version")},
            )
        elif target == "Person":
            b.implied(target, row["target_key"], {"name": meta.get("name"), "email": meta.get("email")})
        b.rel(
            kind,
            ("Asset", row["asset_uid"]),
            (target, row["target_key"]),
            parts,
            section="edges",
            row=row,
            meta=meta,
        )
    for row in payload["conflicts"]:
        b.rel(
            "CONFLICTS_WITH",
            ("Assertion", row["left_uid"]),
            ("Assertion", row["right_uid"]),
            ["asset", row["asset_uid"]],
            section="conflicts",
            row=row,
        )
    for row in payload["risks"]:
        b.node("RiskScore", row["asset_uid"], "risks", row)
        b.rel("HAS_RISK", ("Asset", row["asset_uid"]), ("RiskScore", row["asset_uid"]))
    for left, right in payload["possible_duplicates"]:
        row = {"left": left, "right": right}
        b.rel("POSSIBLE_DUPLICATE", ("Asset", left), ("Asset", right), ["asset"], section="possible_duplicates", row=row)
    for row in payload["comm_with"]:
        dst_label = "Asset" if row["dst_kind"] == "asset" else "IpAddress"
        b.rel(
            "COMM_WITH",
            ("Asset", row["src_uid"]),
            (dst_label, row["dst_key"]),
            [row["source"], row["proto"], row["service"], row["dst_port"]],
            section="comm_with",
            row=row,
        )
    for row in payload["queried"]:
        b.rel(
            "QUERIED",
            ("Asset", row["asset_uid"]),
            ("DnsName", row["name"]),
            [row["source"]],
            section="queried",
            row=row,
        )
    for row in payload["signals"]:
        b.node("RiskSignal", row["uid"], "signals", row)
        if row.get("asset_uid"):
            b.rel("HAS_SIGNAL", ("Asset", row["asset_uid"]), ("RiskSignal", row["uid"]))
    for row in payload["occurrences"]:
        b.node("SignalOccurrence", row["uid"], "occurrences", row)
        b.rel("HAS_OCCURRENCE", ("RiskSignal", row["signal_uid"]), ("SignalOccurrence", row["uid"]))
    for row in payload["sentinels"]:
        b.node("SentinelScore", row["asset_uid"], "sentinels", row)
        b.rel("HAS_SENTINEL", ("Asset", row["asset_uid"]), ("SentinelScore", row["asset_uid"]))
    for row in payload["applied"]:
        b.node("AppliedRecord", row["id"], "applied", row)
    for row in payload["checkpoints"]:
        b.node("IngestCheckpoint", f"{row['source']}:{row['stream']}", "checkpoints", row)
    seen_unattributed: dict[str, int] = defaultdict(int)
    for ord_, raw in enumerate(payload["unattributed"]):
        digest = hashlib.sha1(_dump(raw).encode()).hexdigest()[:16]
        seen_unattributed[digest] += 1
        key = f"{digest}#{seen_unattributed[digest]}"
        b.node("Unattributed", key, "unattributed", dict(raw, ord=ord_))

    for row in payload["directories"]:
        b.node("Directory", row["key"], "directories", row)
    for row in payload["people"]:
        b.node("Person", row["key"], "people", row)
    for row in payload["accounts"]:
        b.node("Account", row["key"], "accounts", row)
    for row in payload["identity_groups"]:
        b.node("IdentityGroup", row["key"], "identity_groups", row)
    for row in payload["identity_apps"]:
        b.node("IdentityApp", row["key"], "identity_apps", row)
    for row in payload["identity_assertions"]:
        b.node("Assertion", row["uid"], "identity_assertions", row)
        label = "Person" if row.get("target_kind", "person") == "person" else "Account"
        b.rel("ABOUT", ("Assertion", row["uid"]), (label, row["target_key"]))
    for row in payload["identity_edges"]:
        endpoints = IDENTITY_EDGE_ENDPOINTS.get(row["kind"])
        if endpoints is None:
            raise ProjectionError(f"undeclared identity edge kind: {row['kind']}")
        b.rel(
            row["kind"],
            (endpoints[0], row["src_key"]),
            (endpoints[1], row["dst_key"]),
            [row["source"]],
            section="identity_edges",
            row=row,
            meta=row.get("meta"),
        )
    for row in payload["identity_conflicts"]:
        b.rel(
            "CONFLICTS_WITH",
            ("Assertion", row["left_uid"]),
            ("Assertion", row["right_uid"]),
            ["identity", row["target_key"]],
            section="identity_conflicts",
            row=row,
        )
    for row in payload["identity_scores"]:
        b.node("IdentityScore", row["person_key"], "identity_scores", row)
        b.rel("HAS_IDENTITY_SCORE", ("Person", row["person_key"]), ("IdentityScore", row["person_key"]))
    for left, right in payload["identity_possible_duplicates"]:
        row = {"left": left, "right": right}
        b.rel(
            "POSSIBLE_DUPLICATE",
            ("Person", left),
            ("Person", right),
            ["identity"],
            section="identity_possible_duplicates",
            row=row,
        )

    for row in payload["automation_hubs"]:
        b.node("AutomationHub", row["key"], "automation_hubs", row)
    for row in payload["areas"]:
        b.node("Area", row["key"], "areas", row)
    for row in payload["entities"]:
        b.node("Entity", row["key"], "entities", row)
    for row in payload["automations"]:
        b.node("Automation", row["key"], "automations", row)
    for row in payload["state_changes"]:
        b.node("StateChange", row["uid"], "state_changes", row)
    for row in payload["automation_edges"]:
        endpoints = AUTOMATION_EDGE_ENDPOINTS.get(row["kind"])
        if endpoints is None:
            raise ProjectionError(f"undeclared automation edge kind: {row['kind']}")
        b.rel(
            row["kind"],
            (endpoints[0], row["src_key"]),
            (endpoints[1], row["dst_key"]),
            [row["source"]],
            section="automation_edges",
            row=row,
            meta=row.get("meta"),
        )
    for row in payload["automation_scores"]:
        b.node("AutomationScore", row["asset_uid"], "automation_scores", row)
        b.rel("HAS_AUTOMATION_SCORE", ("Asset", row["asset_uid"]), ("AutomationScore", row["asset_uid"]))

    for row in payload["data_stores"]:
        b.node("DataStore", row["key"], "data_stores", row)
    for row in payload["datasets"]:
        b.node("Dataset", row["key"], "datasets", row)
    for row in payload["backup_jobs"]:
        b.node("BackupJob", row["key"], "backup_jobs", row)
    dataset_keys = {row["key"] for row in payload["datasets"]}
    group_keys = {row["key"] for row in payload["identity_groups"]}
    for row in payload["data_edges"]:
        src_label, dst_label = _data_edge_labels(row, dataset_keys, group_keys)
        b.rel(
            row["kind"],
            (src_label, row["src_key"]),
            (dst_label, row["dst_key"]),
            [row["source"]],
            section="data_edges",
            row=row,
            meta=row.get("meta"),
        )
    for row in payload["data_scores"]:
        b.node("DataScore", row["asset_uid"], "data_scores", row)
        b.rel("HAS_DATA_SCORE", ("Asset", row["asset_uid"]), ("DataScore", row["asset_uid"]))

    return b.finish()


_PAIR_SECTIONS = {"possible_duplicates", "identity_possible_duplicates"}


def to_payload(proj: Projection) -> dict[str, Any]:
    sections: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for props in list(proj.nodes.values()) + list(proj.rels.values()):
        section = props.get("_section")
        raw = props.get("_row")
        if section and raw is not None:
            sections[section].append(json.loads(raw))
    payload: dict[str, Any] = {}
    for section, rows in sections.items():
        if section == "edges":
            rows.sort(key=lambda r: (r["asset_uid"], int(r.get("ord", 0))))
        elif section == "unattributed":
            rows.sort(key=lambda r: int(r.get("ord", 0)))
        else:
            rows.sort(key=_dump)
        if section in _PAIR_SECTIONS:
            payload[section] = [[r["left"], r["right"]] for r in rows]
        else:
            payload[section] = rows
    return payload


def hydrate(proj: Projection):
    from jarvis_oss.graph.persist import payload_to_store

    return payload_to_store(to_payload(proj))
