"""Lossless payload codec for the working set, plus JSON persistence for the memory backend."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator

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
    BackupJob,
    CommWith,
    ConflictPair,
    DataEdge,
    DataScore,
    Dataset,
    DataStore,
    Directory,
    EdgeFact,
    Entity,
    StateChange,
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
    Unattributed,
    parse_event_time,
)
from jarvis_oss.graph.store import InMemoryStore


def _dt(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.isoformat()


def _parse_dt(value: str | None) -> datetime:
    if not value:
        from jarvis_oss.graph.models import utcnow

        return utcnow()
    return parse_event_time(value)


def _opt_dt(value: str | None) -> datetime | None:
    return parse_event_time(value) if value else None


def store_to_payload(store: InMemoryStore) -> dict[str, Any]:
    """Lossless, JSON-safe sections of the working set. The projection is built from these rows."""
    payload: dict[str, Any] = {
        "assets": [
            {
                "uid": a.uid,
                "display_name": a.display_name,
                "created_at": _dt(a.created_at),
                "merged_into": a.merged_into,
            }
            for a in store.assets.values()
        ],
        "asset_sources": [
            {
                "key": s.key,
                "source": s.source,
                "source_id": s.source_id,
                "asset_uid": s.asset_uid,
                "last_seen": _dt(s.last_seen),
                "stale": s.stale,
            }
            for s in store.asset_sources.values()
        ],
        "assertions": [
            {
                "uid": a.uid,
                "field": a.field,
                "value": a.value,
                "source": a.source,
                "asset_uid": a.asset_uid,
                "asset_source_key": a.asset_source_key,
                "observed_at": _dt(a.observed_at),
                "stale": a.stale,
            }
            for a in store.assertions.values()
        ],
        "edges": [
            {
                "asset_uid": asset_uid,
                "kind": e.kind,
                "target_key": e.target_key,
                "source": e.source,
                "observed_at": _dt(e.observed_at),
                "stale": e.stale,
                "meta": e.meta,
            }
            for asset_uid, edges in store.edges.items()
            for e in edges
        ],
        "conflicts": [
            {
                "asset_uid": asset_uid,
                "left_uid": c.left_uid,
                "right_uid": c.right_uid,
                "field": c.field,
            }
            for asset_uid, pairs in store.conflicts.items()
            for c in pairs
        ],
        "risks": [
            {
                "asset_uid": asset_uid,
                "score": r.score,
                "reasons": r.reasons,
                "computed_at": _dt(r.computed_at),
            }
            for asset_uid, r in store.risks.items()
        ],
        "possible_duplicates": [list(pair) for pair in store.possible_duplicates],
        "comm_with": [
            {
                "src_uid": c.src_uid,
                "dst_key": c.dst_key,
                "dst_kind": c.dst_kind,
                "proto": c.proto,
                "service": c.service,
                "dst_port": c.dst_port,
                "source": c.source,
                "conn_count": c.conn_count,
                "bytes_orig": c.bytes_orig,
                "bytes_resp": c.bytes_resp,
                "first_seen": _dt(c.first_seen),
                "last_seen": _dt(c.last_seen),
                "evidence": c.evidence,
            }
            for c in store.comm_with.values()
        ],
        "queried": [
            {
                "asset_uid": q.asset_uid,
                "name": q.name,
                "source": q.source,
                "count": q.count,
                "first_seen": _dt(q.first_seen),
                "last_seen": _dt(q.last_seen),
            }
            for q in store.queried.values()
        ],
        "signals": [
            {
                "uid": s.uid,
                "source": s.source,
                "status": s.status,
                "opened_at": _dt(s.opened_at),
                "last_seen": _dt(s.last_seen),
                "title": s.title,
                "severity": s.severity,
                "high_severity": s.high_severity,
                "resolved_at": _dt(s.resolved_at),
                "expired_at": _dt(s.expired_at),
                "asset_uid": s.asset_uid,
                "meta": s.meta,
            }
            for s in store.signals.values()
        ],
        "occurrences": [
            {
                "uid": o.uid,
                "signal_uid": o.signal_uid,
                "source": o.source,
                "status": o.status,
                "observed_at": _dt(o.observed_at),
                "title": o.title,
                "meta": o.meta,
            }
            for o in store.occurrences.values()
        ],
        "sentinels": [
            {
                "asset_uid": asset_uid,
                "score": s.score,
                "reasons": s.reasons,
                "computed_at": _dt(s.computed_at),
            }
            for asset_uid, s in store.sentinels.items()
        ],
        "applied": [
            {"id": r.id, "source": r.source, "event_time": _dt(r.event_time)}
            for r in store.applied.values()
        ],
        "checkpoints": [
            {
                "source": c.source,
                "stream": c.stream,
                "path": c.path,
                "inode": c.inode,
                "offset": c.offset,
                "last_event_ts": _dt(c.last_event_ts),
                "cursor": c.cursor,
                "last_id": c.last_id,
            }
            for c in store.checkpoints.values()
        ],
        "unattributed": [
            {
                "record_id": u.record_id,
                "ip": u.ip,
                "reason": u.reason,
                "observed_at": _dt(u.observed_at),
                "source": u.source,
            }
            for u in store.unattributed
        ],
        "directories": [
            {"key": d.key, "source": d.source, "name": d.name}
            for d in store.directories.values()
        ],
        "people": [
            {
                "key": p.key,
                "display_name": p.display_name,
                "merged_into": p.merged_into,
                "created_at": _dt(p.created_at),
            }
            for p in store.people.values()
        ],
        "accounts": [
            {
                "key": a.key,
                "source": a.source,
                "directory_key": a.directory_key,
                "account_id": a.account_id,
                "is_federated": a.is_federated,
                "provider": a.provider,
                "last_seen": _dt(a.last_seen),
                "stale": a.stale,
            }
            for a in store.accounts.values()
        ],
        "identity_groups": [
            {
                "key": g.key,
                "source": g.source,
                "directory_key": g.directory_key,
                "name": g.name,
            }
            for g in store.identity_groups.values()
        ],
        "identity_apps": [
            {
                "key": a.key,
                "source": a.source,
                "directory_key": a.directory_key,
                "name": a.name,
                "url": a.url,
                "access_model": a.access_model,
                "enabled": a.enabled,
            }
            for a in store.identity_apps.values()
        ],
        "identity_assertions": [
            {
                "uid": a.uid,
                "field": a.field,
                "value": a.value,
                "source": a.source,
                "target_key": a.asset_uid,
                "target_kind": store.identity_assertion_kinds.get(a.uid, "person"),
                "asset_source_key": a.asset_source_key,
                "observed_at": _dt(a.observed_at),
                "stale": a.stale,
            }
            for a in store.identity_assertions.values()
        ],
        "identity_edges": [
            {
                "kind": e.kind,
                "src_key": e.src_key,
                "dst_key": e.dst_key,
                "source": e.source,
                "observed_at": _dt(e.observed_at),
                "stale": e.stale,
                "meta": e.meta,
            }
            for e in store.identity_edges.values()
        ],
        "identity_conflicts": [
            {
                "target_key": target_key,
                "left_uid": c.left_uid,
                "right_uid": c.right_uid,
                "field": c.field,
            }
            for target_key, pairs in store.identity_conflicts.items()
            for c in pairs
        ],
        "identity_scores": [
            {
                "person_key": s.person_key,
                "score": s.score,
                "reasons": s.reasons,
                "computed_at": _dt(s.computed_at),
            }
            for s in store.identity_scores.values()
        ],
        "identity_possible_duplicates": [list(pair) for pair in store.identity_possible_duplicates],
        "automation_hubs": [
            {
                "key": h.key,
                "source": h.source,
                "instance": h.instance,
                "url": h.url,
                "name": h.name,
                "last_seen": _dt(h.last_seen),
                "stale": h.stale,
            }
            for h in store.automation_hubs.values()
        ],
        "areas": [
            {
                "key": a.key,
                "source": a.source,
                "hub_key": a.hub_key,
                "area_id": a.area_id,
                "name": a.name,
                "stale": a.stale,
            }
            for a in store.areas.values()
        ],
        "entities": [
            {
                "key": e.key,
                "source": e.source,
                "hub_key": e.hub_key,
                "entity_id": e.entity_id,
                "domain": e.domain,
                "name": e.name,
                "device_class": e.device_class,
                "unit": e.unit,
                "state": e.state,
                "last_changed": _dt(e.last_changed),
                "available": e.available,
                "last_seen": _dt(e.last_seen),
                "stale": e.stale,
                "meta": e.meta,
            }
            for e in store.entities.values()
        ],
        "automations": [
            {
                "key": a.key,
                "source": a.source,
                "hub_key": a.hub_key,
                "automation_id": a.automation_id,
                "name": a.name,
                "enabled": a.enabled,
                "mode": a.mode,
                "unresolved_refs": a.unresolved_refs,
                "last_seen": _dt(a.last_seen),
                "stale": a.stale,
                "meta": a.meta,
            }
            for a in store.automations.values()
        ],
        "automation_edges": [
            {
                "kind": e.kind,
                "src_key": e.src_key,
                "dst_key": e.dst_key,
                "source": e.source,
                "observed_at": _dt(e.observed_at),
                "stale": e.stale,
                "meta": e.meta,
            }
            for e in store.automation_edges.values()
        ],
        "state_changes": [
            {
                "uid": c.uid,
                "entity_key": c.entity_key,
                "source": c.source,
                "from_state": c.from_state,
                "to_state": c.to_state,
                "at": _dt(c.at),
            }
            for c in store.state_changes.values()
        ],
        "automation_scores": [
            {
                "asset_uid": s.asset_uid,
                "score": s.score,
                "reasons": s.reasons,
                "computed_at": _dt(s.computed_at),
            }
            for s in store.automation_scores.values()
        ],
        "data_stores": [
            {
                "key": s.key,
                "source": s.source,
                "instance": s.instance,
                "name": s.name,
                "kind": s.kind,
                "host": s.host,
                "encrypted": s.encrypted,
                "last_seen": _dt(s.last_seen),
                "stale": s.stale,
                "meta": s.meta,
            }
            for s in store.data_stores.values()
        ],
        "datasets": [
            {
                "key": d.key,
                "source": d.source,
                "store_key": d.store_key,
                "name": d.name,
                "path": d.path,
                "public": d.public,
                "encrypted": d.encrypted,
                "last_seen": _dt(d.last_seen),
                "stale": d.stale,
                "meta": d.meta,
            }
            for d in store.datasets.values()
        ],
        "backup_jobs": [
            {
                "key": j.key,
                "source": j.source,
                "instance": j.instance,
                "name": j.name,
                "host": j.host,
                "paths": list(j.paths),
                "status": j.status,
                "last_success_at": _dt(j.last_success_at),
                "last_snapshot_at": _dt(j.last_snapshot_at),
                "first_snapshot_at": _dt(j.first_snapshot_at),
                "snapshot_count": j.snapshot_count,
                "last_seen": _dt(j.last_seen),
                "stale": j.stale,
                "meta": j.meta,
            }
            for j in store.backup_jobs.values()
        ],
        "data_edges": [
            {
                "kind": e.kind,
                "src_key": e.src_key,
                "dst_key": e.dst_key,
                "source": e.source,
                "observed_at": _dt(e.observed_at),
                "stale": e.stale,
                "meta": e.meta,
            }
            for e in store.data_edges.values()
        ],
        "data_scores": [
            {
                "asset_uid": s.asset_uid,
                "score": s.score,
                "reasons": s.reasons,
                "computed_at": _dt(s.computed_at),
            }
            for s in store.data_scores.values()
        ],
    }
    return payload


def dump_store(store: InMemoryStore, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = store_to_payload(store)
    payload["revision"] = store.revision
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def load_store(path: Path) -> InMemoryStore:
    if not path.exists():
        return InMemoryStore()
    payload = json.loads(path.read_text(encoding="utf-8"))
    store = payload_to_store(payload)
    store.revision = int(payload.get("revision") or 0)
    return store


def read_revision(path: Path) -> int:
    if not path.exists():
        return 0
    try:
        return int(json.loads(path.read_text(encoding="utf-8")).get("revision") or 0)
    except (ValueError, OSError):
        return 0


@contextmanager
def graph_lock(path: Path) -> Iterator[None]:
    """Exclusive advisory lock so two CLI processes never interleave on one graph.json."""
    lock_path = path.with_suffix(path.suffix + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "a+") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _payload_digest(store: InMemoryStore) -> str:
    raw = json.dumps(store_to_payload(store), sort_keys=True, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class FileGraphStore(InMemoryStore):
    """Memory backend for one CLI process.

    Holds the graph lock from open() until close(), so two processes never interleave, and
    save() only writes when the on-disk revision still equals the revision it loaded.
    """

    @classmethod
    def open(cls, path: Path) -> "FileGraphStore":
        lock = graph_lock(path)
        lock.__enter__()
        try:
            loaded = load_store(path)
        except BaseException:
            lock.__exit__(None, None, None)
            raise
        store = cls.__new__(cls)
        store.__dict__.update(loaded.__dict__)
        store._path = path
        store._lock_cm = lock
        store._base_rev = loaded.revision
        store._digest = _payload_digest(loaded)
        return store

    def save(self) -> bool:
        from jarvis_oss.graph.sync import StaleView

        on_disk = read_revision(self._path)
        if on_disk != self._base_rev:
            raise StaleView(self._base_rev, on_disk)
        digest = _payload_digest(self)
        if digest == self._digest and self._path.exists():
            return False
        self.revision = self._base_rev + 1
        dump_store(self, self._path)
        self._base_rev = self.revision
        self._digest = digest
        return True

    def close(self) -> None:
        lock = self.__dict__.pop("_lock_cm", None)
        if lock is not None:
            lock.__exit__(None, None, None)


def payload_to_store(payload: dict[str, Any]) -> InMemoryStore:
    store = InMemoryStore()
    for row in payload.get("assets", []):
        store.assets[row["uid"]] = Asset(
            uid=row["uid"],
            display_name=row.get("display_name"),
            created_at=_parse_dt(row["created_at"]),
            merged_into=row.get("merged_into"),
        )
    for row in payload.get("asset_sources", []):
        store.asset_sources[row["key"]] = AssetSource(
            key=row["key"],
            source=row["source"],
            source_id=row["source_id"],
            asset_uid=row["asset_uid"],
            last_seen=_parse_dt(row["last_seen"]),
            stale=bool(row.get("stale")),
        )
    for row in payload.get("assertions", []):
        assertion = Assertion(
            uid=row["uid"],
            field=row["field"],
            value=row["value"],
            source=row["source"],
            asset_uid=row["asset_uid"],
            asset_source_key=row["asset_source_key"],
            observed_at=_parse_dt(row["observed_at"]),
            stale=bool(row.get("stale")),
        )
        store.assertions[assertion.uid] = assertion
    for row in payload.get("edges", []):
        meta = row.get("meta") or {}
        edge = EdgeFact(
            kind=row["kind"],
            target_key=row["target_key"],
            source=row["source"],
            observed_at=_parse_dt(row["observed_at"]),
            stale=bool(row.get("stale")),
            meta=meta,
        )
        if edge.kind == "HAS_IP":
            store._ensure_has_ip_meta(edge)
        store.edges[row["asset_uid"]].append(edge)
    for row in payload.get("conflicts", []):
        store.conflicts[row["asset_uid"]].append(
            ConflictPair(left_uid=row["left_uid"], right_uid=row["right_uid"], field=row["field"])
        )
    for row in payload.get("risks", []):
        store.risks[row["asset_uid"]] = RiskScore(
            score=row["score"],
            reasons=list(row.get("reasons") or []),
            computed_at=_parse_dt(row["computed_at"]),
        )
    for pair in payload.get("possible_duplicates", []):
        store.possible_duplicates.add(tuple(sorted(pair)))
    for row in payload.get("comm_with", []):
        comm = CommWith(
            src_uid=row["src_uid"],
            dst_key=row["dst_key"],
            dst_kind=row["dst_kind"],
            proto=row["proto"],
            service=row.get("service") or "",
            dst_port=int(row.get("dst_port") or 0),
            source=row["source"],
            conn_count=int(row.get("conn_count") or 0),
            bytes_orig=int(row.get("bytes_orig") or 0),
            bytes_resp=int(row.get("bytes_resp") or 0),
            first_seen=_parse_dt(row["first_seen"]),
            last_seen=_parse_dt(row["last_seen"]),
            evidence=list(row.get("evidence") or []),
        )
        store.comm_with[comm.key] = comm
    for row in payload.get("queried", []):
        q = QueriedName(
            asset_uid=row["asset_uid"],
            name=row["name"],
            source=row["source"],
            count=int(row.get("count") or 0),
            first_seen=_parse_dt(row["first_seen"]),
            last_seen=_parse_dt(row["last_seen"]),
        )
        store.queried[q.key] = q
    for row in payload.get("signals", []):
        store.signals[row["uid"]] = RiskSignal(
            uid=row["uid"],
            source=row["source"],
            status=row.get("status") or "open",
            opened_at=_parse_dt(row["opened_at"]),
            last_seen=_parse_dt(row["last_seen"]),
            title=row.get("title"),
            severity=row.get("severity"),
            high_severity=bool(row.get("high_severity")),
            resolved_at=_parse_dt(row["resolved_at"]) if row.get("resolved_at") else None,
            expired_at=_parse_dt(row["expired_at"]) if row.get("expired_at") else None,
            asset_uid=row.get("asset_uid"),
            meta=row.get("meta") or {},
        )
    for row in payload.get("occurrences", []):
        store.occurrences[row["uid"]] = SignalOccurrence(
            uid=row["uid"],
            signal_uid=row["signal_uid"],
            source=row["source"],
            status=row.get("status") or "open",
            observed_at=_parse_dt(row["observed_at"]),
            title=row.get("title"),
            meta=row.get("meta") or {},
        )
    for row in payload.get("sentinels", []):
        store.sentinels[row["asset_uid"]] = SentinelScore(
            score=row["score"],
            reasons=list(row.get("reasons") or []),
            computed_at=_parse_dt(row["computed_at"]),
        )
    for row in payload.get("applied", []):
        store.applied[row["id"]] = AppliedRecord(
            id=row["id"],
            source=row["source"],
            event_time=_parse_dt(row["event_time"]),
        )
    for row in payload.get("checkpoints", []):
        ckpt = IngestCheckpoint(
            source=row["source"],
            stream=row["stream"],
            path=row.get("path"),
            inode=row.get("inode"),
            offset=row.get("offset"),
            last_event_ts=_parse_dt(row["last_event_ts"]) if row.get("last_event_ts") else None,
            cursor=row.get("cursor"),
            last_id=row.get("last_id"),
        )
        store.checkpoints[ckpt.key] = ckpt
    for row in payload.get("unattributed", []):
        store.unattributed.append(
            Unattributed(
                record_id=row["record_id"],
                ip=row["ip"],
                reason=row["reason"],
                observed_at=_parse_dt(row["observed_at"]),
                source=row["source"],
            )
        )
    for row in payload.get("directories", []):
        store.directories[row["key"]] = Directory(
            key=row["key"],
            source=row["source"],
            name=row.get("name"),
        )
    for row in payload.get("people", []):
        store.people[row["key"]] = Person(
            key=row["key"],
            display_name=row.get("display_name"),
            merged_into=row.get("merged_into"),
            created_at=_parse_dt(row.get("created_at")),
        )
    for row in payload.get("accounts", []):
        store.accounts[row["key"]] = Account(
            key=row["key"],
            source=row["source"],
            directory_key=row.get("directory_key"),
            account_id=row.get("account_id") or "",
            is_federated=bool(row.get("is_federated")),
            provider=row.get("provider"),
            last_seen=_parse_dt(row.get("last_seen")),
            stale=bool(row.get("stale")),
        )
    for row in payload.get("identity_groups", []):
        store.identity_groups[row["key"]] = IdentityGroup(
            key=row["key"],
            source=row["source"],
            directory_key=row.get("directory_key") or "",
            name=row.get("name") or "",
        )
    for row in payload.get("identity_apps", []):
        store.identity_apps[row["key"]] = IdentityApp(
            key=row["key"],
            source=row["source"],
            directory_key=row.get("directory_key") or "",
            name=row.get("name") or "",
            url=row.get("url"),
            access_model=row.get("access_model") or "restricted",
            enabled=bool(row.get("enabled", True)),
        )
    for row in payload.get("identity_assertions", []):
        uid = row["uid"]
        store.identity_assertions[uid] = Assertion(
            uid=uid,
            field=row["field"],
            value=row["value"],
            source=row["source"],
            asset_uid=row["target_key"],
            asset_source_key=row.get("asset_source_key") or "",
            observed_at=_parse_dt(row.get("observed_at")),
            stale=bool(row.get("stale")),
        )
        store.identity_assertion_kinds[uid] = row.get("target_kind") or "person"
    for row in payload.get("identity_edges", []):
        edge = IdentityEdge(
            kind=row["kind"],
            src_key=row["src_key"],
            dst_key=row["dst_key"],
            source=row["source"],
            observed_at=_parse_dt(row.get("observed_at")),
            stale=bool(row.get("stale")),
            meta=row.get("meta") or {},
        )
        store.identity_edges[edge.key] = edge
    for row in payload.get("identity_conflicts", []):
        store.identity_conflicts[row["target_key"]].append(
            ConflictPair(
                left_uid=row["left_uid"],
                right_uid=row["right_uid"],
                field=row["field"],
            )
        )
    for row in payload.get("identity_scores", []):
        store.identity_scores[row["person_key"]] = IdentityScore(
            person_key=row["person_key"],
            score=int(row["score"]),
            reasons=list(row.get("reasons") or []),
            computed_at=_parse_dt(row.get("computed_at")),
        )
    for pair in payload.get("identity_possible_duplicates", []):
        store.identity_possible_duplicates.add(tuple(sorted(pair)))
    for row in payload.get("automation_hubs", []):
        store.automation_hubs[row["key"]] = AutomationHub(
            key=row["key"],
            source=row["source"],
            instance=row.get("instance") or "",
            url=row.get("url"),
            name=row.get("name"),
            last_seen=_parse_dt(row.get("last_seen")),
            stale=bool(row.get("stale")),
        )
    for row in payload.get("areas", []):
        store.areas[row["key"]] = Area(
            key=row["key"],
            source=row["source"],
            hub_key=row.get("hub_key") or "",
            area_id=row.get("area_id") or "",
            name=row.get("name"),
            stale=bool(row.get("stale")),
        )
    for row in payload.get("entities", []):
        store.entities[row["key"]] = Entity(
            key=row["key"],
            source=row["source"],
            hub_key=row.get("hub_key") or "",
            entity_id=row.get("entity_id") or "",
            domain=row.get("domain") or "",
            name=row.get("name"),
            device_class=row.get("device_class"),
            unit=row.get("unit"),
            state=row.get("state"),
            last_changed=_parse_dt(row["last_changed"]) if row.get("last_changed") else None,
            available=bool(row.get("available", True)),
            last_seen=_parse_dt(row.get("last_seen")),
            stale=bool(row.get("stale")),
            meta=row.get("meta") or {},
        )
    for row in payload.get("automations", []):
        store.automations[row["key"]] = Automation(
            key=row["key"],
            source=row["source"],
            hub_key=row.get("hub_key") or "",
            automation_id=row.get("automation_id") or "",
            name=row.get("name"),
            enabled=bool(row.get("enabled", True)),
            mode=row.get("mode"),
            unresolved_refs=int(row.get("unresolved_refs") or 0),
            last_seen=_parse_dt(row.get("last_seen")),
            stale=bool(row.get("stale")),
            meta=row.get("meta") or {},
        )
    for row in payload.get("automation_edges", []):
        edge = AutomationEdge(
            kind=row["kind"],
            src_key=row["src_key"],
            dst_key=row["dst_key"],
            source=row["source"],
            observed_at=_parse_dt(row.get("observed_at")),
            stale=bool(row.get("stale")),
            meta=row.get("meta") or {},
        )
        store.automation_edges[edge.key] = edge
    for row in payload.get("state_changes", []):
        store.state_changes[row["uid"]] = StateChange(
            uid=row["uid"],
            entity_key=row["entity_key"],
            source=row["source"],
            from_state=row.get("from_state"),
            to_state=row.get("to_state"),
            at=_parse_dt(row.get("at")),
        )
    for row in payload.get("automation_scores", []):
        store.automation_scores[row["asset_uid"]] = AutomationScore(
            asset_uid=row["asset_uid"],
            score=int(row["score"]),
            reasons=list(row.get("reasons") or []),
            computed_at=_parse_dt(row.get("computed_at")),
        )
    for row in payload.get("data_stores", []):
        store.data_stores[row["key"]] = DataStore(
            key=row["key"],
            source=row["source"],
            instance=row.get("instance") or "",
            name=row.get("name"),
            kind=row.get("kind") or "volume",
            host=row.get("host"),
            encrypted=row.get("encrypted"),
            last_seen=_parse_dt(row.get("last_seen")),
            stale=bool(row.get("stale")),
            meta=row.get("meta") or {},
        )
    for row in payload.get("datasets", []):
        store.datasets[row["key"]] = Dataset(
            key=row["key"],
            source=row["source"],
            store_key=row.get("store_key"),
            name=row.get("name"),
            path=row.get("path"),
            public=bool(row.get("public")),
            encrypted=row.get("encrypted"),
            last_seen=_parse_dt(row.get("last_seen")),
            stale=bool(row.get("stale")),
            meta=row.get("meta") or {},
        )
    for row in payload.get("backup_jobs", []):
        store.backup_jobs[row["key"]] = BackupJob(
            key=row["key"],
            source=row["source"],
            instance=row.get("instance") or "",
            name=row.get("name"),
            host=row.get("host"),
            paths=list(row.get("paths") or []),
            status=row.get("status") or "unknown",
            last_success_at=_opt_dt(row.get("last_success_at")),
            last_snapshot_at=_opt_dt(row.get("last_snapshot_at")),
            first_snapshot_at=_opt_dt(row.get("first_snapshot_at")),
            snapshot_count=int(row.get("snapshot_count") or 0),
            last_seen=_parse_dt(row.get("last_seen")),
            stale=bool(row.get("stale")),
            meta=row.get("meta") or {},
        )
    for row in payload.get("data_edges", []):
        edge = DataEdge(
            kind=row["kind"],
            src_key=row["src_key"],
            dst_key=row["dst_key"],
            source=row["source"],
            observed_at=_parse_dt(row.get("observed_at")),
            stale=bool(row.get("stale")),
            meta=row.get("meta") or {},
        )
        store.data_edges[edge.key] = edge
    for row in payload.get("data_scores", []):
        store.data_scores[row["asset_uid"]] = DataScore(
            asset_uid=row["asset_uid"],
            score=int(row["score"]),
            reasons=list(row.get("reasons") or []),
            computed_at=_parse_dt(row.get("computed_at")),
        )
    store.hydrate_people_from_edges()
    store._rebuild_indexes()
    return store
