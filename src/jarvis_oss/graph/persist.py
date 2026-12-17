"""Optional JSON persistence for the in-memory store (local CLI without Neo4j)."""

from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any

from jarvis_oss.graph.models import (
    AppliedRecord,
    Assertion,
    Asset,
    AssetSource,
    CommWith,
    ConflictPair,
    EdgeFact,
    IngestCheckpoint,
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


def dump_store(store: InMemoryStore, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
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
    }
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def load_store(path: Path) -> InMemoryStore:
    store = InMemoryStore()
    if not path.exists():
        return store
    payload = json.loads(path.read_text(encoding="utf-8"))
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
    store._rebuild_indexes()
    return store
