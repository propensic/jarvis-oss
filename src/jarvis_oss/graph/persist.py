"""Optional JSON persistence for the in-memory store (local CLI without Neo4j)."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from jarvis_oss.graph.models import (
    Assertion,
    Asset,
    AssetSource,
    ConflictPair,
    EdgeFact,
    RiskScore,
)
from jarvis_oss.graph.store import InMemoryStore


def _dt(value: datetime) -> str:
    return value.isoformat()


def _parse_dt(value: str) -> datetime:
    return datetime.fromisoformat(value)


def dump_store(store: InMemoryStore, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload: dict[str, Any] = {
        "assets": [
            {"uid": a.uid, "display_name": a.display_name, "created_at": _dt(a.created_at)}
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
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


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
        store._index_assertion(assertion)
    for row in payload.get("edges", []):
        edge = EdgeFact(
            kind=row["kind"],
            target_key=row["target_key"],
            source=row["source"],
            observed_at=_parse_dt(row["observed_at"]),
            stale=bool(row.get("stale")),
            meta=row.get("meta") or {},
        )
        store.edges[row["asset_uid"]].append(edge)
        if edge.kind == "HAS_IP" and not edge.stale:
            store._ip_index[edge.target_key].add(row["asset_uid"])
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
    return store
