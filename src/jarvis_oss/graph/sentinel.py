"""Sentinel behavioral risk — independent of discovery coverage."""

from __future__ import annotations

from datetime import datetime, timezone

from jarvis_oss.graph.models import SentinelScore, utcnow
from jarvis_oss.graph.store import GraphStore, InMemoryStore, CypherStore

STANDARD_PORTS = {53, 80, 443}


def _mem(store: GraphStore) -> InMemoryStore:
    if isinstance(store, CypherStore):
        return store._memory
    return store  # type: ignore[return-value]


def compute_sentinel(store: GraphStore, asset_uid: str, *, now: datetime | None = None) -> SentinelScore:
    now = now or utcnow()
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    mem = _mem(store)
    uid = mem.resolve_uid(asset_uid)
    assertions = mem.assertions_for(uid)
    kinds = {a.value.casefold() for a in assertions if a.field == "kind" and not a.stale}
    edges = mem.edges_for(uid)
    signals = mem.signals_for(uid, include_closed=False)
    comms = mem.comm_for(uid)

    score = 0
    reasons: list[str] = []

    high = [s for s in signals if s.high_severity]
    if high:
        score += min(60, 20 * len(high))
        reasons.append("high_severity_signal")

    if "observed_host" in kinds:
        score += 20
        reasons.append("unmanaged_talker")

    unusual = False
    for comm in comms:
        if comm.src_uid != uid:
            continue
        if comm.dst_kind == "ip" and comm.dst_port not in STANDARD_PORTS:
            unusual = True
            break
    if unusual:
        score += 10
        reasons.append("unusual_egress")

    has_owner = any(e.kind == "ASSIGNED_TO" and not e.stale for e in edges)
    if signals and not has_owner:
        score += 10
        reasons.append("unowned_alerted")

    return SentinelScore(score=min(100, score), reasons=reasons, computed_at=now)
