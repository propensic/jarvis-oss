"""Data domain merge: DataSnapshot -> DataChangeSet (pure), plus apply + DataScore.

Joins are literal only:
- a source's own volumes / attached targets are HOSTED_BY its host Asset (``asserted``);
- other hosts (restic repository, backed-up machines) join an Asset only on an EXACT,
  case-folded hostname match against live ``name`` assertions (``derived:exact_hostname``);
- ACL edges point at the Account / IdentityGroup the same source reported (``asserted``).
Anything a re-sync no longer reports is marked stale, never deleted.
"""

from __future__ import annotations

from datetime import datetime
from typing import Iterable

from jarvis_oss.graph.data_risk import compute_data
from jarvis_oss.graph.identity_merge import _asset_hostname_map, apply_identity_observations
from jarvis_oss.graph.merge import apply_observations
from jarvis_oss.graph.models import (
    BackupJob,
    DataChangeSet,
    DataEdge,
    Dataset,
    DataSnapshot,
    DataStore,
    ensure_aware,
    normalize_key,
)
from jarvis_oss.graph.store import GraphStore, InMemoryStore, working_memory

ASSERTED = "asserted"
EXACT_HOSTNAME = "derived:exact_hostname"


def _host_uid(mem: InMemoryStore, snap: DataSnapshot) -> str | None:
    if snap.host_observation is None:
        return None
    source = mem.get_asset_source(snap.host_observation.asset_source_key)
    return mem.resolve_uid(source.asset_uid) if source else None


def _edge(kind: str, src: str, dst: str, snap: DataSnapshot, at: datetime, **meta) -> DataEdge:
    return DataEdge(kind=kind, src_key=src, dst_key=dst, source=snap.source, observed_at=at, meta=dict(meta))


def merge_data_snapshot(store: GraphStore, snap: DataSnapshot) -> DataChangeSet:
    mem = working_memory(store)
    at = ensure_aware(snap.observed_at)
    cs = DataChangeSet()
    host_uid = _host_uid(mem, snap)
    hostnames = _asset_hostname_map(store)

    def by_hostname(name: str | None) -> str | None:
        norm = normalize_key(name)
        return mem.resolve_uid(hostnames[norm]) if norm and norm in hostnames else None

    for ref in snap.stores:
        key = snap.key(ref.store_id)
        cs.stores.append(
            DataStore(
                key=key,
                source=snap.source,
                instance=snap.instance,
                name=ref.name,
                kind=ref.kind,
                host=ref.host,
                encrypted=ref.encrypted,
                last_seen=at,
            )
        )
        if ref.local and host_uid:
            cs.edges.append(_edge("HOSTED_BY", key, host_uid, snap, at, evidence=ASSERTED))
            cs.touched_asset_uids.add(host_uid)
        elif (target := by_hostname(ref.host)) is not None:
            cs.edges.append(_edge("HOSTED_BY", key, target, snap, at, evidence=EXACT_HOSTNAME, hostname=ref.host))
            cs.touched_asset_uids.add(target)

    for ref in snap.datasets:
        key = snap.key(ref.dataset_id)
        store_key = snap.key(ref.store_id) if ref.store_id else None
        unresolved = 0
        for kind, principals in (("CAN_READ", ref.readers), ("CAN_WRITE", ref.writers)):
            for principal in principals:
                pkey = snap.key(principal.principal_id)
                if principal.kind == "group" and pkey in mem.identity_groups:
                    cs.edges.append(_edge(kind, pkey, key, snap, at, src_label="IdentityGroup"))
                elif principal.kind == "user" and pkey in mem.accounts:
                    cs.edges.append(_edge(kind, pkey, key, snap, at, src_label="Account"))
                else:
                    unresolved += 1
        cs.datasets.append(
            Dataset(
                key=key,
                source=snap.source,
                store_key=store_key,
                name=ref.name,
                path=ref.path,
                public=ref.public,
                encrypted=ref.encrypted,
                last_seen=at,
                meta={"unresolved_principals": unresolved} if unresolved else {},
            )
        )
        if store_key:
            cs.edges.append(_edge("STORED_ON", key, store_key, snap, at))

    for ref in snap.jobs:
        key = snap.key(ref.job_id)
        cs.jobs.append(
            BackupJob(
                key=key,
                source=snap.source,
                instance=snap.instance,
                name=ref.name,
                host=ref.host,
                paths=list(ref.paths),
                status=ref.status,
                last_success_at=ref.last_success_at,
                last_snapshot_at=ref.last_snapshot_at,
                first_snapshot_at=ref.first_snapshot_at,
                snapshot_count=ref.snapshot_count,
                last_seen=at,
            )
        )
        if ref.store_id:
            cs.edges.append(_edge("WRITES_TO", key, snap.key(ref.store_id), snap, at))
        if ref.dataset_ids:
            for dataset_id in ref.dataset_ids:
                cs.edges.append(_edge("BACKS_UP", key, snap.key(dataset_id), snap, at, evidence=ASSERTED, dst_label="Dataset"))
        elif (target := by_hostname(ref.host)) is not None:
            cs.edges.append(
                _edge("BACKS_UP", key, target, snap, at, evidence=EXACT_HOSTNAME, dst_label="Asset", hostname=ref.host)
            )
            cs.touched_asset_uids.add(target)

    _mark_missing_stale(mem, snap, cs, at)
    return cs


def _owned_by(snap: DataSnapshot, key: str) -> bool:
    return key.startswith(f"{snap.source}:{snap.instance}:")


def _mark_missing_stale(mem: InMemoryStore, snap: DataSnapshot, cs: DataChangeSet, at: datetime) -> None:
    from dataclasses import replace

    seen_stores = {s.key for s in cs.stores}
    seen_datasets = {d.key for d in cs.datasets}
    seen_jobs = {j.key for j in cs.jobs}
    seen_edges = {e.key for e in cs.edges}
    for store in mem.data_stores.values():
        if _owned_by(snap, store.key) and store.key not in seen_stores and not store.stale:
            cs.stores.append(replace(store, stale=True))
    for dataset in mem.datasets.values():
        if _owned_by(snap, dataset.key) and dataset.key not in seen_datasets and not dataset.stale:
            cs.datasets.append(replace(dataset, stale=True))
    for job in mem.backup_jobs.values():
        if _owned_by(snap, job.key) and job.key not in seen_jobs and not job.stale:
            cs.jobs.append(replace(job, stale=True))
    for edge in mem.data_edges.values():
        if edge.source != snap.source or edge.stale or edge.key in seen_edges:
            continue
        if not (_owned_by(snap, edge.src_key) or _owned_by(snap, edge.dst_key)):
            continue
        cs.edges.append(replace(edge, stale=True, observed_at=at, meta=dict(edge.meta)))
        for end in (edge.src_key, edge.dst_key):
            if mem.get_asset(end) is not None:
                cs.touched_asset_uids.add(mem.resolve_uid(end))


def score_assets(store: GraphStore, asset_uids: Iterable[str], now: datetime) -> list:
    mem = working_memory(store)
    scores = []
    for uid in sorted({mem.resolve_uid(u) for u in asset_uids}):
        if mem.get_asset(uid) is None:
            continue
        scores.append(compute_data(store, uid, now=now))
    if scores:
        store.apply_data(DataChangeSet(scores=scores))
    return scores


def _scoring_scope(mem: InMemoryStore, touched: set[str]) -> set[str]:
    """Touched assets, every owned asset (no_backup can change), and assets already scored."""
    owned = {
        mem.resolve_uid(asset.uid)
        for asset in mem.list_assets()
        if any(e.kind == "ASSIGNED_TO" and not e.stale for e in mem.edges_for(asset.uid))
    }
    return set(touched) | owned | set(mem.data_scores)


def apply_data_snapshot(store: GraphStore, snap: DataSnapshot, *, now: datetime | None = None) -> DataChangeSet:
    """Fragment 1 host merge, Fragment 3 NAS identities, then the data changeset and DataScores."""
    now = ensure_aware(now or snap.observed_at)
    if snap.host_observation is not None:
        apply_observations(store, [snap.host_observation])
    if snap.identities:
        apply_identity_observations(store, snap.identities, now=now)
    cs = merge_data_snapshot(store, snap)
    store.apply_data(cs)
    cs.scores.extend(score_assets(store, _scoring_scope(working_memory(store), cs.touched_asset_uids), now))
    return cs
