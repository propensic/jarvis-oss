"""Automation merge — hub devices via Fragment 1, entities/areas/automations by source-native key."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta
from typing import Iterable

from jarvis_oss.graph.automation_risk import compute_automation
from jarvis_oss.graph.identity_merge import _asset_hostname_map, _extract_hostname
from jarvis_oss.graph.merge import apply_observations
from jarvis_oss.graph.models import (
    DEFAULT_HISTORY_DOMAINS,
    PRESENCE_DOMAINS,
    AppliedRecord,
    Area,
    AssetSource,
    Automation,
    AutomationChangeSet,
    AutomationEdge,
    AutomationHub,
    AutomationSnapshot,
    ChangeSet,
    Entity,
    IngestCheckpoint,
    StateChange,
    StateChangeRecord,
    dt_meta,
    ensure_aware,
)
from jarvis_oss.graph.models import Assertion
from jarvis_oss.graph.risk import compute_risk
from jarvis_oss.graph.store import GraphStore, InMemoryStore, CypherStore

DEFAULT_HISTORY_WINDOW = timedelta(hours=24)
DEFAULT_HISTORY_RETAIN = timedelta(days=7)
DEFAULT_HISTORY_MAX_PER_ENTITY = 500
DEFAULT_LOOKBACK = timedelta(minutes=15)


def _mem(store: GraphStore) -> InMemoryStore:
    if isinstance(store, CypherStore):
        return store._memory
    return store  # type: ignore[return-value]


def _stale_missing_devices(store: GraphStore, snapshot: AutomationSnapshot) -> set[str]:
    """A device missing from this hub's dump marks its AssetSource and assertions stale. Never deletes."""
    mem = _mem(store)
    prefix = f"{snapshot.source}:{snapshot.instance}:"
    seen = {obs.asset_source_key for obs in snapshot.devices}
    changes = ChangeSet()
    for src in list(mem.asset_sources.values()):
        if not src.key.startswith(prefix) or src.key in seen or src.stale:
            continue
        uid = mem.resolve_uid(src.asset_uid)
        changes.asset_sources.append(
            AssetSource(
                key=src.key,
                source=src.source,
                source_id=src.source_id,
                asset_uid=uid,
                last_seen=src.last_seen,
                stale=True,
            )
        )
        for a in list(mem.assertions.values()):
            if a.asset_source_key == src.key and not a.stale:
                changes.assertions.append(
                    Assertion(
                        uid=a.uid,
                        field=a.field,
                        value=a.value,
                        source=a.source,
                        asset_uid=uid,
                        asset_source_key=a.asset_source_key,
                        observed_at=a.observed_at,
                        stale=True,
                    )
                )
        changes.touched_asset_uids.add(uid)
    if not changes.asset_sources:
        return set()
    store.apply(changes)
    risks = ChangeSet()
    for uid in sorted(changes.touched_asset_uids):
        risks.risks.append((uid, compute_risk(store, uid, now=snapshot.observed_at)))
        risks.touched_asset_uids.add(uid)
    store.apply(risks)
    return set(changes.touched_asset_uids)


def merge_automation_snapshot(store: GraphStore, snapshot: AutomationSnapshot) -> AutomationChangeSet:
    """Build the automation changeset. Devices must already be applied through Fragment 1."""
    mem = _mem(store)
    ts = snapshot.observed_at
    hub_key = snapshot.hub_key
    edge_meta = {"hub": hub_key}
    cs = AutomationChangeSet()

    cs.hubs.append(
        AutomationHub(
            key=hub_key,
            source=snapshot.source,
            instance=snapshot.instance,
            url=snapshot.url,
            name=snapshot.name,
            last_seen=ts,
        )
    )

    host = _extract_hostname(snapshot.url)
    if host:
        host_map = _asset_hostname_map(store)
        if host in host_map:
            cs.edges.append(
                AutomationEdge(
                    kind="RUNS_ON",
                    src_key=hub_key,
                    dst_key=host_map[host],
                    source=snapshot.source,
                    observed_at=ts,
                    meta=dict(edge_meta),
                )
            )

    device_assets: dict[str, str] = {}
    for obs in snapshot.devices:
        src = store.get_asset_source(obs.asset_source_key)
        if src:
            device_assets[obs.source_id] = src.asset_uid
            cs.touched_asset_uids.add(src.asset_uid)

    for area_ref in snapshot.areas:
        area_key = f"{hub_key}:{area_ref.area_id}"
        cs.areas.append(
            Area(key=area_key, source=snapshot.source, hub_key=hub_key, area_id=area_ref.area_id, name=area_ref.name)
        )
        cs.edges.append(
            AutomationEdge(
                kind="IN_HUB", src_key=area_key, dst_key=hub_key, source=snapshot.source, observed_at=ts, meta=dict(edge_meta)
            )
        )
    for source_id, area_id in snapshot.device_areas.items():
        asset_uid = device_assets.get(source_id)
        if asset_uid:
            cs.edges.append(
                AutomationEdge(
                    kind="IN_AREA",
                    src_key=asset_uid,
                    dst_key=f"{hub_key}:{area_id}",
                    source=snapshot.source,
                    observed_at=ts,
                    meta=dict(edge_meta),
                )
            )

    entity_assets: dict[str, str] = {}
    for ref in snapshot.entities:
        key = snapshot.entity_key(ref.entity_id)
        existing = mem.entities.get(key)
        meta: dict = {"attributes": dict(ref.attributes)}
        if not ref.available:
            since = ref.last_changed
            if since is None and existing is not None and not existing.available:
                prior = existing.meta.get("unavailable_since")
                since = datetime.fromisoformat(prior) if prior else None
            meta["unavailable_since"] = dt_meta(since or ts)
        cs.entities.append(
            Entity(
                key=key,
                source=snapshot.source,
                hub_key=hub_key,
                entity_id=ref.entity_id,
                domain=ref.domain,
                name=ref.name,
                device_class=ref.device_class,
                unit=ref.unit,
                state=ref.state,
                last_changed=ref.last_changed,
                available=ref.available,
                last_seen=ts,
                meta=meta,
            )
        )
        cs.edges.append(
            AutomationEdge(
                kind="MANAGED_BY", src_key=key, dst_key=hub_key, source=snapshot.source, observed_at=ts, meta=dict(edge_meta)
            )
        )
        if ref.device_id:
            asset_uid = device_assets.get(f"{snapshot.instance}:{ref.device_id}")
            if asset_uid:
                entity_assets[key] = asset_uid
                cs.edges.append(
                    AutomationEdge(
                        kind="HAS_ENTITY",
                        src_key=asset_uid,
                        dst_key=key,
                        source=snapshot.source,
                        observed_at=ts,
                        meta=dict(edge_meta),
                    )
                )

    for ref in snapshot.automations:
        auto_key = f"{hub_key}:{ref.automation_id}"
        cs.automations.append(
            Automation(
                key=auto_key,
                source=snapshot.source,
                hub_key=hub_key,
                automation_id=ref.automation_id,
                name=ref.name,
                enabled=ref.enabled,
                mode=ref.mode,
                unresolved_refs=ref.unresolved_refs,
                last_seen=ts,
                meta=dict(ref.meta),
            )
        )
        cs.edges.append(
            AutomationEdge(
                kind="DEFINED_IN", src_key=auto_key, dst_key=hub_key, source=snapshot.source, observed_at=ts, meta=dict(edge_meta)
            )
        )
        for kind, targets in (("TRIGGERED_BY", ref.triggers), ("READS", ref.reads), ("ACTS_ON", ref.acts_on)):
            for entity_key in targets:
                cs.edges.append(
                    AutomationEdge(
                        kind=kind,
                        src_key=auto_key,
                        dst_key=entity_key,
                        source=snapshot.source,
                        observed_at=ts,
                        meta=dict(edge_meta),
                    )
                )
                if kind == "ACTS_ON":
                    target_asset = entity_assets.get(entity_key) or mem.asset_for_entity(entity_key)
                    if target_asset:
                        cs.touched_asset_uids.add(target_asset)

    _mark_missing_stale(mem, snapshot, cs)
    return cs


def _mark_missing_stale(mem: InMemoryStore, snapshot: AutomationSnapshot, cs: AutomationChangeSet) -> None:
    hub_key = snapshot.hub_key
    seen_entities = {e.key for e in cs.entities}
    seen_automations = {a.key for a in cs.automations}
    seen_areas = {a.key for a in cs.areas}
    seen_edges = {e.key for e in cs.edges}
    for entity in mem.entities.values():
        if entity.hub_key == hub_key and entity.key not in seen_entities and not entity.stale:
            cs.entities.append(
                Entity(**{**entity.__dict__, "stale": True, "meta": dict(entity.meta)})
            )
            asset_uid = mem.asset_for_entity(entity.key)
            if asset_uid:
                cs.touched_asset_uids.add(asset_uid)
    for automation in mem.automations.values():
        if automation.hub_key == hub_key and automation.key not in seen_automations and not automation.stale:
            cs.automations.append(Automation(**{**automation.__dict__, "stale": True, "meta": dict(automation.meta)}))
    for area in mem.areas.values():
        if area.hub_key == hub_key and area.key not in seen_areas and not area.stale:
            cs.areas.append(Area(**{**area.__dict__, "stale": True}))
    for edge in mem.automation_edges.values():
        if edge.kind == "CHANGED" or edge.stale or edge.meta.get("hub") != hub_key or edge.key in seen_edges:
            continue
        cs.edges.append(
            AutomationEdge(
                kind=edge.kind,
                src_key=edge.src_key,
                dst_key=edge.dst_key,
                source=edge.source,
                observed_at=snapshot.observed_at,
                stale=True,
                meta=dict(edge.meta),
            )
        )
        if edge.kind == "ACTS_ON":
            target_asset = mem.asset_for_entity(edge.dst_key)
            if target_asset:
                cs.touched_asset_uids.add(target_asset)


def _score(store: GraphStore, asset_uids: Iterable[str], now: datetime) -> list:
    mem = _mem(store)
    scores = []
    for uid in sorted({mem.resolve_uid(u) for u in asset_uids}):
        if mem.get_asset(uid) is None:
            continue
        scores.append(compute_automation(store, uid, now=now))
    if scores:
        store.apply_automation(AutomationChangeSet(scores=scores))
    return scores


def apply_automation_snapshot(
    store: GraphStore,
    snapshot: AutomationSnapshot,
    *,
    now: datetime | None = None,
) -> AutomationChangeSet:
    now = ensure_aware(now or snapshot.observed_at)
    stale_assets: set[str] = set()
    if snapshot.asserts_devices:
        if snapshot.devices:
            apply_observations(store, snapshot.devices)
        stale_assets = _stale_missing_devices(store, snapshot)
    cs = merge_automation_snapshot(store, snapshot)
    cs.touched_asset_uids |= stale_assets
    store.apply_automation(cs)
    cs.scores.extend(_score(store, cs.touched_asset_uids, now))
    return cs


def history_since(
    store: GraphStore,
    source: str,
    instance: str,
    *,
    now: datetime,
    window: timedelta = DEFAULT_HISTORY_WINDOW,
    lookback: timedelta = DEFAULT_LOOKBACK,
) -> datetime:
    ckpt = store.get_checkpoint(f"{source}:{instance}", "history")
    if ckpt and ckpt.last_event_ts:
        return ensure_aware(ckpt.last_event_ts) - lookback
    return ensure_aware(now) - window


def apply_state_history(
    store: GraphStore,
    records: Iterable[StateChangeRecord],
    *,
    source: str,
    instance: str,
    now: datetime,
    retain: timedelta = DEFAULT_HISTORY_RETAIN,
    max_per_entity: int = DEFAULT_HISTORY_MAX_PER_ENTITY,
    domains: Iterable[str] = DEFAULT_HISTORY_DOMAINS,
    include_presence: bool = False,
) -> dict[str, int]:
    """Ledger-deduplicated, bounded state history. Re-running a window never double-counts."""
    mem = _mem(store)
    now = ensure_aware(now)
    cutoff = now - retain
    allowed = set(domains) | PRESENCE_DOMAINS if include_presence else set(domains) - PRESENCE_DOMAINS
    hub_key = f"{source}:{instance}"
    stats = {"applied": 0, "skipped": 0, "filtered": 0, "pruned": 0}

    cs = AutomationChangeSet()
    pending: set[str] = set()
    for rec in sorted(records, key=lambda r: ensure_aware(r.at)):
        if rec.domain not in allowed:
            stats["filtered"] += 1
            continue
        at = ensure_aware(rec.at)
        if at < cutoff or at > now:
            stats["filtered"] += 1
            continue
        rid = rec.record_id
        if rid in pending or (hasattr(store, "has_applied") and store.has_applied(rid)):
            stats["skipped"] += 1
            continue
        pending.add(rid)
        cs.state_changes.append(
            StateChange(
                uid=rid,
                entity_key=rec.entity_key,
                source=source,
                from_state=rec.from_state,
                to_state=rec.to_state,
                at=at,
            )
        )
        cs.applied.append(AppliedRecord(id=rid, source=source, event_time=at))

    by_entity: dict[str, list[StateChange]] = defaultdict(list)
    for change in mem.state_changes.values():
        if change.entity_key.startswith(f"{hub_key}:"):
            by_entity[change.entity_key].append(change)
    for change in cs.state_changes:
        by_entity[change.entity_key].append(change)

    keep: set[str] = set()
    for changes in by_entity.values():
        fresh = [c for c in changes if ensure_aware(c.at) >= cutoff]
        fresh.sort(key=lambda c: ensure_aware(c.at), reverse=True)
        keep.update(c.uid for c in fresh[: max(0, max_per_entity)])
    new_uids = {c.uid for c in cs.state_changes}
    for changes in by_entity.values():
        for change in changes:
            if change.uid not in keep and change.uid not in new_uids:
                cs.pruned_state_changes.append(change.uid)
    cs.state_changes = [c for c in cs.state_changes if c.uid in keep]
    stats["pruned"] = len(cs.pruned_state_changes)
    stats["applied"] = len(cs.state_changes)

    for change in cs.state_changes:
        cs.edges.append(
            AutomationEdge(
                kind="CHANGED",
                src_key=change.entity_key,
                dst_key=change.uid,
                source=source,
                observed_at=change.at,
                meta={"hub": hub_key},
            )
        )
        asset_uid = mem.asset_for_entity(change.entity_key)
        if asset_uid:
            cs.touched_asset_uids.add(asset_uid)

    store.apply_automation(cs)
    store.put_checkpoint(IngestCheckpoint(source=hub_key, stream="history", last_event_ts=now))
    _score(store, cs.touched_asset_uids, now)
    return stats
