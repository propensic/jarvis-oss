"""Observed-host promotion onto a discovered inventory/scan asset."""

from __future__ import annotations

from jarvis_oss.graph.models import Observation, normalize_mac, normalize_serial, normalize_value
from jarvis_oss.graph.risk import compute_risk
from jarvis_oss.graph.sentinel import compute_sentinel
from jarvis_oss.graph.store import GraphStore, InMemoryStore, CypherStore


def _store_mem(store: GraphStore) -> InMemoryStore:
    if isinstance(store, CypherStore):
        return store._memory
    if isinstance(store, InMemoryStore):
        return store
    raise TypeError("promotion requires InMemoryStore or CypherStore")


def _is_observed_host(store: GraphStore, uid: str) -> bool:
    kinds = {a.value.casefold() for a in store.assertions_for(uid) if a.field == "kind"}
    if "observed_host" in kinds:
        return True
    return any(s.key.startswith("observed:") for s in store.asset_sources_for(uid))


def _has_strong_identity(store: GraphStore, uid: str) -> bool:
    for assertion in store.assertions_for(uid):
        if assertion.field == "mac" and normalize_mac(assertion.value):
            return True
        if assertion.field == "serial" and normalize_serial(assertion.value):
            return True
    return False


def _observed_hosts_for_ip(store: GraphStore, ip: str, at) -> list[str]:
    del at
    holders = _ip_holders(store, ip)
    return [
        uid
        for uid in holders
        if _is_observed_host(store, uid) and not _has_strong_identity(store, uid)
    ]


def _ip_holders(store: GraphStore, ip: str) -> list[str]:
    mem = _store_mem(store)
    found: list[str] = []
    seen: set[str] = set()
    for asset_uid, edges in mem.edges.items():
        uid = mem.resolve_uid(asset_uid)
        if uid in seen:
            continue
        if any(e.kind == "HAS_IP" and e.target_key == ip for e in edges):
            seen.add(uid)
            found.append(uid)
    return found


def promote_observed_hosts(store: GraphStore, observations: list[Observation]) -> set[str]:
    promoted: set[str] = set()
    for obs in observations:
        macs = [normalize_mac(m) for m in list(obs.macs) + ([obs.fields["mac"]] if "mac" in obs.fields else [])]
        macs = [m for m in macs if m]
        serial = normalize_serial(obs.fields.get("serial"))
        if not macs and not serial:
            continue
        src = store.get_asset_source(obs.asset_source_key)
        if src is None:
            continue
        survivor = src.asset_uid
        if _is_observed_host(store, survivor):
            continue
        ips = [normalize_value(ip) for ip in obs.ips]
        ips = [ip for ip in ips if ip]
        for ip in ips:
            candidates = _observed_hosts_for_ip(store, ip, obs.observed_at)
            candidates = [uid for uid in candidates if uid != survivor]
            if len(candidates) != 1:
                continue
            observed_uid = candidates[0]
            # Do not collapse if another inventory asset holds the IP with a different MAC
            holders = _ip_holders(store, ip)
            inventory_holders = [
                uid
                for uid in holders
                if uid not in {survivor, observed_uid} and not _is_observed_host(store, uid)
            ]
            if inventory_holders:
                continue
            _promote(store, observed_uid, survivor)
            promoted.add(survivor)
            promoted.add(observed_uid)
    return promoted


def _promote(store: GraphStore, observed_uid: str, survivor: str) -> None:
    mem = _store_mem(store)
    observed = mem.assets.get(observed_uid)
    survivor_asset = mem.assets.get(survivor)
    if observed is None or survivor_asset is None:
        return

    for src in list(mem.asset_sources.values()):
        if src.asset_uid == observed_uid:
            src.asset_uid = survivor

    for assertion in list(mem.assertions.values()):
        if assertion.asset_uid != observed_uid:
            continue
        if assertion.field == "kind" and assertion.value.casefold() == "observed_host":
            assertion.stale = True
            continue
        assertion.asset_uid = survivor

    for edge in mem.edges.get(observed_uid, []):
        mem.edges[survivor].append(edge)
    mem.edges[observed_uid] = []

    rewritten = {}
    for key, comm in list(mem.comm_with.items()):
        src = survivor if comm.src_uid == observed_uid else comm.src_uid
        dst_key = comm.dst_key
        dst_kind = comm.dst_kind
        if comm.dst_kind == "asset" and comm.dst_key == observed_uid:
            dst_key = survivor
        comm.src_uid = src
        comm.dst_key = dst_key
        comm.dst_kind = dst_kind
        new_key = comm.key
        existing = rewritten.get(new_key) or mem.comm_with.get(new_key)
        if existing is not None and existing is not comm:
            existing.conn_count += comm.conn_count
            existing.bytes_orig += comm.bytes_orig
            existing.bytes_resp += comm.bytes_resp
            existing.first_seen = min(existing.first_seen, comm.first_seen)
            existing.last_seen = max(existing.last_seen, comm.last_seen)
            for item in comm.evidence:
                if item not in existing.evidence:
                    existing.evidence.append(item)
            existing.evidence = existing.evidence[-5:]
            rewritten[new_key] = existing
        else:
            rewritten[new_key] = comm
    mem.comm_with = rewritten

    queried = {}
    for key, row in list(mem.queried.items()):
        if row.asset_uid == observed_uid:
            row.asset_uid = survivor
        new_key = row.key
        existing = queried.get(new_key)
        if existing is not None and existing is not row:
            existing.count += row.count
            existing.first_seen = min(existing.first_seen, row.first_seen)
            existing.last_seen = max(existing.last_seen, row.last_seen)
            queried[new_key] = existing
        else:
            queried[new_key] = row
    mem.queried = queried

    for signal in mem.signals.values():
        if signal.asset_uid == observed_uid:
            signal.asset_uid = survivor

    observed.merged_into = survivor
    mem.risks.pop(observed_uid, None)
    mem.sentinels.pop(observed_uid, None)
    mem._rebuild_indexes()
    mem._rebuild_conflict_index_for({survivor})
    mem.risks[survivor] = compute_risk(mem, survivor)
    mem.sentinels[survivor] = compute_sentinel(mem, survivor)

    if isinstance(store, CypherStore):
        store.sync_memory()
