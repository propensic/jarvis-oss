"""Atomic visibility ingest: ledger, attribution, aggregates, signals."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Iterable

from jarvis_oss.graph.aggregate import add_comm, add_query
from jarvis_oss.graph.attribute import NetworkConfig, attribute_endpoint
from jarvis_oss.graph.merge import apply_observations
from jarvis_oss.graph.models import (
    AppliedRecord,
    CommWith,
    DnsRecord,
    FlowRecord,
    HostSighting,
    Observation,
    QueriedName,
    RiskSignal,
    SignalOccurrence,
    SignalRecord,
    normalize_key,
    normalize_mac,
    utcnow,
)
from jarvis_oss.graph.risk import compute_risk
from jarvis_oss.graph.sentinel import compute_sentinel
from jarvis_oss.graph.store import GraphStore, InMemoryStore, Neo4jStore


class IngestCrash(RuntimeError):
    """Raised by tests to simulate a crash before commit."""


def _mem(store: GraphStore) -> InMemoryStore:
    if isinstance(store, Neo4jStore):
        return store._memory
    return store  # type: ignore[return-value]


def apply_sighting(store: InMemoryStore, sighting: HostSighting) -> set[str]:
    mac = normalize_mac(sighting.mac)
    obs = Observation(
        source=sighting.source,
        source_id=sighting.source_id or sighting.record_id,
        observed_at=sighting.observed_at,
        fields={
            k: v
            for k, v in {
                "name": sighting.hostname,
                "mac": mac,
                "os": sighting.os,
                "kind": "device" if mac else "observed_host",
            }.items()
            if v
        },
        ips=[sighting.ip] if sighting.ip else [],
        macs=[mac] if mac else [],
    )
    apply_observations(store, [obs])
    src = store.get_asset_source(obs.asset_source_key)
    return {src.asset_uid} if src else set()


def _attach_flow(store: InMemoryStore, flow: FlowRecord, network: NetworkConfig) -> set[str]:
    touched: set[str] = set()
    src = attribute_endpoint(
        store,
        flow.src_ip,
        flow.observed_at,
        mac=flow.src_mac,
        network=network,
        source=flow.source,
        record_id=flow.record_id,
    )
    dst = attribute_endpoint(
        store,
        flow.dst_ip,
        flow.observed_at,
        mac=flow.dst_mac,
        network=network,
        source=flow.source,
        record_id=flow.record_id,
    )
    service = flow.service or ""
    dst_port = int(flow.dst_port or 0)
    proto = flow.proto or "tcp"
    evidence = [flow.evidence_id] if flow.evidence_id else []

    def _comm(asset_uid: str, peer: AttributionPeer) -> None:
        if peer.kind == "skip":
            return
        if peer.kind == "ambiguous":
            return
        if peer.kind == "asset" and peer.asset_uid:
            dst_key, dst_kind = peer.asset_uid, "asset"
        else:
            dst_key, dst_kind = peer.ip, "ip"
        add_comm(store,
            CommWith(
                src_uid=asset_uid,
                dst_key=dst_key,
                dst_kind=dst_kind,
                proto=proto,
                service=service,
                dst_port=dst_port,
                source=flow.source,
                conn_count=1,
                bytes_orig=int(flow.bytes_orig or 0),
                bytes_resp=int(flow.bytes_resp or 0),
                first_seen=flow.observed_at,
                last_seen=flow.observed_at,
                evidence=list(evidence),
            )
        )
        touched.add(asset_uid)

    class AttributionPeer:
        def __init__(self, attr):
            self.kind = attr.kind
            self.asset_uid = attr.asset_uid
            self.ip = attr.ip

    if src.kind == "asset" and src.asset_uid:
        _comm(src.asset_uid, AttributionPeer(dst))
    if dst.kind == "asset" and dst.asset_uid and dst.asset_uid != src.asset_uid:
        _comm(dst.asset_uid, AttributionPeer(src))
    return touched


def _attach_dns(store: InMemoryStore, row: DnsRecord, network: NetworkConfig) -> set[str]:
    attr = attribute_endpoint(
        store,
        row.src_ip,
        row.observed_at,
        mac=row.src_mac,
        network=network,
        source=row.source,
        record_id=row.record_id,
    )
    if attr.kind != "asset" or not attr.asset_uid:
        return set()
    name = normalize_key(row.name) or row.name
    add_query(store,
        QueriedName(
            asset_uid=attr.asset_uid,
            name=name,
            source=row.source,
            count=1,
            first_seen=row.observed_at,
            last_seen=row.observed_at,
        )
    )
    return {attr.asset_uid}


def _attach_signal(store: InMemoryStore, row: SignalRecord, network: NetworkConfig) -> set[str]:
    asset_uid = None
    if row.host_id:
        src = store.get_asset_source(f"{row.source}:{row.host_id}") or store.get_asset_source(
            f"zabbix:{row.host_id}"
        )
        if src:
            asset_uid = src.asset_uid
    if asset_uid is None and row.src_ip:
        attr = attribute_endpoint(
            store,
            row.src_ip,
            row.observed_at,
            mac=row.src_mac,
            network=network,
            source=row.source,
            record_id=row.record_id,
        )
        if attr.kind == "asset":
            asset_uid = attr.asset_uid
    if asset_uid is None and row.dst_ip:
        attr = attribute_endpoint(
            store,
            row.dst_ip,
            row.observed_at,
            mac=None,
            network=network,
            source=row.source,
            record_id=row.record_id,
        )
        if attr.kind == "asset":
            asset_uid = attr.asset_uid

    existing = store.signals.get(row.signal_id)
    status = row.status if row.status in {"open", "resolved", "expired"} else "open"
    if existing is None:
        store.signals[row.signal_id] = RiskSignal(
            uid=row.signal_id,
            source=row.source,
            status=status,
            opened_at=row.observed_at,
            last_seen=row.observed_at,
            title=row.title,
            severity=row.severity,
            high_severity=row.high_severity,
            resolved_at=row.observed_at if status == "resolved" else None,
            asset_uid=asset_uid,
            meta=dict(row.meta),
        )
    else:
        existing.last_seen = row.observed_at
        existing.status = status
        existing.title = row.title or existing.title
        existing.severity = row.severity or existing.severity
        existing.high_severity = row.high_severity or existing.high_severity
        if status == "resolved":
            existing.resolved_at = row.observed_at
            existing.expired_at = None
        elif status == "open":
            existing.resolved_at = None
            existing.expired_at = None
        if asset_uid:
            existing.asset_uid = asset_uid

    store.occurrences[row.record_id] = SignalOccurrence(
        uid=row.record_id,
        signal_uid=row.signal_id,
        source=row.source,
        status=status,
        observed_at=row.observed_at,
        title=row.title,
        meta=dict(row.meta),
    )
    return {asset_uid} if asset_uid else set()


def expire_signals(store: InMemoryStore, network: NetworkConfig, *, now: datetime | None = None) -> set[str]:
    now = now or utcnow()
    touched: set[str] = set()
    ttl = network.signal_open_ttl
    for signal in store.signals.values():
        if signal.source == "zabbix" or signal.source == "zabbix_problems":
            continue
        if signal.status != "open":
            continue
        if now - signal.last_seen > ttl:
            signal.status = "expired"
            signal.expired_at = now
            if signal.asset_uid:
                touched.add(signal.asset_uid)
    return touched


def recompute_scores(store: InMemoryStore, asset_uids: Iterable[str]) -> None:
    for uid in asset_uids:
        if not uid:
            continue
        resolved = store.resolve_uid(uid)
        asset = store.assets.get(resolved)
        if asset is None or asset.merged_into:
            continue
        store.risks[resolved] = compute_risk(store, resolved)
        store.sentinels[resolved] = compute_sentinel(store, resolved)


def apply_one_record(
    store: InMemoryStore,
    record: HostSighting | FlowRecord | DnsRecord | SignalRecord,
    network: NetworkConfig,
    *,
    crash_before_commit: bool = False,
) -> bool:
    if store.has_applied(record.record_id):
        return False
    touched: set[str] = set()
    if isinstance(record, HostSighting):
        if record.mac:
            touched |= apply_sighting(store, record)
        elif record.ip:
            attr = attribute_endpoint(
                store,
                record.ip,
                record.observed_at,
                mac=None,
                network=network,
                source=record.source,
                record_id=record.record_id,
            )
            if attr.asset_uid:
                touched.add(attr.asset_uid)
    elif isinstance(record, FlowRecord):
        touched |= _attach_flow(store, record, network)
    elif isinstance(record, DnsRecord):
        touched |= _attach_dns(store, record, network)
    elif isinstance(record, SignalRecord):
        touched |= _attach_signal(store, record, network)
    else:
        raise TypeError(f"unknown visibility record: {type(record)!r}")

    recompute_scores(store, touched)
    if crash_before_commit:
        raise IngestCrash("simulated crash before commit")
    store.commit_applied(
        AppliedRecord(id=record.record_id, source=record.source, event_time=record.observed_at)
    )
    return True


def ingest_records(
    store: GraphStore,
    records: list[HostSighting | FlowRecord | DnsRecord | SignalRecord],
    network: NetworkConfig | None = None,
    *,
    crash_before_commit: bool = False,
) -> dict[str, int]:
    network = network or NetworkConfig()
    applied = 0
    skipped = 0
    mem = _mem(store)
    expire_signals(mem, network)

    for record in records:
        if isinstance(store, Neo4jStore):
            def mutator(inner: InMemoryStore, rec=record) -> bool:
                return apply_one_record(inner, rec, network, crash_before_commit=crash_before_commit)

            ok = store.apply_visibility_tx(mutator)
        else:
            mem.begin_ingest()
            try:
                ok = apply_one_record(mem, record, network, crash_before_commit=crash_before_commit)
                if ok:
                    mem._ingest_snapshot = None
                else:
                    mem.abort_ingest()
            except Exception:
                mem.abort_ingest()
                raise
        if ok:
            applied += 1
        else:
            skipped += 1

    expired = expire_signals(mem, network)
    recompute_scores(mem, expired)
    if isinstance(store, Neo4jStore) and expired:
        store.sync_memory()
    prune_ledger(mem, network)
    return {"applied": applied, "skipped": skipped}


def prune_ledger(store: InMemoryStore, network: NetworkConfig, *, now: datetime | None = None) -> None:
    now = now or utcnow()
    horizon = now - network.ledger_retain
    stale = [rid for rid, row in store.applied.items() if row.event_time < horizon]
    # Only prune when checkpoints have passed the horizon.
    if not store.checkpoints:
        return
    if any((c.last_event_ts or now) < horizon for c in store.checkpoints.values()):
        return
    for rid in stale:
        store.applied.pop(rid, None)
