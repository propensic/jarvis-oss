"""Time-aware IP/MAC attribution for visibility records."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import datetime, timedelta

from jarvis_oss.graph.models import (
    DEFAULT_HOME_CIDRS,
    Asset,
    AssetSource,
    Assertion,
    EdgeFact,
    dt_meta,
    normalize_mac,
    normalize_value,
    Unattributed,
)
from jarvis_oss.graph.merge import assertion_uid
from jarvis_oss.graph.store import InMemoryStore


SKIP_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("ff00::/8"),
)


@dataclass
class Attribution:
    kind: str  # asset | ip | ambiguous | skip
    ip: str
    asset_uid: str | None = None
    reason: str | None = None


@dataclass
class NetworkConfig:
    home_cidrs: tuple[str, ...] = DEFAULT_HOME_CIDRS
    ip_hold: timedelta = timedelta(hours=24)
    lookback: timedelta = timedelta(minutes=15)
    ledger_retain: timedelta = timedelta(days=7)
    signal_open_ttl: timedelta = timedelta(days=7)


def parse_ip(value: str | None) -> ipaddress._BaseAddress | None:
    cleaned = normalize_value(value)
    if not cleaned:
        return None
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        return None


def is_skipped_ip(value: str) -> bool:
    addr = parse_ip(value)
    if addr is None:
        return True
    if addr.is_multicast or addr.is_unspecified or addr.is_loopback or addr.is_link_local:
        return True
    if str(addr) == "255.255.255.255":
        return True
    return any(addr in net for net in SKIP_NETWORKS)


def is_home_ip(value: str, home_cidrs: tuple[str, ...] | list[str]) -> bool:
    addr = parse_ip(value)
    if addr is None:
        return False
    for cidr in home_cidrs:
        try:
            if addr in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


def observed_source_key(ip: str) -> str:
    return f"observed:{ip}"


def ensure_observed_host(store: InMemoryStore, ip: str, at: datetime, source: str) -> str:
    key = observed_source_key(ip)
    existing = store.asset_sources.get(key)
    if existing:
        uid = store.resolve_uid(existing.asset_uid)
        existing.last_seen = at
        existing.stale = False
        store.close_ip_conflicts(ip, uid, at, None)
        store._upsert_has_ip(
            uid,
            EdgeFact(
                kind="HAS_IP",
                target_key=ip,
                source="observed",
                observed_at=at,
                meta={"first_seen": dt_meta(at), "last_seen": dt_meta(at)},
            ),
        )
        store._rebuild_ip_index()
        return uid

    uid = f"asset-obs-{ip.replace(':', '-').replace('.', '-')}"
    if uid in store.assets and store.assets[uid].merged_into:
        uid = store.resolve_uid(uid)
        return uid
    if uid not in store.assets:
        store.assets[uid] = Asset(uid=uid, display_name=ip, created_at=at)
    store.asset_sources[key] = AssetSource(
        key=key,
        source="observed",
        source_id=ip,
        asset_uid=uid,
        last_seen=at,
        stale=False,
    )
    kind_uid = assertion_uid(key, "kind")
    store.assertions[kind_uid] = Assertion(
        uid=kind_uid,
        field="kind",
        value="observed_host",
        source="observed",
        asset_uid=uid,
        asset_source_key=key,
        observed_at=at,
        stale=False,
    )
    store.close_ip_conflicts(ip, uid, at, None)
    store._upsert_has_ip(
        uid,
        EdgeFact(
            kind="HAS_IP",
            target_key=ip,
            source="observed",
            observed_at=at,
            meta={"first_seen": dt_meta(at), "last_seen": dt_meta(at)},
        ),
    )
    store._rebuild_indexes()
    return uid


def attribute_endpoint(
    store: InMemoryStore,
    ip: str,
    at: datetime,
    *,
    mac: str | None,
    network: NetworkConfig,
    source: str,
    record_id: str,
    create_observed: bool = True,
) -> Attribution:
    if is_skipped_ip(ip):
        return Attribution(kind="skip", ip=ip, reason="skipped_ip")

    mac_norm = normalize_mac(mac)
    if mac_norm:
        found = store.find_asset_by_mac(mac_norm)
        if found:
            return Attribution(kind="asset", ip=ip, asset_uid=found)

    covering = store.covering_assets(ip, at, ip_hold=network.ip_hold)
    macs = {m for _uid, m in covering if m}
    uids = [uid for uid, _m in covering]
    unique_uids = list(dict.fromkeys(uids))
    if len(unique_uids) > 1 or len(macs) > 1:
        store.unattributed.append(
            Unattributed(
                record_id=record_id,
                ip=ip,
                reason="ambiguous_ip",
                observed_at=at,
                source=source,
            )
        )
        return Attribution(kind="ambiguous", ip=ip, reason="ambiguous_ip")
    if len(unique_uids) == 1:
        return Attribution(kind="asset", ip=ip, asset_uid=unique_uids[0])

    if is_home_ip(ip, network.home_cidrs):
        if not create_observed:
            return Attribution(kind="skip", ip=ip, reason="unknown_local")
        uid = ensure_observed_host(store, ip, at, source)
        return Attribution(kind="asset", ip=ip, asset_uid=uid)

    return Attribution(kind="ip", ip=ip)
