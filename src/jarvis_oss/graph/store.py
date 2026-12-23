"""Graph stores: in-memory for tests, Neo4j for runtime."""

from __future__ import annotations

import copy
from abc import ABC, abstractmethod
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Iterable

from jarvis_oss.graph.models import (
    NON_CONFLICT_FIELDS,
    Account,
    AppliedRecord,
    Area,
    Assertion,
    Asset,
    AssetSource,
    Automation,
    AutomationChangeSet,
    AutomationEdge,
    AutomationHub,
    AutomationScore,
    ChangeSet,
    Entity,
    StateChange,
    CommWith,
    ConflictPair,
    Directory,
    EdgeFact,
    IdentityApp,
    IdentityChangeSet,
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
    dt_meta,
    ensure_aware,
    normalize_key,
    normalize_mac,
    normalize_serial,
    parse_event_time,
    utcnow,
)


def _parse_dt(value: Any) -> datetime:
    if isinstance(value, datetime):
        return ensure_aware(value)
    if value in (None, ""):
        return utcnow()
    return parse_event_time(value)


class GraphStore(ABC):
    @abstractmethod
    def ensure_schema(self) -> None: ...

    @abstractmethod
    def apply(self, changeset: ChangeSet) -> None: ...

    @abstractmethod
    def get_asset(self, uid: str) -> Asset | None: ...

    @abstractmethod
    def list_assets(self) -> list[Asset]: ...

    @abstractmethod
    def asset_sources_for(self, asset_uid: str) -> list[AssetSource]: ...

    @abstractmethod
    def assertions_for(self, asset_uid: str, *, include_stale: bool = False) -> list[Assertion]: ...

    @abstractmethod
    def edges_for(self, asset_uid: str, *, include_stale: bool = False) -> list[EdgeFact]: ...

    @abstractmethod
    def conflicts_for(self, asset_uid: str) -> list[ConflictPair]: ...

    @abstractmethod
    def risk_for(self, asset_uid: str) -> RiskScore | None: ...

    @abstractmethod
    def find_asset_by_serial(self, serial: str) -> str | None: ...

    @abstractmethod
    def find_asset_by_mac(self, mac: str) -> str | None: ...

    @abstractmethod
    def find_asset_by_asset_tag(self, tag: str) -> str | None: ...

    @abstractmethod
    def find_asset_by_hostname_site(self, hostname: str, site: str | None) -> str | None: ...

    @abstractmethod
    def find_assets_by_ip(self, ip: str) -> list[str]: ...

    @abstractmethod
    def find_asset_by_radio_id(self, radio_id: str) -> list[str]: ...

    @abstractmethod
    def get_asset_source(self, key: str) -> AssetSource | None: ...

    @abstractmethod
    def close(self) -> None: ...


class InMemoryStore(GraphStore):
    """Pure-Python graph used by unit tests and merge logic."""

    def __init__(self) -> None:
        self.assets: dict[str, Asset] = {}
        self.asset_sources: dict[str, AssetSource] = {}
        self.assertions: dict[str, Assertion] = {}
        self.edges: dict[str, list[EdgeFact]] = defaultdict(list)
        self.conflicts: dict[str, list[ConflictPair]] = defaultdict(list)
        self.risks: dict[str, RiskScore] = {}
        self.possible_duplicates: set[tuple[str, str]] = set()
        self.comm_with: dict[tuple, CommWith] = {}
        self.queried: dict[tuple, QueriedName] = {}
        self.signals: dict[str, RiskSignal] = {}
        self.occurrences: dict[str, SignalOccurrence] = {}
        self.sentinels: dict[str, SentinelScore] = {}
        self.applied: dict[str, AppliedRecord] = {}
        self.checkpoints: dict[str, IngestCheckpoint] = {}
        self.unattributed: list[Unattributed] = []
        # Fragment 3: Identity Graph
        self.directories: dict[str, Directory] = {}
        self.people: dict[str, Person] = {}
        self.accounts: dict[str, Account] = {}
        self.identity_groups: dict[str, IdentityGroup] = {}
        self.identity_apps: dict[str, IdentityApp] = {}
        self.identity_assertions: dict[str, Assertion] = {}
        self.identity_assertion_kinds: dict[str, str] = {}
        self.identity_edges: dict[tuple[str, str, str, str], IdentityEdge] = {}
        self.identity_conflicts: dict[str, list[ConflictPair]] = defaultdict(list)
        self.identity_scores: dict[str, IdentityScore] = {}
        self.identity_possible_duplicates: set[tuple[str, str]] = set()
        # Fragment 4: Device Automation
        self.automation_hubs: dict[str, AutomationHub] = {}
        self.areas: dict[str, Area] = {}
        self.entities: dict[str, Entity] = {}
        self.automations: dict[str, Automation] = {}
        self.automation_edges: dict[tuple[str, str, str, str], AutomationEdge] = {}
        self.state_changes: dict[str, StateChange] = {}
        self.automation_scores: dict[str, AutomationScore] = {}
        self._serial_index: dict[str, str] = {}
        self._mac_index: dict[str, str] = {}
        self._tag_index: dict[str, str] = {}
        self._hostname_site_index: dict[str, str] = {}
        self._ip_index: dict[str, set[str]] = defaultdict(set)
        self._ingest_snapshot: dict[str, Any] | None = None

    def ensure_schema(self) -> None:
        return None

    def close(self) -> None:
        return None

    def apply(self, changeset: ChangeSet) -> None:
        for asset in changeset.assets:
            existing = self.assets.get(asset.uid)
            if existing is None:
                self.assets[asset.uid] = asset
            else:
                if asset.display_name:
                    existing.display_name = asset.display_name
                if asset.merged_into:
                    existing.merged_into = asset.merged_into

        for src in changeset.asset_sources:
            self.asset_sources[src.key] = src

        for assertion in changeset.assertions:
            self.assertions[assertion.uid] = assertion
            self._index_assertion(assertion)

        for asset_uid, edge in changeset.edges:
            if edge.kind == "HAS_IP":
                self._upsert_has_ip(asset_uid, edge)
            else:
                self._upsert_edge(asset_uid, edge)
                if edge.kind == "ASSIGNED_TO":
                    self._hydrate_person_from_assigned_edge(edge)

        for conflict in changeset.conflicts:
            asset_uid = self._asset_uid_for_assertion(conflict.left_uid) or self._asset_uid_for_assertion(
                conflict.right_uid
            )
            if asset_uid is None:
                continue
            pairs = self.conflicts[asset_uid]
            key = tuple(sorted((conflict.left_uid, conflict.right_uid)))
            if not any(tuple(sorted((p.left_uid, p.right_uid))) == key for p in pairs):
                pairs.append(conflict)

        for left, right in changeset.possible_duplicates:
            self.possible_duplicates.add(tuple(sorted((left, right))))

        for asset_uid, risk in changeset.risks:
            self.risks[asset_uid] = risk

        for asset_uid, sentinel in changeset.sentinels:
            self.sentinels[asset_uid] = sentinel

        self._rebuild_conflict_index_for(changeset.touched_asset_uids)
        self._rebuild_ip_index()

    def _rebuild_conflict_index_for(self, asset_uids: Iterable[str]) -> None:
        for asset_uid in asset_uids:
            live = [a for a in self.assertions_for(asset_uid) if not a.stale]
            by_field: dict[str, list[Assertion]] = defaultdict(list)
            for a in live:
                by_field[a.field].append(a)
            pairs: list[ConflictPair] = []
            for field, items in by_field.items():
                if field in NON_CONFLICT_FIELDS:
                    continue
                values = {normalize_key(i.value) or i.value for i in items}
                if len(values) <= 1:
                    continue
                for i, left in enumerate(items):
                    for right in items[i + 1 :]:
                        if (normalize_key(left.value) or left.value) != (
                            normalize_key(right.value) or right.value
                        ):
                            pairs.append(
                                ConflictPair(
                                    left_uid=left.uid,
                                    right_uid=right.uid,
                                    field=field,
                                )
                            )
            self.conflicts[asset_uid] = pairs

    def _index_assertion(self, assertion: Assertion) -> None:
        if assertion.stale:
            return
        asset = self.assets.get(assertion.asset_uid)
        if asset and asset.merged_into:
            return
        if assertion.field == "serial":
            serial = normalize_serial(assertion.value)
            if serial:
                self._serial_index[serial] = assertion.asset_uid
        elif assertion.field == "mac":
            mac = normalize_mac(assertion.value)
            if mac:
                self._mac_index[mac] = assertion.asset_uid
        elif assertion.field == "asset_tag":
            tag = normalize_key(assertion.value)
            if tag:
                self._tag_index[tag] = assertion.asset_uid
        elif assertion.field == "name":
            site = None
            for other in self.assertions_for(assertion.asset_uid):
                if other.field == "site" and not other.stale:
                    site = other.value
                    break
            host = normalize_key(assertion.value)
            if host:
                key = f"{host}|{(normalize_key(site) or '')}"
                self._hostname_site_index[key] = assertion.asset_uid
                self._hostname_site_index.setdefault(f"{host}|", assertion.asset_uid)

    def _rebuild_indexes(self) -> None:
        self._serial_index.clear()
        self._mac_index.clear()
        self._tag_index.clear()
        self._hostname_site_index.clear()
        for assertion in self.assertions.values():
            self._index_assertion(assertion)
        self._rebuild_ip_index()

    def _rebuild_ip_index(self) -> None:
        self._ip_index = defaultdict(set)
        for asset_uid, edges in self.edges.items():
            asset = self.assets.get(asset_uid)
            if asset and asset.merged_into:
                continue
            for edge in edges:
                if edge.kind == "HAS_IP" and not edge.stale and edge.interval_closed_at() is None:
                    self._ip_index[edge.target_key].add(asset_uid)

    def _ensure_has_ip_meta(self, edge: EdgeFact) -> None:
        first = edge.interval_first_seen()
        last = edge.interval_last_seen()
        edge.meta["first_seen"] = dt_meta(first)
        edge.meta["last_seen"] = dt_meta(last)
        edge.observed_at = last
        if edge.meta.get("mac"):
            mac = normalize_mac(str(edge.meta["mac"]))
            if mac:
                edge.meta["mac"] = mac

    def _upsert_has_ip(self, asset_uid: str, edge: EdgeFact) -> None:
        self._ensure_has_ip_meta(edge)
        edges = self.edges[asset_uid]
        incoming_first = edge.interval_first_seen()
        incoming_last = edge.interval_last_seen()
        incoming_closed = edge.interval_closed_at()
        matched_open = False
        for i, existing in enumerate(edges):
            if existing.kind != "HAS_IP" or existing.target_key != edge.target_key or existing.source != edge.source:
                continue
            if existing.interval_closed_at() is None and incoming_closed is None:
                first = min(existing.interval_first_seen(), incoming_first)
                last = max(existing.interval_last_seen(), incoming_last)
                existing.meta["first_seen"] = dt_meta(first)
                existing.meta["last_seen"] = dt_meta(last)
                existing.observed_at = last
                existing.stale = False
                if edge.meta.get("mac"):
                    existing.meta["mac"] = edge.meta.get("mac")
                edges[i] = existing
                matched_open = True
                break
            if existing.interval_first_seen() == incoming_first:
                edges[i] = edge
                return
        if matched_open:
            kept = False
            collapsed: list[EdgeFact] = []
            for existing in edges:
                same_open = (
                    existing.kind == "HAS_IP"
                    and existing.target_key == edge.target_key
                    and existing.source == edge.source
                    and existing.interval_closed_at() is None
                )
                if same_open:
                    if kept:
                        continue
                    kept = True
                collapsed.append(existing)
            self.edges[asset_uid] = collapsed
            return
        edges.append(edge)

    def _collapse_open_has_ip(self) -> None:
        for asset_uid, edges in list(self.edges.items()):
            kept: dict[tuple[str, str], EdgeFact] = {}
            collapsed: list[EdgeFact] = []
            for edge in edges:
                if edge.kind != "HAS_IP" or edge.interval_closed_at() is not None:
                    collapsed.append(edge)
                    continue
                key = (edge.target_key, edge.source)
                existing = kept.get(key)
                if existing is None:
                    kept[key] = edge
                    collapsed.append(edge)
                    continue
                existing.meta["first_seen"] = dt_meta(
                    min(existing.interval_first_seen(), edge.interval_first_seen())
                )
                existing.meta["last_seen"] = dt_meta(
                    max(existing.interval_last_seen(), edge.interval_last_seen())
                )
                existing.observed_at = existing.interval_last_seen()
                if edge.meta.get("mac") and not existing.meta.get("mac"):
                    existing.meta["mac"] = edge.meta.get("mac")
            self.edges[asset_uid] = collapsed

    def _upsert_edge(self, asset_uid: str, edge: EdgeFact) -> None:
        edges = self.edges[asset_uid]
        for i, existing in enumerate(edges):
            if (
                existing.kind == edge.kind
                and existing.target_key == edge.target_key
                and existing.source == edge.source
            ):
                edges[i] = edge
                return
        edges.append(edge)

    def _asset_uid_for_assertion(self, assertion_uid: str) -> str | None:
        assertion = self.assertions.get(assertion_uid)
        return assertion.asset_uid if assertion else None

    def resolve_uid(self, uid: str) -> str:
        seen: set[str] = set()
        current = uid
        while current and current not in seen:
            seen.add(current)
            asset = self.assets.get(current)
            if asset is None or not asset.merged_into:
                return current
            current = asset.merged_into
        return current

    def get_asset(self, uid: str) -> Asset | None:
        resolved = self.resolve_uid(uid)
        return self.assets.get(resolved) or self.assets.get(uid)

    def list_assets(self) -> list[Asset]:
        return [a for a in self.assets.values() if not a.merged_into]

    def asset_sources_for(self, asset_uid: str) -> list[AssetSource]:
        uid = self.resolve_uid(asset_uid)
        return [s for s in self.asset_sources.values() if s.asset_uid == uid]

    def assertions_for(self, asset_uid: str, *, include_stale: bool = False) -> list[Assertion]:
        uid = self.resolve_uid(asset_uid)
        return [
            a
            for a in self.assertions.values()
            if a.asset_uid == uid and (include_stale or not a.stale)
        ]

    def edges_for(self, asset_uid: str, *, include_stale: bool = False) -> list[EdgeFact]:
        uid = self.resolve_uid(asset_uid)
        return [e for e in self.edges.get(uid, []) if include_stale or not e.stale]

    def conflicts_for(self, asset_uid: str) -> list[ConflictPair]:
        return list(self.conflicts.get(self.resolve_uid(asset_uid), []))

    def risk_for(self, asset_uid: str) -> RiskScore | None:
        return self.risks.get(self.resolve_uid(asset_uid))

    def sentinel_for(self, asset_uid: str) -> SentinelScore | None:
        return self.sentinels.get(self.resolve_uid(asset_uid))

    def find_asset_by_serial(self, serial: str) -> str | None:
        key = normalize_serial(serial)
        found = self._serial_index.get(key) if key else None
        return self.resolve_uid(found) if found else None

    def find_asset_by_mac(self, mac: str) -> str | None:
        key = normalize_mac(mac)
        found = self._mac_index.get(key) if key else None
        return self.resolve_uid(found) if found else None

    def find_asset_by_asset_tag(self, tag: str) -> str | None:
        key = normalize_key(tag)
        found = self._tag_index.get(key) if key else None
        return self.resolve_uid(found) if found else None

    def find_asset_by_hostname_site(self, hostname: str, site: str | None) -> str | None:
        host = normalize_key(hostname)
        if not host:
            return None
        site_key = normalize_key(site) or ""
        found = self._hostname_site_index.get(f"{host}|{site_key}")
        if found:
            return self.resolve_uid(found)
        if site_key:
            return None
        found = self._hostname_site_index.get(f"{host}|")
        return self.resolve_uid(found) if found else None

    def find_assets_by_ip(self, ip: str) -> list[str]:
        return sorted(self._ip_index.get(ip, set()))

    def find_asset_by_radio_id(self, radio_id: str) -> list[str]:
        """Every asset holding this radio id on a live assertion. Stale holders never match."""
        wanted = (radio_id or "").strip().lower()
        if not wanted:
            return []
        found: set[str] = set()
        for assertion in self.assertions.values():
            if assertion.field != "radio_id" or assertion.stale:
                continue
            if assertion.value.strip().lower() != wanted:
                continue
            found.add(self.resolve_uid(assertion.asset_uid))
        return sorted(found)

    def get_asset_source(self, key: str) -> AssetSource | None:
        src = self.asset_sources.get(key)
        if src is None:
            return None
        src.asset_uid = self.resolve_uid(src.asset_uid)
        return src

    def snapshot_view(self) -> InMemoryStore:
        return self

    def has_applied(self, record_id: str) -> bool:
        return record_id in self.applied

    def begin_ingest(self) -> None:
        self._ingest_snapshot = self._capture()

    def abort_ingest(self) -> None:
        if self._ingest_snapshot is None:
            return
        self._restore(self._ingest_snapshot)
        self._ingest_snapshot = None

    def commit_applied(self, record: AppliedRecord) -> None:
        if record.id in self.applied:
            raise RuntimeError(f"record already applied: {record.id}")
        self.applied[record.id] = record

    def _capture(self) -> dict[str, Any]:
        return {
            "assets": copy.deepcopy(self.assets),
            "asset_sources": copy.deepcopy(self.asset_sources),
            "assertions": copy.deepcopy(self.assertions),
            "edges": copy.deepcopy(self.edges),
            "conflicts": copy.deepcopy(self.conflicts),
            "risks": copy.deepcopy(self.risks),
            "possible_duplicates": copy.deepcopy(self.possible_duplicates),
            "comm_with": copy.deepcopy(self.comm_with),
            "queried": copy.deepcopy(self.queried),
            "signals": copy.deepcopy(self.signals),
            "occurrences": copy.deepcopy(self.occurrences),
            "sentinels": copy.deepcopy(self.sentinels),
            "applied": copy.deepcopy(self.applied),
            "checkpoints": copy.deepcopy(self.checkpoints),
            "unattributed": copy.deepcopy(self.unattributed),
            "directories": copy.deepcopy(self.directories),
            "people": copy.deepcopy(self.people),
            "accounts": copy.deepcopy(self.accounts),
            "identity_groups": copy.deepcopy(self.identity_groups),
            "identity_apps": copy.deepcopy(self.identity_apps),
            "identity_assertions": copy.deepcopy(self.identity_assertions),
            "identity_assertion_kinds": copy.deepcopy(self.identity_assertion_kinds),
            "identity_edges": copy.deepcopy(self.identity_edges),
            "identity_conflicts": copy.deepcopy(self.identity_conflicts),
            "identity_scores": copy.deepcopy(self.identity_scores),
            "identity_possible_duplicates": copy.deepcopy(self.identity_possible_duplicates),
        }

    def _restore(self, snap: dict[str, Any]) -> None:
        self.assets = snap["assets"]
        self.asset_sources = snap["asset_sources"]
        self.assertions = snap["assertions"]
        self.edges = snap["edges"]
        self.conflicts = snap["conflicts"]
        self.risks = snap["risks"]
        self.possible_duplicates = snap["possible_duplicates"]
        self.comm_with = snap["comm_with"]
        self.queried = snap["queried"]
        self.signals = snap["signals"]
        self.occurrences = snap["occurrences"]
        self.sentinels = snap["sentinels"]
        self.applied = snap["applied"]
        self.checkpoints = snap["checkpoints"]
        self.unattributed = snap["unattributed"]
        self.directories = snap["directories"]
        self.people = snap["people"]
        self.accounts = snap["accounts"]
        self.identity_groups = snap["identity_groups"]
        self.identity_apps = snap["identity_apps"]
        self.identity_assertions = snap["identity_assertions"]
        self.identity_assertion_kinds = snap["identity_assertion_kinds"]
        self.identity_edges = snap["identity_edges"]
        self.identity_conflicts = snap["identity_conflicts"]
        self.identity_scores = snap["identity_scores"]
        self.identity_possible_duplicates = snap["identity_possible_duplicates"]
        self._rebuild_indexes()

    def close_ip_conflicts(
        self,
        ip: str,
        holder_uid: str,
        at: datetime,
        mac: str | None = None,
    ) -> None:
        holder_uid = self.resolve_uid(holder_uid)
        mac_norm = normalize_mac(mac)
        for asset_uid, edges in self.edges.items():
            resolved = self.resolve_uid(asset_uid)
            if resolved == holder_uid:
                continue
            for edge in edges:
                if edge.kind != "HAS_IP" or edge.target_key != ip:
                    continue
                if edge.interval_closed_at() is not None:
                    continue
                other_mac = edge.observing_mac()
                if mac_norm and other_mac and mac_norm == other_mac and resolved == holder_uid:
                    continue
                edge.meta["closed_at"] = dt_meta(at)
                edge.stale = True
        self._rebuild_ip_index()

    def close_missing_ips(self, asset_uid: str, source: str, current_ips: set[str], at: datetime) -> None:
        uid = self.resolve_uid(asset_uid)
        for edge in self.edges.get(uid, []):
            if edge.kind != "HAS_IP" or edge.source != source:
                continue
            if edge.interval_closed_at() is not None:
                continue
            if edge.target_key not in current_ips:
                edge.meta["closed_at"] = dt_meta(at)
                edge.stale = True
        self._rebuild_ip_index()

    def covering_assets(
        self,
        ip: str,
        at: datetime,
        *,
        ip_hold: timedelta,
    ) -> list[tuple[str, str | None]]:
        at = ensure_aware(at)
        found: list[tuple[str, str | None]] = []
        seen: set[str] = set()
        historical: list[tuple[str, str | None]] = []
        open_backfill: list[tuple[str, str | None, datetime]] = []
        for asset_uid, edges in self.edges.items():
            uid = self.resolve_uid(asset_uid)
            asset = self.assets.get(uid)
            if asset and asset.merged_into:
                continue
            for edge in edges:
                if edge.kind != "HAS_IP" or edge.target_key != ip:
                    continue
                first = ensure_aware(edge.interval_first_seen())
                last = ensure_aware(edge.interval_last_seen())
                closed = edge.interval_closed_at()
                end = ensure_aware(closed) if closed is not None else last + ip_hold
                mac = edge.observing_mac()
                if first <= at <= end:
                    historical.append((uid, mac))
                elif closed is None and at < first:
                    open_backfill.append((uid, mac, first))
        for uid, mac in historical:
            if uid not in seen:
                seen.add(uid)
                found.append((uid, mac))
        # Discovery often stamps first_seen at ingest time. If no interval covers T,
        # a unique still-open holder may backfill, but never across a conflicting history.
        if not found:
            unique_open = []
            seen_open: set[str] = set()
            for uid, mac, _first in open_backfill:
                if uid not in seen_open:
                    seen_open.add(uid)
                    unique_open.append((uid, mac))
            if len(unique_open) == 1:
                found = unique_open
            elif len(unique_open) > 1:
                found = unique_open
        return found

    def comm_for(self, asset_uid: str) -> list[CommWith]:
        uid = self.resolve_uid(asset_uid)
        rows = []
        for comm in self.comm_with.values():
            if comm.src_uid == uid or (comm.dst_kind == "asset" and comm.dst_key == uid):
                rows.append(comm)
        return rows

    def queried_for(self, asset_uid: str) -> list[QueriedName]:
        uid = self.resolve_uid(asset_uid)
        return [q for q in self.queried.values() if q.asset_uid == uid]

    def signals_for(self, asset_uid: str, *, include_closed: bool = False) -> list[RiskSignal]:
        uid = self.resolve_uid(asset_uid)
        rows = [s for s in self.signals.values() if s.asset_uid == uid]
        if include_closed:
            return rows
        return [s for s in rows if s.status == "open"]

    def occurrences_for(self, signal_uid: str) -> list[SignalOccurrence]:
        return [o for o in self.occurrences.values() if o.signal_uid == signal_uid]

    def upsert_comm(self, comm: CommWith) -> None:
        existing = self.comm_with.get(comm.key)
        if existing is None:
            self.comm_with[comm.key] = comm
            return
        existing.conn_count += comm.conn_count
        existing.bytes_orig += comm.bytes_orig
        existing.bytes_resp += comm.bytes_resp
        existing.first_seen = min(ensure_aware(existing.first_seen), ensure_aware(comm.first_seen))
        existing.last_seen = max(ensure_aware(existing.last_seen), ensure_aware(comm.last_seen))
        for item in comm.evidence:
            if item not in existing.evidence:
                existing.evidence.append(item)
        existing.evidence = existing.evidence[-5:]

    def upsert_queried(self, row: QueriedName) -> None:
        existing = self.queried.get(row.key)
        if existing is None:
            self.queried[row.key] = row
            return
        existing.count += row.count
        existing.first_seen = min(ensure_aware(existing.first_seen), ensure_aware(row.first_seen))
        existing.last_seen = max(ensure_aware(existing.last_seen), ensure_aware(row.last_seen))

    def put_checkpoint(self, checkpoint: IngestCheckpoint) -> None:
        self.checkpoints[checkpoint.key] = checkpoint

    def get_checkpoint(self, source: str, stream: str) -> IngestCheckpoint | None:
        return self.checkpoints.get(f"{source}:{stream}")

    # Fragment 3: Identity Graph methods

    def _hydrate_person_from_assigned_edge(self, edge: EdgeFact) -> None:
        from hashlib import sha1

        key = edge.target_key
        person = self.people.get(key)
        name = edge.meta.get("name")
        email = edge.meta.get("email")
        if person is None:
            person = Person(key=key, display_name=name)
            self.people[key] = person
        elif name and not person.display_name:
            person.display_name = name

        if email:
            email_norm = normalize_key(email)
            if email_norm:
                uid = f"idassert-{sha1(f'person:{key}:{edge.source}:email:{email_norm}'.encode()).hexdigest()[:16]}"
                self.identity_assertions[uid] = Assertion(
                    uid=uid,
                    field="email",
                    value=email,
                    source=edge.source,
                    asset_uid=key,
                    asset_source_key=f"{edge.source}:assigned",
                    observed_at=edge.observed_at,
                    stale=edge.stale,
                )
                self.identity_assertion_kinds[uid] = "person"
        if name:
            name_norm = normalize_key(name)
            if name_norm:
                uid = f"idassert-{sha1(f'person:{key}:{edge.source}:name:{name_norm}'.encode()).hexdigest()[:16]}"
                self.identity_assertions[uid] = Assertion(
                    uid=uid,
                    field="name",
                    value=name,
                    source=edge.source,
                    asset_uid=key,
                    asset_source_key=f"{edge.source}:assigned",
                    observed_at=edge.observed_at,
                    stale=edge.stale,
                )
                self.identity_assertion_kinds[uid] = "person"

    def hydrate_people_from_edges(self) -> None:
        for edges in self.edges.values():
            for edge in edges:
                if edge.kind == "ASSIGNED_TO":
                    self._hydrate_person_from_assigned_edge(edge)

    def resolve_person_key(self, key: str) -> str:
        seen: set[str] = set()
        current = key
        while current and current not in seen:
            seen.add(current)
            person = self.people.get(current)
            if person is None or not person.merged_into:
                return current
            current = person.merged_into
        return current

    def get_person(self, key: str) -> Person | None:
        resolved = self.resolve_person_key(key)
        return self.people.get(resolved) or self.people.get(key)

    def list_people(self) -> list[Person]:
        self.hydrate_people_from_edges()
        return [p for p in self.people.values() if not p.merged_into]

    def get_account(self, key: str) -> Account | None:
        return self.accounts.get(key)

    def identity_assertions_for(self, target_key: str, *, include_stale: bool = False) -> list[Assertion]:
        resolved = self.resolve_person_key(target_key) if target_key in self.people else target_key
        return [
            a
            for a in self.identity_assertions.values()
            if a.asset_uid == resolved and (include_stale or not a.stale)
        ]

    def identity_conflicts_for(self, target_key: str) -> list[ConflictPair]:
        resolved = self.resolve_person_key(target_key) if target_key in self.people else target_key
        return list(self.identity_conflicts.get(resolved, []))

    def identity_edges_for(
        self,
        *,
        src_key: str | None = None,
        dst_key: str | None = None,
        kind: str | None = None,
        include_stale: bool = False,
    ) -> list[IdentityEdge]:
        out: list[IdentityEdge] = []
        for edge in self.identity_edges.values():
            if not include_stale and edge.stale:
                continue
            if kind and edge.kind != kind:
                continue
            if src_key and edge.src_key != src_key:
                continue
            if dst_key and edge.dst_key != dst_key:
                continue
            out.append(edge)
        return out

    def accounts_for_person(self, person_key: str, *, include_stale: bool = False) -> list[Account]:
        resolved = self.resolve_person_key(person_key)
        edges = self.identity_edges_for(src_key=resolved, kind="HAS_ACCOUNT", include_stale=include_stale)
        out: list[Account] = []
        seen: set[str] = set()
        for edge in edges:
            if edge.dst_key in seen:
                continue
            acct = self.accounts.get(edge.dst_key)
            if acct and (include_stale or not acct.stale):
                seen.add(edge.dst_key)
                out.append(acct)
        return out

    def person_for_account(self, account_key: str, *, include_stale: bool = False) -> str | None:
        edges = self.identity_edges_for(dst_key=account_key, kind="HAS_ACCOUNT", include_stale=include_stale)
        if not edges:
            return None
        return self.resolve_person_key(edges[0].src_key)

    def identity_score_for(self, person_key: str) -> IdentityScore | None:
        return self.identity_scores.get(self.resolve_person_key(person_key))

    def assets_assigned_to(self, person_key: str) -> list[str]:
        resolved = self.resolve_person_key(person_key)
        uids: set[str] = set()
        for asset_uid, edges in self.edges.items():
            asset = self.assets.get(asset_uid)
            if asset and asset.merged_into:
                continue
            for edge in edges:
                if edge.kind == "ASSIGNED_TO" and not edge.stale:
                    if self.resolve_person_key(edge.target_key) == resolved:
                        uids.add(asset_uid)
        return sorted(uids)

    def apply_identity(self, changeset: IdentityChangeSet) -> None:
        for directory in changeset.directories:
            self.directories[directory.key] = directory

        for person in changeset.people:
            existing = self.people.get(person.key)
            if existing is None:
                self.people[person.key] = person
            else:
                if person.display_name:
                    existing.display_name = person.display_name
                if person.merged_into:
                    existing.merged_into = person.merged_into

        for account in changeset.accounts:
            self.accounts[account.key] = account

        for group in changeset.groups:
            self.identity_groups[group.key] = group

        for app in changeset.apps:
            self.identity_apps[app.key] = app

        for target_kind, assertion in changeset.assertions:
            self.identity_assertions[assertion.uid] = assertion
            self.identity_assertion_kinds[assertion.uid] = target_kind

        for edge in changeset.edges:
            self.identity_edges[edge.key] = edge

        for target_key, conflict in changeset.conflicts:
            pairs = self.identity_conflicts[target_key]
            key = tuple(sorted((conflict.left_uid, conflict.right_uid)))
            if not any(tuple(sorted((p.left_uid, p.right_uid))) == key for p in pairs):
                pairs.append(conflict)

        for left, right in changeset.possible_duplicates:
            self.identity_possible_duplicates.add(tuple(sorted((left, right))))

        for score in changeset.scores:
            self.identity_scores[score.person_key] = score

        touched = set(changeset.touched_person_keys) | set(changeset.touched_account_keys)
        self._rebuild_identity_conflicts_for(touched)

    def _rebuild_identity_conflicts_for(self, target_keys: Iterable[str]) -> None:
        for target_key in target_keys:
            live = [a for a in self.identity_assertions_for(target_key) if not a.stale]
            by_field: dict[str, list[Assertion]] = defaultdict(list)
            for a in live:
                by_field[a.field].append(a)
            pairs: list[ConflictPair] = []
            for field, items in by_field.items():
                if field == "mfa":
                    continue
                values = {normalize_key(i.value) or i.value for i in items}
                if len(values) <= 1:
                    continue
                for i, left in enumerate(items):
                    for right in items[i + 1 :]:
                        if (normalize_key(left.value) or left.value) != (
                            normalize_key(right.value) or right.value
                        ):
                            pairs.append(
                                ConflictPair(
                                    left_uid=left.uid,
                                    right_uid=right.uid,
                                    field=field,
                                )
                            )
            self.identity_conflicts[target_key] = pairs

    # Fragment 4: Device Automation methods

    def apply_automation(self, changeset: AutomationChangeSet) -> None:
        for hub in changeset.hubs:
            self.automation_hubs[hub.key] = hub
        for area in changeset.areas:
            self.areas[area.key] = area
        for entity in changeset.entities:
            self.entities[entity.key] = entity
        for automation in changeset.automations:
            self.automations[automation.key] = automation
        for edge in changeset.edges:
            self.automation_edges[edge.key] = edge
        for change in changeset.state_changes:
            self.state_changes[change.uid] = change
        for uid in changeset.pruned_state_changes:
            change = self.state_changes.pop(uid, None)
            if change is not None:
                self.automation_edges.pop(("CHANGED", change.entity_key, uid, change.source), None)
        for record in changeset.applied:
            self.applied[record.id] = record
        for score in changeset.scores:
            self.automation_scores[score.asset_uid] = score

    def automation_edges_for(
        self,
        *,
        src_key: str | None = None,
        dst_key: str | None = None,
        kind: str | None = None,
        include_stale: bool = False,
    ) -> list[AutomationEdge]:
        out: list[AutomationEdge] = []
        for edge in self.automation_edges.values():
            if not include_stale and edge.stale:
                continue
            if kind and edge.kind != kind:
                continue
            if src_key and edge.src_key != src_key:
                continue
            if dst_key and edge.dst_key != dst_key:
                continue
            out.append(edge)
        return out

    def entities_for_asset(self, asset_uid: str, *, include_stale: bool = False) -> list[Entity]:
        uid = self.resolve_uid(asset_uid)
        out: list[Entity] = []
        for edge in self.automation_edges_for(kind="HAS_ENTITY", include_stale=include_stale):
            if self.resolve_uid(edge.src_key) != uid:
                continue
            entity = self.entities.get(edge.dst_key)
            if entity and (include_stale or not entity.stale):
                out.append(entity)
        return sorted(out, key=lambda e: e.key)

    def asset_for_entity(self, entity_key: str) -> str | None:
        for edge in self.automation_edges_for(dst_key=entity_key, kind="HAS_ENTITY"):
            return self.resolve_uid(edge.src_key)
        return None

    def state_changes_for(self, entity_key: str) -> list[StateChange]:
        rows = [c for c in self.state_changes.values() if c.entity_key == entity_key]
        return sorted(rows, key=lambda c: ensure_aware(c.at))

    def automation_score_for(self, asset_uid: str) -> AutomationScore | None:
        return self.automation_scores.get(self.resolve_uid(asset_uid))


class Neo4jStore(GraphStore):
    def __init__(
        self,
        uri: str = "bolt://localhost:7687",
        user: str = "neo4j",
        password: str = "jarvis-dev",
    ) -> None:
        from neo4j import GraphDatabase

        self._driver = GraphDatabase.driver(uri, auth=(user, password))
        self._memory = InMemoryStore()

    def ensure_schema(self) -> None:
        schema_path = Path(__file__).with_name("schema.cypher")
        statements = [
            s.strip()
            for s in schema_path.read_text(encoding="utf-8").split(";")
            if s.strip() and not s.strip().startswith("//")
        ]
        with self._driver.session() as session:
            for statement in statements:
                lines = [ln for ln in statement.splitlines() if not ln.strip().startswith("//")]
                cypher = "\n".join(lines).strip()
                if cypher:
                    session.run(cypher)
        self._memory.ensure_schema()
        self._migrate_legacy_graph()

    def close(self) -> None:
        self._driver.close()

    def _migrate_legacy_graph(self) -> None:
        """Backfill Fragment 1 HAS_IP edges so Fragment 2 interval reads work."""
        with self._driver.session() as session:
            _labels, rels = self._catalog(session)
            if "HAS_IP" not in rels:
                return
            session.run(
                """
                MATCH (:Asset)-[r:HAS_IP]->(:IpAddress)
                WITH r, properties(r) AS props
                SET r.first_seen = coalesce(props.first_seen, props.observed_at),
                    r.last_seen = coalesce(props.last_seen, props.observed_at)
                """
            )
            grouped: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
            for record in session.run(
                """
                MATCH (a:Asset)-[r:HAS_IP]->(i:IpAddress)
                RETURN elementId(r) AS eid, a.uid AS uid, i.value AS ip, properties(r) AS props
                """
            ):
                props = dict(record["props"] or {})
                if props.get("closed_at"):
                    continue
                grouped[(record["uid"], record["ip"], str(props.get("source") or ""))].append(
                    {"eid": record["eid"], "props": props}
                )
            for rows in grouped.values():
                if len(rows) < 2:
                    continue
                rows.sort(key=lambda row: str(row["props"].get("first_seen") or row["props"].get("observed_at") or ""))
                keeper = rows[0]
                last_seen = max(
                    str(row["props"].get("last_seen") or row["props"].get("observed_at") or "") for row in rows
                )
                session.run(
                    """
                    MATCH ()-[r:HAS_IP]->()
                    WHERE elementId(r) = $eid
                    SET r.last_seen = $last_seen, r.observed_at = $last_seen
                    """,
                    eid=keeper["eid"],
                    last_seen=last_seen,
                )
                session.run(
                    """
                    MATCH ()-[r:HAS_IP]->()
                    WHERE elementId(r) IN $eids
                    DELETE r
                    """,
                    eids=[row["eid"] for row in rows[1:]],
                )

    def _catalog(self, session: Any) -> tuple[set[str], set[str]]:
        labels = {record["label"] for record in session.run("CALL db.labels() YIELD label RETURN label")}
        rels = {
            record["relationshipType"]
            for record in session.run("CALL db.relationshipTypes() YIELD relationshipType RETURN relationshipType")
        }
        return labels, rels

    def apply(self, changeset: ChangeSet) -> None:
        self._memory.apply(changeset)
        with self._driver.session() as session:
            self._write_changeset(session, changeset)

    def _write_changeset(self, session: Any, changeset: ChangeSet) -> None:
        for asset in changeset.assets:
            session.run(
                """
                MERGE (a:Asset {uid: $uid})
                ON CREATE SET a.created_at = $created_at
                SET a.display_name = coalesce($display_name, a.display_name),
                    a.merged_into = $merged_into
                """,
                uid=asset.uid,
                created_at=asset.created_at.isoformat(),
                display_name=asset.display_name,
                merged_into=asset.merged_into,
            )
        for src in changeset.asset_sources:
            session.run(
                """
                MERGE (s:AssetSource {key: $key})
                SET s.source = $source,
                    s.source_id = $source_id,
                    s.last_seen = $last_seen,
                    s.stale = $stale
                WITH s
                MATCH (a:Asset {uid: $asset_uid})
                OPTIONAL MATCH (s)-[old:DESCRIBES]->(:Asset)
                DELETE old
                MERGE (s)-[:DESCRIBES]->(a)
                """,
                key=src.key,
                source=src.source,
                source_id=src.source_id,
                last_seen=src.last_seen.isoformat(),
                stale=src.stale,
                asset_uid=src.asset_uid,
            )
        for assertion in changeset.assertions:
            session.run(
                """
                MERGE (x:Assertion {uid: $uid})
                SET x.field = $field,
                    x.value = $value,
                    x.source = $source,
                    x.observed_at = $observed_at,
                    x.stale = $stale,
                    x.asset_source_key = $asset_source_key
                WITH x
                MATCH (a:Asset {uid: $asset_uid})
                MATCH (s:AssetSource {key: $asset_source_key})
                OPTIONAL MATCH (x)-[old:ABOUT]->(:Asset)
                DELETE old
                MERGE (x)-[:ABOUT]->(a)
                MERGE (s)-[:ASSERTS]->(x)
                """,
                uid=assertion.uid,
                field=assertion.field,
                value=assertion.value,
                source=assertion.source,
                observed_at=assertion.observed_at.isoformat(),
                stale=assertion.stale,
                asset_source_key=assertion.asset_source_key,
                asset_uid=assertion.asset_uid,
            )
        for asset_uid, edge in changeset.edges:
            self._write_edge(session, asset_uid, edge)
        for conflict in changeset.conflicts:
            session.run(
                """
                MATCH (l:Assertion {uid: $left})
                MATCH (r:Assertion {uid: $right})
                MERGE (l)-[c:CONFLICTS_WITH]->(r)
                SET c.field = $field
                """,
                left=conflict.left_uid,
                right=conflict.right_uid,
                field=conflict.field,
            )
        for left, right in changeset.possible_duplicates:
            session.run(
                """
                MATCH (a:Asset {uid: $left})
                MATCH (b:Asset {uid: $right})
                MERGE (a)-[:POSSIBLE_DUPLICATE]->(b)
                """,
                left=left,
                right=right,
            )
        for asset_uid, risk in changeset.risks:
            session.run(
                """
                MATCH (a:Asset {uid: $asset_uid})
                MERGE (r:RiskScore {asset_uid: $asset_uid})
                SET r.score = $score,
                    r.reasons = $reasons,
                    r.computed_at = $computed_at
                MERGE (a)-[:HAS_RISK]->(r)
                """,
                asset_uid=asset_uid,
                score=risk.score,
                reasons=risk.reasons,
                computed_at=risk.computed_at.isoformat(),
            )
        for asset_uid, sentinel in changeset.sentinels:
            self._write_sentinel(session, asset_uid, sentinel)

    def apply_visibility_tx(self, mutator) -> bool:
        """Apply one ingest record atomically in memory and Neo4j."""
        self._memory.begin_ingest()
        try:
            applied = mutator(self._memory)
            if not applied:
                self._memory.abort_ingest()
                return False

            def _write(tx: Any) -> None:
                self._write_visibility_state(tx, self._memory)

            with self._driver.session() as session:
                session.execute_write(_write)
            self._memory._ingest_snapshot = None
            return True
        except Exception:
            self._memory.abort_ingest()
            raise

    def sync_memory(self) -> None:
        def _write(tx: Any) -> None:
            self._write_visibility_state(tx, self._memory)

        with self._driver.session() as session:
            session.execute_write(_write)

    def _write_visibility_state(self, tx: Any, mem: InMemoryStore) -> None:
        for asset in mem.assets.values():
            tx.run(
                """
                MERGE (a:Asset {uid: $uid})
                ON CREATE SET a.created_at = $created_at
                SET a.display_name = coalesce($display_name, a.display_name),
                    a.merged_into = $merged_into
                """,
                uid=asset.uid,
                created_at=asset.created_at.isoformat(),
                display_name=asset.display_name,
                merged_into=asset.merged_into,
            )
        for src in mem.asset_sources.values():
            tx.run(
                """
                MERGE (s:AssetSource {key: $key})
                SET s.source = $source, s.source_id = $source_id,
                    s.last_seen = $last_seen, s.stale = $stale
                WITH s
                MATCH (a:Asset {uid: $asset_uid})
                OPTIONAL MATCH (s)-[old:DESCRIBES]->(:Asset)
                DELETE old
                MERGE (s)-[:DESCRIBES]->(a)
                """,
                key=src.key,
                source=src.source,
                source_id=src.source_id,
                last_seen=src.last_seen.isoformat(),
                stale=src.stale,
                asset_uid=src.asset_uid,
            )
        for assertion in mem.assertions.values():
            tx.run(
                """
                MERGE (x:Assertion {uid: $uid})
                SET x.field = $field, x.value = $value, x.source = $source,
                    x.observed_at = $observed_at, x.stale = $stale,
                    x.asset_source_key = $asset_source_key
                WITH x
                MATCH (a:Asset {uid: $asset_uid})
                MATCH (s:AssetSource {key: $asset_source_key})
                OPTIONAL MATCH (x)-[old:ABOUT]->(:Asset)
                DELETE old
                MERGE (x)-[:ABOUT]->(a)
                MERGE (s)-[:ASSERTS]->(x)
                """,
                uid=assertion.uid,
                field=assertion.field,
                value=assertion.value,
                source=assertion.source,
                observed_at=assertion.observed_at.isoformat(),
                stale=assertion.stale,
                asset_source_key=assertion.asset_source_key,
                asset_uid=assertion.asset_uid,
            )
        for asset_uid, edges in mem.edges.items():
            for edge in edges:
                self._write_edge(tx, asset_uid, edge)
        for comm in mem.comm_with.values():
            self._write_comm(tx, comm)
        for row in mem.queried.values():
            tx.run(
                """
                MATCH (a:Asset {uid: $asset_uid})
                MERGE (d:DnsName {value: $name})
                MERGE (a)-[r:QUERIED {source: $source}]->(d)
                SET r.count = $count, r.first_seen = $first_seen, r.last_seen = $last_seen
                """,
                asset_uid=row.asset_uid,
                name=row.name,
                source=row.source,
                count=row.count,
                first_seen=row.first_seen.isoformat(),
                last_seen=row.last_seen.isoformat(),
            )
        for signal in mem.signals.values():
            tx.run(
                """
                MERGE (s:RiskSignal {uid: $uid})
                SET s.source = $source, s.status = $status, s.opened_at = $opened_at,
                    s.last_seen = $last_seen, s.title = $title, s.severity = $severity,
                    s.high_severity = $high_severity, s.resolved_at = $resolved_at,
                    s.expired_at = $expired_at
                WITH s
                MATCH (a:Asset {uid: $asset_uid})
                OPTIONAL MATCH (:Asset)-[old:HAS_SIGNAL]->(s)
                DELETE old
                MERGE (a)-[:HAS_SIGNAL]->(s)
                """,
                uid=signal.uid,
                source=signal.source,
                status=signal.status,
                opened_at=signal.opened_at.isoformat(),
                last_seen=signal.last_seen.isoformat(),
                title=signal.title,
                severity=signal.severity,
                high_severity=signal.high_severity,
                resolved_at=signal.resolved_at.isoformat() if signal.resolved_at else None,
                expired_at=signal.expired_at.isoformat() if signal.expired_at else None,
                asset_uid=signal.asset_uid,
            )
        for occ in mem.occurrences.values():
            tx.run(
                """
                MERGE (o:SignalOccurrence {uid: $uid})
                SET o.source = $source, o.status = $status, o.observed_at = $observed_at,
                    o.title = $title
                WITH o
                MATCH (s:RiskSignal {uid: $signal_uid})
                MERGE (s)-[:HAS_OCCURRENCE]->(o)
                """,
                uid=occ.uid,
                source=occ.source,
                status=occ.status,
                observed_at=occ.observed_at.isoformat(),
                title=occ.title,
                signal_uid=occ.signal_uid,
            )
        for record in mem.applied.values():
            tx.run(
                """
                MERGE (r:AppliedRecord {id: $id})
                SET r.source = $source, r.event_time = $event_time
                """,
                id=record.id,
                source=record.source,
                event_time=record.event_time.isoformat(),
            )
        for asset_uid, sentinel in mem.sentinels.items():
            self._write_sentinel(tx, asset_uid, sentinel)
        for asset_uid, risk in mem.risks.items():
            tx.run(
                """
                MATCH (a:Asset {uid: $asset_uid})
                MERGE (r:RiskScore {asset_uid: $asset_uid})
                SET r.score = $score, r.reasons = $reasons, r.computed_at = $computed_at
                MERGE (a)-[:HAS_RISK]->(r)
                """,
                asset_uid=asset_uid,
                score=risk.score,
                reasons=risk.reasons,
                computed_at=risk.computed_at.isoformat(),
            )

    def write_checkpoint(self, checkpoint: IngestCheckpoint) -> None:
        self._memory.put_checkpoint(checkpoint)
        with self._driver.session() as session:
            session.run(
                """
                MERGE (c:IngestCheckpoint {key: $key})
                SET c.source = $source, c.stream = $stream, c.path = $path,
                    c.inode = $inode, c.offset = $offset, c.last_event_ts = $last_event_ts,
                    c.cursor = $cursor, c.last_id = $last_id
                """,
                key=checkpoint.key,
                source=checkpoint.source,
                stream=checkpoint.stream,
                path=checkpoint.path,
                inode=checkpoint.inode,
                offset=checkpoint.offset,
                last_event_ts=checkpoint.last_event_ts.isoformat() if checkpoint.last_event_ts else None,
                cursor=checkpoint.cursor,
                last_id=checkpoint.last_id,
            )

    def _write_sentinel(self, session: Any, asset_uid: str, sentinel: SentinelScore) -> None:
        session.run(
            """
            MATCH (a:Asset {uid: $asset_uid})
            MERGE (s:SentinelScore {asset_uid: $asset_uid})
            SET s.score = $score, s.reasons = $reasons, s.computed_at = $computed_at
            MERGE (a)-[:HAS_SENTINEL]->(s)
            """,
            asset_uid=asset_uid,
            score=sentinel.score,
            reasons=sentinel.reasons,
            computed_at=sentinel.computed_at.isoformat(),
        )

    def _write_comm(self, session: Any, comm: CommWith) -> None:
        if comm.dst_kind == "asset":
            session.run(
                """
                MATCH (src:Asset {uid: $src})
                MATCH (dst:Asset {uid: $dst})
                MERGE (src)-[r:COMM_WITH {proto: $proto, service: $service, dst_port: $dst_port, source: $source}]->(dst)
                SET r.conn_count = $conn_count, r.bytes_orig = $bytes_orig, r.bytes_resp = $bytes_resp,
                    r.first_seen = $first_seen, r.last_seen = $last_seen, r.evidence = $evidence
                """,
                src=comm.src_uid,
                dst=comm.dst_key,
                proto=comm.proto,
                service=comm.service,
                dst_port=comm.dst_port,
                source=comm.source,
                conn_count=comm.conn_count,
                bytes_orig=comm.bytes_orig,
                bytes_resp=comm.bytes_resp,
                first_seen=comm.first_seen.isoformat(),
                last_seen=comm.last_seen.isoformat(),
                evidence=comm.evidence,
            )
        else:
            session.run(
                """
                MATCH (src:Asset {uid: $src})
                MERGE (dst:IpAddress {value: $dst})
                MERGE (src)-[r:COMM_WITH {proto: $proto, service: $service, dst_port: $dst_port, source: $source}]->(dst)
                SET r.conn_count = $conn_count, r.bytes_orig = $bytes_orig, r.bytes_resp = $bytes_resp,
                    r.first_seen = $first_seen, r.last_seen = $last_seen, r.evidence = $evidence
                """,
                src=comm.src_uid,
                dst=comm.dst_key,
                proto=comm.proto,
                service=comm.service,
                dst_port=comm.dst_port,
                source=comm.source,
                conn_count=comm.conn_count,
                bytes_orig=comm.bytes_orig,
                bytes_resp=comm.bytes_resp,
                first_seen=comm.first_seen.isoformat(),
                last_seen=comm.last_seen.isoformat(),
                evidence=comm.evidence,
            )

    def _write_has_ip(self, session: Any, asset_uid: str, edge: EdgeFact) -> None:
        session.run(
            """
            MATCH (a:Asset {uid: $asset_uid})
            MERGE (i:IpAddress {value: $value})
            """,
            asset_uid=asset_uid,
            value=edge.target_key,
        )
        first_seen = edge.interval_first_seen().isoformat()
        last_seen = edge.interval_last_seen().isoformat()
        closed_at = edge.interval_closed_at().isoformat() if edge.interval_closed_at() else None
        rows = list(
            session.run(
                """
                MATCH (a:Asset {uid: $asset_uid})-[r:HAS_IP]->(i:IpAddress {value: $value})
                WHERE properties(r).source = $source
                RETURN elementId(r) AS eid, properties(r) AS props
                """,
                asset_uid=asset_uid,
                value=edge.target_key,
                source=edge.source,
            )
        )
        match_id = None
        extra_open: list[str] = []
        for record in rows:
            props = dict(record["props"] or {})
            if props.get("first_seen") == first_seen:
                match_id = record["eid"]
                break
        if match_id is None and closed_at is None:
            opens = [record for record in rows if not dict(record["props"] or {}).get("closed_at")]
            if opens:
                opens.sort(
                    key=lambda record: str(
                        dict(record["props"] or {}).get("first_seen")
                        or dict(record["props"] or {}).get("observed_at")
                        or ""
                    )
                )
                match_id = opens[0]["eid"]
                extra_open = [record["eid"] for record in opens[1:]]
        params = {
            "first_seen": first_seen,
            "last_seen": last_seen,
            "observed_at": edge.observed_at.isoformat(),
            "closed_at": closed_at,
            "mac": edge.observing_mac(),
            "stale": edge.stale,
            "source": edge.source,
        }
        if match_id is None:
            session.run(
                """
                MATCH (a:Asset {uid: $asset_uid})
                MATCH (i:IpAddress {value: $value})
                CREATE (a)-[r:HAS_IP {source: $source}]->(i)
                SET r.first_seen = $first_seen,
                    r.last_seen = $last_seen,
                    r.observed_at = $observed_at,
                    r.closed_at = $closed_at,
                    r.mac = $mac,
                    r.stale = $stale
                """,
                asset_uid=asset_uid,
                value=edge.target_key,
                **params,
            )
            return
        session.run(
            """
            MATCH ()-[r:HAS_IP]->()
            WHERE elementId(r) = $eid
            SET r.first_seen = CASE
                    WHEN properties(r).first_seen IS NULL OR properties(r).first_seen > $first_seen THEN $first_seen
                    ELSE properties(r).first_seen
                END,
                r.last_seen = $last_seen,
                r.observed_at = $observed_at,
                r.closed_at = $closed_at,
                r.mac = coalesce($mac, properties(r).mac),
                r.stale = $stale
            """,
            eid=match_id,
            **params,
        )
        if extra_open:
            session.run(
                """
                MATCH ()-[r:HAS_IP]->()
                WHERE elementId(r) IN $eids
                DELETE r
                """,
                eids=extra_open,
            )

    def _write_edge(self, session: Any, asset_uid: str, edge: EdgeFact) -> None:
        if edge.kind == "HAS_IP":
            self._write_has_ip(session, asset_uid, edge)
        elif edge.kind == "IN_SEGMENT":
            session.run(
                """
                MATCH (a:Asset {uid: $asset_uid})
                MERGE (n:NetworkSegment {name: $name})
                MERGE (a)-[r:IN_SEGMENT {source: $source}]->(n)
                SET r.observed_at = $observed_at, r.stale = $stale
                """,
                asset_uid=asset_uid,
                name=edge.target_key,
                source=edge.source,
                observed_at=edge.observed_at.isoformat(),
                stale=edge.stale,
            )
        elif edge.kind == "ASSIGNED_TO":
            session.run(
                """
                MATCH (a:Asset {uid: $asset_uid})
                MERGE (p:Person {key: $key})
                SET p.name = coalesce($name, p.name),
                    p.email = coalesce($email, p.email)
                MERGE (a)-[r:ASSIGNED_TO {source: $source}]->(p)
                SET r.observed_at = $observed_at, r.stale = $stale
                """,
                asset_uid=asset_uid,
                key=edge.target_key,
                name=edge.meta.get("name"),
                email=edge.meta.get("email"),
                source=edge.source,
                observed_at=edge.observed_at.isoformat(),
                stale=edge.stale,
            )
        elif edge.kind == "RUNS_APP":
            session.run(
                """
                MATCH (a:Asset {uid: $asset_uid})
                MERGE (app:Application {key: $key})
                SET app.name = $name, app.version = $version
                MERGE (a)-[r:RUNS_APP {source: $source}]->(app)
                SET r.observed_at = $observed_at, r.stale = $stale
                """,
                asset_uid=asset_uid,
                key=edge.target_key,
                name=edge.meta.get("name"),
                version=edge.meta.get("version"),
                source=edge.source,
                observed_at=edge.observed_at.isoformat(),
                stale=edge.stale,
            )
        elif edge.kind == "EXPOSES":
            session.run(
                """
                MATCH (a:Asset {uid: $asset_uid})
                MERGE (s:Service {key: $key})
                SET s.port = $port, s.proto = $proto,
                    s.product = $product, s.version = $version
                MERGE (a)-[r:EXPOSES {source: $source}]->(s)
                SET r.observed_at = $observed_at, r.stale = $stale
                """,
                asset_uid=asset_uid,
                key=edge.target_key,
                port=edge.meta.get("port"),
                proto=edge.meta.get("proto"),
                product=edge.meta.get("product"),
                version=edge.meta.get("version"),
                source=edge.source,
                observed_at=edge.observed_at.isoformat(),
                stale=edge.stale,
            )

    def get_asset(self, uid: str) -> Asset | None:
        return self._memory.get_asset(uid)

    def list_assets(self) -> list[Asset]:
        return self._memory.list_assets()

    def asset_sources_for(self, asset_uid: str) -> list[AssetSource]:
        return self._memory.asset_sources_for(asset_uid)

    def assertions_for(self, asset_uid: str, *, include_stale: bool = False) -> list[Assertion]:
        return self._memory.assertions_for(asset_uid, include_stale=include_stale)

    def edges_for(self, asset_uid: str, *, include_stale: bool = False) -> list[EdgeFact]:
        return self._memory.edges_for(asset_uid, include_stale=include_stale)

    def conflicts_for(self, asset_uid: str) -> list[ConflictPair]:
        return self._memory.conflicts_for(asset_uid)

    def risk_for(self, asset_uid: str) -> RiskScore | None:
        return self._memory.risk_for(asset_uid)

    def find_asset_by_serial(self, serial: str) -> str | None:
        return self._memory.find_asset_by_serial(serial)

    def find_asset_by_mac(self, mac: str) -> str | None:
        return self._memory.find_asset_by_mac(mac)

    def find_asset_by_asset_tag(self, tag: str) -> str | None:
        return self._memory.find_asset_by_asset_tag(tag)

    def find_asset_by_hostname_site(self, hostname: str, site: str | None) -> str | None:
        return self._memory.find_asset_by_hostname_site(hostname, site)

    def find_assets_by_ip(self, ip: str) -> list[str]:
        return self._memory.find_assets_by_ip(ip)

    def find_asset_by_radio_id(self, radio_id: str) -> list[str]:
        return self._memory.find_asset_by_radio_id(radio_id)

    def get_asset_source(self, key: str) -> AssetSource | None:
        return self._memory.get_asset_source(key)

    def resolve_uid(self, uid: str) -> str:
        return self._memory.resolve_uid(uid)

    def sentinel_for(self, asset_uid: str) -> SentinelScore | None:
        return self._memory.sentinel_for(asset_uid)

    def has_applied(self, record_id: str) -> bool:
        return self._memory.has_applied(record_id)

    def covering_assets(self, ip: str, at: datetime, *, ip_hold: timedelta) -> list[tuple[str, str | None]]:
        return self._memory.covering_assets(ip, at, ip_hold=ip_hold)

    def comm_for(self, asset_uid: str) -> list[CommWith]:
        return self._memory.comm_for(asset_uid)

    def queried_for(self, asset_uid: str) -> list[QueriedName]:
        return self._memory.queried_for(asset_uid)

    def signals_for(self, asset_uid: str, *, include_closed: bool = False) -> list[RiskSignal]:
        return self._memory.signals_for(asset_uid, include_closed=include_closed)

    def occurrences_for(self, signal_uid: str) -> list[SignalOccurrence]:
        return self._memory.occurrences_for(signal_uid)

    # Fragment 3: Identity Graph delegation + Neo4j persistence

    def resolve_person_key(self, key: str) -> str:
        return self._memory.resolve_person_key(key)

    def get_person(self, key: str) -> Person | None:
        return self._memory.get_person(key)

    def list_people(self) -> list[Person]:
        return self._memory.list_people()

    def get_account(self, key: str) -> Account | None:
        return self._memory.get_account(key)

    def identity_assertions_for(self, target_key: str, *, include_stale: bool = False) -> list[Assertion]:
        return self._memory.identity_assertions_for(target_key, include_stale=include_stale)

    def identity_conflicts_for(self, target_key: str) -> list[ConflictPair]:
        return self._memory.identity_conflicts_for(target_key)

    def identity_edges_for(
        self,
        *,
        src_key: str | None = None,
        dst_key: str | None = None,
        kind: str | None = None,
        include_stale: bool = False,
    ) -> list[IdentityEdge]:
        return self._memory.identity_edges_for(
            src_key=src_key, dst_key=dst_key, kind=kind, include_stale=include_stale
        )

    def accounts_for_person(self, person_key: str, *, include_stale: bool = False) -> list[Account]:
        return self._memory.accounts_for_person(person_key, include_stale=include_stale)

    def person_for_account(self, account_key: str, *, include_stale: bool = False) -> str | None:
        return self._memory.person_for_account(account_key, include_stale=include_stale)

    def identity_score_for(self, person_key: str) -> IdentityScore | None:
        return self._memory.identity_score_for(person_key)

    def assets_assigned_to(self, person_key: str) -> list[str]:
        return self._memory.assets_assigned_to(person_key)

    def hydrate_people_from_edges(self) -> None:
        self._memory.hydrate_people_from_edges()

    def apply_identity(self, changeset: IdentityChangeSet) -> None:
        self._memory.apply_identity(changeset)
        with self._driver.session() as session:
            for directory in changeset.directories:
                session.run(
                    """
                    MERGE (d:Directory {key: $key})
                    SET d.source = $source, d.name = coalesce($name, d.name)
                    """,
                    key=directory.key,
                    source=directory.source,
                    name=directory.name,
                )
            for person in changeset.people:
                session.run(
                    """
                    MERGE (p:Person {key: $key})
                    SET p.display_name = coalesce($display_name, p.display_name),
                        p.merged_into = coalesce($merged_into, p.merged_into),
                        p.created_at = coalesce(p.created_at, $created_at)
                    """,
                    key=person.key,
                    display_name=person.display_name,
                    merged_into=person.merged_into,
                    created_at=person.created_at.isoformat(),
                )
            for account in changeset.accounts:
                session.run(
                    """
                    MERGE (a:Account {key: $key})
                    SET a.source = $source,
                        a.directory_key = $directory_key,
                        a.account_id = $account_id,
                        a.is_federated = $is_federated,
                        a.provider = $provider,
                        a.last_seen = $last_seen,
                        a.stale = $stale
                    """,
                    key=account.key,
                    source=account.source,
                    directory_key=account.directory_key,
                    account_id=account.account_id,
                    is_federated=account.is_federated,
                    provider=account.provider,
                    last_seen=account.last_seen.isoformat(),
                    stale=account.stale,
                )
            for group in changeset.groups:
                session.run(
                    """
                    MERGE (g:IdentityGroup {key: $key})
                    SET g.source = $source,
                        g.directory_key = $directory_key,
                        g.name = $name
                    """,
                    key=group.key,
                    source=group.source,
                    directory_key=group.directory_key,
                    name=group.name,
                )
            for app in changeset.apps:
                session.run(
                    """
                    MERGE (app:IdentityApp {key: $key})
                    SET app.source = $source,
                        app.directory_key = $directory_key,
                        app.name = $name,
                        app.url = $url,
                        app.access_model = $access_model,
                        app.enabled = $enabled
                    """,
                    key=app.key,
                    source=app.source,
                    directory_key=app.directory_key,
                    name=app.name,
                    url=app.url,
                    access_model=app.access_model,
                    enabled=app.enabled,
                )
            for target_kind, assertion in changeset.assertions:
                label = "Person" if target_kind == "person" else "Account"
                session.run(
                    f"""
                    MATCH (t:{label} {{key: $target_key}})
                    MERGE (x:Assertion {{uid: $uid}})
                    SET x.field = $field,
                        x.value = $value,
                        x.source = $source,
                        x.asset_source_key = $asset_source_key,
                        x.observed_at = $observed_at,
                        x.stale = $stale,
                        x.target_kind = $target_kind
                    MERGE (x)-[:ABOUT]->(t)
                    """,
                    target_key=assertion.asset_uid,
                    uid=assertion.uid,
                    field=assertion.field,
                    value=assertion.value,
                    source=assertion.source,
                    asset_source_key=assertion.asset_source_key,
                    observed_at=assertion.observed_at.isoformat(),
                    stale=assertion.stale,
                    target_kind=target_kind,
                )
            for edge in changeset.edges:
                self._write_identity_edge(session, edge)
            for _target_key, conflict in changeset.conflicts:
                session.run(
                    """
                    MATCH (l:Assertion {uid: $left}), (r:Assertion {uid: $right})
                    MERGE (l)-[c:CONFLICTS_WITH {field: $field}]->(r)
                    """,
                    left=conflict.left_uid,
                    right=conflict.right_uid,
                    field=conflict.field,
                )
            for left, right in changeset.possible_duplicates:
                session.run(
                    """
                    MATCH (a:Person {key: $left}), (b:Person {key: $right})
                    MERGE (a)-[:POSSIBLE_DUPLICATE]-(b)
                    """,
                    left=left,
                    right=right,
                )
            for score in changeset.scores:
                session.run(
                    """
                    MATCH (p:Person {key: $person_key})
                    MERGE (s:IdentityScore {person_key: $person_key})
                    SET s.score = $score,
                        s.reasons = $reasons,
                        s.computed_at = $computed_at
                    MERGE (p)-[:HAS_IDENTITY_SCORE]->(s)
                    """,
                    person_key=score.person_key,
                    score=score.score,
                    reasons=score.reasons,
                    computed_at=score.computed_at.isoformat(),
                )

    def _write_identity_edge(self, session: Any, edge: IdentityEdge) -> None:
        mapping = {
            "IN_DIRECTORY": ("Account", "key", "Directory", "key"),
            "HAS_ACCOUNT": ("Person", "key", "Account", "key"),
            "FEDERATED_AS": ("Account", "key", "Account", "key"),
            "MEMBER_OF": ("Account", "key", "IdentityGroup", "key"),
            "CAN_ACCESS": ("Account", "key", "IdentityApp", "key"),
            "HOSTED_BY": ("IdentityApp", "key", "Asset", "uid"),
        }
        spec = mapping.get(edge.kind)
        if spec is None:
            return
        src_label, src_prop, dst_label, dst_prop = spec
        session.run(
            f"""
            MATCH (s:{src_label} {{{src_prop}: $src_key}})
            MATCH (d:{dst_label} {{{dst_prop}: $dst_key}})
            MERGE (s)-[r:{edge.kind} {{source: $source}}]->(d)
            SET r.observed_at = $observed_at, r.stale = $stale
            """,
            src_key=edge.src_key,
            dst_key=edge.dst_key,
            source=edge.source,
            observed_at=edge.observed_at.isoformat(),
            stale=edge.stale,
        )

    # Fragment 4: Device Automation delegation + Neo4j persistence

    _AUTOMATION_EDGE_SPECS = {
        "HAS_ENTITY": ("Asset", "uid", "Entity", "key"),
        "MANAGED_BY": ("Entity", "key", "AutomationHub", "key"),
        "IN_AREA": ("Asset", "uid", "Area", "key"),
        "IN_HUB": ("Area", "key", "AutomationHub", "key"),
        "DEFINED_IN": ("Automation", "key", "AutomationHub", "key"),
        "TRIGGERED_BY": ("Automation", "key", "Entity", "key"),
        "READS": ("Automation", "key", "Entity", "key"),
        "ACTS_ON": ("Automation", "key", "Entity", "key"),
        "CHANGED": ("Entity", "key", "StateChange", "uid"),
        "RUNS_ON": ("AutomationHub", "key", "Asset", "uid"),
    }

    def automation_edges_for(
        self,
        *,
        src_key: str | None = None,
        dst_key: str | None = None,
        kind: str | None = None,
        include_stale: bool = False,
    ) -> list[AutomationEdge]:
        return self._memory.automation_edges_for(
            src_key=src_key, dst_key=dst_key, kind=kind, include_stale=include_stale
        )

    def entities_for_asset(self, asset_uid: str, *, include_stale: bool = False) -> list[Entity]:
        return self._memory.entities_for_asset(asset_uid, include_stale=include_stale)

    def asset_for_entity(self, entity_key: str) -> str | None:
        return self._memory.asset_for_entity(entity_key)

    def state_changes_for(self, entity_key: str) -> list[StateChange]:
        return self._memory.state_changes_for(entity_key)

    def automation_score_for(self, asset_uid: str) -> AutomationScore | None:
        return self._memory.automation_score_for(asset_uid)

    def apply_automation(self, changeset: AutomationChangeSet) -> None:
        import json as _json

        def _write(tx: Any) -> None:
            for hub in changeset.hubs:
                tx.run(
                    """
                    MERGE (h:AutomationHub {key: $key})
                    SET h.source = $source, h.instance = $instance, h.url = $url,
                        h.name = $name, h.last_seen = $last_seen, h.stale = $stale
                    """,
                    key=hub.key,
                    source=hub.source,
                    instance=hub.instance,
                    url=hub.url,
                    name=hub.name,
                    last_seen=hub.last_seen.isoformat(),
                    stale=hub.stale,
                )
            for area in changeset.areas:
                tx.run(
                    """
                    MERGE (a:Area {key: $key})
                    SET a.source = $source, a.hub_key = $hub_key, a.area_id = $area_id,
                        a.name = $name, a.stale = $stale
                    """,
                    key=area.key,
                    source=area.source,
                    hub_key=area.hub_key,
                    area_id=area.area_id,
                    name=area.name,
                    stale=area.stale,
                )
            for entity in changeset.entities:
                tx.run(
                    """
                    MERGE (e:Entity {key: $key})
                    SET e.source = $source, e.hub_key = $hub_key, e.entity_id = $entity_id,
                        e.domain = $domain, e.name = $name, e.device_class = $device_class,
                        e.unit = $unit, e.state = $state, e.last_changed = $last_changed,
                        e.available = $available, e.last_seen = $last_seen, e.stale = $stale,
                        e.meta_json = $meta_json
                    """,
                    key=entity.key,
                    source=entity.source,
                    hub_key=entity.hub_key,
                    entity_id=entity.entity_id,
                    domain=entity.domain,
                    name=entity.name,
                    device_class=entity.device_class,
                    unit=entity.unit,
                    state=entity.state,
                    last_changed=entity.last_changed.isoformat() if entity.last_changed else None,
                    available=entity.available,
                    last_seen=entity.last_seen.isoformat(),
                    stale=entity.stale,
                    meta_json=_json.dumps(entity.meta, sort_keys=True),
                )
            for automation in changeset.automations:
                tx.run(
                    """
                    MERGE (a:Automation {key: $key})
                    SET a.source = $source, a.hub_key = $hub_key, a.automation_id = $automation_id,
                        a.name = $name, a.enabled = $enabled, a.mode = $mode,
                        a.unresolved_refs = $unresolved_refs, a.last_seen = $last_seen,
                        a.stale = $stale, a.meta_json = $meta_json
                    """,
                    key=automation.key,
                    source=automation.source,
                    hub_key=automation.hub_key,
                    automation_id=automation.automation_id,
                    name=automation.name,
                    enabled=automation.enabled,
                    mode=automation.mode,
                    unresolved_refs=automation.unresolved_refs,
                    last_seen=automation.last_seen.isoformat(),
                    stale=automation.stale,
                    meta_json=_json.dumps(automation.meta, sort_keys=True),
                )
            for change in changeset.state_changes:
                tx.run(
                    """
                    MERGE (s:StateChange {uid: $uid})
                    SET s.entity_key = $entity_key, s.source = $source,
                        s.from_state = $from_state, s.to_state = $to_state, s.at = $at
                    """,
                    uid=change.uid,
                    entity_key=change.entity_key,
                    source=change.source,
                    from_state=change.from_state,
                    to_state=change.to_state,
                    at=change.at.isoformat(),
                )
            for edge in changeset.edges:
                self._write_automation_edge(tx, edge)
            if changeset.pruned_state_changes:
                tx.run(
                    "MATCH (s:StateChange) WHERE s.uid IN $uids DETACH DELETE s",
                    uids=list(changeset.pruned_state_changes),
                )
            for record in changeset.applied:
                tx.run(
                    """
                    MERGE (r:AppliedRecord {id: $id})
                    SET r.source = $source, r.event_time = $event_time
                    """,
                    id=record.id,
                    source=record.source,
                    event_time=record.event_time.isoformat(),
                )
            for score in changeset.scores:
                tx.run(
                    """
                    MATCH (a:Asset {uid: $asset_uid})
                    MERGE (s:AutomationScore {asset_uid: $asset_uid})
                    SET s.score = $score, s.reasons = $reasons, s.computed_at = $computed_at
                    MERGE (a)-[:HAS_AUTOMATION_SCORE]->(s)
                    """,
                    asset_uid=score.asset_uid,
                    score=score.score,
                    reasons=score.reasons,
                    computed_at=score.computed_at.isoformat(),
                )

        with self._driver.session() as session:
            session.execute_write(_write)
        self._memory.apply_automation(changeset)

    def _write_automation_edge(self, tx: Any, edge: AutomationEdge) -> None:
        import json as _json

        spec = self._AUTOMATION_EDGE_SPECS.get(edge.kind)
        if spec is None:
            return
        src_label, src_prop, dst_label, dst_prop = spec
        # Automations may reference an entity on a hub that has not been synced yet.
        dst_clause = (
            f"MERGE (d:{dst_label} {{{dst_prop}: $dst_key}})"
            if edge.kind in {"TRIGGERED_BY", "READS", "ACTS_ON"}
            else f"MATCH (d:{dst_label} {{{dst_prop}: $dst_key}})"
        )
        tx.run(
            f"""
            MATCH (s:{src_label} {{{src_prop}: $src_key}})
            {dst_clause}
            MERGE (s)-[r:{edge.kind} {{source: $source}}]->(d)
            SET r.observed_at = $observed_at, r.stale = $stale, r.meta_json = $meta_json
            """,
            src_key=edge.src_key,
            dst_key=edge.dst_key,
            source=edge.source,
            observed_at=edge.observed_at.isoformat(),
            stale=edge.stale,
            meta_json=_json.dumps(edge.meta, sort_keys=True),
        )

    def _load_automation(self, session: Any, mem: InMemoryStore, labels: set[str], rels: set[str]) -> None:
        import json as _json

        def _meta(props: dict[str, Any]) -> dict[str, Any]:
            raw = props.get("meta_json")
            return _json.loads(raw) if raw else {}

        if "AutomationHub" in labels:
            for record in session.run("MATCH (h:AutomationHub) RETURN properties(h) AS props"):
                p = dict(record["props"] or {})
                mem.automation_hubs[p["key"]] = AutomationHub(
                    key=p["key"],
                    source=p.get("source") or "",
                    instance=p.get("instance") or "",
                    url=p.get("url"),
                    name=p.get("name"),
                    last_seen=_parse_dt(p.get("last_seen")),
                    stale=bool(p.get("stale")),
                )
        if "Area" in labels:
            for record in session.run("MATCH (a:Area) RETURN properties(a) AS props"):
                p = dict(record["props"] or {})
                mem.areas[p["key"]] = Area(
                    key=p["key"],
                    source=p.get("source") or "",
                    hub_key=p.get("hub_key") or "",
                    area_id=p.get("area_id") or "",
                    name=p.get("name"),
                    stale=bool(p.get("stale")),
                )
        if "Entity" in labels:
            for record in session.run("MATCH (e:Entity) WHERE e.entity_id IS NOT NULL RETURN properties(e) AS props"):
                p = dict(record["props"] or {})
                mem.entities[p["key"]] = Entity(
                    key=p["key"],
                    source=p.get("source") or "",
                    hub_key=p.get("hub_key") or "",
                    entity_id=p.get("entity_id") or "",
                    domain=p.get("domain") or "",
                    name=p.get("name"),
                    device_class=p.get("device_class"),
                    unit=p.get("unit"),
                    state=p.get("state"),
                    last_changed=_parse_dt(p["last_changed"]) if p.get("last_changed") else None,
                    available=bool(p.get("available", True)),
                    last_seen=_parse_dt(p.get("last_seen")),
                    stale=bool(p.get("stale")),
                    meta=_meta(p),
                )
        if "Automation" in labels:
            for record in session.run("MATCH (a:Automation) RETURN properties(a) AS props"):
                p = dict(record["props"] or {})
                mem.automations[p["key"]] = Automation(
                    key=p["key"],
                    source=p.get("source") or "",
                    hub_key=p.get("hub_key") or "",
                    automation_id=p.get("automation_id") or "",
                    name=p.get("name"),
                    enabled=bool(p.get("enabled", True)),
                    mode=p.get("mode"),
                    unresolved_refs=int(p.get("unresolved_refs") or 0),
                    last_seen=_parse_dt(p.get("last_seen")),
                    stale=bool(p.get("stale")),
                    meta=_meta(p),
                )
        if "StateChange" in labels:
            for record in session.run("MATCH (s:StateChange) RETURN properties(s) AS props"):
                p = dict(record["props"] or {})
                mem.state_changes[p["uid"]] = StateChange(
                    uid=p["uid"],
                    entity_key=p.get("entity_key") or "",
                    source=p.get("source") or "",
                    from_state=p.get("from_state"),
                    to_state=p.get("to_state"),
                    at=_parse_dt(p.get("at")),
                )
        for kind, (src_label, src_prop, dst_label, dst_prop) in self._AUTOMATION_EDGE_SPECS.items():
            if kind not in rels:
                continue
            for record in session.run(
                f"""
                MATCH (s:{src_label})-[r:{kind}]->(d:{dst_label})
                RETURN s.{src_prop} AS src_key, d.{dst_prop} AS dst_key, properties(r) AS rel
                """
            ):
                rel = dict(record["rel"] or {})
                edge = AutomationEdge(
                    kind=kind,
                    src_key=record["src_key"],
                    dst_key=record["dst_key"],
                    source=rel.get("source") or "",
                    observed_at=_parse_dt(rel.get("observed_at")),
                    stale=bool(rel.get("stale")),
                    meta=_meta(rel),
                )
                mem.automation_edges[edge.key] = edge
        if "HAS_AUTOMATION_SCORE" in rels:
            for record in session.run(
                """
                MATCH (a:Asset)-[:HAS_AUTOMATION_SCORE]->(s:AutomationScore)
                RETURN a.uid AS asset_uid, properties(s) AS props
                """
            ):
                p = dict(record["props"] or {})
                mem.automation_scores[record["asset_uid"]] = AutomationScore(
                    asset_uid=record["asset_uid"],
                    score=int(p.get("score") or 0),
                    reasons=list(p.get("reasons") or []),
                    computed_at=_parse_dt(p.get("computed_at")),
                )

    def close_ip_conflicts(self, ip: str, holder_uid: str, at: datetime, mac: str | None = None) -> None:
        self._memory.close_ip_conflicts(ip, holder_uid, at, mac)
        self._flush_has_ip()

    def close_missing_ips(self, asset_uid: str, source: str, current_ips: set[str], at: datetime) -> None:
        self._memory.close_missing_ips(asset_uid, source, current_ips, at)
        self._flush_has_ip()

    def _flush_has_ip(self) -> None:
        with self._driver.session() as session:
            for asset_uid, edges in self._memory.edges.items():
                for edge in edges:
                    if edge.kind == "HAS_IP":
                        self._write_edge(session, asset_uid, edge)

    def put_checkpoint(self, checkpoint: IngestCheckpoint) -> None:
        self.write_checkpoint(checkpoint)

    def get_checkpoint(self, source: str, stream: str) -> IngestCheckpoint | None:
        return self._memory.get_checkpoint(source, stream)

    def load_from_neo4j(self) -> None:
        mem = InMemoryStore()
        with self._driver.session() as session:
            labels, rels = self._catalog(session)
            if "Asset" in labels:
                for record in session.run("MATCH (a:Asset) RETURN properties(a) AS props"):
                    props = dict(record["props"] or {})
                    mem.assets[props["uid"]] = Asset(
                        uid=props["uid"],
                        display_name=props.get("display_name"),
                        created_at=_parse_dt(props.get("created_at")),
                        merged_into=props.get("merged_into"),
                    )
            if "DESCRIBES" in rels:
                for record in session.run(
                    """
                    MATCH (s:AssetSource)-[:DESCRIBES]->(a:Asset)
                    RETURN properties(s) AS src, a.uid AS asset_uid
                    """
                ):
                    src = dict(record["src"] or {})
                    mem.asset_sources[src["key"]] = AssetSource(
                        key=src["key"],
                        source=src["source"],
                        source_id=src["source_id"],
                        asset_uid=record["asset_uid"],
                        last_seen=_parse_dt(src.get("last_seen")),
                        stale=bool(src.get("stale")),
                    )
            if "ABOUT" in rels:
                for record in session.run(
                    """
                    MATCH (x:Assertion)-[:ABOUT]->(a:Asset)
                    RETURN properties(x) AS props, a.uid AS asset_uid
                    """
                ):
                    props = dict(record["props"] or {})
                    assertion = Assertion(
                        uid=props["uid"],
                        field=props["field"],
                        value=props["value"],
                        source=props["source"],
                        asset_uid=record["asset_uid"],
                        asset_source_key=props.get("asset_source_key") or "",
                        observed_at=_parse_dt(props.get("observed_at")),
                        stale=bool(props.get("stale")),
                    )
                    mem.assertions[assertion.uid] = assertion
            self._load_edges(session, mem, rels)
            mem._collapse_open_has_ip()
            if "COMM_WITH" in rels:
                for record in session.run(
                    """
                    MATCH (src:Asset)-[r:COMM_WITH]->(dst)
                    RETURN src.uid AS src_uid, properties(dst) AS dst, properties(r) AS rel
                    """
                ):
                    dst = dict(record["dst"] or {})
                    rel = dict(record["rel"] or {})
                    dst_kind = "asset" if dst.get("uid") else "ip"
                    dst_key = dst.get("uid") or dst.get("value")
                    comm = CommWith(
                        src_uid=record["src_uid"],
                        dst_key=dst_key,
                        dst_kind=dst_kind,
                        proto=rel.get("proto") or "tcp",
                        service=rel.get("service") or "",
                        dst_port=int(rel.get("dst_port") or 0),
                        source=rel.get("source"),
                        conn_count=int(rel.get("conn_count") or 0),
                        bytes_orig=int(rel.get("bytes_orig") or 0),
                        bytes_resp=int(rel.get("bytes_resp") or 0),
                        first_seen=_parse_dt(rel.get("first_seen")),
                        last_seen=_parse_dt(rel.get("last_seen")),
                        evidence=list(rel.get("evidence") or []),
                    )
                    mem.comm_with[comm.key] = comm
            if "QUERIED" in rels:
                for record in session.run(
                    """
                    MATCH (a:Asset)-[r:QUERIED]->(d:DnsName)
                    RETURN a.uid AS asset_uid, d.value AS name, properties(r) AS rel
                    """
                ):
                    rel = dict(record["rel"] or {})
                    row = QueriedName(
                        asset_uid=record["asset_uid"],
                        name=record["name"],
                        source=rel.get("source"),
                        count=int(rel.get("count") or 0),
                        first_seen=_parse_dt(rel.get("first_seen")),
                        last_seen=_parse_dt(rel.get("last_seen")),
                    )
                    mem.queried[row.key] = row
            if "HAS_SIGNAL" in rels:
                for record in session.run(
                    """
                    MATCH (a:Asset)-[:HAS_SIGNAL]->(s:RiskSignal)
                    RETURN properties(s) AS props, a.uid AS asset_uid
                    """
                ):
                    props = dict(record["props"] or {})
                    mem.signals[props["uid"]] = RiskSignal(
                        uid=props["uid"],
                        source=props.get("source"),
                        status=props.get("status") or "open",
                        opened_at=_parse_dt(props.get("opened_at")),
                        last_seen=_parse_dt(props.get("last_seen")),
                        title=props.get("title"),
                        severity=props.get("severity"),
                        high_severity=bool(props.get("high_severity")),
                        resolved_at=_parse_dt(props["resolved_at"]) if props.get("resolved_at") else None,
                        expired_at=_parse_dt(props["expired_at"]) if props.get("expired_at") else None,
                        asset_uid=record["asset_uid"],
                    )
            if "HAS_OCCURRENCE" in rels:
                for record in session.run(
                    """
                    MATCH (s:RiskSignal)-[:HAS_OCCURRENCE]->(o:SignalOccurrence)
                    RETURN properties(o) AS props, s.uid AS signal_uid
                    """
                ):
                    props = dict(record["props"] or {})
                    mem.occurrences[props["uid"]] = SignalOccurrence(
                        uid=props["uid"],
                        signal_uid=record["signal_uid"],
                        source=props.get("source"),
                        status=props.get("status") or "open",
                        observed_at=_parse_dt(props.get("observed_at")),
                        title=props.get("title"),
                    )
            if "AppliedRecord" in labels:
                for record in session.run("MATCH (r:AppliedRecord) RETURN properties(r) AS props"):
                    props = dict(record["props"] or {})
                    mem.applied[props["id"]] = AppliedRecord(
                        id=props["id"],
                        source=props.get("source"),
                        event_time=_parse_dt(props.get("event_time")),
                    )
            if "IngestCheckpoint" in labels:
                for record in session.run("MATCH (c:IngestCheckpoint) RETURN properties(c) AS props"):
                    props = dict(record["props"] or {})
                    ckpt = IngestCheckpoint(
                        source=props.get("source"),
                        stream=props.get("stream"),
                        path=props.get("path"),
                        inode=props.get("inode"),
                        offset=props.get("offset"),
                        last_event_ts=_parse_dt(props["last_event_ts"]) if props.get("last_event_ts") else None,
                        cursor=props.get("cursor"),
                        last_id=props.get("last_id"),
                    )
                    mem.checkpoints[ckpt.key] = ckpt
            if "HAS_RISK" in rels:
                for record in session.run(
                    """
                    MATCH (a:Asset)-[:HAS_RISK]->(r:RiskScore)
                    RETURN a.uid AS asset_uid, properties(r) AS props
                    """
                ):
                    props = dict(record["props"] or {})
                    mem.risks[record["asset_uid"]] = RiskScore(
                        score=int(props.get("score") or 0),
                        reasons=list(props.get("reasons") or []),
                        computed_at=_parse_dt(props.get("computed_at")),
                    )
            if "HAS_SENTINEL" in rels:
                for record in session.run(
                    """
                    MATCH (a:Asset)-[:HAS_SENTINEL]->(s:SentinelScore)
                    RETURN a.uid AS asset_uid, properties(s) AS props
                    """
                ):
                    props = dict(record["props"] or {})
                    mem.sentinels[record["asset_uid"]] = SentinelScore(
                        score=int(props.get("score") or 0),
                        reasons=list(props.get("reasons") or []),
                        computed_at=_parse_dt(props.get("computed_at")),
                    )
            if "CONFLICTS_WITH" in rels:
                for record in session.run(
                    """
                    MATCH (l:Assertion)-[c:CONFLICTS_WITH]->(r:Assertion)
                    MATCH (l)-[:ABOUT]->(a:Asset)
                    RETURN a.uid AS asset_uid, l.uid AS left_uid, r.uid AS right_uid, properties(c) AS props
                    """
                ):
                    props = dict(record["props"] or {})
                    mem.conflicts[record["asset_uid"]].append(
                        ConflictPair(
                            left_uid=record["left_uid"],
                            right_uid=record["right_uid"],
                            field=props.get("field"),
                        )
                    )
            self._load_identity(session, mem, labels, rels)
            self._load_automation(session, mem, labels, rels)
        mem.hydrate_people_from_edges()
        mem._rebuild_indexes()
        self._memory = mem

    def _load_identity(self, session: Any, mem: InMemoryStore, labels: set[str], rels: set[str]) -> None:
        if "Directory" in labels:
            for record in session.run("MATCH (d:Directory) RETURN properties(d) AS props"):
                props = dict(record["props"] or {})
                mem.directories[props["key"]] = Directory(
                    key=props["key"],
                    source=props.get("source") or "",
                    name=props.get("name"),
                )
        if "Person" in labels:
            for record in session.run("MATCH (p:Person) RETURN properties(p) AS props"):
                props = dict(record["props"] or {})
                mem.people[props["key"]] = Person(
                    key=props["key"],
                    display_name=props.get("display_name") or props.get("name"),
                    merged_into=props.get("merged_into"),
                    created_at=_parse_dt(props.get("created_at")),
                )
        if "Account" in labels:
            for record in session.run("MATCH (a:Account) RETURN properties(a) AS props"):
                props = dict(record["props"] or {})
                mem.accounts[props["key"]] = Account(
                    key=props["key"],
                    source=props.get("source") or "",
                    directory_key=props.get("directory_key"),
                    account_id=props.get("account_id") or "",
                    is_federated=bool(props.get("is_federated")),
                    provider=props.get("provider"),
                    last_seen=_parse_dt(props.get("last_seen")),
                    stale=bool(props.get("stale")),
                )
        if "IdentityGroup" in labels:
            for record in session.run("MATCH (g:IdentityGroup) RETURN properties(g) AS props"):
                props = dict(record["props"] or {})
                mem.identity_groups[props["key"]] = IdentityGroup(
                    key=props["key"],
                    source=props.get("source") or "",
                    directory_key=props.get("directory_key") or "",
                    name=props.get("name") or "",
                )
        if "IdentityApp" in labels:
            for record in session.run("MATCH (a:IdentityApp) RETURN properties(a) AS props"):
                props = dict(record["props"] or {})
                mem.identity_apps[props["key"]] = IdentityApp(
                    key=props["key"],
                    source=props.get("source") or "",
                    directory_key=props.get("directory_key") or "",
                    name=props.get("name") or "",
                    url=props.get("url"),
                    access_model=props.get("access_model") or "restricted",
                    enabled=bool(props.get("enabled", True)),
                )
        if "Assertion" in labels and "ABOUT" in rels:
            for label, kind in (("Person", "person"), ("Account", "account")):
                if label not in labels:
                    continue
                for record in session.run(
                    f"""
                    MATCH (x:Assertion)-[:ABOUT]->(t:{label})
                    RETURN properties(x) AS props, t.key AS target_key
                    """
                ):
                    props = dict(record["props"] or {})
                    uid = props["uid"]
                    mem.identity_assertions[uid] = Assertion(
                        uid=uid,
                        field=props["field"],
                        value=props["value"],
                        source=props["source"],
                        asset_uid=record["target_key"],
                        asset_source_key=props.get("asset_source_key") or "",
                        observed_at=_parse_dt(props.get("observed_at")),
                        stale=bool(props.get("stale")),
                    )
                    mem.identity_assertion_kinds[uid] = kind
        edge_specs = [
            ("IN_DIRECTORY", "Account", "key", "Directory", "key"),
            ("HAS_ACCOUNT", "Person", "key", "Account", "key"),
            ("FEDERATED_AS", "Account", "key", "Account", "key"),
            ("MEMBER_OF", "Account", "key", "IdentityGroup", "key"),
            ("CAN_ACCESS", "Account", "key", "IdentityApp", "key"),
            ("HOSTED_BY", "IdentityApp", "key", "Asset", "uid"),
        ]
        for kind, src_label, src_prop, dst_label, dst_prop in edge_specs:
            if kind not in rels:
                continue
            for record in session.run(
                f"""
                MATCH (s:{src_label})-[r:{kind}]->(d:{dst_label})
                RETURN s.{src_prop} AS src_key, d.{dst_prop} AS dst_key, properties(r) AS rel
                """
            ):
                rel = dict(record["rel"] or {})
                edge = IdentityEdge(
                    kind=kind,
                    src_key=record["src_key"],
                    dst_key=record["dst_key"],
                    source=rel.get("source") or "",
                    observed_at=_parse_dt(rel.get("observed_at")),
                    stale=bool(rel.get("stale")),
                )
                mem.identity_edges[edge.key] = edge
        if "CONFLICTS_WITH" in rels:
            for label in ("Person", "Account"):
                if label not in labels:
                    continue
                for record in session.run(
                    f"""
                    MATCH (l:Assertion)-[c:CONFLICTS_WITH]->(r:Assertion)
                    MATCH (l)-[:ABOUT]->(t:{label})
                    RETURN t.key AS target_key, l.uid AS left_uid, r.uid AS right_uid, properties(c) AS props
                    """
                ):
                    props = dict(record["props"] or {})
                    mem.identity_conflicts[record["target_key"]].append(
                        ConflictPair(
                            left_uid=record["left_uid"],
                            right_uid=record["right_uid"],
                            field=props.get("field"),
                        )
                    )
        if "HAS_IDENTITY_SCORE" in rels:
            for record in session.run(
                """
                MATCH (p:Person)-[:HAS_IDENTITY_SCORE]->(s:IdentityScore)
                RETURN p.key AS person_key, properties(s) AS props
                """
            ):
                props = dict(record["props"] or {})
                mem.identity_scores[record["person_key"]] = IdentityScore(
                    person_key=record["person_key"],
                    score=int(props.get("score") or 0),
                    reasons=list(props.get("reasons") or []),
                    computed_at=_parse_dt(props.get("computed_at")),
                )

    def _load_edges(self, session: Any, mem: InMemoryStore, rels: set[str]) -> None:
        queries = [
            (
                "HAS_IP",
                """
                MATCH (a:Asset)-[r:HAS_IP]->(i:IpAddress)
                RETURN a.uid AS asset_uid, i.value AS target, properties(r) AS rel
                """,
            ),
            (
                "IN_SEGMENT",
                """
                MATCH (a:Asset)-[r:IN_SEGMENT]->(n:NetworkSegment)
                RETURN a.uid AS asset_uid, n.name AS target, properties(r) AS rel
                """,
            ),
            (
                "ASSIGNED_TO",
                """
                MATCH (a:Asset)-[r:ASSIGNED_TO]->(p:Person)
                RETURN a.uid AS asset_uid, p.key AS target, properties(r) AS rel, properties(p) AS node
                """,
            ),
            (
                "RUNS_APP",
                """
                MATCH (a:Asset)-[r:RUNS_APP]->(app:Application)
                RETURN a.uid AS asset_uid, app.key AS target, properties(r) AS rel, properties(app) AS node
                """,
            ),
            (
                "EXPOSES",
                """
                MATCH (a:Asset)-[r:EXPOSES]->(s:Service)
                RETURN a.uid AS asset_uid, s.key AS target, properties(r) AS rel, properties(s) AS node
                """,
            ),
        ]
        for kind, cypher in queries:
            if kind not in rels:
                continue
            for record in session.run(cypher):
                rel = dict(record["rel"] or {})
                node = dict(record["node"] or {}) if "node" in record.keys() else {}
                meta: dict[str, Any] = {}
                observed = rel.get("observed_at") or rel.get("last_seen")
                if kind == "HAS_IP":
                    first = rel.get("first_seen") or observed
                    last = rel.get("last_seen") or observed
                    meta = {
                        "first_seen": _parse_dt(first).isoformat() if first else None,
                        "last_seen": _parse_dt(last).isoformat() if last else None,
                        "closed_at": _parse_dt(rel["closed_at"]).isoformat() if rel.get("closed_at") else None,
                        "mac": rel.get("mac"),
                    }
                elif kind == "ASSIGNED_TO":
                    meta = {"name": node.get("name"), "email": node.get("email")}
                elif kind == "RUNS_APP":
                    meta = {"name": node.get("name"), "version": node.get("version")}
                elif kind == "EXPOSES":
                    meta = {
                        "port": node.get("port"),
                        "proto": node.get("proto"),
                        "product": node.get("product"),
                        "version": node.get("version"),
                    }
                edge = EdgeFact(
                    kind=kind,
                    target_key=record["target"],
                    source=rel.get("source"),
                    observed_at=_parse_dt(observed),
                    stale=bool(rel.get("stale")),
                    meta=meta,
                )
                mem.edges[record["asset_uid"]].append(edge)
