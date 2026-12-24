"""Graph stores: the in-memory working set, plus re-exports of the Cypher stores (Neo4j, Memgraph)."""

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
    BackupJob,
    ChangeSet,
    DataChangeSet,
    DataEdge,
    DataScore,
    Dataset,
    DataStore,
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

    def run_atomic(self, fn, *, attempts: int | None = None):
        """Run a merge-and-apply function. Cypher stores retry it against a refreshed view."""
        return fn()

    def refresh(self) -> str:
        return "current"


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
        # Fragment 5: Data domain
        self.data_stores: dict[str, DataStore] = {}
        self.datasets: dict[str, Dataset] = {}
        self.backup_jobs: dict[str, BackupJob] = {}
        self.data_edges: dict[tuple[str, str, str, str], DataEdge] = {}
        self.data_scores: dict[str, DataScore] = {}
        # Revision of the committed graph this working set reflects (memory backend: graph.json).
        self.revision: int = 0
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

    # Fragment 5: Data domain methods

    def apply_data(self, changeset: DataChangeSet) -> None:
        for store in changeset.stores:
            self.data_stores[store.key] = store
        for dataset in changeset.datasets:
            self.datasets[dataset.key] = dataset
        for job in changeset.jobs:
            self.backup_jobs[job.key] = job
        for edge in changeset.edges:
            self.data_edges[edge.key] = edge
        for score in changeset.scores:
            self.data_scores[score.asset_uid] = score

    def data_edges_for(
        self,
        *,
        src_key: str | None = None,
        dst_key: str | None = None,
        kind: str | None = None,
        include_stale: bool = False,
    ) -> list[DataEdge]:
        out: list[DataEdge] = []
        for edge in self.data_edges.values():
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

    def data_score_for(self, asset_uid: str) -> DataScore | None:
        return self.data_scores.get(self.resolve_uid(asset_uid))

    def datasets_hosted_on(self, asset_uid: str, *, include_stale: bool = False) -> list[Dataset]:
        uid = self.resolve_uid(asset_uid)
        store_keys = {
            e.src_key
            for e in self.data_edges_for(kind="HOSTED_BY", include_stale=include_stale)
            if self.resolve_uid(e.dst_key) == uid
        }
        out = [
            d
            for d in self.datasets.values()
            if d.store_key in store_keys and (include_stale or not d.stale)
        ]
        return sorted(out, key=lambda d: d.key)

    def backups_of(self, asset_uid: str, *, include_stale: bool = False) -> list[BackupJob]:
        uid = self.resolve_uid(asset_uid)
        keys = {
            e.src_key
            for e in self.data_edges_for(kind="BACKS_UP", include_stale=include_stale)
            if self.resolve_uid(e.dst_key) == uid
        }
        return sorted((self.backup_jobs[k] for k in keys if k in self.backup_jobs), key=lambda j: j.key)


def working_memory(store: GraphStore) -> InMemoryStore:
    """The in-memory working set behind any store."""
    mem = getattr(store, "_memory", None)
    if isinstance(mem, InMemoryStore):
        return mem
    if isinstance(store, InMemoryStore):
        return store
    raise TypeError(f"no working memory behind {type(store).__name__}")


from jarvis_oss.graph.cypher_store import CypherStore, MemgraphStore, Neo4jStore  # noqa: E402

__all__ = [
    "CypherStore",
    "GraphStore",
    "InMemoryStore",
    "MemgraphStore",
    "Neo4jStore",
    "working_memory",
]
