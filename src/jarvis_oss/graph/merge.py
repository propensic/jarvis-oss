"""Identity merge and assertion retention — no silent value reconciliation."""

from __future__ import annotations

from collections import defaultdict
from hashlib import sha1

from jarvis_oss.graph.models import (
    NON_CONFLICT_FIELDS,
    Assertion,
    Asset,
    AssetSource,
    ChangeSet,
    ConflictPair,
    EdgeFact,
    Observation,
    new_uid,
    normalize_key,
    normalize_mac,
    normalize_serial,
    normalize_value,
)
from jarvis_oss.graph.models import dt_meta
from jarvis_oss.graph.risk import compute_risk
from jarvis_oss.graph.store import GraphStore


def assertion_uid(asset_source_key: str, field: str) -> str:
    digest = sha1(f"{asset_source_key}:{field}".encode()).hexdigest()[:16]
    return f"assert-{digest}"


def person_key(source: str, person_source_id: str, email: str | None) -> str:
    email_norm = normalize_key(email)
    if email_norm:
        return f"email:{email_norm}"
    return f"{source}:{person_source_id}"


def application_key(name: str, version: str | None) -> str:
    n = normalize_key(name) or name
    v = normalize_key(version) or ""
    return f"{n}|{v}"


def service_key(port: int, proto: str, product: str | None, version: str | None) -> str:
    return f"{proto}/{port}|{normalize_key(product) or ''}|{normalize_key(version) or ''}"


def _obs_serial(obs: Observation) -> str | None:
    return normalize_serial(obs.fields.get("serial"))


def _obs_macs(obs: Observation) -> list[str]:
    macs: list[str] = []
    for raw in list(obs.macs) + ([obs.fields["mac"]] if "mac" in obs.fields else []):
        mac = normalize_mac(raw)
        if mac and mac not in macs:
            macs.append(mac)
    return macs


def _obs_tag(obs: Observation) -> str | None:
    return normalize_key(obs.fields.get("asset_tag"))


def _obs_name(obs: Observation) -> str | None:
    return normalize_value(obs.fields.get("name"))


def _obs_site(obs: Observation) -> str | None:
    return normalize_value(obs.fields.get("site"))


def resolve_asset_uid(store: GraphStore, obs: Observation, changeset: ChangeSet) -> tuple[str, list[tuple[str, str]]]:
    """Return asset uid and any POSSIBLE_DUPLICATE pairs discovered."""
    existing_src = store.get_asset_source(obs.asset_source_key)
    if existing_src:
        return existing_src.asset_uid, []
    for src in changeset.asset_sources:
        if src.key == obs.asset_source_key:
            return src.asset_uid, []

    candidates: dict[str, str] = {}  # asset_uid -> reason

    serial = _obs_serial(obs)
    if serial:
        found = store.find_asset_by_serial(serial)
        if found:
            candidates[found] = "serial"
        for assertion in _pending_assertions(changeset, field="serial"):
            if normalize_serial(assertion.value) == serial:
                candidates[assertion.asset_uid] = "serial"

    for mac in _obs_macs(obs):
        found = store.find_asset_by_mac(mac)
        if found:
            candidates[found] = candidates.get(found, "mac")
        for assertion in _pending_assertions(changeset, field="mac"):
            if normalize_mac(assertion.value) == mac:
                candidates[assertion.asset_uid] = candidates.get(assertion.asset_uid, "mac")

    tag = _obs_tag(obs)
    if tag:
        found = store.find_asset_by_asset_tag(tag)
        if found:
            candidates[found] = candidates.get(found, "asset_tag")
        for assertion in _pending_assertions(changeset, field="asset_tag"):
            if normalize_key(assertion.value) == tag:
                candidates[assertion.asset_uid] = candidates.get(assertion.asset_uid, "asset_tag")

    name = _obs_name(obs)
    site = _obs_site(obs)
    if name:
        found = store.find_asset_by_hostname_site(name, site)
        if found:
            # hostname+site alone, or hostname + shared IP
            if site or _shares_ip(store, changeset, found, obs):
                candidates[found] = candidates.get(found, "hostname")
        # pending hostname matches
        for assertion in _pending_assertions(changeset, field="name"):
            if normalize_key(assertion.value) == normalize_key(name):
                if site or _shares_ip(store, changeset, assertion.asset_uid, obs):
                    candidates[assertion.asset_uid] = candidates.get(assertion.asset_uid, "hostname")

    radio_accepted, radio_rejected = _radio_holders(store, obs, changeset)

    if candidates:
        if len(candidates) == 1:
            primary = next(iter(candidates))
            duplicates: list[tuple[str, str]] = []
        else:
            # Strong-key clash: do not collapse; pick first by stable order and mark duplicates
            ordered = sorted(candidates.items(), key=lambda kv: (kv[1], kv[0]))
            primary = ordered[0][0]
            duplicates = [(primary, other) for other, _ in ordered[1:]]
        # Serial/MAC/tag/hostname win over radio id; other radio holders stay separate.
        for holder in radio_accepted + radio_rejected:
            if holder != primary and holder not in candidates:
                duplicates.append((primary, holder))
        return primary, duplicates

    if radio_accepted:
        primary = radio_accepted[0]
        duplicates = [(primary, other) for other in radio_accepted[1:]]
        duplicates.extend((primary, other) for other in radio_rejected)
        return primary, duplicates

    uid = new_uid("asset")
    return uid, [(uid, other) for other in radio_rejected]


def _obs_radio_id(obs: Observation) -> str | None:
    value = normalize_value(obs.fields.get("radio_id"))
    return value.lower() if value else None


def _alnum(value: str | None) -> str:
    return "".join(ch for ch in (value or "").casefold() if ch.isalnum())


def _names_compatible(left: str | None, right: str | None) -> bool:
    a, b = _alnum(left), _alnum(right)
    if not a or not b:
        return True
    return a == b or a in b or b in a


def _radio_fingerprint_ok(store: GraphStore, changeset: ChangeSet, asset_uid: str, obs: Observation) -> bool:
    """Reject a radio-id match when live serial/manufacturer/model/fingerprint disagree (reused or cloned ids)."""
    live = [a for a in store.assertions_for(asset_uid) if not a.stale]
    live.extend(a for a in changeset.assertions if a.asset_uid == asset_uid and not a.stale)
    serial = normalize_serial(obs.fields.get("serial"))
    if serial and any(a.field == "serial" and normalize_serial(a.value) not in (None, serial) for a in live):
        return False
    for field in ("manufacturer", "model"):
        incoming = normalize_value(obs.fields.get(field))
        if not incoming:
            continue
        for a in live:
            if a.field == field and not _names_compatible(a.value, incoming):
                return False
    fingerprint = normalize_key(obs.fields.get("radio_fingerprint"))
    if fingerprint:
        for a in live:
            if a.field == "radio_fingerprint" and normalize_key(a.value) != fingerprint:
                return False
    return True


def _radio_holders(store: GraphStore, obs: Observation, changeset: ChangeSet) -> tuple[list[str], list[str]]:
    radio = _obs_radio_id(obs)
    if not radio:
        return [], []
    holders = set(store.find_asset_by_radio_id(radio))
    for assertion in _pending_assertions(changeset, field="radio_id"):
        if (normalize_value(assertion.value) or "").lower() == radio:
            holders.add(assertion.asset_uid)
    accepted: list[str] = []
    rejected: list[str] = []
    for holder in sorted(holders):
        if _radio_fingerprint_ok(store, changeset, holder, obs):
            accepted.append(holder)
        else:
            rejected.append(holder)
    return accepted, rejected


def _pending_assertions(changeset: ChangeSet, field: str) -> list[Assertion]:
    return [a for a in changeset.assertions if a.field == field and not a.stale]


def _shares_ip(store: GraphStore, changeset: ChangeSet, asset_uid: str, obs: Observation) -> bool:
    obs_ips = set(obs.ips)
    if not obs_ips:
        return False
    for edge in store.edges_for(asset_uid):
        if edge.kind == "HAS_IP" and not edge.stale and edge.target_key in obs_ips:
            return True
    for uid, edge in changeset.edges:
        if uid == asset_uid and edge.kind == "HAS_IP" and not edge.stale and edge.target_key in obs_ips:
            return True
    return False


def apply_observations(store: GraphStore, observations: list[Observation]) -> ChangeSet:
    changeset = ChangeSet()

    for obs in observations:
        asset_uid, duplicates = resolve_asset_uid(store, obs, changeset)
        changeset.touched_asset_uids.add(asset_uid)
        for left, right in duplicates:
            changeset.possible_duplicates.append((left, right))
            changeset.touched_asset_uids.add(right)

        if store.get_asset(asset_uid) is None and not any(a.uid == asset_uid for a in changeset.assets):
            display = _obs_name(obs) or obs.source_id
            changeset.assets.append(Asset(uid=asset_uid, display_name=display))

        src = AssetSource(
            key=obs.asset_source_key,
            source=obs.source,
            source_id=obs.source_id,
            asset_uid=asset_uid,
            last_seen=obs.observed_at,
            stale=False,
        )
        changeset.asset_sources.append(src)

        for field, raw in obs.fields.items():
            value = normalize_value(raw)
            if value is None:
                continue
            if field == "mac":
                value = normalize_mac(raw) or value
            if field == "serial":
                value = normalize_serial(raw) or value
            changeset.assertions.append(
                Assertion(
                    uid=assertion_uid(obs.asset_source_key, field),
                    field=field,
                    value=value,
                    source=obs.source,
                    asset_uid=asset_uid,
                    asset_source_key=obs.asset_source_key,
                    observed_at=obs.observed_at,
                    stale=False,
                )
            )

        for mac in _obs_macs(obs):
            # ensure mac is also an assertion for indexing / conflicts
            if not any(a.field == "mac" and a.source == obs.source and a.asset_uid == asset_uid for a in changeset.assertions):
                changeset.assertions.append(
                    Assertion(
                        uid=assertion_uid(obs.asset_source_key, "mac"),
                        field="mac",
                        value=mac,
                        source=obs.source,
                        asset_uid=asset_uid,
                        asset_source_key=obs.asset_source_key,
                        observed_at=obs.observed_at,
                        stale=False,
                    )
                )

        for ip in obs.ips:
            ip_val = normalize_value(ip)
            if not ip_val:
                continue
            mac = _obs_macs(obs)[0] if _obs_macs(obs) else None
            changeset.edges.append(
                (
                    asset_uid,
                    EdgeFact(
                        kind="HAS_IP",
                        target_key=ip_val,
                        source=obs.source,
                        observed_at=obs.observed_at,
                        meta={
                            "first_seen": dt_meta(obs.observed_at),
                            "last_seen": dt_meta(obs.observed_at),
                            "mac": mac,
                        },
                    ),
                )
            )

        for segment in obs.segments:
            seg = normalize_value(segment)
            if not seg:
                continue
            changeset.edges.append(
                (
                    asset_uid,
                    EdgeFact(
                        kind="IN_SEGMENT",
                        target_key=seg,
                        source=obs.source,
                        observed_at=obs.observed_at,
                    ),
                )
            )

        for person in obs.people:
            key = person_key(obs.source, person.source_id, person.email)
            changeset.edges.append(
                (
                    asset_uid,
                    EdgeFact(
                        kind="ASSIGNED_TO",
                        target_key=key,
                        source=obs.source,
                        observed_at=obs.observed_at,
                        meta={"name": person.name, "email": person.email},
                    ),
                )
            )

        for app in obs.applications:
            key = application_key(app.name, app.version)
            changeset.edges.append(
                (
                    asset_uid,
                    EdgeFact(
                        kind="RUNS_APP",
                        target_key=key,
                        source=obs.source,
                        observed_at=obs.observed_at,
                        meta={"name": app.name, "version": app.version},
                    ),
                )
            )

        for svc in obs.services:
            key = service_key(svc.port, svc.proto, svc.product, svc.version)
            changeset.edges.append(
                (
                    asset_uid,
                    EdgeFact(
                        kind="EXPOSES",
                        target_key=key,
                        source=obs.source,
                        observed_at=obs.observed_at,
                        meta={
                            "port": svc.port,
                            "proto": svc.proto,
                            "product": svc.product,
                            "version": svc.version,
                        },
                    ),
                )
            )

    # Detect conflicts across store + pending assertions for touched assets
    for asset_uid in sorted(changeset.touched_asset_uids):
        by_field: dict[str, list[Assertion]] = defaultdict(list)
        for a in store.assertions_for(asset_uid):
            if not a.stale:
                by_field[a.field].append(a)
        for a in changeset.assertions:
            if a.asset_uid == asset_uid and not a.stale:
                # replace same uid from store view when updating
                by_field[a.field] = [x for x in by_field[a.field] if x.uid != a.uid]
                by_field[a.field].append(a)

        for field, items in by_field.items():
            if field in NON_CONFLICT_FIELDS:
                continue
            for i, left in enumerate(items):
                for right in items[i + 1 :]:
                    lv = normalize_key(left.value) if field in {"name", "os", "status", "site", "kind", "asset_tag", "manufacturer", "model"} else (
                        normalize_serial(left.value) if field == "serial" else (
                            normalize_mac(left.value) if field == "mac" else normalize_key(left.value) or left.value
                        )
                    )
                    rv = normalize_key(right.value) if field in {"name", "os", "status", "site", "kind", "asset_tag", "manufacturer", "model"} else (
                        normalize_serial(right.value) if field == "serial" else (
                            normalize_mac(right.value) if field == "mac" else normalize_key(right.value) or right.value
                        )
                    )
                    if lv != rv:
                        changeset.conflicts.append(
                            ConflictPair(left_uid=left.uid, right_uid=right.uid, field=field)
                        )

        observed_at = utc_fallback(store, asset_uid)
        for a in changeset.assertions:
            if a.asset_uid == asset_uid:
                observed_at = a.observed_at
                break

        # Segment conflicts: different IN_SEGMENT targets from different sources
        segments_by_source: dict[str, set[str]] = defaultdict(set)
        for edge in store.edges_for(asset_uid):
            if edge.kind == "IN_SEGMENT" and not edge.stale:
                segments_by_source[edge.source].add(edge.target_key)
        for uid, edge in changeset.edges:
            if uid == asset_uid and edge.kind == "IN_SEGMENT" and not edge.stale:
                segments_by_source[edge.source].add(edge.target_key)
        all_segs = {seg for segs in segments_by_source.values() for seg in segs}
        if len(all_segs) > 1:
            for source, segs in segments_by_source.items():
                for seg in segs:
                    uid = assertion_uid(f"{source}:segment", f"segment:{seg}")
                    if any(a.uid == uid for a in changeset.assertions):
                        continue
                    if any(a.uid == uid for a in store.assertions_for(asset_uid)):
                        continue
                    changeset.assertions.append(
                        Assertion(
                            uid=uid,
                            field="segment",
                            value=seg,
                            source=source,
                            asset_uid=asset_uid,
                            asset_source_key=f"{source}:segment",
                            observed_at=observed_at,
                            stale=False,
                        )
                    )
            seg_assertions = [
                a
                for a in list(store.assertions_for(asset_uid)) + changeset.assertions
                if a.asset_uid == asset_uid and a.field == "segment" and not a.stale
            ]
            for i, left in enumerate(seg_assertions):
                for right in seg_assertions[i + 1 :]:
                    if (normalize_key(left.value) or left.value) != (
                        normalize_key(right.value) or right.value
                    ):
                        changeset.conflicts.append(
                            ConflictPair(left_uid=left.uid, right_uid=right.uid, field="segment")
                        )

        # Owner conflicts: multiple distinct ASSIGNED_TO targets
        owners: dict[str, str] = {}
        for edge in store.edges_for(asset_uid):
            if edge.kind == "ASSIGNED_TO" and not edge.stale:
                owners[edge.source] = edge.target_key
        for uid, edge in changeset.edges:
            if uid == asset_uid and edge.kind == "ASSIGNED_TO" and not edge.stale:
                owners[edge.source] = edge.target_key
        owner_targets = set(owners.values())
        if len(owner_targets) > 1:
            owner_assertions: list[Assertion] = []
            for source, target in owners.items():
                uid = assertion_uid(f"{source}:owner", f"owner:{target}")
                assertion = Assertion(
                    uid=uid,
                    field="owner",
                    value=target,
                    source=source,
                    asset_uid=asset_uid,
                    asset_source_key=f"{source}:owner",
                    observed_at=observed_at,
                    stale=False,
                )
                owner_assertions.append(assertion)
                if not any(a.uid == uid for a in changeset.assertions):
                    changeset.assertions.append(assertion)
            for i, left in enumerate(owner_assertions):
                for right in owner_assertions[i + 1 :]:
                    if left.value != right.value:
                        changeset.conflicts.append(
                            ConflictPair(left_uid=left.uid, right_uid=right.uid, field="owner")
                        )

    # Apply first so risk sees merged state — but risk uses store+changeset via temporary apply
    store.apply(changeset)

    for obs in observations:
        asset_uid = None
        src = store.get_asset_source(obs.asset_source_key)
        if src:
            asset_uid = src.asset_uid
        if not asset_uid:
            continue
        current_ips = {ip for ip in (normalize_value(v) for v in obs.ips) if ip}
        mac = _obs_macs(obs)[0] if _obs_macs(obs) else None
        for ip in current_ips:
            if hasattr(store, "close_ip_conflicts"):
                store.close_ip_conflicts(ip, asset_uid, obs.observed_at, mac)
        if current_ips and hasattr(store, "close_missing_ips"):
            store.close_missing_ips(asset_uid, obs.source, current_ips, obs.observed_at)

    from jarvis_oss.graph.promote import promote_observed_hosts

    promoted = promote_observed_hosts(store, observations)
    changeset.touched_asset_uids.update(promoted)

    # Recompute conflicts on store (canonical) and risks
    risk_changes = ChangeSet()
    for asset_uid in sorted(changeset.touched_asset_uids):
        # refresh conflicts list from store rebuild
        for conflict in store.conflicts_for(asset_uid):
            risk_changes.conflicts.append(conflict)
        risk = compute_risk(store, asset_uid)
        risk_changes.risks.append((asset_uid, risk))
        risk_changes.touched_asset_uids.add(asset_uid)
    store.apply(risk_changes)
    changeset.risks.extend(risk_changes.risks)
    return changeset


def utc_fallback(store: GraphStore, asset_uid: str):
    sources = store.asset_sources_for(asset_uid)
    if sources:
        return sources[0].last_seen
    from jarvis_oss.graph.models import utcnow

    return utcnow()
