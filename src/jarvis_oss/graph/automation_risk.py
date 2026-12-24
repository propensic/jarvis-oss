"""Automation risk — independent of discovery RiskScore, SentinelScore, and IdentityScore."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from jarvis_oss.graph.models import AutomationScore, Entity, ensure_aware, utcnow
from jarvis_oss.graph.store import GraphStore, InMemoryStore, CypherStore

UNAVAILABLE_AFTER = timedelta(hours=24)
LOW_BATTERY_PCT = 15.0
FLAPPING_WINDOW = timedelta(hours=24)
FLAPPING_CHANGES = 50
SECURITY_DOMAINS = frozenset({"lock", "alarm_control_panel", "valve"})
SECURITY_COVER_CLASSES = frozenset({"garage", "gate"})
CAMERA_SENTINEL_REASONS = frozenset({"unusual_egress", "unmanaged_talker"})
_NUMBER = re.compile(r"^\s*(-?\d+(?:\.\d+)?)")


def _mem(store: GraphStore) -> InMemoryStore:
    if isinstance(store, CypherStore):
        return store._memory
    return store  # type: ignore[return-value]


def _number(value: object) -> float | None:
    if value is None:
        return None
    match = _NUMBER.match(str(value))
    return float(match.group(1)) if match else None


def _unavailable_since(entity: Entity) -> datetime | None:
    raw = entity.meta.get("unavailable_since")
    if raw:
        return ensure_aware(datetime.fromisoformat(raw))
    return ensure_aware(entity.last_changed) if entity.last_changed else None


def _low_battery(entity: Entity) -> bool:
    state = (entity.state or "").casefold()
    if entity.device_class == "battery":
        if entity.domain in {"binary_sensor", "switch"}:
            return state == "on"
        level = _number(entity.state)
        if level is not None and level < LOW_BATTERY_PCT:
            return True
    level = _number((entity.meta.get("attributes") or {}).get("battery_level"))
    return level is not None and level < LOW_BATTERY_PCT


def _is_security_actuator(entity: Entity) -> bool:
    if entity.domain in SECURITY_DOMAINS:
        return True
    return entity.domain == "cover" and (entity.device_class or "") in SECURITY_COVER_CLASSES


def compute_automation(store: GraphStore, asset_uid: str, *, now: datetime | None = None) -> AutomationScore:
    now = now or utcnow()
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    mem = _mem(store)
    uid = mem.resolve_uid(asset_uid)
    entities = mem.entities_for_asset(uid)

    score = 0
    reasons: list[str] = []

    for entity in entities:
        if entity.available:
            continue
        since = _unavailable_since(entity)
        if since is not None and now - since > UNAVAILABLE_AFTER:
            score += 15
            reasons.append("device_unavailable")
            break

    if any(_low_battery(e) for e in entities):
        score += 10
        reasons.append("low_battery")

    if any(e.domain == "update" and (e.state or "").casefold() == "on" for e in entities):
        score += 15
        reasons.append("firmware_update")

    for entity in entities:
        if _is_security_actuator(entity) and mem.automation_edges_for(dst_key=entity.key, kind="ACTS_ON"):
            score += 15
            reasons.append("automated_security_actuator")
            break

    window_start = now - FLAPPING_WINDOW
    for entity in entities:
        if entity.domain != "binary_sensor":
            continue
        recent = [c for c in mem.state_changes_for(entity.key) if window_start <= ensure_aware(c.at) <= now]
        if len(recent) > FLAPPING_CHANGES:
            score += 10
            reasons.append("flapping")
            break

    kinds = {a.value.casefold() for a in mem.assertions_for(uid) if a.field == "kind" and not a.stale}
    sentinel = mem.sentinel_for(uid)
    if "camera" in kinds and sentinel and CAMERA_SENTINEL_REASONS & set(sentinel.reasons):
        score += 20
        reasons.append("camera_egress")

    return AutomationScore(asset_uid=uid, score=min(100, score), reasons=reasons, computed_at=now)
