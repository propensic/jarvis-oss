"""Discovery coverage risk — not Sentinel behavioral risk."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from jarvis_oss.graph.models import RiskScore, utcnow
from jarvis_oss.graph.store import GraphStore

INVENTORY_SOURCES = frozenset({"netbox", "snipeit", "glpi", "openaudit"})
SCAN_SOURCES = frozenset({"nmap", "zabbix"})
STALE_AFTER = timedelta(days=14)


def compute_risk(store: GraphStore, asset_uid: str, *, now: datetime | None = None) -> RiskScore:
    now = now or utcnow()
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)

    sources = store.asset_sources_for(asset_uid)
    live_sources = [s for s in sources if not s.stale]
    source_names = {s.source for s in live_sources}
    edges = store.edges_for(asset_uid)
    assertions = store.assertions_for(asset_uid)
    conflicts = store.conflicts_for(asset_uid)

    score = 0
    reasons: list[str] = []

    seen_by_scan = bool(source_names & SCAN_SOURCES)
    seen_by_inventory = bool(source_names & INVENTORY_SOURCES)
    kinds_preview = {a.value.casefold() for a in assertions if a.field == "kind" and not a.stale}
    observed_only = "observed_host" in kinds_preview and not seen_by_inventory
    if (seen_by_scan or observed_only) and not seen_by_inventory:
        score += 40
        reasons.append("unmanaged")

    if not any(e.kind == "ASSIGNED_TO" and not e.stale for e in edges):
        score += 20
        reasons.append("no_owner")

    if live_sources and all((now - s.last_seen) > STALE_AFTER for s in live_sources):
        score += 20
        reasons.append("stale")

    exposed = [e for e in edges if e.kind == "EXPOSES" and not e.stale]
    if exposed:
        svc_points = min(20, 5 * len(exposed))
        score += svc_points
        reasons.append("exposed_services")

    serials = [a for a in assertions if a.field == "serial" and not a.stale]
    kinds = {a.value.casefold() for a in assertions if a.field == "kind" and not a.stale}
    hardwareish = not kinds or any(
        k in {"device", "computer", "hardware", "laptop", "server", "phone", "printer"}
        for k in kinds
    )
    if hardwareish and not serials:
        score += 10
        reasons.append("no_serial")

    if conflicts:
        score += 15
        reasons.append("conflicting_observations")

    return RiskScore(score=min(100, score), reasons=reasons, computed_at=now)
