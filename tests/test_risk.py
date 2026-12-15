from __future__ import annotations

from datetime import timedelta

from jarvis_oss.graph.merge import apply_observations
from jarvis_oss.graph.models import Observation, PersonRef, utcnow
from jarvis_oss.graph.risk import compute_risk
from jarvis_oss.graph.store import InMemoryStore
from jarvis_oss.sources.nmap import parse_nmap_xml
from jarvis_oss.sources.snipeit import parse_snipeit_hardware


def test_nmap_only_scores_unmanaged(nmap_xml: str) -> None:
    store = InMemoryStore()
    apply_observations(store, parse_nmap_xml(nmap_xml))
    asset = store.list_assets()[0]
    risk = store.risk_for(asset.uid)
    assert risk is not None
    assert "unmanaged" in risk.reasons
    assert risk.score >= 40


def test_snipeit_with_user_not_no_owner(snipeit_payload: dict) -> None:
    store = InMemoryStore()
    apply_observations(
        store,
        parse_snipeit_hardware(snipeit_payload["hardware"], mac_custom_field="MAC Address"),
    )
    asset = next(a for a in store.list_assets() if a.display_name and "MacBook" in a.display_name)
    risk = store.risk_for(asset.uid)
    assert risk is not None
    assert "no_owner" not in risk.reasons
    assert "unmanaged" not in risk.reasons


def test_conflicting_observations_increases_risk() -> None:
    store = InMemoryStore()
    apply_observations(
        store,
        [
            Observation(
                source="netbox",
                source_id="1",
                fields={"name": "host", "serial": "AAA", "mac": "AA:BB:CC:DD:EE:FF"},
                macs=["AA:BB:CC:DD:EE:FF"],
            ),
            Observation(
                source="snipeit",
                source_id="2",
                fields={"name": "host", "serial": "BBB", "mac": "AA:BB:CC:DD:EE:FF"},
                macs=["AA:BB:CC:DD:EE:FF"],
                people=[PersonRef(source_id="1", name="Rahul", email="rahul@example.com")],
            ),
        ],
    )
    asset = store.list_assets()[0]
    risk = store.risk_for(asset.uid)
    assert risk is not None
    assert "conflicting_observations" in risk.reasons


def test_stale_sources() -> None:
    store = InMemoryStore()
    old = utcnow() - timedelta(days=30)
    apply_observations(
        store,
        [
            Observation(
                source="netbox",
                source_id="1",
                observed_at=old,
                fields={"name": "old-host", "serial": "OLD1"},
                people=[PersonRef(source_id="u1", name="Owner")],
            )
        ],
    )
    asset = store.list_assets()[0]
    risk = compute_risk(store, asset.uid)
    assert "stale" in risk.reasons
