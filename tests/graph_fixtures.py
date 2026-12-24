"""A cross-domain fixture home: Nmap + Snipe-IT devices, Keycloak identities, Synology + restic data."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from jarvis_oss.graph.data_merge import apply_data_snapshot
from jarvis_oss.graph.identity_merge import apply_identity_observations
from jarvis_oss.graph.merge import apply_observations
from jarvis_oss.sources.keycloak import parse_keycloak
from jarvis_oss.sources.nmap import parse_nmap_xml
from jarvis_oss.sources.restic import parse_restic_snapshots
from jarvis_oss.sources.snipeit import parse_snipeit_hardware
from jarvis_oss.sources.synology import parse_synology

FIXTURES = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 12, 23, 9, 0, 0, tzinfo=timezone.utc)
LAPTOP_MAC = "AA:BB:CC:DD:EE:01"
NAS_MAC = "AA:BB:CC:DD:EE:02"
RAHUL_KC = "keycloak:home:kc-u-1"
RAHUL_NAS = "synology:home-nas:rahul"
RAHUL = "email:rahul@example.com"
FINANCE = "synology:home-nas:finance"
SYNOLOGY_DUMP_PATH = FIXTURES / "data" / "synology_dump.json"


def _json(rel: str):
    return json.loads((FIXTURES / rel).read_text(encoding="utf-8"))


def synology_snapshot():
    return parse_synology(_json("data/synology_dump.json"))


def restic_snapshot():
    return parse_restic_snapshots(
        _json("data/restic_snapshots.json"),
        instance="laptops",
        repository="sftp:nas.local:/volume1/restic",
        repository_host="nas.local",
        observed_at=NOW,
    )


def keycloak_observations():
    kc = _json("identity/keycloak_dump.json")
    return list(parse_keycloak(kc["users"], clients=kc["clients"], realm=kc["realm"], observed_at=NOW))


def build_home(store, *, atomic: bool = False) -> None:
    """Apply every fixture domain to ``store`` (wrapped in run_atomic for Cypher stores when asked)."""
    run = store.run_atomic if atomic else (lambda fn: fn())
    nmap = parse_nmap_xml((FIXTURES / "nmap_sample.xml").read_text(encoding="utf-8"))
    snipeit = parse_snipeit_hardware(_json("snipeit_hardware.json")["hardware"], mac_custom_field="MAC Address")
    run(lambda: apply_observations(store, nmap))
    run(lambda: apply_observations(store, snipeit))
    run(lambda: apply_identity_observations(store, keycloak_observations(), now=NOW))
    run(lambda: apply_data_snapshot(store, synology_snapshot(), now=NOW))
    run(lambda: apply_data_snapshot(store, restic_snapshot(), now=NOW))
