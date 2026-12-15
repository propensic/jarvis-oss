from __future__ import annotations

from jarvis_oss.graph.merge import apply_observations
from jarvis_oss.graph.models import Observation
from jarvis_oss.graph.store import InMemoryStore
from jarvis_oss.sources.netbox import parse_netbox_devices
from jarvis_oss.sources.nmap import parse_nmap_xml
from jarvis_oss.sources.openaudit import parse_openaudit_devices
from jarvis_oss.sources.snipeit import parse_snipeit_hardware
from jarvis_oss.sources.zabbix import parse_zabbix_hosts


def test_same_mac_merges_nmap_and_netbox(nmap_xml: str, netbox_payload: dict) -> None:
    store = InMemoryStore()
    nmap_obs = parse_nmap_xml(nmap_xml)
    netbox_obs = parse_netbox_devices(
        netbox_payload["devices"],
        prefixes=netbox_payload["prefixes"],
    )
    apply_observations(store, nmap_obs)
    apply_observations(store, [netbox_obs[0]])
    # macbook from both sources should be one asset
    macbook_assets = [
        a
        for a in store.list_assets()
        if any(
            x.field == "mac" and x.value.upper() == "AA:BB:CC:DD:EE:01"
            for x in store.assertions_for(a.uid)
        )
    ]
    assert len(macbook_assets) == 1
    sources = {s.source for s in store.asset_sources_for(macbook_assets[0].uid)}
    assert sources == {"nmap", "netbox"}


def test_shared_ip_different_macs_stay_separate() -> None:
    store = InMemoryStore()
    apply_observations(
        store,
        [
            Observation(
                source="nmap",
                source_id="a",
                fields={"name": "host-a", "mac": "AA:AA:AA:AA:AA:01", "kind": "device"},
                ips=["10.0.0.5"],
                macs=["AA:AA:AA:AA:AA:01"],
            ),
            Observation(
                source="nmap",
                source_id="b",
                fields={"name": "host-b", "mac": "AA:AA:AA:AA:AA:02", "kind": "device"},
                ips=["10.0.0.5"],
                macs=["AA:AA:AA:AA:AA:02"],
            ),
        ],
    )
    assert len(store.list_assets()) == 2


def test_conflicting_serials_preserved(netbox_payload: dict, snipeit_payload: dict) -> None:
    store = InMemoryStore()
    netbox_obs = parse_netbox_devices(netbox_payload["devices"], prefixes=netbox_payload["prefixes"])
    snipe_obs = parse_snipeit_hardware(
        snipeit_payload["hardware"],
        mac_custom_field="MAC Address",
    )
    # same MAC 11:22:33:44:55:66, different serials
    apply_observations(store, [netbox_obs[1]])
    apply_observations(store, [snipe_obs[1]])
    assets = [
        a
        for a in store.list_assets()
        if any(x.field == "mac" and "11:22:33:44:55:66" in x.value.upper() for x in store.assertions_for(a.uid))
    ]
    assert len(assets) == 1
    asset_uid = assets[0].uid
    serials = {a.value for a in store.assertions_for(asset_uid) if a.field == "serial"}
    assert serials == {"SERIAL-NETBOX", "SERIAL-SNIPE"}
    conflicts = store.conflicts_for(asset_uid)
    assert any(c.field == "serial" for c in conflicts)


def test_agreeing_os_no_conflict(openaudit_payload: dict, zabbix_payload: dict) -> None:
    store = InMemoryStore()
    oa = parse_openaudit_devices(openaudit_payload["devices"], components=openaudit_payload["components"])
    zb = parse_zabbix_hosts(zabbix_payload["hosts"])
    apply_observations(store, oa)
    apply_observations(store, zb)
    assets = store.list_assets()
    assert len(assets) == 1
    os_assertions = [a for a in store.assertions_for(assets[0].uid) if a.field == "os"]
    assert len(os_assertions) == 2
    assert not any(c.field == "os" for c in store.conflicts_for(assets[0].uid))


def test_owner_present_only_on_snipeit_is_not_conflict(snipeit_payload: dict, netbox_payload: dict) -> None:
    store = InMemoryStore()
    snipe = parse_snipeit_hardware(snipeit_payload["hardware"], mac_custom_field="MAC Address")[0]
    netbox = parse_netbox_devices(netbox_payload["devices"], prefixes=netbox_payload["prefixes"])[0]
    apply_observations(store, [snipe])
    apply_observations(store, [netbox])
    assets = [
        a
        for a in store.list_assets()
        if any(x.field == "mac" and "AA:BB:CC:DD:EE:01" in x.value.upper() for x in store.assertions_for(a.uid))
    ]
    assert len(assets) == 1
    assert not any(c.field == "owner" for c in store.conflicts_for(assets[0].uid))
    assert any(e.kind == "ASSIGNED_TO" for e in store.edges_for(assets[0].uid))


def test_segment_conflict_when_prefix_and_cidr_differ(nmap_xml: str, netbox_payload: dict) -> None:
    store = InMemoryStore()
    nmap_obs = parse_nmap_xml(nmap_xml, segment="10.0.0.0/8")
    netbox_obs = parse_netbox_devices(
        [netbox_payload["devices"][0]],
        prefixes=netbox_payload["prefixes"],
    )
    apply_observations(store, [nmap_obs[0]])
    apply_observations(store, netbox_obs)
    assets = [
        a
        for a in store.list_assets()
        if any(x.field == "mac" and "AA:BB:CC:DD:EE:01" in x.value.upper() for x in store.assertions_for(a.uid))
    ]
    assert len(assets) == 1
    segments = {e.target_key for e in store.edges_for(assets[0].uid) if e.kind == "IN_SEGMENT"}
    assert "10.0.0.0/8" in segments
    assert "192.168.1.0/24" in segments or "vlan-home" in segments
    assert any(c.field == "segment" for c in store.conflicts_for(assets[0].uid))


def test_possible_duplicate_on_strong_key_clash() -> None:
    store = InMemoryStore()
    apply_observations(
        store,
        [
            Observation(
                source="netbox",
                source_id="1",
                fields={"name": "a", "serial": "SERIAL-A", "mac": "AA:BB:CC:00:00:01"},
                macs=["AA:BB:CC:00:00:01"],
            )
        ],
    )
    apply_observations(
        store,
        [
            Observation(
                source="snipeit",
                source_id="2",
                fields={"name": "b", "serial": "SERIAL-B", "mac": "AA:BB:CC:00:00:02"},
                macs=["AA:BB:CC:00:00:02"],
            )
        ],
    )
    # observation that claims serial of first and mac of second
    apply_observations(
        store,
        [
            Observation(
                source="glpi",
                source_id="3",
                fields={"name": "c", "serial": "SERIAL-A", "mac": "AA:BB:CC:00:00:02"},
                macs=["AA:BB:CC:00:00:02"],
            )
        ],
    )
    assert store.possible_duplicates
