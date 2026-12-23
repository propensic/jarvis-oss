from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from jarvis_oss.cli import format_asset_tree, format_rule
from jarvis_oss.graph.automation_merge import apply_automation_snapshot, apply_state_history, history_since
from jarvis_oss.graph.identity_merge import apply_identity_observations
from jarvis_oss.graph.ingest import ingest_records
from jarvis_oss.graph.merge import apply_observations
from jarvis_oss.graph.models import (
    FlowRecord,
    Observation,
    StateChangeRecord,
    normalize_radio_id,
    radio_local_id,
)
from jarvis_oss.graph.persist import dump_store, load_store
from jarvis_oss.graph.store import InMemoryStore
from jarvis_oss.sources.base import SourceConfig
from jarvis_oss.sources.homeassistant import HomeAssistantSource, parse_ha_history, parse_homeassistant
from jarvis_oss.sources.keycloak import parse_keycloak
from jarvis_oss.sources.nodered import NodeRedSource, parse_nodered
from jarvis_oss.sources.openhab import parse_openhab, parse_openhab_persistence
from jarvis_oss.sources.readonly import (
    HA_HTTP,
    HA_WS,
    NODERED_HTTP,
    OPENHAB_HTTP,
    ReadOnlyHttpClient,
    ReadOnlyViolation,
    ReadOnlyWebSocket,
)

FIXTURES = Path(__file__).parent / "fixtures" / "automation"
NOW = datetime(2026, 12, 23, 9, 0, 0, tzinfo=timezone.utc)
SECRETS = (
    "cam-secret-token-123",
    "camera_proxy",
    "nr-secret-token",
    "nr-mqtt-password",
    "nr-http-secret",
    "nr-function-secret",
    "oh-mqtt-broker-password",
    "oh-zwave-network-key",
    "oh-zigbee-network-key",
    "oh-lock-pin-1234",
    "oh-script-secret",
)


def _load(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _ha(**kwargs):
    return parse_homeassistant(_load("ha_dump.json"), **kwargs)


def _oh(**kwargs):
    return parse_openhab(_load("openhab_dump.json"), **kwargs)


def _nr():
    return parse_nodered(_load("nodered_flows.json")["flows"], observed_at=NOW)


def _uid(store, source_key: str) -> str:
    src = store.get_asset_source(source_key)
    assert src is not None, source_key
    return store.resolve_uid(src.asset_uid)


def _device(snapshot, source_id: str) -> Observation:
    return next(d for d in snapshot.devices if d.source_id == source_id)


def _auto(snapshot, automation_id: str):
    return next(a for a in snapshot.automations if a.automation_id == automation_id)


# ---------------------------------------------------------------- parsers


def test_ha_parser_devices_and_radio_ids() -> None:
    snap = _ha()
    ids = {d.source_id for d in snap.devices}
    assert "home:dev-sun" not in ids  # service entry is not a device
    coord = _device(snap, "home:dev-coord")
    assert "radio_id" not in coord.fields  # coordinator EUI-64 rejected (via_device_id auto-detect)
    lamp = _device(snap, "home:dev-lamp")
    assert lamp.fields["radio_id"] == "zigbee:00:17:88:01:0b:2c:3d:4e"
    assert lamp.fields["kind"] == "light"
    lock = _device(snap, "home:dev-lock")
    assert lock.fields["radio_id"] == "zwave:c16d02a3:5"
    assert lock.fields["radio_fingerprint"] == "0x003b:0x6341:0x5044"
    assert lock.fields["kind"] == "lock"
    camera = _device(snap, "home:dev-camera")
    assert camera.macs == ["EC:71:DB:12:34:56"]
    assert camera.ips == ["192.168.1.50"]
    assert camera.fields["serial"] == "RLC810A-00123"
    assert "site" not in camera.fields  # areas never become `site`
    phone = _device(snap, "home:dev-phone")
    assert [p.source_id for p in phone.people] == ["person.rahul"]
    assert _device(snap, "home:dev-plug-a").fields["radio_id"] == "matter:abc:5"
    plug_b = _device(snap, "home:dev-plug-b")
    assert "radio_id" not in plug_b.fields
    assert plug_b.fields["radio_local_id"] == "matter:node:7"
    assert snap.device_areas["home:dev-lamp"] == "living_room"
    entity_ids = {e.entity_id for e in snap.entities}
    assert "sensor.disabled_thing" not in entity_ids
    assert "automation.lock_door_at_night" not in entity_ids
    sun = next(e for e in snap.entities if e.entity_id == "sensor.sun_next_dawn")
    assert sun.device_id is None  # service-device entities attach to the hub only


def test_ha_parser_automations_literal_refs_only() -> None:
    snap = _ha()
    night = _auto(snap, "1001")
    assert night.triggers == ["homeassistant:home:binary_sensor.hallway_motion"]
    assert night.reads == ["homeassistant:home:person.rahul", "homeassistant:home:cover.garage_door"]
    assert night.acts_on == ["homeassistant:home:lock.front_door_lock"]
    assert night.unresolved_refs == 0 and night.enabled
    lamp = _auto(snap, "1002")
    assert lamp.enabled is False
    # device trigger uses an entity registry id; it maps to the literal entity
    assert lamp.triggers == ["homeassistant:home:binary_sensor.hallway_motion"]
    assert lamp.acts_on == ["homeassistant:home:light.living_room_lamp"]
    assert lamp.reads == ["homeassistant:home:input_text.lamp_scene"]
    assert lamp.unresolved_refs == 2  # templated target + area_id target
    script = _auto(snap, "script.close_garage")
    assert script.acts_on == ["homeassistant:home:cover.garage_door"]


def test_openhab_parser() -> None:
    snap = _oh()
    ids = {d.source_id for d in snap.devices}
    assert "home:mqtt:broker:home" not in ids
    coord = _device(snap, "home:zigbee:coordinator_ember:ctrl")
    assert "radio_id" not in coord.fields
    lamp = _device(snap, "home:zigbee:device:ctrl:001788010b2c3d4e")
    assert lamp.fields["radio_id"] == "zigbee:00:17:88:01:0b:2c:3d:4e"
    lock = _device(snap, "home:zwave:device:ctrl:node5")
    assert lock.fields["radio_id"] == "zwave:c16d02a3:5"
    assert lock.fields["radio_fingerprint"] == "0x003b:0x6341:0x5044"
    garage = _device(snap, "home:zwave:device:ctrl2:node12")
    assert "radio_id" not in garage.fields
    assert garage.fields["radio_local_id"] == "zwave:node:12"
    entities = {e.entity_id: e for e in snap.entities}
    assert entities["Front_Door_Lock"].domain == "lock"
    assert entities["Garage_Door"].device_class == "garage"
    assert entities["Rahul_Location"].state is None  # presence hidden by default
    close = _auto(snap, "close_garage_night")
    assert close.acts_on == ["openhab:home:Garage_Door"]
    assert close.unresolved_refs == 1  # script action
    alert = _auto(snap, "door_alert")
    assert alert.enabled is False
    assert alert.triggers == ["openhab:home:Hallway_Contact"]
    assert alert.reads == ["openhab:home:Front_Door_Lock"]


def test_nodered_parser() -> None:
    snap = _nr()
    assert snap.devices == [] and snap.asserts_devices is False
    flow = _auto(snap, "tab1")
    assert flow.triggers == ["homeassistant:home:binary_sensor.hallway_motion"]
    assert flow.reads == ["homeassistant:home:person.rahul"]
    assert flow.acts_on == ["homeassistant:home:lock.front_door_lock"]
    assert flow.unresolved_refs == 1  # templated entityId
    assert flow.meta["mqtt_topics"] == ["zigbee2mqtt/hallway"]
    assert flow.meta["http_hosts"] == ["api.example.com"]
    old = _auto(snap, "tab2")
    assert old.enabled is False
    assert old.triggers == [] and old.unresolved_refs == 1  # substring filter


# ------------------------------------------------------------ radio ids


def test_normalize_radio_id_requires_scope() -> None:
    assert normalize_radio_id("zwave", home_id=3245146787, node_id=12) == "zwave:c16d02a3:12"
    assert normalize_radio_id("zwave", home_id=None, node_id=12) is None
    assert normalize_radio_id("zwave", home_id=0, node_id=12) is None
    assert normalize_radio_id("zwave", home_id="0x1FFFFFFFF", node_id=12, home_base=16) is None
    assert normalize_radio_id("zwave", home_id="3245146787", node_id=0) is None
    assert normalize_radio_id("matter", fabric_id=None, node_id="5") is None
    assert normalize_radio_id("matter", fabric_id="0", node_id="5") is None
    assert normalize_radio_id("zigbee", eui64="0x1a2b") is None  # 16-bit nwk short address
    assert normalize_radio_id("zigbee", eui64="00:00:00:00:00:00:00:00") is None
    assert normalize_radio_id("zigbee", eui64="ff:ff:ff:ff:ff:ff:ff:ff") is None
    assert normalize_radio_id("zigbee", eui64="00124b00251a2b3c", coordinators=["00:12:4b:00:25:1a:2b:3c"]) is None
    assert radio_local_id("zwave", 12) == "zwave:node:12"


def _zwave_obs(source: str, source_id: str, *, home: str | None, node: int, fp: str | None = None, **fields) -> Observation:
    data = {"name": f"node {node}", **fields}
    rid = normalize_radio_id("zwave", home_id=home, node_id=node)
    if rid:
        data["radio_id"] = rid
    else:
        data["radio_local_id"] = radio_local_id("zwave", node)
    if fp:
        data["radio_fingerprint"] = fp
    return Observation(source=source, source_id=source_id, observed_at=NOW, fields=data)


def test_same_node_under_two_home_ids_is_two_assets() -> None:
    store = InMemoryStore()
    apply_observations(store, [_zwave_obs("homeassistant", "a:n12", home="1111", node=12)])
    apply_observations(store, [_zwave_obs("openhab", "b:n12", home="2222", node=12)])
    assert _uid(store, "homeassistant:a:n12") != _uid(store, "openhab:b:n12")


def test_openhab_node_without_home_id_never_merges() -> None:
    store = InMemoryStore()
    apply_automation_snapshot(store, _ha(), now=NOW)
    apply_automation_snapshot(store, _oh(), now=NOW)
    ha_garage = _uid(store, "homeassistant:home:dev-garage")
    oh_garage = _uid(store, "openhab:home:zwave:device:ctrl2:node12")
    assert ha_garage != oh_garage
    assert store.find_asset_by_radio_id("zwave:node:12") == []
    local = [a for a in store.assertions_for(oh_garage) if a.field == "radio_local_id"]
    assert local and local[0].value == "zwave:node:12"
    # display-only fact is never a cross-source conflict
    assert not any(c.field == "radio_local_id" for c in store.conflicts_for(oh_garage))


def test_radio_local_id_is_not_a_conflict_across_sources() -> None:
    store = InMemoryStore()
    mac = "AA:BB:CC:00:00:01"
    apply_observations(
        store,
        [
            Observation(source="homeassistant", source_id="h:x", fields={"radio_local_id": "zwave:node:3"}, macs=[mac]),
            Observation(source="openhab", source_id="o:x", fields={"radio_local_id": "zwave:node:9"}, macs=[mac]),
        ],
    )
    uid = _uid(store, "homeassistant:h:x")
    assert uid == _uid(store, "openhab:o:x")
    assert not any(c.field == "radio_local_id" for c in store.conflicts_for(uid))


def test_reincluded_zwave_node_with_different_fingerprint_is_new_asset() -> None:
    store = InMemoryStore()
    apply_observations(store, [_zwave_obs("homeassistant", "h:n5", home="3245146787", node=5, fp="0x003b:0x6341:0x5044")])
    apply_observations(store, [_zwave_obs("openhab", "o:n5", home="3245146787", node=5, fp="0x0086:0x0003:0x003e")])
    first = _uid(store, "homeassistant:h:n5")
    second = _uid(store, "openhab:o:n5")
    assert first != second
    assert tuple(sorted((first, second))) in store.possible_duplicates


def test_radio_match_rejected_on_manufacturer_disagreement() -> None:
    store = InMemoryStore()
    eui = normalize_radio_id("zigbee", eui64="00:15:8d:00:aa:bb:cc:dd")
    apply_observations(
        store, [Observation(source="homeassistant", source_id="h:z", fields={"radio_id": eui, "manufacturer": "Aqara"})]
    )
    apply_observations(
        store, [Observation(source="openhab", source_id="o:z", fields={"radio_id": eui, "manufacturer": "Tuya"})]
    )
    assert _uid(store, "homeassistant:h:z") != _uid(store, "openhab:o:z")
    assert store.possible_duplicates


def test_stale_radio_holder_is_not_matched() -> None:
    store = InMemoryStore()
    apply_automation_snapshot(store, _ha(), now=NOW)
    lock_uid = _uid(store, "homeassistant:home:dev-lock")
    dump = _load("ha_dump.json")
    dump["devices"] = [d for d in dump["devices"] if d["id"] != "dev-lock"]
    dump["entities"] = [e for e in dump["entities"] if e.get("device_id") != "dev-lock"]
    apply_automation_snapshot(store, parse_homeassistant(dump), now=NOW)
    assert store.get_asset_source("homeassistant:home:dev-lock").stale
    assert store.find_asset_by_radio_id("zwave:c16d02a3:5") == []
    apply_automation_snapshot(store, _oh(), now=NOW)
    assert _uid(store, "openhab:home:zwave:device:ctrl:node5") != lock_uid


def test_two_live_radio_holders_are_possible_duplicates() -> None:
    store = InMemoryStore()
    rid = normalize_radio_id("zigbee", eui64="00:15:8d:00:11:22:33:44")
    # a cloned EUI-64 on a device with a different serial is not collapsed
    apply_observations(store, [Observation(source="netbox", source_id="1", fields={"serial": "S1", "radio_id": rid})])
    apply_observations(store, [Observation(source="netbox", source_id="2", fields={"serial": "S2", "radio_id": rid})])
    holders = store.find_asset_by_radio_id(rid)
    assert len(holders) == 2
    assert tuple(sorted(holders)) in store.possible_duplicates
    apply_observations(store, [Observation(source="homeassistant", source_id="h:dup", fields={"radio_id": rid})])
    merged = _uid(store, "homeassistant:h:dup")
    assert merged == holders[0]
    assert tuple(sorted(holders)) in store.possible_duplicates


def test_serial_match_beats_radio_id_match() -> None:
    store = InMemoryStore()
    rid = normalize_radio_id("zigbee", eui64="00:15:8d:00:55:66:77:88")
    apply_observations(store, [Observation(source="netbox", source_id="1", fields={"serial": "SER-1"})])
    apply_observations(store, [Observation(source="netbox", source_id="2", fields={"serial": "SER-2", "radio_id": rid})])
    serial_asset = _uid(store, "netbox:1")
    radio_asset = _uid(store, "netbox:2")
    apply_observations(
        store, [Observation(source="homeassistant", source_id="h:s", fields={"serial": "SER-1", "radio_id": rid})]
    )
    assert _uid(store, "homeassistant:h:s") == serial_asset
    assert tuple(sorted((serial_asset, radio_asset))) in store.possible_duplicates


# ------------------------------------------------------------------- merge


def test_ha_device_with_mac_merges_into_nmap_asset() -> None:
    store = InMemoryStore()
    apply_observations(
        store,
        [
            Observation(
                source="nmap",
                source_id="192.168.1.50",
                observed_at=NOW,
                fields={"name": "reolink-cam", "kind": "device"},
                macs=["EC:71:DB:12:34:56"],
                ips=["192.168.1.50"],
            )
        ],
    )
    nmap_uid = _uid(store, "nmap:192.168.1.50")
    apply_automation_snapshot(store, _ha(), now=NOW)
    assert _uid(store, "homeassistant:home:dev-camera") == nmap_uid


def test_zigbee_device_seen_by_ha_and_openhab_is_one_asset() -> None:
    store = InMemoryStore()
    apply_automation_snapshot(store, _ha(), now=NOW)
    apply_automation_snapshot(store, _oh(), now=NOW)
    lamp = _uid(store, "homeassistant:home:dev-lamp")
    assert lamp == _uid(store, "openhab:home:zigbee:device:ctrl:001788010b2c3d4e")
    lock = _uid(store, "homeassistant:home:dev-lock")
    assert lock == _uid(store, "openhab:home:zwave:device:ctrl:node5")
    # Entities stay source-native on the merged asset
    keys = {e.key for e in store.entities_for_asset(lamp)}
    assert {"homeassistant:home:light.living_room_lamp", "openhab:home:Hue_Lamp"} <= keys


def test_same_name_and_area_across_hubs_do_not_merge() -> None:
    def hub(instance: str):
        return parse_homeassistant(
            {
                "observed_at": NOW.isoformat(),
                "areas": [{"area_id": "living_room", "name": "Living Room"}],
                "devices": [{"id": "bulb", "name": "Hue bulb", "area_id": "living_room"}],
                "entities": [{"entity_id": "light.hue_bulb", "device_id": "bulb"}],
                "states": [{"entity_id": "light.hue_bulb", "state": "on"}],
            },
            instance=instance,
        )

    store = InMemoryStore()
    apply_automation_snapshot(store, hub("upstairs"), now=NOW)
    apply_automation_snapshot(store, hub("downstairs"), now=NOW)
    assert _uid(store, "homeassistant:upstairs:bulb") != _uid(store, "homeassistant:downstairs:bulb")


def test_ha_device_promotes_zeek_observed_host() -> None:
    store = InMemoryStore()
    ingest_records(
        store,
        [
            FlowRecord(
                source="zeek",
                record_id="zeek:conn:cam-egress",
                observed_at=NOW - timedelta(hours=1),
                src_ip="192.168.1.50",
                dst_ip="203.0.113.9",
                dst_port=8443,
                service="ssl",
            )
        ],
    )
    observed = next(
        a
        for a in store.list_assets()
        if any(x.field == "kind" and x.value == "observed_host" for x in store.assertions_for(a.uid))
    )
    apply_automation_snapshot(store, _ha(), now=NOW)
    camera = _uid(store, "homeassistant:home:dev-camera")
    assert store.assets[observed.uid].merged_into == camera
    score = store.automation_score_for(camera)
    assert score is not None and "camera_egress" in score.reasons


def test_firmware_disagreement_with_netbox_is_conflict() -> None:
    store = InMemoryStore()
    apply_observations(
        store,
        [Observation(source="netbox", source_id="77", observed_at=NOW, fields={"serial": "EB-3L-998877", "firmware": "4.1.0"})],
    )
    apply_automation_snapshot(store, _ha(), now=NOW)
    thermo = _uid(store, "homeassistant:home:dev-thermo")
    assert thermo == _uid(store, "netbox:77")
    assert any(c.field == "firmware" for c in store.conflicts_for(thermo))


# ------------------------------------------------------- automation edges


def test_automation_edges_literal_only() -> None:
    store = InMemoryStore()
    apply_automation_snapshot(store, _ha(), now=NOW)
    apply_automation_snapshot(store, _nr(), now=NOW)
    night = store.automation_edges_for(src_key="homeassistant:home:1001")
    kinds = {(e.kind, e.dst_key) for e in night}
    assert ("TRIGGERED_BY", "homeassistant:home:binary_sensor.hallway_motion") in kinds
    assert ("READS", "homeassistant:home:person.rahul") in kinds
    assert ("ACTS_ON", "homeassistant:home:lock.front_door_lock") in kinds
    lamp = store.automations["homeassistant:home:1002"]
    assert lamp.unresolved_refs == 2
    assert not any("{{" in e.dst_key for e in store.automation_edges.values())
    nr_acts = store.automation_edges_for(src_key="nodered:home:tab1", kind="ACTS_ON")
    assert [e.dst_key for e in nr_acts] == ["homeassistant:home:lock.front_door_lock"]
    assert store.automations["nodered:home:tab1"].unresolved_refs == 1


def test_hub_runs_on_exact_hostname_and_tracker_assigns_phone() -> None:
    store = InMemoryStore()
    apply_observations(
        store,
        [
            Observation(source="nmap", source_id="192.168.1.5", observed_at=NOW, fields={"name": "homeassistant.local"}, ips=["192.168.1.5"]),
            Observation(source="nmap", source_id="192.168.1.6", observed_at=NOW, fields={"name": "openhab"}, ips=["192.168.1.6"]),
        ],
    )
    apply_automation_snapshot(store, _ha(), now=NOW)
    apply_automation_snapshot(store, _oh(), now=NOW)
    runs = {(e.src_key, e.dst_key) for e in store.automation_edges_for(kind="RUNS_ON")}
    assert ("homeassistant:home", _uid(store, "nmap:192.168.1.5")) in runs
    assert not any(src == "openhab:home" for src, _ in runs)  # openhab.local != openhab, no guessing
    phone = _uid(store, "homeassistant:home:dev-phone")
    owners = [e.target_key for e in store.edges_for(phone) if e.kind == "ASSIGNED_TO"]
    assert owners == ["homeassistant:person.rahul"]


# ------------------------------------------------------------------ safety


def test_secrets_never_reach_store_or_cli(tmp_path: Path) -> None:
    store = InMemoryStore()
    apply_automation_snapshot(store, _ha(), now=NOW)
    apply_automation_snapshot(store, _oh(), now=NOW)
    apply_automation_snapshot(store, _nr(), now=NOW)
    path = tmp_path / "graph.json"
    dump_store(store, path)
    text = path.read_text(encoding="utf-8")
    trees = "\n".join(format_asset_tree(store, a.uid) for a in store.list_assets())
    rules = "\n".join(format_rule(store, k) for k in store.automations)
    for secret in SECRETS:
        assert secret not in text, secret
        assert secret not in trees, secret
        assert secret not in rules, secret


def test_nodered_source_strips_credentials_and_refuses_cred_file(tmp_path: Path) -> None:
    source = NodeRedSource(SourceConfig(name="nodered", options={"flows_path": str(FIXTURES / "nodered_flows.json")}))
    flows, _meta = source._flows()
    assert not any("credentials" in node or "func" in node for node in flows)
    cred = tmp_path / "flows_cred.json"
    cred.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError):
        NodeRedSource(SourceConfig(name="nodered", options={"flows_path": str(cred)})).snapshot()


class _FakeConn:
    def __init__(self) -> None:
        self.sent: list[str] = []

    def send(self, data: str) -> None:
        self.sent.append(data)


def test_readonly_guard_refuses_writes() -> None:
    ws = ReadOnlyWebSocket(_FakeConn(), HA_WS)
    with pytest.raises(ReadOnlyViolation):
        ws.send({"id": 1, "type": "call_service", "domain": "lock", "service": "unlock"})
    with pytest.raises(ReadOnlyViolation):
        ws.send({"id": 2, "type": "fire_event"})
    with pytest.raises(ReadOnlyViolation):
        ws.send({"id": 3, "type": "subscribe_events"})
    ws.send({"id": 4, "type": "get_states"})
    assert ws.conn.sent

    with pytest.raises(ReadOnlyViolation):
        HA_HTTP.check("POST", "/api/states/lock.front_door")
    with pytest.raises(ReadOnlyViolation):
        HA_HTTP.check("GET", "/api/camera_proxy/camera.driveway")
    with pytest.raises(ReadOnlyViolation):
        HA_HTTP.check("POST", "/api/services/lock/unlock")
    HA_HTTP.check("GET", "/api/history/period/2026-12-22T09:00:00+00:00?filter_entity_id=lock.x")
    with pytest.raises(ReadOnlyViolation):
        NODERED_HTTP.check("POST", "/flows")
    with pytest.raises(ReadOnlyViolation):
        OPENHAB_HTTP.check("POST", "/rest/items/Front_Door_Lock")
    with pytest.raises(ReadOnlyViolation):
        OPENHAB_HTTP.check("PUT", "/rest/items/Front_Door_Lock/state")

    client = ReadOnlyHttpClient("http://ha.invalid", HA_HTTP)
    try:
        with pytest.raises(ReadOnlyViolation):
            client.post("/api/services/lock/unlock")
    finally:
        client.close()


def test_presence_absent_unless_opted_in() -> None:
    store = InMemoryStore()
    apply_automation_snapshot(store, _ha(), now=NOW)
    for eid in ("person.rahul", "device_tracker.rahul_iphone", "zone.home"):
        entity = store.entities[f"homeassistant:home:{eid}"]
        assert entity.state is None and entity.last_changed is None and entity.meta["attributes"] == {}
    stats = apply_state_history(
        store, parse_ha_history(_load("ha_history.json"), instance="home"), source="homeassistant", instance="home", now=NOW
    )
    assert stats["applied"] > 0
    assert not any(c.entity_key.split(":")[-1].startswith(("person.", "device_tracker.")) for c in store.state_changes.values())

    opted = InMemoryStore()
    apply_automation_snapshot(opted, _ha(include_presence=True), now=NOW)
    assert opted.entities["homeassistant:home:person.rahul"].state == "home"
    apply_state_history(
        opted,
        parse_ha_history(_load("ha_history.json"), instance="home"),
        source="homeassistant",
        instance="home",
        now=NOW,
        include_presence=True,
    )
    assert any(c.entity_key.endswith("person.rahul") for c in opted.state_changes.values())


# ----------------------------------------------------------------- history


def test_history_idempotent_checkpointed_pruned_and_filtered() -> None:
    store = InMemoryStore()
    apply_automation_snapshot(store, _ha(), now=NOW)
    records = parse_ha_history(_load("ha_history.json"), instance="home")
    first = apply_state_history(store, records, source="homeassistant", instance="home", now=NOW)
    count = len(store.state_changes)
    second = apply_state_history(store, records, source="homeassistant", instance="home", now=NOW)
    assert first["applied"] == count > 0
    assert second["applied"] == 0 and second["skipped"] == count
    assert len(store.state_changes) == count
    ckpt = store.get_checkpoint("homeassistant:home", "history")
    assert ckpt is not None and ckpt.last_event_ts == NOW
    assert history_since(store, "homeassistant", "home", now=NOW) == NOW - timedelta(minutes=15)
    # sensor domain is excluded; garage change from 2026-12-01 is beyond retention
    assert not any(c.entity_key.endswith("sensor.garden_temp") for c in store.state_changes.values())
    assert not any(c.at.day == 1 for c in store.state_changes.values())

    later = NOW + timedelta(days=8)
    pruned = apply_state_history(store, [], source="homeassistant", instance="home", now=later)
    assert pruned["pruned"] == count
    assert store.state_changes == {}
    assert not store.automation_edges_for(kind="CHANGED")


def test_history_max_per_entity_and_flapping() -> None:
    store = InMemoryStore()
    apply_automation_snapshot(store, _ha(), now=NOW)
    flaps = [
        StateChangeRecord(
            source="homeassistant",
            instance="home",
            entity_id="binary_sensor.hallway_motion",
            domain="binary_sensor",
            at=NOW - timedelta(minutes=i * 10),
            to_state="on" if i % 2 else "off",
        )
        for i in range(60)
    ]
    apply_state_history(store, flaps, source="homeassistant", instance="home", now=NOW, max_per_entity=55)
    motion_key = "homeassistant:home:binary_sensor.hallway_motion"
    assert len(store.state_changes_for(motion_key)) == 55
    motion = _uid(store, "homeassistant:home:dev-motion")
    assert "flapping" in store.automation_score_for(motion).reasons


def test_openhab_persistence_history() -> None:
    snap = _oh()
    domains = {e.entity_id: e.domain for e in snap.entities}
    records = parse_openhab_persistence(_load("openhab_dump.json")["persistence"], domains, instance="home")
    lock = [r for r in records if r.entity_id == "Front_Door_Lock"]
    assert [r.to_state for r in lock] == ["OFF", "ON", "OFF"]  # repeated ON collapsed
    store = InMemoryStore()
    apply_automation_snapshot(store, snap, now=NOW)
    stats = apply_state_history(store, records, source="openhab", instance="home", now=NOW)
    assert stats["applied"] == 5
    assert not any(c.entity_key.endswith("Rahul_Location") for c in store.state_changes.values())


def test_ha_source_history_and_reference_time_from_fixture() -> None:
    source = HomeAssistantSource(
        SourceConfig(
            name="homeassistant",
            options={"dump_path": str(FIXTURES / "ha_dump.json"), "history_path": str(FIXTURES / "ha_history.json")},
        )
    )
    assert source.reference_time() == NOW
    assert len(source.discover_devices()) == 11
    assert source.history(NOW - timedelta(days=1), NOW)


# --------------------------------------------------------------- staleness


def test_missing_device_marks_stale_without_deleting() -> None:
    store = InMemoryStore()
    apply_automation_snapshot(store, _ha(), now=NOW)
    garden = _uid(store, "homeassistant:home:dev-garden")
    dump = _load("ha_dump.json")
    dump["devices"] = [d for d in dump["devices"] if d["id"] != "dev-garden"]
    dump["entities"] = [e for e in dump["entities"] if e.get("device_id") != "dev-garden"]
    dump["states"] = [s for s in dump["states"] if s["entity_id"] != "sensor.garden_temp"]
    dump["automations"] = [a for a in dump["automations"] if a["id"] != "1002"]
    apply_automation_snapshot(store, parse_homeassistant(dump), now=NOW)
    src = store.get_asset_source("homeassistant:home:dev-garden")
    assert src is not None and src.stale
    assert store.get_asset(garden) is not None
    entity = store.entities["homeassistant:home:sensor.garden_temp"]
    assert entity.stale
    assert store.automations["homeassistant:home:1002"].stale
    assert not store.automation_edges_for(src_key="homeassistant:home:1002")
    assert store.automation_edges_for(src_key="homeassistant:home:1002", include_stale=True)
    assert all(a.stale for a in store.assertions_for(garden, include_stale=True) if a.source == "homeassistant")

    apply_automation_snapshot(store, _ha(), now=NOW)
    assert not store.get_asset_source("homeassistant:home:dev-garden").stale
    assert not store.entities["homeassistant:home:sensor.garden_temp"].stale


# -------------------------------------------------------------------- risk


def test_automation_score_reasons() -> None:
    store = InMemoryStore()
    apply_automation_snapshot(store, _ha(), now=NOW)
    apply_automation_snapshot(store, _oh(), now=NOW)

    def reasons(key: str) -> list[str]:
        return store.automation_score_for(_uid(store, key)).reasons

    assert "device_unavailable" in reasons("homeassistant:home:dev-garden")
    assert "low_battery" in reasons("homeassistant:home:dev-phone")
    assert "low_battery" in reasons("homeassistant:home:dev-lock")  # openHAB Lock_Battery = 12 on the merged asset
    assert "firmware_update" in reasons("homeassistant:home:dev-thermo")
    assert "automated_security_actuator" in reasons("homeassistant:home:dev-lock")
    assert "automated_security_actuator" in reasons("homeassistant:home:dev-garage")
    assert reasons("homeassistant:home:dev-lamp") == []


def test_radio_only_bulb_skips_no_owner_and_scores_are_independent() -> None:
    store = InMemoryStore()
    apply_automation_snapshot(store, _ha(), now=NOW)
    lamp = _uid(store, "homeassistant:home:dev-lamp")
    assert "no_owner" not in store.risk_for(lamp).reasons
    assert "no_serial" not in store.risk_for(lamp).reasons
    camera = _uid(store, "homeassistant:home:dev-camera")
    assert "no_owner" in store.risk_for(camera).reasons  # has MAC/IP: not radio-only

    lock = _uid(store, "homeassistant:home:dev-lock")
    risk_before = store.risk_for(lock)
    sentinel_before = store.sentinel_for(lock)
    kc = json.loads((Path(__file__).parent / "fixtures" / "identity" / "keycloak_dump.json").read_text())
    apply_identity_observations(store, list(parse_keycloak(kc["users"], clients=kc["clients"], realm=kc["realm"], observed_at=NOW)), now=NOW)
    id_scores = dict(store.identity_scores)
    records = parse_ha_history(_load("ha_history.json"), instance="home")
    apply_state_history(store, records, source="homeassistant", instance="home", now=NOW)
    assert store.risk_for(lock) == risk_before
    assert store.sentinel_for(lock) == sentinel_before
    assert dict(store.identity_scores) == id_scores


# ------------------------------------------------------------ persistence


def test_memory_persistence_roundtrip(tmp_path: Path) -> None:
    store = InMemoryStore()
    apply_automation_snapshot(store, _ha(), now=NOW)
    apply_state_history(
        store, parse_ha_history(_load("ha_history.json"), instance="home"), source="homeassistant", instance="home", now=NOW
    )
    path = tmp_path / "graph.json"
    dump_store(store, path)
    loaded = load_store(path)
    assert loaded.automation_hubs.keys() == store.automation_hubs.keys()
    assert loaded.entities.keys() == store.entities.keys()
    assert loaded.automation_edges.keys() == store.automation_edges.keys()
    assert loaded.state_changes.keys() == store.state_changes.keys()
    lock = _uid(loaded, "homeassistant:home:dev-lock")
    assert loaded.automation_score_for(lock) == store.automation_score_for(lock)
    assert loaded.find_asset_by_radio_id("zwave:c16d02a3:5") == [lock]
