"""Home Assistant adapter — device/entity/area registries, states, automations (read-only)."""

from __future__ import annotations

import json
import re
import ssl
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

from jarvis_oss.graph.models import (
    DEFAULT_HISTORY_DOMAINS,
    PRESENCE_DOMAINS,
    AreaRef,
    AutomationRef,
    AutomationSnapshot,
    EntityRef,
    Observation,
    PersonRef,
    StateChangeRecord,
    ensure_aware,
    normalize_eui64,
    normalize_radio_id,
    normalize_zwave_fingerprint,
    parse_event_time,
    radio_local_id,
    utcnow,
)
from jarvis_oss.sources.automation_common import (
    RefCollector,
    allowlisted_attributes,
    device_kind,
    private_ip_from_url,
)
from jarvis_oss.sources.base import AutomationSource
from jarvis_oss.sources.readonly import HA_HTTP, HA_WS, ReadOnlyHttpClient, ReadOnlyWebSocket

SOURCE = "homeassistant"
# Automations and scripts are Automation nodes, not Entities.
NON_ENTITY_DOMAINS = frozenset({"automation", "script"})
ZWAVE_JS_RE = re.compile(r"^(\d+)-(\d+)(?:-(\d+):(\d+):(\d+))?$")
MATTER_DEVICE_RE = re.compile(r"^deviceid_([0-9A-Fa-f]*)-([0-9A-Fa-f]+)")


class HomeAssistantSource(AutomationSource):
    name = SOURCE

    def _dump(self) -> dict[str, Any] | None:
        dump = self.config.options.get("dump")
        if dump is None and self.config.options.get("dump_path"):
            path = Path(self.config.options["dump_path"])
            if not path.is_file():
                raise FileNotFoundError(path)
            dump = json.loads(path.read_text(encoding="utf-8"))
        return dump

    def _verify(self) -> bool | str:
        ca_file = self.config.options.get("ca_file")
        return str(ca_file) if ca_file else bool(self.config.options.get("verify", True))

    def load_snapshot(self) -> AutomationSnapshot:
        dump = self._dump()
        if dump is None:
            dump = self._fetch_live()
        return parse_homeassistant(
            dump,
            instance=self.instance,
            include_presence=self.include_presence,
            coordinators=list(self.config.options.get("zigbee_coordinators") or []),
            url=self.config.options.get("url"),
        )

    def reference_time(self) -> datetime | None:
        dump = self._dump()
        if dump and dump.get("observed_at"):
            return parse_event_time(dump["observed_at"])
        return None

    def history(self, since: datetime, until: datetime) -> list[StateChangeRecord]:
        history_path = self.config.options.get("history_path")
        if history_path:
            path = Path(history_path)
            if not path.is_file():
                raise FileNotFoundError(path)
            return parse_ha_history(json.loads(path.read_text(encoding="utf-8")), instance=self.instance)
        if self._dump() is not None:
            return []
        domains = set(self.config.options.get("history_domains") or DEFAULT_HISTORY_DOMAINS)
        if self.include_presence:
            domains |= PRESENCE_DOMAINS
        entity_ids = sorted(e.entity_id for e in self.snapshot().entities if e.domain in domains)
        if not entity_ids:
            return []
        url, token = self._credentials()
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        start = quote(ensure_aware(since).isoformat(), safe="")
        with ReadOnlyHttpClient(url, HA_HTTP, headers=headers, verify=self._verify()) as http:
            resp = http.get(
                f"/api/history/period/{start}",
                params={
                    "filter_entity_id": ",".join(entity_ids),
                    "end_time": ensure_aware(until).isoformat(),
                    "minimal_response": "",
                    "no_attributes": "",
                    "significant_changes_only": "0",
                },
            )
            resp.raise_for_status()
            return parse_ha_history(resp.json(), instance=self.instance)

    def _credentials(self) -> tuple[str, str]:
        url = (self.config.options.get("url") or "").rstrip("/")
        token = self.config.options.get("token")
        if not url or not token:
            raise ValueError("homeassistant requires dump_path/dump or url + token")
        return url, token

    def _fetch_live(self) -> dict[str, Any]:
        from websockets.sync.client import connect

        url, token = self._credentials()
        ws_url = ("wss" if url.startswith("https") else "ws") + url[url.index(":") :] + "/api/websocket"
        ssl_ctx = None
        if url.startswith("https"):
            verify = self._verify()
            ssl_ctx = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
            if verify is False:
                ssl_ctx.check_hostname = False
                ssl_ctx.verify_mode = ssl.CERT_NONE
        with connect(ws_url, ssl=ssl_ctx, open_timeout=30, max_size=None) as conn:
            ws = ReadOnlyWebSocket(conn, HA_WS)
            ws.recv()  # auth_required
            ws.send({"type": "auth", "access_token": token})
            if ws.recv().get("type") != "auth_ok":
                raise RuntimeError("homeassistant: authentication failed")
            devices = ws.command("config/device_registry/list")
            entities = ws.command("config/entity_registry/list")
            areas = ws.command("config/area_registry/list")
            states = ws.command("get_states")

        automations: list[dict[str, Any]] = []
        scripts: list[dict[str, Any]] = []
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        with ReadOnlyHttpClient(url, HA_HTTP, headers=headers, verify=self._verify()) as http:
            for state in states:
                eid = str(state.get("entity_id") or "")
                if eid.startswith("automation."):
                    auto_id = (state.get("attributes") or {}).get("id")
                    if not auto_id:
                        continue
                    resp = http.get(f"/api/config/automation/config/{quote(str(auto_id), safe='')}")
                    if resp.status_code == 200:
                        automations.append(resp.json())
                elif eid.startswith("script."):
                    object_id = eid.split(".", 1)[1]
                    resp = http.get(f"/api/config/script/config/{quote(object_id, safe='')}")
                    if resp.status_code == 200:
                        scripts.append({"id": object_id, **resp.json()})
        return {
            "instance": self.instance,
            "url": url,
            "observed_at": utcnow().isoformat(),
            "devices": devices,
            "entities": entities,
            "areas": areas,
            "states": states,
            "automations": automations,
            "scripts": scripts,
        }


def _zigbee_eui(device: dict[str, Any]) -> str | None:
    for conn in device.get("connections") or []:
        if len(conn) >= 2 and str(conn[0]).lower() == "zigbee":
            return normalize_eui64(conn[1])
    for ident in device.get("identifiers") or []:
        if len(ident) < 2:
            continue
        domain, value = str(ident[0]).lower(), str(ident[1])
        if domain == "zha":
            return normalize_eui64(value)
        if domain == "mqtt" and value.lower().startswith("zigbee2mqtt_0x"):
            return normalize_eui64(value[len("zigbee2mqtt_") :])
    return None


def _radio_facts(device: dict[str, Any], coordinators: set[str]) -> dict[str, str]:
    """Return radio_id / radio_local_id / radio_fingerprint / serial facts for one device."""
    facts: dict[str, str] = {}
    eui = _zigbee_eui(device)
    if eui:
        rid = normalize_radio_id("zigbee", eui64=eui, coordinators=coordinators)
        if rid:
            facts["radio_id"] = rid
    for ident in device.get("identifiers") or []:
        if len(ident) < 2:
            continue
        domain, value = str(ident[0]).lower(), str(ident[1]).strip()
        if domain == "zwave_js":
            match = ZWAVE_JS_RE.match(value)
            if not match:
                continue
            home, node, mfr, ptype, pid = match.groups()
            rid = normalize_radio_id("zwave", home_id=home, node_id=node)
            if rid:
                facts.setdefault("radio_id", rid)
            else:
                local = radio_local_id("zwave", node)
                if local:
                    facts.setdefault("radio_local_id", local)
            if mfr is not None:
                fp = normalize_zwave_fingerprint(mfr, ptype, pid, base=10)
                if fp:
                    facts["radio_fingerprint"] = fp
        elif domain == "zwave":
            local = radio_local_id("zwave", value.split("-")[-1])
            if local and "radio_id" not in facts:
                facts.setdefault("radio_local_id", local)
        elif domain == "matter":
            match = MATTER_DEVICE_RE.match(value)
            if match:
                fabric, node = match.groups()
                rid = normalize_radio_id("matter", fabric_id=fabric or None, node_id=node)
                if rid:
                    facts.setdefault("radio_id", rid)
                else:
                    local = radio_local_id("matter", format(int(node, 16), "x"))
                    if local:
                        facts.setdefault("radio_local_id", local)
            elif value.lower().startswith("serial_"):
                facts.setdefault("serial", value[len("serial_") :])
    return facts


def parse_homeassistant(
    dump: dict[str, Any],
    *,
    instance: str | None = None,
    include_presence: bool = False,
    coordinators: list[str] | None = None,
    url: str | None = None,
) -> AutomationSnapshot:
    inst = instance or str(dump.get("instance") or "home")
    ts = parse_event_time(dump["observed_at"]) if dump.get("observed_at") else utcnow()
    snapshot = AutomationSnapshot(
        source=SOURCE,
        instance=inst,
        observed_at=ts,
        url=url or dump.get("url"),
        name=(dump.get("config") or {}).get("location_name"),
    )

    for area in dump.get("areas") or []:
        area_id = str(area.get("area_id") or "")
        if area_id:
            snapshot.areas.append(AreaRef(area_id=area_id, name=area.get("name")))

    states = {str(s.get("entity_id")): s for s in dump.get("states") or [] if s.get("entity_id")}
    reg_entities = [e for e in dump.get("entities") or [] if e.get("entity_id")]
    registry_ids = {str(e["id"]): str(e["entity_id"]) for e in reg_entities if e.get("id")}

    raw_devices = dump.get("devices") or []
    service_ids = {str(d.get("id")) for d in raw_devices if d.get("entry_type") == "service"}
    devices = [d for d in raw_devices if d.get("entry_type") != "service" and not d.get("disabled_by")]
    device_ids = {str(d.get("id")) for d in devices}

    coord: set[str] = {c for c in (normalize_eui64(x) for x in (coordinators or []) + list(dump.get("zigbee_coordinators") or [])) if c}
    via_targets = {str(d.get("via_device_id")) for d in devices if d.get("via_device_id") and _zigbee_eui(d)}
    for d in devices:
        if str(d.get("id")) in via_targets and not d.get("via_device_id"):
            eui = _zigbee_eui(d)
            if eui:
                coord.add(eui)

    domains_by_device: dict[str, list[str]] = {}
    entity_device: dict[str, str] = {}
    for ent in reg_entities:
        if ent.get("disabled_by"):
            continue
        dev = ent.get("device_id")
        if dev and str(dev) in device_ids:
            eid = str(ent["entity_id"])
            entity_device[eid] = str(dev)
            domains_by_device.setdefault(str(dev), []).append(eid.split(".", 1)[0])

    tracker_owner: dict[str, PersonRef] = {}
    for eid, state in states.items():
        if not eid.startswith("person."):
            continue
        attrs = state.get("attributes") or {}
        for tracker in attrs.get("device_trackers") or []:
            tracker_owner[str(tracker)] = PersonRef(source_id=eid, name=attrs.get("friendly_name"))

    for device in devices:
        dev_id = str(device.get("id"))
        source_id = f"{inst}:{dev_id}"
        fields: dict[str, str] = {}
        name = device.get("name_by_user") or device.get("name")
        if name:
            fields["name"] = str(name)
        fields["kind"] = device_kind(domains_by_device.get(dev_id, []))
        for key, src_key in (("manufacturer", "manufacturer"), ("model", "model"), ("serial", "serial_number"), ("firmware", "sw_version")):
            if device.get(src_key):
                fields[key] = str(device[src_key])
        for key, value in _radio_facts(device, coord).items():
            fields.setdefault(key, value)
        macs = [str(c[1]) for c in device.get("connections") or [] if len(c) >= 2 and str(c[0]).lower() == "mac"]
        ip = private_ip_from_url(device.get("configuration_url"))
        people: list[PersonRef] = []
        for eid, owner_dev in entity_device.items():
            if owner_dev == dev_id and eid in tracker_owner:
                if not any(p.source_id == tracker_owner[eid].source_id for p in people):
                    people.append(tracker_owner[eid])
        snapshot.devices.append(
            Observation(
                source=SOURCE,
                source_id=source_id,
                observed_at=ts,
                fields=fields,
                macs=macs,
                ips=[ip] if ip else [],
                people=people,
            )
        )
        if device.get("area_id"):
            snapshot.device_areas[source_id] = str(device["area_id"])

    seen_entities: set[str] = set()
    reg_by_id = {str(e["entity_id"]): e for e in reg_entities}
    for eid in list(reg_by_id) + [e for e in states if e not in reg_by_id]:
        reg = reg_by_id.get(eid, {})
        if reg.get("disabled_by") or eid in seen_entities:
            continue
        domain = eid.split(".", 1)[0]
        if domain in NON_ENTITY_DOMAINS:
            continue
        seen_entities.add(eid)
        state = states.get(eid) or {}
        attrs = state.get("attributes") or {}
        presence_hidden = domain in PRESENCE_DOMAINS and not include_presence
        raw_state = state.get("state")
        dev = reg.get("device_id")
        dev_id = str(dev) if dev and str(dev) in device_ids and str(dev) not in service_ids else None
        snapshot.entities.append(
            EntityRef(
                entity_id=eid,
                domain=domain,
                device_id=dev_id,
                name=attrs.get("friendly_name") or reg.get("name") or reg.get("original_name"),
                device_class=reg.get("device_class") or reg.get("original_device_class") or attrs.get("device_class"),
                unit=attrs.get("unit_of_measurement"),
                state=None if presence_hidden or raw_state is None else str(raw_state),
                last_changed=None
                if presence_hidden or not state.get("last_changed")
                else parse_event_time(state["last_changed"]),
                available=raw_state != "unavailable",
                attributes={} if presence_hidden else allowlisted_attributes(attrs),
            )
        )

    enabled_by_id: dict[str, bool] = {}
    for eid, state in states.items():
        if eid.startswith("automation."):
            auto_id = (state.get("attributes") or {}).get("id")
            if auto_id is not None:
                enabled_by_id[str(auto_id)] = state.get("state") != "off"

    for cfg in dump.get("automations") or []:
        auto_id = str(cfg.get("id") or "")
        if not auto_id:
            continue
        refs = RefCollector(snapshot.entity_key, registry_ids)
        _walk(cfg.get("triggers", cfg.get("trigger")), "trigger", refs)
        _walk(cfg.get("conditions", cfg.get("condition")), "read", refs)
        _walk(cfg.get("actions", cfg.get("action")), "act", refs)
        snapshot.automations.append(
            AutomationRef(
                automation_id=auto_id,
                name=cfg.get("alias"),
                enabled=enabled_by_id.get(auto_id, True),
                mode=cfg.get("mode") or "single",
                triggers=refs.triggers,
                reads=refs.reads,
                acts_on=refs.acts_on,
                unresolved_refs=refs.unresolved,
                meta={"kind": "automation"},
            )
        )
    for cfg in dump.get("scripts") or []:
        script_id = str(cfg.get("id") or "")
        if not script_id:
            continue
        refs = RefCollector(snapshot.entity_key, registry_ids)
        _walk(cfg.get("sequence"), "act", refs)
        snapshot.automations.append(
            AutomationRef(
                automation_id=f"script.{script_id}",
                name=cfg.get("alias"),
                enabled=True,
                mode=cfg.get("mode") or "single",
                triggers=refs.triggers,
                reads=refs.reads,
                acts_on=refs.acts_on,
                unresolved_refs=refs.unresolved,
                meta={"kind": "script"},
            )
        )
    return snapshot


def _walk(node: Any, role: str, refs: RefCollector) -> None:
    """Walk HA trigger/condition/action config; only literal entity ids become refs."""
    if node is None:
        return
    if isinstance(node, list):
        for item in node:
            _walk(item, role, refs)
        return
    if not isinstance(node, dict):
        return

    if role == "act":
        if isinstance(node.get("condition"), str):
            _walk(node, "read", refs)
            return
        service = node.get("service") or node.get("action")
        if isinstance(service, str):
            refs.add("act", node.get("entity_id"))
            for container in (node.get("target"), node.get("data")):
                if isinstance(container, dict):
                    refs.add("act", container.get("entity_id"))
                    for key in ("device_id", "area_id", "floor_id", "label_id"):
                        if container.get(key):
                            refs.unresolved += 1
        for key in ("if", "while", "until"):
            if key in node:
                _walk(node[key], "read", refs)
        for key in ("then", "else", "sequence", "default", "parallel"):
            if key in node:
                _walk(node[key], "act", refs)
        if isinstance(node.get("choose"), list):
            for option in node["choose"]:
                if isinstance(option, dict):
                    _walk(option.get("conditions"), "read", refs)
                    _walk(option.get("sequence"), "act", refs)
        if isinstance(node.get("repeat"), dict):
            _walk(node["repeat"], "act", refs)
        if "wait_for_trigger" in node:
            _walk(node["wait_for_trigger"], "read", refs)
        return

    refs.add(role, node.get("entity_id"))
    if "conditions" in node:
        _walk(node["conditions"], "read", refs)


def parse_ha_history(payload: Any, *, instance: str) -> list[StateChangeRecord]:
    """Parse /api/history/period output (list of per-entity lists, minimal_response)."""
    records: list[StateChangeRecord] = []
    for series in payload or []:
        if not series:
            continue
        entity_id = str(series[0].get("entity_id") or "")
        if not entity_id:
            continue
        domain = entity_id.split(".", 1)[0]
        previous: str | None = None
        for row in series:
            ts = row.get("last_changed") or row.get("lu") or row.get("last_updated")
            state = row.get("state", row.get("s"))
            if ts is None:
                continue
            state = None if state is None else str(state)
            if previous is not None and state == previous:
                continue
            records.append(
                StateChangeRecord(
                    source=SOURCE,
                    instance=instance,
                    entity_id=entity_id,
                    domain=domain,
                    at=parse_event_time(ts),
                    to_state=state,
                    from_state=previous,
                )
            )
            previous = state
    return records
