"""openHAB adapter — things, items, links, rules, persistence (read-only, no Thing configuration)."""

from __future__ import annotations

import json
import re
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
    StateChangeRecord,
    ensure_aware,
    normalize_eui64,
    normalize_radio_id,
    normalize_zwave_fingerprint,
    parse_event_time,
    radio_local_id,
    utcnow,
)
from jarvis_oss.sources.automation_common import device_kind, private_ip_from_url, unique
from jarvis_oss.sources.base import AutomationSource
from jarvis_oss.sources.readonly import OPENHAB_HTTP, ReadOnlyHttpClient

SOURCE = "openhab"
NON_DEVICE_THING_PREFIXES = ("astro:", "ntp:", "exec:", "systeminfo:", "mqtt:broker", "mqtt:systemBroker")
ITEM_TYPE_DOMAIN = {
    "switch": "switch",
    "contact": "binary_sensor",
    "dimmer": "light",
    "color": "light",
    "rollershutter": "cover",
    "number": "sensor",
    "string": "sensor",
    "datetime": "sensor",
    "call": "sensor",
    "image": "camera",
    "player": "media_player",
    "location": "device_tracker",
    "group": "group",
}
UNAVAILABLE_STATES = frozenset({"UNDEF", "NULL"})


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", value.casefold()).strip("_")


def _tags(item: dict[str, Any]) -> set[str]:
    return {str(t).casefold() for t in item.get("tags") or []}


def item_domain(item: dict[str, Any]) -> str:
    tags = _tags(item)
    if "lock" in tags:
        return "lock"
    base = str(item.get("type") or "").split(":", 1)[0].casefold()
    domain = ITEM_TYPE_DOMAIN.get(base, base or "sensor")
    if domain == "switch" and tags & {"light", "lightbulb"}:
        return "light"
    return domain


def item_device_class(item: dict[str, Any], domain: str) -> str | None:
    tags = _tags(item)
    if "lowbattery" in tags or ("battery" in tags and domain in {"switch", "binary_sensor"}):
        return "battery"
    if "battery" in tags:
        return "battery"
    if tags & {"garagedoor", "garage"}:
        return "garage"
    if "door" in tags:
        return "door"
    if "window" in tags:
        return "window"
    if "motion" in tags or "motiondetector" in tags:
        return "motion"
    return None


class OpenHABSource(AutomationSource):
    name = SOURCE

    def _dump(self) -> dict[str, Any] | None:
        dump = self.config.options.get("dump")
        if dump is None and self.config.options.get("dump_path"):
            path = Path(self.config.options["dump_path"])
            if not path.is_file():
                raise FileNotFoundError(path)
            dump = json.loads(path.read_text(encoding="utf-8"))
        return dump

    def _client(self) -> ReadOnlyHttpClient:
        url = (self.config.options.get("url") or "").rstrip("/")
        token = self.config.options.get("token")
        if not url or not token:
            raise ValueError("openhab requires dump_path/dump or url + token")
        ca_file = self.config.options.get("ca_file")
        verify: bool | str = str(ca_file) if ca_file else bool(self.config.options.get("verify", True))
        return ReadOnlyHttpClient(
            url,
            OPENHAB_HTTP,
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
            verify=verify,
        )

    def load_snapshot(self) -> AutomationSnapshot:
        dump = self._dump()
        if dump is None:
            with self._client() as http:
                dump = {"instance": self.instance, "url": self.config.options.get("url"), "observed_at": utcnow().isoformat()}
                for key in ("things", "items", "links", "rules"):
                    resp = http.get(f"/rest/{key}")
                    resp.raise_for_status()
                    dump[key] = resp.json()
        return parse_openhab(
            dump,
            instance=self.instance,
            include_presence=self.include_presence,
            url=self.config.options.get("url"),
        )

    def reference_time(self) -> datetime | None:
        dump = self._dump()
        if dump and dump.get("observed_at"):
            return parse_event_time(dump["observed_at"])
        return None

    def history(self, since: datetime, until: datetime) -> list[StateChangeRecord]:
        snapshot = self.snapshot()
        domains_by_item = {e.entity_id: e.domain for e in snapshot.entities}
        allowed = set(self.config.options.get("history_domains") or DEFAULT_HISTORY_DOMAINS)
        if self.include_presence:
            allowed |= PRESENCE_DOMAINS
        dump = self._dump()
        if dump is not None:
            series = dump.get("persistence") or {}
            return parse_openhab_persistence(series, domains_by_item, instance=self.instance)
        series: dict[str, list[dict[str, Any]]] = {}
        with self._client() as http:
            for item_name, domain in sorted(domains_by_item.items()):
                if domain not in allowed:
                    continue
                resp = http.get(
                    f"/rest/persistence/items/{quote(item_name, safe='')}",
                    params={"starttime": ensure_aware(since).isoformat(), "endtime": ensure_aware(until).isoformat()},
                )
                if resp.status_code != 200:
                    continue
                series[item_name] = (resp.json() or {}).get("data") or []
        return parse_openhab_persistence(series, domains_by_item, instance=self.instance)


def _thing_uid_from_channel(channel_uid: str) -> str:
    return channel_uid.rsplit(":", 1)[0]


def parse_openhab(
    dump: dict[str, Any],
    *,
    instance: str | None = None,
    include_presence: bool = False,
    url: str | None = None,
) -> AutomationSnapshot:
    inst = instance or str(dump.get("instance") or "home")
    ts = parse_event_time(dump["observed_at"]) if dump.get("observed_at") else utcnow()
    snapshot = AutomationSnapshot(source=SOURCE, instance=inst, observed_at=ts, url=url or dump.get("url"))

    things = {str(t.get("UID")): t for t in dump.get("things") or [] if t.get("UID")}
    devices = {
        uid: t for uid, t in things.items() if not str(t.get("thingTypeUID") or "").startswith(NON_DEVICE_THING_PREFIXES)
    }
    items = {str(i.get("name")): i for i in dump.get("items") or [] if i.get("name")}

    item_thing: dict[str, str] = {}
    for link in dump.get("links") or []:
        item_name = str(link.get("itemName") or "")
        channel = str(link.get("channelUID") or "")
        if item_name and channel:
            thing_uid = _thing_uid_from_channel(channel)
            if thing_uid in devices:
                item_thing.setdefault(item_name, thing_uid)

    domains_by_thing: dict[str, list[str]] = {}
    for item_name, thing_uid in item_thing.items():
        if item_name in items:
            domains_by_thing.setdefault(thing_uid, []).append(item_domain(items[item_name]))

    coordinators: set[str] = set()
    for thing in devices.values():
        if str(thing.get("thingTypeUID") or "").startswith("zigbee:coordinator"):
            eui = normalize_eui64((thing.get("properties") or {}).get("zigbee_macaddress"))
            if eui:
                coordinators.add(eui)

    areas: dict[str, AreaRef] = {}
    for uid, thing in devices.items():
        # Thing `configuration` often holds passwords; only `properties` are read.
        props = {str(k): v for k, v in (thing.get("properties") or {}).items()}
        source_id = f"{inst}:{uid}"
        fields: dict[str, str] = {}
        if thing.get("label"):
            fields["name"] = str(thing["label"])
        fields["kind"] = device_kind(domains_by_thing.get(uid, []))
        for key, prop_keys in (
            ("manufacturer", ("vendor",)),
            ("model", ("modelId",)),
            ("serial", ("serialNumber", "serial_number")),
            ("firmware", ("firmwareVersion", "zwave_version")),
        ):
            for prop in prop_keys:
                if props.get(prop):
                    fields[key] = str(props[prop])
                    break

        eui = normalize_eui64(props.get("zigbee_macaddress"))
        if eui:
            rid = normalize_radio_id("zigbee", eui64=eui, coordinators=coordinators)
            if rid:
                fields["radio_id"] = rid
        if props.get("zwave_nodeid"):
            bridge = things.get(str(thing.get("bridgeUID") or "")) or {}
            home = props.get("zwave_homeid") or (bridge.get("properties") or {}).get("zwave_homeid")
            rid = normalize_radio_id("zwave", home_id=home, node_id=props["zwave_nodeid"], home_base=16)
            if rid:
                fields.setdefault("radio_id", rid)
            else:
                local = radio_local_id("zwave", props["zwave_nodeid"])
                if local:
                    fields["radio_local_id"] = local
            fp = normalize_zwave_fingerprint(
                props.get("zwave_manufacturer"), props.get("zwave_devicetype"), props.get("zwave_deviceid"), base=16
            )
            if fp:
                fields["radio_fingerprint"] = fp

        macs = [str(props[k]) for k in ("macAddress", "mac", "macaddress") if props.get(k)]
        ip = private_ip_from_url(props.get("ipAddress") or props.get("ip"))
        snapshot.devices.append(
            Observation(source=SOURCE, source_id=source_id, observed_at=ts, fields=fields, macs=macs, ips=[ip] if ip else [])
        )
        location = str(thing.get("location") or "").strip()
        if location:
            area_id = _slug(location)
            areas.setdefault(area_id, AreaRef(area_id=area_id, name=location))
            snapshot.device_areas[source_id] = area_id
    snapshot.areas = list(areas.values())

    for name, item in items.items():
        domain = item_domain(item)
        presence_hidden = domain in PRESENCE_DOMAINS and not include_presence
        raw_state = item.get("state")
        thing_uid = item_thing.get(name)
        snapshot.entities.append(
            EntityRef(
                entity_id=name,
                domain=domain,
                device_id=thing_uid,
                name=item.get("label") or name,
                device_class=item_device_class(item, domain),
                unit=item.get("unitSymbol"),
                state=None if presence_hidden or raw_state is None else str(raw_state),
                last_changed=None,
                available=str(raw_state) not in UNAVAILABLE_STATES,
                attributes={"item_type": str(item.get("type") or "")},
            )
        )

    for rule in dump.get("rules") or []:
        rule_id = str(rule.get("uid") or "")
        if not rule_id:
            continue
        triggers: list[str] = []
        reads: list[str] = []
        acts: list[str] = []
        unresolved = 0
        for trig in rule.get("triggers") or []:
            cfg = trig.get("configuration") or {}
            ref = cfg.get("itemName") or cfg.get("groupName")
            if ref:
                triggers.append(snapshot.entity_key(str(ref)))
        for cond in rule.get("conditions") or []:
            cfg = cond.get("configuration") or {}
            if cfg.get("itemName"):
                reads.append(snapshot.entity_key(str(cfg["itemName"])))
            elif "script" in str(cond.get("type") or "").casefold():
                unresolved += 1
        for action in rule.get("actions") or []:
            cfg = action.get("configuration") or {}
            atype = str(action.get("type") or "")
            if atype in {"core.ItemCommandAction", "core.ItemStateUpdateAction"} and cfg.get("itemName"):
                acts.append(snapshot.entity_key(str(cfg["itemName"])))
            else:
                # Script, RunRule, and other opaque actions cannot be resolved literally.
                unresolved += 1
        status = rule.get("status") or {}
        enabled = not (status.get("status") == "UNINITIALIZED" and status.get("statusDetail") == "DISABLED")
        snapshot.automations.append(
            AutomationRef(
                automation_id=rule_id,
                name=rule.get("name"),
                enabled=enabled,
                mode=None,
                triggers=unique(triggers),
                reads=unique(reads),
                acts_on=unique(acts),
                unresolved_refs=unresolved,
                meta={"kind": "rule"},
            )
        )
    return snapshot


def parse_openhab_persistence(
    series: dict[str, list[dict[str, Any]]],
    domains_by_item: dict[str, str],
    *,
    instance: str,
) -> list[StateChangeRecord]:
    records: list[StateChangeRecord] = []
    for item_name, rows in series.items():
        domain = domains_by_item.get(item_name, "sensor")
        ordered = sorted(
            (r for r in rows or [] if r.get("time") is not None),
            key=lambda r: parse_event_time(r["time"] / 1000 if isinstance(r["time"], (int, float)) else r["time"]),
        )
        previous: str | None = None
        for row in ordered:
            raw_time = row["time"]
            at = parse_event_time(raw_time / 1000 if isinstance(raw_time, (int, float)) else raw_time)
            state = None if row.get("state") is None else str(row["state"])
            if previous is not None and state == previous:
                continue
            records.append(
                StateChangeRecord(
                    source=SOURCE,
                    instance=instance,
                    entity_id=item_name,
                    domain=domain,
                    at=at,
                    to_state=state,
                    from_state=previous,
                )
            )
            previous = state
    return records
