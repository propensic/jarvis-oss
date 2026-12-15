"""Open-AudIT adapter — devices and software components."""

from __future__ import annotations

from typing import Any, Iterator

import httpx

from jarvis_oss.graph.models import ApplicationRef, Observation, PersonRef, utcnow
from jarvis_oss.sources.base import DiscoverySource, SourceConfig


class OpenAuditSource(DiscoverySource):
    name = "openaudit"

    def discover(self) -> Iterator[Observation]:
        if self.config.options.get("devices"):
            yield from parse_openaudit_devices(
                self.config.options["devices"],
                components=self.config.options.get("components") or [],
            )
            return

        base_url = self.config.options["url"].rstrip("/")
        username = self.config.options["username"]
        password = self.config.options["password"]
        with httpx.Client(base_url=base_url, timeout=60.0) as client:
            login = client.post(
                "/open-audit/index.php/logon",
                data={"username": username, "password": password},
                headers={"Accept": "application/json"},
            )
            login.raise_for_status()
            devices = list(_paginate_devices(client))
            components = list(_paginate_components(client, "software"))
            ip_components = list(_paginate_components(client, "ip_address"))
            yield from parse_openaudit_devices(devices, components=components + ip_components)


def _paginate_devices(client: httpx.Client) -> Iterator[dict[str, Any]]:
    offset = 0
    limit = 100
    while True:
        response = client.get(
            "/open-audit/index.php/devices",
            params={"limit": limit, "offset": offset},
            headers={"Accept": "application/json"},
        )
        response.raise_for_status()
        payload = response.json()
        rows = payload.get("data") or []
        if not rows:
            break
        for row in rows:
            attrs = row.get("attributes") if isinstance(row, dict) else None
            yield attrs or row
        if len(rows) < limit:
            break
        offset += limit


def _paginate_components(client: httpx.Client, component_type: str) -> Iterator[dict[str, Any]]:
    offset = 0
    limit = 100
    while True:
        response = client.get(
            "/open-audit/index.php/components",
            params={"components.type": component_type, "limit": limit, "offset": offset},
            headers={"Accept": "application/json"},
        )
        response.raise_for_status()
        payload = response.json()
        rows = payload.get("data") or []
        if not rows:
            break
        for row in rows:
            attrs = row.get("attributes") if isinstance(row, dict) else None
            item = dict(attrs or row)
            item.setdefault("type", component_type)
            yield item
        if len(rows) < limit:
            break
        offset += limit


def parse_openaudit_devices(
    devices: list[dict[str, Any]],
    *,
    components: list[dict[str, Any]] | None = None,
) -> list[Observation]:
    components = components or []
    observed_at = utcnow()

    software_by_device: dict[str, list[ApplicationRef]] = {}
    ips_by_device: dict[str, list[str]] = {}
    for component in components:
        device_id = str(component.get("device_id") or component.get("system_id") or "")
        if not device_id:
            continue
        ctype = (component.get("type") or component.get("component_type") or "").lower()
        if ctype == "software" or (
            component.get("name") and component.get("version") is not None and ctype != "ip_address"
        ):
            name = component.get("name") or component.get("software_name")
            version = component.get("version") or component.get("software_version")
            if name:
                software_by_device.setdefault(device_id, []).append(
                    ApplicationRef(name=str(name), version=str(version) if version else None)
                )
        if ctype in {"ip_address", "ip"} or (component.get("ip") and ctype != "software"):
            ip = component.get("ip") or component.get("ip_address")
            if ip:
                ips_by_device.setdefault(device_id, []).append(str(ip))

    observations: list[Observation] = []
    for device in devices:
        attrs = device.get("attributes") if isinstance(device, dict) and "attributes" in device else device
        device_id = str(attrs.get("id") or attrs.get("system_id"))
        fields: dict[str, str] = {"kind": "device"}
        name = attrs.get("hostname") or attrs.get("name") or attrs.get("dns_hostname")
        if name:
            fields["name"] = str(name)
        for key, field in [
            ("serial", "serial"),
            ("manufacturer", "manufacturer"),
            ("model", "model"),
            ("os_name", "os"),
            ("status", "status"),
        ]:
            if attrs.get(key) and field not in fields:
                fields[field] = str(attrs[key])
        if attrs.get("os_family") and "os" not in fields:
            fields["os"] = str(attrs["os_family"])
        if attrs.get("sysLocation"):
            fields["site"] = str(attrs["sysLocation"])

        ips = list(ips_by_device.get(device_id, []))
        if attrs.get("ip"):
            ip = str(attrs["ip"])
            if ip not in ips:
                ips.insert(0, ip)

        macs: list[str] = []
        if attrs.get("mac"):
            macs.append(str(attrs["mac"]))

        people: list[PersonRef] = []
        owner = attrs.get("owner") or attrs.get("contact")
        if owner:
            people.append(PersonRef(source_id=str(owner), name=str(owner)))

        observations.append(
            Observation(
                source="openaudit",
                source_id=device_id,
                observed_at=observed_at,
                fields=fields,
                ips=ips,
                macs=macs,
                applications=software_by_device.get(device_id, []),
                people=people,
            )
        )
    return observations
