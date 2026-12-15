"""NetBox adapter — devices, interfaces, IP addresses, prefixes."""

from __future__ import annotations

from typing import Any, Iterator

import httpx

from jarvis_oss.graph.models import Observation, PersonRef, utcnow
from jarvis_oss.sources.base import DiscoverySource, SourceConfig


class NetboxSource(DiscoverySource):
    name = "netbox"

    def discover(self) -> Iterator[Observation]:
        if self.config.options.get("devices"):
            yield from parse_netbox_devices(
                self.config.options["devices"],
                ip_addresses=self.config.options.get("ip_addresses") or [],
                prefixes=self.config.options.get("prefixes") or [],
                owner_custom_field=self.config.options.get("owner_custom_field"),
            )
            return

        base_url = self.config.options["url"].rstrip("/")
        token = self.config.options["token"]
        headers = {"Authorization": f"Token {token}", "Accept": "application/json"}
        with httpx.Client(base_url=base_url, headers=headers, timeout=60.0) as client:
            devices = list(_paginate(client, "/api/dcim/devices/"))
            ip_addresses = list(_paginate(client, "/api/ipam/ip-addresses/"))
            prefixes = list(_paginate(client, "/api/ipam/prefixes/"))
            yield from parse_netbox_devices(
                devices,
                ip_addresses=ip_addresses,
                prefixes=prefixes,
                owner_custom_field=self.config.options.get("owner_custom_field"),
            )


def _paginate(client: httpx.Client, path: str) -> Iterator[dict[str, Any]]:
    next_url: str | None = path
    while next_url:
        response = client.get(next_url)
        response.raise_for_status()
        payload = response.json()
        for row in payload.get("results", []):
            yield row
        next_url = payload.get("next")
        if next_url and next_url.startswith("http"):
            # absolute URL — httpx accepts full URL on client.get
            pass


def parse_netbox_devices(
    devices: list[dict[str, Any]],
    *,
    ip_addresses: list[dict[str, Any]] | None = None,
    prefixes: list[dict[str, Any]] | None = None,
    owner_custom_field: str | None = None,
) -> list[Observation]:
    ip_addresses = ip_addresses or []
    prefixes = prefixes or []
    observed_at = utcnow()

    ips_by_device: dict[int, list[str]] = {}
    macs_by_device: dict[int, list[str]] = {}
    for ip_row in ip_addresses:
        address = (ip_row.get("address") or "").split("/")[0]
        assigned = ip_row.get("assigned_object") or {}
        device = assigned.get("device") if isinstance(assigned, dict) else None
        if not device and ip_row.get("assigned_object_type") == "dcim.interface":
            # some fixtures nest device under interface
            device = (assigned or {}).get("device")
        device_id = None
        if isinstance(device, dict):
            device_id = device.get("id")
        elif isinstance(ip_row.get("device"), dict):
            device_id = ip_row["device"].get("id")
        if device_id is None:
            continue
        ips_by_device.setdefault(int(device_id), [])
        if address:
            ips_by_device[int(device_id)].append(address)
        mac = assigned.get("mac_address") if isinstance(assigned, dict) else None
        if mac:
            macs_by_device.setdefault(int(device_id), []).append(mac)

    prefix_by_site: dict[str, list[str]] = {}
    for prefix in prefixes:
        site = _name(prefix.get("site"))
        if site and prefix.get("prefix"):
            prefix_by_site.setdefault(site, []).append(prefix["prefix"])

    observations: list[Observation] = []
    for device in devices:
        device_id = device["id"]
        fields: dict[str, str] = {"kind": "device"}
        name = device.get("name")
        if name:
            fields["name"] = name
        serial = device.get("serial")
        if serial:
            fields["serial"] = serial
        asset_tag = device.get("asset_tag")
        if asset_tag:
            fields["asset_tag"] = str(asset_tag)
        status = _name(device.get("status")) or (
            device.get("status", {}).get("value") if isinstance(device.get("status"), dict) else None
        )
        if status:
            fields["status"] = status
        site = _name(device.get("site"))
        if site:
            fields["site"] = site
        device_type = device.get("device_type") or {}
        if isinstance(device_type, dict):
            model = device_type.get("model") or device_type.get("display")
            if model:
                fields["model"] = model
            manufacturer = _name(device_type.get("manufacturer"))
            if manufacturer:
                fields["manufacturer"] = manufacturer

        primary_ip = device.get("primary_ip") or device.get("primary_ip4") or {}
        ips = list(ips_by_device.get(int(device_id), []))
        if isinstance(primary_ip, dict) and primary_ip.get("address"):
            addr = primary_ip["address"].split("/")[0]
            if addr not in ips:
                ips.insert(0, addr)

        macs = list(macs_by_device.get(int(device_id), []))
        for iface in device.get("interfaces") or []:
            mac = iface.get("mac_address")
            if mac:
                macs.append(mac)

        segments: list[str] = []
        if site:
            segments.extend(prefix_by_site.get(site, []))
        for iface in device.get("interfaces") or []:
            untagged = iface.get("untagged_vlan")
            vlan_name = _name(untagged)
            if vlan_name:
                segments.append(vlan_name)

        people: list[PersonRef] = []
        custom = device.get("custom_fields") or {}
        if owner_custom_field and custom.get(owner_custom_field):
            owner_val = custom[owner_custom_field]
            if isinstance(owner_val, dict):
                people.append(
                    PersonRef(
                        source_id=str(owner_val.get("id") or owner_val.get("name")),
                        name=owner_val.get("name") or owner_val.get("display"),
                        email=owner_val.get("email"),
                    )
                )
            else:
                people.append(PersonRef(source_id=str(owner_val), name=str(owner_val)))

        observations.append(
            Observation(
                source="netbox",
                source_id=str(device_id),
                observed_at=observed_at,
                fields=fields,
                ips=ips,
                macs=macs,
                segments=segments,
                people=people,
            )
        )
    return observations


def _name(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return value.get("name") or value.get("label") or value.get("display") or value.get("value")
    return str(value)
