"""Snipe-IT adapter — hardware assets and assignees."""

from __future__ import annotations

from typing import Any, Iterator

import httpx

from jarvis_oss.graph.models import Observation, PersonRef, utcnow
from jarvis_oss.sources.base import DiscoverySource, SourceConfig


class SnipeITSource(DiscoverySource):
    name = "snipeit"

    def discover(self) -> Iterator[Observation]:
        if self.config.options.get("hardware"):
            yield from parse_snipeit_hardware(
                self.config.options["hardware"],
                mac_custom_field=self.config.options.get("mac_custom_field"),
                ip_custom_field=self.config.options.get("ip_custom_field"),
            )
            return

        base_url = self.config.options["url"].rstrip("/")
        token = self.config.options["token"]
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
        }
        with httpx.Client(base_url=base_url, headers=headers, timeout=60.0) as client:
            hardware = list(_paginate_hardware(client))
            yield from parse_snipeit_hardware(
                hardware,
                mac_custom_field=self.config.options.get("mac_custom_field"),
                ip_custom_field=self.config.options.get("ip_custom_field"),
            )


def _paginate_hardware(client: httpx.Client) -> Iterator[dict[str, Any]]:
    offset = 0
    limit = 100
    while True:
        response = client.get("/api/v1/hardware", params={"limit": limit, "offset": offset})
        response.raise_for_status()
        payload = response.json()
        rows = payload.get("rows") or []
        if not rows:
            break
        yield from rows
        total = payload.get("total")
        offset += limit
        if total is not None and offset >= int(total):
            break
        if len(rows) < limit:
            break


def parse_snipeit_hardware(
    hardware: list[dict[str, Any]],
    *,
    mac_custom_field: str | None = None,
    ip_custom_field: str | None = None,
) -> list[Observation]:
    observed_at = utcnow()
    observations: list[Observation] = []
    for asset in hardware:
        asset_id = str(asset["id"])
        fields: dict[str, str] = {"kind": "hardware"}
        if asset.get("name"):
            fields["name"] = str(asset["name"])
        if asset.get("asset_tag"):
            fields["asset_tag"] = str(asset["asset_tag"])
        if asset.get("serial"):
            fields["serial"] = str(asset["serial"])
        status = asset.get("status_label") or {}
        if isinstance(status, dict) and status.get("name"):
            fields["status"] = str(status["name"])
        model = asset.get("model") or {}
        if isinstance(model, dict):
            if model.get("name"):
                fields["model"] = str(model["name"])
            manufacturer = model.get("manufacturer")
            if isinstance(manufacturer, dict) and manufacturer.get("name"):
                fields["manufacturer"] = str(manufacturer["name"])
            elif asset.get("manufacturer") and isinstance(asset["manufacturer"], dict):
                fields["manufacturer"] = str(asset["manufacturer"].get("name"))
        location = asset.get("location") or {}
        if isinstance(location, dict) and location.get("name"):
            fields["site"] = str(location["name"])

        people: list[PersonRef] = []
        assigned = asset.get("assigned_to")
        if isinstance(assigned, dict) and assigned.get("id") is not None:
            people.append(
                PersonRef(
                    source_id=str(assigned["id"]),
                    name=assigned.get("name"),
                    email=assigned.get("email"),
                )
            )

        custom = asset.get("custom_fields") or {}
        macs: list[str] = []
        ips: list[str] = []
        if mac_custom_field:
            mac = _custom_value(custom, mac_custom_field)
            if mac:
                macs.append(mac)
                fields["mac"] = mac
        if ip_custom_field:
            ip = _custom_value(custom, ip_custom_field)
            if ip:
                ips.append(ip)

        observations.append(
            Observation(
                source="snipeit",
                source_id=asset_id,
                observed_at=observed_at,
                fields=fields,
                ips=ips,
                macs=macs,
                people=people,
            )
        )
    return observations


def _custom_value(custom_fields: dict[str, Any], field_name: str) -> str | None:
    if field_name in custom_fields:
        value = custom_fields[field_name]
        if isinstance(value, dict):
            return value.get("value") or value.get("field")
        return str(value) if value is not None else None
    for entry in custom_fields.values():
        if isinstance(entry, dict) and entry.get("field") == field_name:
            val = entry.get("value")
            return str(val) if val is not None else None
    return None
