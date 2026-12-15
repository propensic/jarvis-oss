"""GLPI adapter — computers and related asset types."""

from __future__ import annotations

from typing import Any, Iterator

import httpx

from jarvis_oss.graph.models import ApplicationRef, Observation, PersonRef, utcnow
from jarvis_oss.sources.base import DiscoverySource, SourceConfig

ITEM_TYPES = ("Computer", "NetworkEquipment", "Printer", "Phone")


class GlpiSource(DiscoverySource):
    name = "glpi"

    def discover(self) -> Iterator[Observation]:
        if self.config.options.get("items"):
            yield from parse_glpi_items(self.config.options["items"])
            return

        base_url = self.config.options["url"].rstrip("/")
        app_token = self.config.options.get("app_token")
        user_token = self.config.options.get("user_token")
        login = self.config.options.get("login")
        password = self.config.options.get("password")

        headers: dict[str, str] = {"Content-Type": "application/json"}
        if app_token:
            headers["App-Token"] = app_token

        with httpx.Client(base_url=base_url, headers=headers, timeout=60.0) as client:
            session_token = _init_session(client, user_token=user_token, login=login, password=password)
            client.headers["Session-Token"] = session_token
            items: list[dict[str, Any]] = []
            for item_type in ITEM_TYPES:
                for row in _paginate_items(client, item_type):
                    detail = _get_item(client, item_type, row["id"])
                    detail["_itemtype"] = item_type
                    items.append(detail)
            yield from parse_glpi_items(items)
            client.get("/apirest.php/killSession")


def _init_session(
    client: httpx.Client,
    *,
    user_token: str | None,
    login: str | None,
    password: str | None,
) -> str:
    headers = dict(client.headers)
    if user_token:
        headers["Authorization"] = f"user_token {user_token}"
        response = client.get("/apirest.php/initSession", headers=headers)
    else:
        response = client.get(
            "/apirest.php/initSession",
            headers=headers,
            auth=(login or "", password or ""),
        )
    response.raise_for_status()
    return response.json()["session_token"]


def _paginate_items(client: httpx.Client, item_type: str) -> Iterator[dict[str, Any]]:
    start = 0
    page = 50
    while True:
        end = start + page - 1
        response = client.get(
            f"/apirest.php/{item_type}/",
            params={"range": f"{start}-{end}", "expand_dropdowns": "true"},
        )
        if response.status_code == 400 and start > 0:
            break
        response.raise_for_status()
        rows = response.json()
        if not rows:
            break
        if isinstance(rows, dict):
            break
        for row in rows:
            yield row
        if len(rows) < page:
            break
        start += page


def _get_item(client: httpx.Client, item_type: str, item_id: int) -> dict[str, Any]:
    params = {"expand_dropdowns": "true", "with_networkports": "true"}
    if item_type == "Computer":
        params["with_softwares"] = "true"
    response = client.get(f"/apirest.php/{item_type}/{item_id}", params=params)
    response.raise_for_status()
    return response.json()


def parse_glpi_items(items: list[dict[str, Any]]) -> list[Observation]:
    observed_at = utcnow()
    observations: list[Observation] = []
    for item in items:
        item_type = item.get("_itemtype") or item.get("itemtype") or "Computer"
        item_id = item.get("id")
        fields: dict[str, str] = {"kind": item_type.lower()}
        if item.get("name"):
            fields["name"] = str(item["name"])
        if item.get("serial"):
            fields["serial"] = str(item["serial"])
        if item.get("otherserial"):
            fields["asset_tag"] = str(item["otherserial"])
        manufacturer = item.get("manufacturers_id")
        if manufacturer and manufacturer not in (0, "0", ""):
            fields["manufacturer"] = str(manufacturer)
        model = item.get("computermodels_id") or item.get("networkequipmentmodels_id") or item.get("printermodels_id")
        if model and model not in (0, "0", ""):
            fields["model"] = str(model)
        if item.get("locations_id") not in (None, 0, "0", ""):
            fields["site"] = str(item["locations_id"])
        if item.get("states_id") not in (None, 0, "0", ""):
            fields["status"] = str(item["states_id"])
        os_name = item.get("operatingsystems_id")
        if os_name not in (None, 0, "0", ""):
            fields["os"] = str(os_name)

        ips: list[str] = []
        macs: list[str] = []
        for group in (item.get("_networkports") or {}).values():
            if not isinstance(group, list):
                continue
            for port in group:
                if port.get("mac"):
                    macs.append(str(port["mac"]))
                for netname in port.get("NetworkName") or port.get("NetworkNameList") or []:
                    if isinstance(netname, dict):
                        for ip in netname.get("IPAddress") or []:
                            if isinstance(ip, dict) and ip.get("name"):
                                ips.append(str(ip["name"]))
                            elif isinstance(ip, str):
                                ips.append(ip)

        people: list[PersonRef] = []
        user = item.get("users_id")
        if user not in (None, 0, "0", ""):
            people.append(PersonRef(source_id=str(user), name=str(user)))

        segments: list[str] = []
        network = item.get("networks_id")
        if network not in (None, 0, "0", ""):
            segments.append(str(network))

        applications: list[ApplicationRef] = []
        for soft in item.get("_softwares") or []:
            name = soft.get("softwares_id") or soft.get("name")
            version = soft.get("softwareversions_id") or soft.get("version")
            if name:
                applications.append(
                    ApplicationRef(name=str(name), version=str(version) if version else None)
                )

        if macs:
            fields["mac"] = macs[0]

        observations.append(
            Observation(
                source="glpi",
                source_id=f"{item_type}:{item_id}",
                observed_at=observed_at,
                fields=fields,
                ips=ips,
                macs=macs,
                segments=segments,
                people=people,
                applications=applications,
            )
        )
    return observations
