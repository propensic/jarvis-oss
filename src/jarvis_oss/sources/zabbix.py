"""Zabbix adapter — host.get with inventory and interfaces."""

from __future__ import annotations

from typing import Any, Iterator

import httpx

from jarvis_oss.graph.models import Observation, utcnow
from jarvis_oss.sources.base import DiscoverySource, SourceConfig


class ZabbixSource(DiscoverySource):
    name = "zabbix"

    def discover(self) -> Iterator[Observation]:
        if self.config.options.get("hosts"):
            yield from parse_zabbix_hosts(self.config.options["hosts"])
            return

        url = self.config.options["url"].rstrip("/")
        user = self.config.options.get("user") or self.config.options.get("username")
        password = self.config.options["password"]
        with httpx.Client(timeout=60.0) as client:
            auth = _login(client, url, user, password)
            hosts = _host_get(client, url, auth)
            yield from parse_zabbix_hosts(hosts)


def _rpc(client: httpx.Client, url: str, method: str, params: dict[str, Any], auth: str | None = None) -> Any:
    payload: dict[str, Any] = {
        "jsonrpc": "2.0",
        "method": method,
        "params": params,
        "id": 1,
    }
    if auth is not None:
        payload["auth"] = auth
    response = client.post(url if url.endswith("api_jsonrpc.php") else f"{url}/api_jsonrpc.php", json=payload)
    response.raise_for_status()
    body = response.json()
    if "error" in body:
        raise RuntimeError(body["error"])
    return body["result"]


def _login(client: httpx.Client, url: str, user: str, password: str) -> str:
    # Zabbix 6.4+ uses username; older used user
    try:
        return _rpc(client, url, "user.login", {"username": user, "password": password})
    except RuntimeError:
        return _rpc(client, url, "user.login", {"user": user, "password": password})


def _host_get(client: httpx.Client, url: str, auth: str) -> list[dict[str, Any]]:
    return _rpc(
        client,
        url,
        "host.get",
        {
            "output": ["hostid", "host", "name", "status"],
            "selectInterfaces": ["interfaceid", "ip", "dns", "mac", "type", "main"],
            "selectInventory": [
                "os",
                "serialno_a",
                "serialno_b",
                "macaddress_a",
                "macaddress_b",
                "asset_tag",
                "model",
                "vendor",
                "location",
                "type",
            ],
        },
        auth=auth,
    )


def parse_zabbix_hosts(hosts: list[dict[str, Any]]) -> list[Observation]:
    observed_at = utcnow()
    observations: list[Observation] = []
    for host in hosts:
        hostid = str(host["hostid"])
        inventory = host.get("inventory") or {}
        if isinstance(inventory, list):
            inventory = {}

        fields: dict[str, str] = {"kind": "device"}
        name = host.get("name") or host.get("host")
        if name:
            fields["name"] = str(name)
        if inventory.get("os"):
            fields["os"] = str(inventory["os"])
        serial = inventory.get("serialno_a") or inventory.get("serialno_b")
        if serial:
            fields["serial"] = str(serial)
        if inventory.get("asset_tag"):
            fields["asset_tag"] = str(inventory["asset_tag"])
        if inventory.get("model"):
            fields["model"] = str(inventory["model"])
        if inventory.get("vendor"):
            fields["manufacturer"] = str(inventory["vendor"])
        if inventory.get("location"):
            fields["site"] = str(inventory["location"])
        if inventory.get("type"):
            fields["kind"] = str(inventory["type"])

        ips: list[str] = []
        macs: list[str] = []
        for iface in host.get("interfaces") or []:
            if iface.get("ip"):
                ips.append(str(iface["ip"]))
            if iface.get("mac"):
                macs.append(str(iface["mac"]))
        for key in ("macaddress_a", "macaddress_b"):
            if inventory.get(key):
                macs.append(str(inventory[key]))
        if macs:
            fields["mac"] = macs[0]

        observations.append(
            Observation(
                source="zabbix",
                source_id=hostid,
                observed_at=observed_at,
                fields=fields,
                ips=ips,
                macs=macs,
            )
        )
    return observations
