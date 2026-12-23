"""Node-RED adapter — flow tabs as automations, Home Assistant node refs (read-only, no credentials)."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from jarvis_oss.graph.models import AutomationRef, AutomationSnapshot, parse_event_time, utcnow
from jarvis_oss.sources.automation_common import RefCollector, unique, url_host
from jarvis_oss.sources.base import AutomationSource
from jarvis_oss.sources.readonly import NODERED_HTTP, ReadOnlyHttpClient, strip_keys

SOURCE = "nodered"
HA_TRIGGER_NODES = frozenset({"server-state-changed", "trigger-state", "server-events"})
HA_READ_NODES = frozenset({"poll-state", "api-current-state", "ha-get-entities"})
HA_ACTION_NODES = frozenset({"api-call-service", "ha-api-call-service", "ha-action"})
HA_ENTITY_NODES = frozenset({"ha-entity", "ha-sensor", "ha-binary-sensor", "ha-switch", "ha-button"})
# Never persisted: node credentials and function bodies.
DROPPED_NODE_KEYS = ("credentials", "func", "initialize", "finalize", "template")


class NodeRedSource(AutomationSource):
    name = SOURCE

    def _flows(self) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        meta: dict[str, Any] = {}
        flows = self.config.options.get("flows")
        if flows is None and self.config.options.get("flows_path"):
            path = Path(self.config.options["flows_path"])
            if path.name.endswith("_cred.json"):
                raise ValueError("nodered: refusing to read a credentials file; point flows_path at flows.json")
            if not path.is_file():
                raise FileNotFoundError(path)
            flows = json.loads(path.read_text(encoding="utf-8"))
        if flows is None:
            flows = self._fetch_live()
        if isinstance(flows, dict):
            meta = {k: v for k, v in flows.items() if k != "flows"}
            flows = flows.get("flows") or []
        return strip_keys(flows, DROPPED_NODE_KEYS), meta

    def _fetch_live(self) -> list[dict[str, Any]]:
        url = (self.config.options.get("url") or "").rstrip("/")
        if not url:
            raise ValueError("nodered requires flows_path/flows or url (+ token or username/password)")
        ca_file = self.config.options.get("ca_file")
        verify: bool | str = str(ca_file) if ca_file else bool(self.config.options.get("verify", True))
        with ReadOnlyHttpClient(url, NODERED_HTTP, headers={"Accept": "application/json"}, verify=verify) as http:
            token = self.config.options.get("token")
            if not token and self.config.options.get("username"):
                resp = http.post(
                    "/auth/token",
                    data={
                        "client_id": "node-red-admin",
                        "grant_type": "password",
                        "scope": "read",
                        "username": self.config.options["username"],
                        "password": self.config.options.get("password") or "",
                    },
                )
                resp.raise_for_status()
                token = resp.json()["access_token"]
            if token:
                http.set_header("Authorization", f"Bearer {token}")
            resp = http.get("/flows", headers={"Node-RED-API-Version": "v1"})
            resp.raise_for_status()
            return resp.json()

    def load_snapshot(self) -> AutomationSnapshot:
        flows, meta = self._flows()
        observed = meta.get("observed_at")
        return parse_nodered(
            flows,
            instance=self.instance,
            homeassistant_instance=str(self.config.options.get("homeassistant_instance") or "home"),
            url=self.config.options.get("url") or meta.get("url"),
            observed_at=parse_event_time(observed) if observed else None,
        )

    def reference_time(self) -> datetime | None:
        if self.config.options.get("flows_path") or self.config.options.get("flows") is not None:
            _flows, meta = self._flows()
            if meta.get("observed_at"):
                return parse_event_time(meta["observed_at"])
        return None


def _entity_filter(node: dict[str, Any]) -> tuple[list[Any], int]:
    """Return (exact entity ids, unresolved count) from the various HA node filter shapes."""
    exact: list[Any] = []
    unresolved = 0
    entities = node.get("entities")
    if isinstance(entities, dict):
        exact.extend(entities.get("entity") or [])
        unresolved += len(entities.get("substring") or []) + len(entities.get("regex") or [])
    for key in ("entityidfilter", "entityid", "entity_id", "entityId"):
        value = node.get(key)
        if value in (None, "", []):
            continue
        ftype = str(node.get("entityidfiltertype") or node.get("entityIdType") or "exact").casefold()
        if ftype in {"exact", "list"} or key in {"entity_id", "entityId"}:
            exact.extend(value if isinstance(value, list) else [value])
        else:
            unresolved += 1
        break
    return exact, unresolved


def parse_nodered(
    flows: list[dict[str, Any]],
    *,
    instance: str = "home",
    homeassistant_instance: str = "home",
    url: str | None = None,
    observed_at=None,
) -> AutomationSnapshot:
    ts = observed_at or utcnow()
    snapshot = AutomationSnapshot(
        source=SOURCE,
        instance=instance,
        observed_at=ts,
        url=url,
        asserts_devices=False,
    )

    def ha_key(entity_id: str) -> str:
        return f"homeassistant:{homeassistant_instance}:{entity_id}"

    tabs = [n for n in flows if n.get("type") == "tab"]
    for tab in tabs:
        tab_id = str(tab.get("id") or "")
        if not tab_id:
            continue
        refs = RefCollector(ha_key)
        topics: list[str] = []
        hosts: list[str] = []
        for node in flows:
            if node.get("z") != tab_id or node.get("d"):
                continue
            ntype = str(node.get("type") or "")
            if ntype in HA_TRIGGER_NODES:
                exact, unresolved = _entity_filter(node)
                refs.add("trigger", exact)
                refs.unresolved += unresolved
            elif ntype in HA_READ_NODES:
                exact, unresolved = _entity_filter(node)
                refs.add("read", exact)
                refs.unresolved += unresolved
            elif ntype in HA_ACTION_NODES:
                exact, unresolved = _entity_filter(node)
                refs.add("act", exact)
                refs.unresolved += unresolved
                target = node.get("target") if isinstance(node.get("target"), dict) else {}
                refs.add("act", target.get("entity_id"))
                for key in ("device_id", "area_id", "floor_id", "label_id"):
                    if target.get(key):
                        refs.unresolved += 1
                data = node.get("data")
                if isinstance(data, str) and data.strip().startswith("{"):
                    try:
                        parsed = json.loads(data)
                    except ValueError:
                        refs.unresolved += 1
                    else:
                        if isinstance(parsed, dict):
                            refs.add("act", parsed.get("entity_id"))
                elif isinstance(data, dict):
                    refs.add("act", data.get("entity_id"))
            elif ntype in HA_ENTITY_NODES:
                exact, _unresolved = _entity_filter(node)
                if exact:
                    refs.add("act", exact)
                else:
                    refs.unresolved += 1
            elif ntype in {"mqtt in", "mqtt out"}:
                if node.get("topic"):
                    topics.append(str(node["topic"]))
            elif ntype == "http request":
                host = url_host(node.get("url"))
                if host:
                    hosts.append(host)
        snapshot.automations.append(
            AutomationRef(
                automation_id=tab_id,
                name=tab.get("label"),
                enabled=not bool(tab.get("disabled")),
                mode=None,
                triggers=refs.triggers,
                reads=refs.reads,
                acts_on=refs.acts_on,
                unresolved_refs=refs.unresolved,
                meta={
                    "kind": "flow",
                    "homeassistant_instance": homeassistant_instance,
                    "mqtt_topics": unique(topics),
                    "http_hosts": unique(hosts),
                },
            )
        )
    return snapshot
