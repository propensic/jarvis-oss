"""Wazuh agents and alerts adapter."""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from jarvis_oss.graph.models import HostSighting, SignalRecord, parse_event_time, utcnow
from jarvis_oss.sources.base import VisibilitySource


class WazuhSource(VisibilitySource):
    name = "wazuh"

    def observe(self):
        agents = self.config.options.get("agents")
        alerts = self.config.options.get("alerts")
        if agents is None and self.config.options.get("agents_path"):
            agents = _load_json(self.config.options["agents_path"])
        if alerts is None and self.config.options.get("alerts_path"):
            alerts = _load_json(self.config.options["alerts_path"])
        if agents is not None or alerts is not None:
            yield from parse_wazuh(agents or [], alerts or [])
            return

        url = (self.config.options.get("url") or "").rstrip("/")
        user = self.config.options.get("user") or self.config.options.get("username")
        password = self.config.options.get("password")
        if not url or not user or not password:
            raise ValueError("wazuh requires recorded agents/alerts or url + credentials")
        with httpx.Client(timeout=60.0, verify=bool(self.config.options.get("verify", False))) as client:
            token = _authenticate(client, url, user, password)
            headers = {"Authorization": f"Bearer {token}"}
            agents_body = client.get(f"{url}/agents", headers=headers)
            agents_body.raise_for_status()
            alerts_url = self.config.options.get("alerts_url") or f"{url}/alerts"
            alerts_body = client.get(alerts_url, headers=headers)
            alerts_body.raise_for_status()
            yield from parse_wazuh(_items(agents_body.json()), _items(alerts_body.json()))


def _load_json(path_str: str):
    path = Path(path_str)
    if not path.is_file():
        raise FileNotFoundError(path)
    return json.loads(path.read_text(encoding="utf-8"))


def _items(body):
    if isinstance(body, list):
        return body
    data = body.get("data") if isinstance(body, dict) else None
    if isinstance(data, dict) and "affected_items" in data:
        return data["affected_items"]
    if isinstance(data, list):
        return data
    return body.get("alerts") or body.get("agents") or []


def _authenticate(client: httpx.Client, url: str, user: str, password: str) -> str:
    response = client.post(f"{url}/security/user/authenticate", auth=(user, password))
    response.raise_for_status()
    body = response.json()
    token = ((body.get("data") or {}).get("token")) if isinstance(body, dict) else None
    if not token:
        raise RuntimeError("wazuh authentication did not return a token")
    return token


def parse_wazuh(agents: list[dict], alerts: list[dict]) -> list[HostSighting | SignalRecord]:
    records: list[HostSighting | SignalRecord] = []
    for agent in agents:
        agent_id = str(agent.get("id") or agent.get("agent_id") or "")
        ip = agent.get("ip") or agent.get("registerIP")
        if not agent_id:
            continue
        os_name = None
        os_info = agent.get("os")
        if isinstance(os_info, dict):
            os_name = os_info.get("name")
        elif os_info:
            os_name = str(os_info)
        records.append(
            HostSighting(
                source="wazuh",
                record_id=f"wazuh:agent:{agent_id}:{ip or '-'}",
                observed_at=parse_event_time(agent.get("lastKeepAlive") or agent.get("dateAdd") or utcnow()),
                ip=str(ip) if ip else None,
                mac=agent.get("mac"),
                hostname=agent.get("name"),
                source_id=agent_id,
                os=os_name,
            )
        )
    for alert in alerts:
        alert_id = str(alert.get("id") or alert.get("_id") or "")
        rule = alert.get("rule") or {}
        agent = alert.get("agent") or {}
        rule_id = str(rule.get("id") or alert.get("rule_id") or "unknown")
        agent_id = str(agent.get("id") or alert.get("agent_id") or "unknown")
        if not alert_id:
            continue
        status_raw = str(alert.get("status") or "").casefold()
        status = "resolved" if status_raw in {"resolved", "closed", "solved"} else "open"
        level = int(rule.get("level") or alert.get("level") or 0)
        src = None
        data = alert.get("data") or {}
        if isinstance(data, dict):
            src = data.get("srcip") or data.get("src_ip")
        src = src or agent.get("ip") or alert.get("src_ip")
        mitre = rule.get("mitre") or {}
        records.append(
            SignalRecord(
                source="wazuh",
                record_id=f"wazuh:alert:{alert_id}",
                signal_id=f"wazuh:rule:{rule_id}:agent:{agent_id}",
                observed_at=parse_event_time(alert.get("timestamp") or utcnow()),
                status=status,
                severity=str(level),
                title=rule.get("description") or alert.get("description"),
                src_ip=str(src) if src else None,
                host_id=agent_id,
                high_severity=level >= 10,
                meta={"mitre": mitre.get("id") if isinstance(mitre, dict) else mitre, "rule_id": rule_id},
            )
        )
    return records
