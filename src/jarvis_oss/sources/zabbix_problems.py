"""Zabbix problem/recovery adapter — Fragment 2 risk signals."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import httpx

from jarvis_oss.graph.models import SignalRecord, parse_event_time
from jarvis_oss.sources.base import VisibilitySource
from jarvis_oss.sources.zabbix import _login, _rpc


class ZabbixProblemsSource(VisibilitySource):
    name = "zabbix_problems"

    def observe(self):
        if self.config.options.get("problems") is not None:
            yield from parse_zabbix_problems(
                self.config.options.get("problems") or [],
                self.config.options.get("recoveries") or [],
            )
            return
        problems_path = self.config.options.get("problems_path")
        if problems_path:
            payload = json.loads(Path(problems_path).read_text(encoding="utf-8"))
            yield from parse_zabbix_problems(payload.get("problems") or [], payload.get("recoveries") or [])
            return
        url = self.config.options["url"].rstrip("/")
        user = self.config.options.get("user") or self.config.options.get("username")
        password = self.config.options["password"]
        with httpx.Client(timeout=60.0) as client:
            auth = _login(client, url, user, password)
            problems = _rpc(
                client,
                url,
                "problem.get",
                {
                    "output": ["eventid", "objectid", "clock", "name", "severity", "r_eventid", "r_clock"],
                    "selectHosts": ["hostid", "host"],
                    "recent": False,
                },
                auth=auth,
            )
            recoveries = [p for p in problems if p.get("r_eventid") and p.get("r_eventid") != "0"]
            open_problems = [p for p in problems if not p.get("r_eventid") or p.get("r_eventid") == "0"]
            yield from parse_zabbix_problems(open_problems, recoveries)


def _clock(value) -> datetime:
    if value in (None, "", "0", 0):
        return datetime.now(timezone.utc)
    try:
        return datetime.fromtimestamp(int(value), tz=timezone.utc)
    except (TypeError, ValueError):
        return parse_event_time(value)


def parse_zabbix_problems(problems: list[dict], recoveries: list[dict] | None = None) -> list[SignalRecord]:
    records: list[SignalRecord] = []
    for problem in problems:
        records.append(_problem_record(problem, status="open"))
    for recovery in recoveries or []:
        records.append(_problem_record(recovery, status="resolved"))
    return records


def _problem_record(problem: dict, *, status: str) -> SignalRecord:
    hosts = problem.get("hosts") or []
    hostid = str((hosts[0] or {}).get("hostid") if hosts else problem.get("hostid") or "unknown")
    triggerid = str(problem.get("objectid") or problem.get("triggerid") or "unknown")
    eventid = str(problem.get("eventid"))
    severity = str(problem.get("severity") or "0")
    high = int(severity) >= 4
    if status == "resolved":
        r_eventid = str(problem.get("r_eventid") or "")
        r_clock = str(problem.get("r_clock") or problem.get("clock") or "")
        if r_eventid and r_eventid != "0":
            record_id = f"zabbix:event:{r_eventid}"
        else:
            record_id = f"zabbix:problem:{eventid}:resolved:{r_clock}"
        observed = _clock(problem.get("r_clock") or problem.get("clock"))
    else:
        record_id = f"zabbix:event:{eventid}"
        observed = _clock(problem.get("clock"))
    return SignalRecord(
        source="zabbix",
        record_id=record_id,
        signal_id=f"zabbix:trigger:{triggerid}:host:{hostid}",
        observed_at=observed,
        status=status,
        severity=severity,
        title=problem.get("name"),
        host_id=hostid,
        high_severity=high,
        meta={"eventid": eventid, "triggerid": triggerid},
    )
