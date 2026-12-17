"""Suricata EVE JSON adapter."""

from __future__ import annotations

import json
from pathlib import Path

from jarvis_oss.graph.models import DnsRecord, FlowRecord, SignalRecord, parse_event_time
from jarvis_oss.sources.base import VisibilitySource


class SuricataSource(VisibilitySource):
    name = "suricata"

    def observe(self):
        if self.config.options.get("events"):
            yield from parse_suricata_events(self.config.options["events"])
            return
        eve_path = self.config.options.get("eve_path")
        if not eve_path:
            raise ValueError("suricata requires eve_path or recorded events")
        path = Path(eve_path)
        if not path.is_file():
            raise FileNotFoundError(f"suricata eve_path not found: {path}")
        events = []
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                events.append(json.loads(line))
        yield from parse_suricata_events(events)


def parse_suricata_events(events: list[dict]) -> list[FlowRecord | DnsRecord | SignalRecord]:
    records: list[FlowRecord | DnsRecord | SignalRecord] = []
    for event in events:
        parsed = _parse_event(event)
        if parsed is not None:
            records.append(parsed)
    return records


def _parse_event(event: dict):
    kind = event.get("event_type")
    ts = parse_event_time(event.get("timestamp"))
    ts_key = str(event.get("timestamp") or "")
    src = event.get("src_ip")
    dst = event.get("dest_ip")
    flow_id = event.get("flow_id")
    if kind == "flow":
        flow = event.get("flow") or {}
        start = flow.get("start") or event.get("timestamp")
        if not src or not dst:
            return None
        return FlowRecord(
            source="suricata",
            record_id=f"suricata:flow:{flow_id}:{start}",
            observed_at=parse_event_time(start),
            src_ip=str(src),
            dst_ip=str(dst),
            proto=str(event.get("proto") or "tcp").lower(),
            src_port=event.get("src_port"),
            dst_port=event.get("dest_port"),
            service=event.get("app_proto"),
            bytes_orig=int(flow.get("bytes_toserver") or 0),
            bytes_resp=int(flow.get("bytes_toclient") or 0),
        )
    if kind == "alert":
        alert = event.get("alert") or {}
        sig_id = alert.get("signature_id")
        severity = alert.get("severity")
        if not src or not dst:
            return None
        return SignalRecord(
            source="suricata",
            record_id=f"suricata:alert:{flow_id}:{sig_id}:{ts_key}",
            signal_id=f"suricata:sig:{sig_id}:src:{src}:dst:{dst}",
            observed_at=ts,
            status="open",
            severity=str(severity) if severity is not None else None,
            title=alert.get("signature"),
            src_ip=str(src),
            dst_ip=str(dst),
            high_severity=int(severity or 99) == 1,
            meta={"category": alert.get("category"), "signature_id": sig_id},
        )
    if kind in {"dns", "tls", "http"}:
        name = None
        if kind == "dns":
            dns = event.get("dns") or {}
            name = dns.get("rrname") or dns.get("query")
        elif kind == "tls":
            name = (event.get("tls") or {}).get("sni")
        else:
            name = (event.get("http") or {}).get("hostname")
        if not src or not name:
            return None
        return DnsRecord(
            source="suricata",
            record_id=f"suricata:{kind}:{flow_id}:{ts_key}:{name}",
            observed_at=ts,
            src_ip=str(src),
            name=str(name),
        )
    return None
