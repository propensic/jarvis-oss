"""Arkime session-summary adapter. Does not download PCAPs."""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from jarvis_oss.graph.models import FlowRecord, parse_event_time
from jarvis_oss.sources.base import VisibilitySource


class ArkimeSource(VisibilitySource):
    name = "arkime"

    def observe(self):
        if self.config.options.get("sessions"):
            yield from parse_arkime_sessions(self.config.options["sessions"])
            return
        sessions_path = self.config.options.get("sessions_path")
        if sessions_path:
            path = Path(sessions_path)
            if not path.is_file():
                raise FileNotFoundError(f"arkime sessions_path not found: {path}")
            payload = json.loads(path.read_text(encoding="utf-8"))
            sessions = payload["sessions"] if isinstance(payload, dict) else payload
            yield from parse_arkime_sessions(sessions)
            return
        url = (self.config.options.get("url") or "").rstrip("/")
        if not url:
            raise ValueError("arkime requires sessions_path, sessions, or url")
        user = self.config.options.get("user") or self.config.options.get("username")
        password = self.config.options.get("password")
        auth = (user, password) if user else None
        with httpx.Client(timeout=60.0, auth=auth) as client:
            response = client.get(f"{url}/sessions.json", params={"length": 1000})
            response.raise_for_status()
            body = response.json()
            sessions = body.get("data") or body.get("sessions") or []
            yield from parse_arkime_sessions(sessions)


def parse_arkime_sessions(sessions: list[dict]) -> list[FlowRecord]:
    records: list[FlowRecord] = []
    for session in sessions:
        session_id = str(session.get("id") or session.get("_id") or "")
        src = session.get("srcIp") or session.get("src_ip") or session.get("a1")
        dst = session.get("dstIp") or session.get("dst_ip") or session.get("a2")
        if not session_id or not src or not dst:
            continue
        first = session.get("firstPacket") or session.get("first_packet") or session.get("fp")
        records.append(
            FlowRecord(
                source="arkime",
                record_id=f"arkime:session:{session_id}",
                observed_at=parse_event_time(first),
                src_ip=str(src),
                dst_ip=str(dst),
                proto=str(session.get("protocol") or session.get("ipProtocol") or "tcp").lower(),
                src_port=session.get("srcPort") or session.get("p1"),
                dst_port=session.get("dstPort") or session.get("p2"),
                service=session.get("protocol"),
                bytes_orig=int(session.get("srcBytes") or session.get("bytes_src") or session.get("by1") or 0),
                bytes_resp=int(session.get("dstBytes") or session.get("bytes_dst") or session.get("by2") or 0),
                evidence_id=session_id,
            )
        )
    return records
