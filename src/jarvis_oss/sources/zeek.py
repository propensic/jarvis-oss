"""Zeek log adapter — JSON lines or classic TSV."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterator

from jarvis_oss.graph.models import DnsRecord, FlowRecord, HostSighting, SignalRecord, parse_event_time
from jarvis_oss.sources.base import SourceConfig, VisibilitySource

LOG_NAMES = ("conn", "dns", "ssl", "http", "notice", "weird", "dhcp", "known_hosts")


class ZeekSource(VisibilitySource):
    name = "zeek"

    def observe(self):
        paths = _resolve_paths(self.config)
        if not paths:
            raise ValueError("zeek requires log_dir or per-log paths such as conn_path")
        for log_name, path in paths:
            yield from parse_zeek_log(log_name, path.read_text(encoding="utf-8"))


def _resolve_paths(config: SourceConfig) -> list[tuple[str, Path]]:
    options = config.options
    found: list[tuple[str, Path]] = []
    log_dir = options.get("log_dir")
    if log_dir:
        root = Path(log_dir)
        if not root.is_dir():
            raise FileNotFoundError(f"zeek log_dir not found: {root}")
        for name in LOG_NAMES:
            for candidate in (root / f"{name}.log", root / f"{name}.log.json"):
                if candidate.is_file():
                    found.append((name, candidate))
                    break
    for name in LOG_NAMES:
        key = f"{name}_path"
        if options.get(key):
            path = Path(options[key])
            if not path.is_file():
                raise FileNotFoundError(f"zeek {key} not found: {path}")
            found.append((name, path))
    # de-dupe preserving order
    seen: set[tuple[str, str]] = set()
    unique: list[tuple[str, Path]] = []
    for name, path in found:
        key = (name, str(path))
        if key in seen:
            continue
        seen.add(key)
        unique.append((name, path))
    return unique


def parse_zeek_log(log_name: str, text: str) -> list[HostSighting | FlowRecord | DnsRecord | SignalRecord]:
    rows = list(_iter_rows(text))
    records: list[HostSighting | FlowRecord | DnsRecord | SignalRecord] = []
    for row in rows:
        parsed = _parse_row(log_name, row)
        if parsed is not None:
            records.append(parsed)
    return records


def _iter_rows(text: str) -> Iterator[dict[str, Any]]:
    fields: list[str] | None = None
    separator = "\t"
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#separator"):
            token = line.split(" ", 1)[-1].strip()
            separator = "\t" if token == r"\x09" else token.encode("utf-8").decode("unicode_escape")
            continue
        if line.startswith("#fields"):
            fields = line.split(separator)[1:] if separator != "\t" else line.split("\t")[1:]
            continue
        if line.startswith("#"):
            continue
        if line.startswith("{"):
            yield json.loads(line)
            continue
        if fields:
            values = line.split(separator)
            yield {fields[i]: values[i] if i < len(values) else "" for i in range(len(fields))}


def _unset(value: Any) -> str | None:
    if value in (None, "", "-", "(empty)"):
        return None
    return str(value)


def _int(value: Any) -> int:
    text = _unset(value)
    if text is None:
        return 0
    try:
        return int(float(text))
    except ValueError:
        return 0


def _parse_row(log_name: str, row: dict[str, Any]):
    ts = parse_event_time(row.get("ts") or row.get("timestamp"))
    ts_key = str(row.get("ts") or row.get("timestamp") or ts.timestamp())
    uid = _unset(row.get("uid")) or ""
    orig = _unset(row.get("id.orig_h") or row.get("orig_h"))
    resp = _unset(row.get("id.resp_h") or row.get("resp_h"))

    if log_name == "conn":
        if not orig or not resp:
            return None
        return FlowRecord(
            source="zeek",
            record_id=f"zeek:conn:{uid or ts_key}",
            observed_at=ts,
            src_ip=orig,
            dst_ip=resp,
            proto=str(row.get("proto") or "tcp"),
            src_port=_int(row.get("id.orig_p") or row.get("orig_p")) or None,
            dst_port=_int(row.get("id.resp_p") or row.get("resp_p")) or None,
            service=_unset(row.get("service")),
            bytes_orig=_int(row.get("orig_bytes") or row.get("orig_ip_bytes")),
            bytes_resp=_int(row.get("resp_bytes") or row.get("resp_ip_bytes")),
        )

    if log_name in {"dns", "ssl", "http"}:
        name = _unset(row.get("query") or row.get("server_name") or row.get("host"))
        if not orig or not name:
            return None
        return DnsRecord(
            source="zeek",
            record_id=f"zeek:{log_name}:{uid}:{ts_key}:{name}",
            observed_at=ts,
            src_ip=orig,
            name=name,
        )

    if log_name in {"notice", "weird"}:
        note = _unset(row.get("note") or row.get("name")) or log_name
        src = orig or _unset(row.get("src"))
        dst = resp or _unset(row.get("dst"))
        return SignalRecord(
            source="zeek",
            record_id=f"zeek:{log_name}:{uid}:{note}:{ts_key}",
            signal_id=f"zeek:{log_name}:{note}:{src or '-'}:{dst or '-'}",
            observed_at=ts,
            status="open",
            severity="notice",
            title=note,
            src_ip=src,
            dst_ip=dst,
            high_severity=log_name == "notice",
        )

    if log_name in {"dhcp", "known_hosts"}:
        mac = _unset(row.get("mac") or row.get("host_mac"))
        ip = _unset(row.get("assigned_addr") or row.get("host") or row.get("id.orig_h"))
        if not ip and not mac:
            return None
        return HostSighting(
            source="zeek",
            record_id=f"zeek:{log_name}:{ts_key}:{mac or '-'}:{ip or '-'}",
            observed_at=ts,
            ip=ip,
            mac=mac,
            hostname=_unset(row.get("host_name")),
            source_id=f"{mac or ip}",
        )
    return None
