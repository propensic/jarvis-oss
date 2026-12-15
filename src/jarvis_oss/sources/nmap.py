"""Nmap adapter — parse XML output into observations."""

from __future__ import annotations

import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Iterator

from jarvis_oss.graph.models import Observation, ServiceRef, utcnow
from jarvis_oss.sources.base import DiscoverySource, SourceConfig


class NmapSource(DiscoverySource):
    name = "nmap"

    def discover(self) -> Iterator[Observation]:
        xml_text = self._load_xml()
        yield from parse_nmap_xml(xml_text, segment=self.config.options.get("target"))

    def _load_xml(self) -> str:
        xml_path = self.config.options.get("xml_path")
        if xml_path:
            return Path(xml_path).read_text(encoding="utf-8")

        xml_inline = self.config.options.get("xml")
        if xml_inline:
            return xml_inline

        target = self.config.options.get("target")
        if not target:
            raise ValueError("nmap requires target, xml_path, or xml; refusing to scan without a target")

        args = ["nmap", "-oX", "-", "-sV", target]
        extra = self.config.options.get("extra_args") or []
        if isinstance(extra, str):
            extra = extra.split()
        completed = subprocess.run(
            [*args, *extra],
            check=True,
            capture_output=True,
            text=True,
        )
        return completed.stdout


def parse_nmap_xml(xml_text: str, *, segment: str | None = None) -> list[Observation]:
    root = ET.fromstring(xml_text)
    observed_at = utcnow()
    observations: list[Observation] = []

    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") not in {None, "up"}:
            continue

        addrs = host.findall("address")
        ips: list[str] = []
        macs: list[str] = []
        for addr in addrs:
            addr_type = addr.get("addrtype", "")
            value = addr.get("addr")
            if not value:
                continue
            if addr_type in {"ipv4", "ipv6"}:
                ips.append(value)
            elif addr_type == "mac":
                macs.append(value)

        hostnames = host.find("hostnames")
        name = None
        if hostnames is not None:
            for hn in hostnames.findall("hostname"):
                if hn.get("name"):
                    name = hn.get("name")
                    break

        source_id = ips[0] if ips else (macs[0] if macs else name or "unknown")
        fields: dict[str, str] = {"kind": "device"}
        if name:
            fields["name"] = name
        if macs:
            fields["mac"] = macs[0]

        services: list[ServiceRef] = []
        ports = host.find("ports")
        if ports is not None:
            for port in ports.findall("port"):
                state = port.find("state")
                if state is not None and state.get("state") != "open":
                    continue
                portid = port.get("portid")
                proto = port.get("protocol") or "tcp"
                if not portid:
                    continue
                service_el = port.find("service")
                product = service_el.get("product") if service_el is not None else None
                version = service_el.get("version") if service_el is not None else None
                services.append(
                    ServiceRef(
                        port=int(portid),
                        proto=proto,
                        product=product,
                        version=version,
                    )
                )

        segments = [segment] if segment else []
        observations.append(
            Observation(
                source="nmap",
                source_id=source_id,
                observed_at=observed_at,
                fields=fields,
                ips=ips,
                macs=macs,
                segments=segments,
                services=services,
            )
        )
    return observations
