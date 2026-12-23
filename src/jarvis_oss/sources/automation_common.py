"""Shared parsing helpers for automation hub adapters."""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Iterable
from urllib.parse import urlparse

# Dominant entity domain, most security-relevant first.
KIND_PRIORITY = ("camera", "lock", "climate", "cover", "media_player", "light", "switch", "sensor")
DOMAIN_TO_KIND = {"binary_sensor": "sensor"}

# Entity attributes JARVIS may keep. Everything else (access_token, entity_picture, GPS, ...) is dropped.
ATTRIBUTE_ALLOWLIST = frozenset({"battery_level", "installed_version", "latest_version"})

ENTITY_ID_RE = re.compile(r"^[a-z_][a-z0-9_]*\.[a-z0-9_]+$")
REGISTRY_ID_RE = re.compile(r"^[0-9a-f]{32}$")


def device_kind(domains: Iterable[str]) -> str:
    present = {DOMAIN_TO_KIND.get(d, d) for d in domains}
    for kind in KIND_PRIORITY:
        if kind in present:
            return kind
    return "automation_device"


def is_template(value: str) -> bool:
    return "{{" in value or "{%" in value


def private_ip_from_url(url: str | None) -> str | None:
    if not url:
        return None
    text = url.strip()
    if "://" not in text:
        text = f"http://{text}"
    host = urlparse(text).hostname
    if not host:
        return None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    return str(ip) if ip.is_private else None


def url_host(url: str | None) -> str | None:
    if not url:
        return None
    text = url.strip()
    if "://" not in text:
        text = f"http://{text}"
    host = urlparse(text).hostname
    return host.casefold() if host else None


def allowlisted_attributes(attributes: dict[str, Any] | None) -> dict[str, Any]:
    return {k: v for k, v in (attributes or {}).items() if k in ATTRIBUTE_ALLOWLIST}


def unique(items: Iterable[str]) -> list[str]:
    out: list[str] = []
    for item in items:
        if item not in out:
            out.append(item)
    return out


class RefCollector:
    """Collect literal entity references by role; count anything non-literal as unresolved."""

    def __init__(self, key_for, registry_ids: dict[str, str] | None = None) -> None:
        self.key_for = key_for
        self.registry_ids = registry_ids or {}
        self.triggers: list[str] = []
        self.reads: list[str] = []
        self.acts_on: list[str] = []
        self.unresolved = 0

    def _bucket(self, role: str) -> list[str]:
        return {"trigger": self.triggers, "read": self.reads, "act": self.acts_on}[role]

    def add(self, role: str, value: Any) -> None:
        if value is None:
            return
        if isinstance(value, list):
            for item in value:
                self.add(role, item)
            return
        if not isinstance(value, str):
            self.unresolved += 1
            return
        text = value.strip()
        if not text:
            return
        if is_template(text):
            self.unresolved += 1
            return
        for part in (p.strip() for p in text.split(",")):
            if not part:
                continue
            if part in {"all", "none"} or "*" in part:
                self.unresolved += 1
                continue
            if ENTITY_ID_RE.match(part):
                key = self.key_for(part)
            elif REGISTRY_ID_RE.match(part) and part in self.registry_ids:
                key = self.key_for(self.registry_ids[part])
            else:
                self.unresolved += 1
                continue
            bucket = self._bucket(role)
            if key not in bucket:
                bucket.append(key)
