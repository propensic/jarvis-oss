"""Source registry for CLI discovery."""

from __future__ import annotations

from typing import Type

from jarvis_oss.sources.base import DiscoverySource, SourceConfig
from jarvis_oss.sources.glpi import GlpiSource
from jarvis_oss.sources.netbox import NetboxSource
from jarvis_oss.sources.nmap import NmapSource
from jarvis_oss.sources.openaudit import OpenAuditSource
from jarvis_oss.sources.snipeit import SnipeITSource
from jarvis_oss.sources.zabbix import ZabbixSource

source_registry: dict[str, Type[DiscoverySource]] = {
    "nmap": NmapSource,
    "netbox": NetboxSource,
    "openaudit": OpenAuditSource,
    "zabbix": ZabbixSource,
    "glpi": GlpiSource,
    "snipeit": SnipeITSource,
}


def build_source(name: str, config: SourceConfig | None = None, **options) -> DiscoverySource:
    if name not in source_registry:
        raise KeyError(f"unknown discovery source: {name}")
    cfg = config or SourceConfig(name=name, options=options)
    if options:
        cfg.options.update(options)
    return source_registry[name](cfg)
