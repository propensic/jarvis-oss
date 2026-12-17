"""Source registry for CLI discovery and visibility."""

from __future__ import annotations

from typing import Type

from jarvis_oss.sources.arkime import ArkimeSource
from jarvis_oss.sources.base import DiscoverySource, SourceConfig, VisibilitySource
from jarvis_oss.sources.glpi import GlpiSource
from jarvis_oss.sources.netbox import NetboxSource
from jarvis_oss.sources.nmap import NmapSource
from jarvis_oss.sources.openaudit import OpenAuditSource
from jarvis_oss.sources.snipeit import SnipeITSource
from jarvis_oss.sources.suricata import SuricataSource
from jarvis_oss.sources.wazuh import WazuhSource
from jarvis_oss.sources.zabbix import ZabbixSource
from jarvis_oss.sources.zabbix_problems import ZabbixProblemsSource
from jarvis_oss.sources.zeek import ZeekSource

source_registry: dict[str, Type[DiscoverySource]] = {
    "nmap": NmapSource,
    "netbox": NetboxSource,
    "openaudit": OpenAuditSource,
    "zabbix": ZabbixSource,
    "glpi": GlpiSource,
    "snipeit": SnipeITSource,
}

visibility_registry: dict[str, Type[VisibilitySource]] = {
    "zeek": ZeekSource,
    "suricata": SuricataSource,
    "arkime": ArkimeSource,
    "wazuh": WazuhSource,
    "zabbix_problems": ZabbixProblemsSource,
}


def build_source(name: str, config: SourceConfig | None = None, **options) -> DiscoverySource:
    if name not in source_registry:
        raise KeyError(f"unknown discovery source: {name}")
    cfg = config or SourceConfig(name=name, options=options)
    if options:
        cfg.options.update(options)
    return source_registry[name](cfg)


def build_visibility_source(name: str, config: SourceConfig | None = None, **options) -> VisibilitySource:
    if name not in visibility_registry:
        raise KeyError(f"unknown visibility source: {name}")
    cfg = config or SourceConfig(name=name, options=options)
    if options:
        cfg.options.update(options)
    return visibility_registry[name](cfg)
