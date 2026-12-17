"""Read-only discovery source adapters."""

from jarvis_oss.sources.base import DiscoverySource, SourceConfig
from jarvis_oss.sources.glpi import GlpiSource
from jarvis_oss.sources.netbox import NetboxSource
from jarvis_oss.sources.nmap import NmapSource
from jarvis_oss.sources.openaudit import OpenAuditSource
from jarvis_oss.sources.registry import build_source, build_visibility_source, source_registry, visibility_registry
from jarvis_oss.sources.snipeit import SnipeITSource
from jarvis_oss.sources.zabbix import ZabbixSource

__all__ = [
    "DiscoverySource",
    "GlpiSource",
    "NetboxSource",
    "NmapSource",
    "OpenAuditSource",
    "SnipeITSource",
    "SourceConfig",
    "ZabbixSource",
    "build_source",
    "build_visibility_source",
    "source_registry",
    "visibility_registry",
]
