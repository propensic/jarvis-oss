"""Source registry for CLI discovery and visibility."""

from __future__ import annotations

from typing import Type

from jarvis_oss.sources.arkime import ArkimeSource
from jarvis_oss.sources.authelia import AutheliaSource
from jarvis_oss.sources.authentik import AuthentikSource
from jarvis_oss.sources.base import (
    AutomationSource,
    DataSource,
    DiscoverySource,
    IdentitySource,
    SourceConfig,
    VisibilitySource,
)
from jarvis_oss.sources.glpi import GlpiSource
from jarvis_oss.sources.homeassistant import HomeAssistantSource
from jarvis_oss.sources.keycloak import KeycloakSource
from jarvis_oss.sources.netbox import NetboxSource
from jarvis_oss.sources.nmap import NmapSource
from jarvis_oss.sources.nodered import NodeRedSource
from jarvis_oss.sources.openaudit import OpenAuditSource
from jarvis_oss.sources.openhab import OpenHABSource
from jarvis_oss.sources.snipeit import SnipeITSource
from jarvis_oss.sources.restic import ResticSource
from jarvis_oss.sources.suricata import SuricataSource
from jarvis_oss.sources.synology import SynologySource
from jarvis_oss.sources.wazuh import WazuhSource
from jarvis_oss.sources.zabbix import ZabbixSource
from jarvis_oss.sources.zabbix_problems import ZabbixProblemsSource
from jarvis_oss.sources.zeek import ZeekSource
from jarvis_oss.sources.zitadel import ZitadelSource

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

identity_registry: dict[str, Type[IdentitySource]] = {
    "keycloak": KeycloakSource,
    "authentik": AuthentikSource,
    "zitadel": ZitadelSource,
    "authelia": AutheliaSource,
}


automation_registry: dict[str, Type[AutomationSource]] = {
    "homeassistant": HomeAssistantSource,
    "openhab": OpenHABSource,
    "nodered": NodeRedSource,
}


data_registry: dict[str, Type[DataSource]] = {
    "synology": SynologySource,
    "restic": ResticSource,
}


def build_data_source(name: str, config: SourceConfig | None = None, **options) -> DataSource:
    if name not in data_registry:
        raise KeyError(f"unknown data source: {name}")
    cfg = config or SourceConfig(name=name, options=options)
    if options:
        cfg.options.update(options)
    return data_registry[name](cfg)


def build_automation_source(name: str, config: SourceConfig | None = None, **options) -> AutomationSource:
    if name not in automation_registry:
        raise KeyError(f"unknown automation source: {name}")
    cfg = config or SourceConfig(name=name, options=options)
    if options:
        cfg.options.update(options)
    return automation_registry[name](cfg)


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


def build_identity_source(name: str, config: SourceConfig | None = None, **options) -> IdentitySource:
    if name not in identity_registry:
        raise KeyError(f"unknown identity source: {name}")
    cfg = config or SourceConfig(name=name, options=options)
    if options:
        cfg.options.update(options)
    return identity_registry[name](cfg)
