from __future__ import annotations

from jarvis_oss.sources.glpi import parse_glpi_items
from jarvis_oss.sources.netbox import parse_netbox_devices
from jarvis_oss.sources.nmap import parse_nmap_xml
from jarvis_oss.sources.openaudit import parse_openaudit_devices
from jarvis_oss.sources.snipeit import parse_snipeit_hardware
from jarvis_oss.sources.zabbix import parse_zabbix_hosts


def test_parse_nmap_xml(nmap_xml: str) -> None:
    obs = parse_nmap_xml(nmap_xml, segment="192.168.1.0/24")
    assert len(obs) == 2
    first = obs[0]
    assert first.source == "nmap"
    assert "192.168.1.10" in first.ips
    assert "AA:BB:CC:DD:EE:01" in first.macs
    assert first.fields["name"] == "macbook-pro.local"
    assert any(s.port == 22 and s.product == "OpenSSH" for s in first.services)
    assert first.segments == ["192.168.1.0/24"]


def test_parse_netbox(netbox_payload: dict) -> None:
    obs = parse_netbox_devices(
        netbox_payload["devices"],
        ip_addresses=netbox_payload["ip_addresses"],
        prefixes=netbox_payload["prefixes"],
    )
    assert len(obs) == 2
    macbook = obs[0]
    assert macbook.source == "netbox"
    assert macbook.fields["serial"] == "C02NETBOX1"
    assert "192.168.1.10" in macbook.ips
    assert "192.168.1.0/24" in macbook.segments
    assert "vlan-home" in macbook.segments


def test_parse_openaudit(openaudit_payload: dict) -> None:
    obs = parse_openaudit_devices(
        openaudit_payload["devices"],
        components=openaudit_payload["components"],
    )
    assert len(obs) == 1
    device = obs[0]
    assert device.fields["os"] == "macOS 15.0"
    assert {a.name for a in device.applications} == {"Chrome", "Slack"}
    assert device.people[0].name == "Rahul"


def test_parse_zabbix(zabbix_payload: dict) -> None:
    obs = parse_zabbix_hosts(zabbix_payload["hosts"])
    assert len(obs) == 1
    host = obs[0]
    assert host.source == "zabbix"
    assert host.fields["serial"] == "C02ZABBIX1"
    assert host.fields["os"] == "macOS 15.0"
    assert "192.168.1.10" in host.ips


def test_parse_glpi(glpi_payload: dict) -> None:
    obs = parse_glpi_items(glpi_payload["items"])
    assert len(obs) == 1
    computer = obs[0]
    assert computer.source == "glpi"
    assert computer.fields["serial"] == "C02GLPI0001"
    assert "192.168.1.10" in computer.ips
    assert computer.people[0].name == "Rahul"
    assert computer.segments == ["LAN-Home"]
    assert computer.applications[0].name == "Chrome"


def test_parse_snipeit(snipeit_payload: dict) -> None:
    obs = parse_snipeit_hardware(
        snipeit_payload["hardware"],
        mac_custom_field="MAC Address",
    )
    assert len(obs) == 2
    asset = obs[0]
    assert asset.source == "snipeit"
    assert asset.fields["serial"] == "C02SNIPEIT1"
    assert asset.people[0].email == "rahul@example.com"
    assert asset.macs == ["AA:BB:CC:DD:EE:01"]
