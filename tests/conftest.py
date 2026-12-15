from __future__ import annotations

import json
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES


@pytest.fixture
def nmap_xml(fixtures_dir: Path) -> str:
    return (fixtures_dir / "nmap_sample.xml").read_text(encoding="utf-8")


@pytest.fixture
def netbox_payload(fixtures_dir: Path) -> dict:
    return json.loads((fixtures_dir / "netbox_devices.json").read_text(encoding="utf-8"))


@pytest.fixture
def openaudit_payload(fixtures_dir: Path) -> dict:
    return json.loads((fixtures_dir / "openaudit_devices.json").read_text(encoding="utf-8"))


@pytest.fixture
def zabbix_payload(fixtures_dir: Path) -> dict:
    return json.loads((fixtures_dir / "zabbix_hosts.json").read_text(encoding="utf-8"))


@pytest.fixture
def glpi_payload(fixtures_dir: Path) -> dict:
    return json.loads((fixtures_dir / "glpi_items.json").read_text(encoding="utf-8"))


@pytest.fixture
def snipeit_payload(fixtures_dir: Path) -> dict:
    return json.loads((fixtures_dir / "snipeit_hardware.json").read_text(encoding="utf-8"))
