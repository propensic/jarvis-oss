from __future__ import annotations

import os
from pathlib import Path

from jarvis_oss.config import expand_env, load_sources_config


def test_expand_env(monkeypatch) -> None:
    monkeypatch.setenv("DEMO_TOKEN", "secret")
    assert expand_env({"token": "${DEMO_TOKEN}"}) == {"token": "secret"}


def test_load_sources_example(tmp_path: Path, monkeypatch) -> None:
    example = Path(__file__).resolve().parents[1] / "config" / "sources.example.yaml"
    configs = load_sources_config(example)
    assert configs["nmap"].enabled is True
    assert configs["nmap"].options["xml_path"] == "tests/fixtures/nmap_sample.xml"
    assert configs["netbox"].enabled is False
    assert configs["zeek"].enabled is True
    assert configs["zeek"].options["log_dir"] == "tests/fixtures/zeek"
