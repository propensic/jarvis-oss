from __future__ import annotations

import pytest

from jarvis_oss.sources.base import SourceConfig
from jarvis_oss.sources.nmap import NmapSource


def test_missing_nmap_binary_has_clear_error() -> None:
    source = NmapSource(
        SourceConfig(
            name="nmap",
            options={
                "target": "127.0.0.1",
                "force_live": True,
                "nmap_bin": "nmap-not-installed-xyz",
            },
        )
    )
    with pytest.raises(RuntimeError, match="nmap binary not found"):
        list(source.discover())


def test_xml_path_works_without_nmap() -> None:
    source = NmapSource(
        SourceConfig(
            name="nmap",
            options={"xml_path": "tests/fixtures/nmap_sample.xml"},
        )
    )
    observations = list(source.discover())
    assert len(observations) == 2
