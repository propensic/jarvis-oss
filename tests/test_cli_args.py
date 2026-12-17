from __future__ import annotations

import argparse

from jarvis_oss.cli import main


def test_config_after_subcommand(monkeypatch) -> None:
    seen: dict[str, str] = {}

    def fake_discover(args: argparse.Namespace) -> int:
        seen["config"] = args.config
        return 0

    import jarvis_oss.cli as cli_mod

    monkeypatch.setattr(cli_mod, "cmd_discover", fake_discover)
    rc = main(
        [
            "discover",
            "--config",
            "./config/sources.yaml",
            "--source",
            "nmap",
            "--target",
            "192.168.1.0/24",
        ]
    )
    assert rc == 0
    assert seen["config"] == "./config/sources.yaml"


def test_config_before_subcommand(monkeypatch) -> None:
    seen: dict[str, str] = {}

    def fake_list(args: argparse.Namespace) -> int:
        seen["config"] = args.config
        return 0

    import jarvis_oss.cli as cli_mod

    monkeypatch.setattr(cli_mod, "cmd_list", fake_list)
    rc = main(["--config", "./config/sources.yaml", "list"])
    assert rc == 0
    assert seen["config"] == "./config/sources.yaml"
