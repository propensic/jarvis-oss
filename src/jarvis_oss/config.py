"""Load sources YAML with ${ENV} expansion."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

import yaml

from jarvis_oss.sources.base import SourceConfig

_ENV_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def expand_env(value: Any) -> Any:
    if isinstance(value, str):
        def repl(match: re.Match[str]) -> str:
            key = match.group(1)
            return os.environ.get(key, "")

        return _ENV_PATTERN.sub(repl, value)
    if isinstance(value, list):
        return [expand_env(v) for v in value]
    if isinstance(value, dict):
        return {k: expand_env(v) for k, v in value.items()}
    return value


def load_sources_config(path: str | Path) -> dict[str, SourceConfig]:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    raw = expand_env(raw)
    graph = raw.get("graph") or {}
    sources_raw = raw.get("sources") or {}
    configs: dict[str, SourceConfig] = {}
    for name, body in sources_raw.items():
        body = body or {}
        enabled = bool(body.get("enabled", True))
        options = {k: v for k, v in body.items() if k != "enabled"}
        configs[name] = SourceConfig(name=name, enabled=enabled, options=options)
    # stash graph settings on a synthetic key via options of a meta config if needed
    configs["__graph__"] = SourceConfig(name="__graph__", enabled=True, options=graph)
    network = raw.get("network") or {}
    configs["__network__"] = SourceConfig(name="__network__", enabled=True, options=network)
    configs["__rag__"] = SourceConfig(name="__rag__", enabled=True, options=raw.get("rag") or {})
    # enabled marks whether a models: section exists at all (absent -> Fragment 6 behavior).
    configs["__models__"] = SourceConfig(name="__models__", enabled="models" in raw, options=raw.get("models") or {})
    return configs


def graph_settings(configs: dict[str, SourceConfig]) -> dict[str, Any]:
    meta = configs.get("__graph__")
    return dict(meta.options) if meta else {}


def network_settings(configs: dict[str, SourceConfig]) -> dict[str, Any]:
    meta = configs.get("__network__")
    return dict(meta.options) if meta else {}


def rag_settings(configs: dict[str, SourceConfig]) -> dict[str, Any]:
    meta = configs.get("__rag__")
    return dict(meta.options) if meta else {}


def models_settings(configs: dict[str, SourceConfig]) -> dict[str, Any] | None:
    """The ``models:`` section, or None when the YAML has no such section."""
    meta = configs.get("__models__")
    return dict(meta.options) if meta and meta.enabled else None
