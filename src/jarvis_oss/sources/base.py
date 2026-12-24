"""Discovery source protocol and shared config helpers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Iterator

from jarvis_oss.graph.models import (
    AutomationRef,
    AutomationSnapshot,
    DataSnapshot,
    StateChangeRecord,
    DnsRecord,
    FlowRecord,
    HostSighting,
    IdentityObservation,
    Observation,
    SignalRecord,
)

VisibilityRecord = HostSighting | FlowRecord | DnsRecord | SignalRecord


@dataclass
class SourceConfig:
    name: str
    enabled: bool = True
    options: dict[str, Any] = field(default_factory=dict)


class DiscoverySource(ABC):
    name: str

    def __init__(self, config: SourceConfig) -> None:
        self.config = config

    @abstractmethod
    def discover(self) -> Iterator[Observation]:
        """Yield normalized observations. Must not write to the graph."""


class VisibilitySource(ABC):
    name: str

    def __init__(self, config: SourceConfig) -> None:
        self.config = config

    @abstractmethod
    def observe(self) -> Iterator[VisibilityRecord]:
        """Yield normalized visibility records. Must not write to the graph."""


class IdentitySource(ABC):
    name: str

    def __init__(self, config: SourceConfig) -> None:
        self.config = config

    @abstractmethod
    def identify(self) -> Iterator[IdentityObservation]:
        """Yield normalized identity observations. Must not write to the graph."""


class AutomationSource(ABC):
    """Read-only automation hub. Never calls services, sends commands, or deploys flows."""

    name: str

    def __init__(self, config: SourceConfig) -> None:
        self.config = config
        self._snapshot: AutomationSnapshot | None = None

    @property
    def instance(self) -> str:
        return str(self.config.options.get("instance") or "home")

    @property
    def include_presence(self) -> bool:
        return bool(self.config.options.get("include_presence", False))

    @abstractmethod
    def load_snapshot(self) -> AutomationSnapshot:
        """Read devices, entities, areas, and automations. Must not write to the graph."""

    def snapshot(self) -> AutomationSnapshot:
        if self._snapshot is None:
            self._snapshot = self.load_snapshot()
        return self._snapshot

    def discover_devices(self) -> list[Observation]:
        return list(self.snapshot().devices)

    def automations(self) -> list[AutomationRef]:
        return list(self.snapshot().automations)

    def history(self, since: datetime, until: datetime) -> list[StateChangeRecord]:
        """Bounded state-change history. Sources without history return nothing."""
        return []

    def reference_time(self) -> datetime | None:
        """Recorded dumps report their own observed_at so fixture runs are deterministic."""
        return None


class DataSource(ABC):
    """Read-only data/backup source. Never lists files, reads contents, or changes settings."""

    name: str

    def __init__(self, config: SourceConfig) -> None:
        self.config = config

    @property
    def instance(self) -> str:
        return str(self.config.options.get("instance") or "home")

    @abstractmethod
    def snapshot(self) -> DataSnapshot:
        """Read stores, datasets, ACLs, and backup jobs. Must not write to the graph."""
