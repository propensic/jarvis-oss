"""Discovery source protocol and shared config helpers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Iterator

from jarvis_oss.graph.models import (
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
