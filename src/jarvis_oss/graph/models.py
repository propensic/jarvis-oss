"""Core graph and observation models for Fragment 1."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_uid(prefix: str = "asset") -> str:
    return f"{prefix}-{uuid4().hex[:12]}"


PLACEHOLDERS = frozenset(
    {
        "",
        "unknown",
        "none",
        "n/a",
        "na",
        "null",
        "-",
        "00:00:00:00:00:00",
    }
)


def normalize_value(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    if cleaned.lower() in PLACEHOLDERS:
        return None
    return cleaned


def normalize_mac(value: str | None) -> str | None:
    cleaned = normalize_value(value)
    if cleaned is None:
        return None
    hex_only = "".join(ch for ch in cleaned.upper() if ch.isalnum())
    if len(hex_only) != 12 or hex_only == "000000000000":
        return None
    return ":".join(hex_only[i : i + 2] for i in range(0, 12, 2))


def normalize_serial(value: str | None) -> str | None:
    cleaned = normalize_value(value)
    if cleaned is None:
        return None
    return cleaned.upper()


def normalize_key(value: str | None) -> str | None:
    cleaned = normalize_value(value)
    if cleaned is None:
        return None
    return cleaned.casefold()


SCALAR_FIELDS = frozenset(
    {
        "name",
        "kind",
        "serial",
        "asset_tag",
        "manufacturer",
        "model",
        "os",
        "status",
        "site",
        "mac",
    }
)


@dataclass
class PersonRef:
    source_id: str
    name: str | None = None
    email: str | None = None


@dataclass
class ApplicationRef:
    name: str
    version: str | None = None


@dataclass
class ServiceRef:
    port: int
    proto: str = "tcp"
    product: str | None = None
    version: str | None = None


@dataclass
class Observation:
    """Normalized facts emitted by one discovery source for one source-native object."""

    source: str
    source_id: str
    observed_at: datetime = field(default_factory=utcnow)
    fields: dict[str, str] = field(default_factory=dict)
    ips: list[str] = field(default_factory=list)
    macs: list[str] = field(default_factory=list)
    segments: list[str] = field(default_factory=list)
    people: list[PersonRef] = field(default_factory=list)
    applications: list[ApplicationRef] = field(default_factory=list)
    services: list[ServiceRef] = field(default_factory=list)

    @property
    def asset_source_key(self) -> str:
        return f"{self.source}:{self.source_id}"


@dataclass
class Assertion:
    uid: str
    field: str
    value: str
    source: str
    asset_uid: str
    asset_source_key: str
    observed_at: datetime
    stale: bool = False


@dataclass
class AssetSource:
    key: str
    source: str
    source_id: str
    asset_uid: str
    last_seen: datetime
    stale: bool = False


@dataclass
class EdgeFact:
    kind: str  # HAS_IP | IN_SEGMENT | ASSIGNED_TO | RUNS_APP | EXPOSES
    target_key: str
    source: str
    observed_at: datetime
    stale: bool = False
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class RiskScore:
    score: int
    reasons: list[str]
    computed_at: datetime


@dataclass
class Asset:
    uid: str
    created_at: datetime = field(default_factory=utcnow)
    display_name: str | None = None


@dataclass
class ConflictPair:
    left_uid: str
    right_uid: str
    field: str


@dataclass
class ChangeSet:
    assets: list[Asset] = field(default_factory=list)
    asset_sources: list[AssetSource] = field(default_factory=list)
    assertions: list[Assertion] = field(default_factory=list)
    edges: list[tuple[str, EdgeFact]] = field(default_factory=list)  # (asset_uid, edge)
    conflicts: list[ConflictPair] = field(default_factory=list)
    possible_duplicates: list[tuple[str, str]] = field(default_factory=list)
    risks: list[tuple[str, RiskScore]] = field(default_factory=list)
    touched_asset_uids: set[str] = field(default_factory=set)
