"""Core graph and observation models for Fragments 1 and 2."""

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

    def interval_first_seen(self) -> datetime:
        raw = self.meta.get("first_seen")
        if isinstance(raw, datetime):
            return raw
        if isinstance(raw, str) and raw:
            return datetime.fromisoformat(raw)
        return self.observed_at

    def interval_last_seen(self) -> datetime:
        raw = self.meta.get("last_seen")
        if isinstance(raw, datetime):
            return raw
        if isinstance(raw, str) and raw:
            return datetime.fromisoformat(raw)
        return self.observed_at

    def interval_closed_at(self) -> datetime | None:
        raw = self.meta.get("closed_at")
        if raw in (None, "", False):
            return None
        if isinstance(raw, datetime):
            return raw
        if isinstance(raw, str):
            return datetime.fromisoformat(raw)
        return None

    def observing_mac(self) -> str | None:
        return normalize_mac(self.meta.get("mac"))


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
    merged_into: str | None = None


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
    sentinels: list[tuple[str, "SentinelScore"]] = field(default_factory=list)
    touched_asset_uids: set[str] = field(default_factory=set)


def ensure_aware(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def parse_event_time(value: Any) -> datetime:
    if isinstance(value, datetime):
        return ensure_aware(value)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    if isinstance(value, str) and value:
        text = value.strip()
        try:
            return ensure_aware(datetime.fromisoformat(text.replace("Z", "+00:00")))
        except ValueError:
            return datetime.fromtimestamp(float(text), tz=timezone.utc)
    return utcnow()


def dt_meta(value: datetime | None) -> str | None:
    if value is None:
        return None
    return ensure_aware(value).isoformat()


@dataclass
class HostSighting:
    source: str
    record_id: str
    observed_at: datetime
    ip: str | None = None
    mac: str | None = None
    hostname: str | None = None
    source_id: str | None = None
    os: str | None = None


@dataclass
class FlowRecord:
    source: str
    record_id: str
    observed_at: datetime
    src_ip: str
    dst_ip: str
    proto: str = "tcp"
    src_port: int | None = None
    dst_port: int | None = None
    service: str | None = None
    bytes_orig: int = 0
    bytes_resp: int = 0
    src_mac: str | None = None
    dst_mac: str | None = None
    evidence_id: str | None = None


@dataclass
class DnsRecord:
    source: str
    record_id: str
    observed_at: datetime
    src_ip: str
    name: str
    src_mac: str | None = None


@dataclass
class SignalRecord:
    source: str
    record_id: str
    signal_id: str
    observed_at: datetime
    status: str = "open"  # open | resolved
    severity: str | None = None
    title: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    src_mac: str | None = None
    host_id: str | None = None
    high_severity: bool = False
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class CommWith:
    src_uid: str
    dst_key: str
    dst_kind: str  # asset | ip
    proto: str
    service: str
    dst_port: int
    source: str
    conn_count: int
    bytes_orig: int
    bytes_resp: int
    first_seen: datetime
    last_seen: datetime
    evidence: list[str] = field(default_factory=list)

    @property
    def key(self) -> tuple:
        return (
            self.src_uid,
            self.dst_key,
            self.dst_kind,
            self.proto,
            self.service,
            self.dst_port,
            self.source,
        )


@dataclass
class QueriedName:
    asset_uid: str
    name: str
    source: str
    count: int
    first_seen: datetime
    last_seen: datetime

    @property
    def key(self) -> tuple:
        return (self.asset_uid, self.name, self.source)


@dataclass
class RiskSignal:
    uid: str
    source: str
    status: str
    opened_at: datetime
    last_seen: datetime
    title: str | None = None
    severity: str | None = None
    high_severity: bool = False
    resolved_at: datetime | None = None
    expired_at: datetime | None = None
    asset_uid: str | None = None
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class SignalOccurrence:
    uid: str
    signal_uid: str
    source: str
    status: str
    observed_at: datetime
    title: str | None = None
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class SentinelScore:
    score: int
    reasons: list[str]
    computed_at: datetime


@dataclass
class AppliedRecord:
    id: str
    source: str
    event_time: datetime


@dataclass
class IngestCheckpoint:
    source: str
    stream: str
    path: str | None = None
    inode: int | None = None
    offset: int | None = None
    last_event_ts: datetime | None = None
    cursor: str | None = None
    last_id: str | None = None

    @property
    def key(self) -> str:
        return f"{self.source}:{self.stream}"


@dataclass
class Unattributed:
    record_id: str
    ip: str
    reason: str
    observed_at: datetime
    source: str


DEFAULT_HOME_CIDRS = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",
)


# Fragment 3: Identity Graph models


@dataclass
class Directory:
    key: str
    source: str
    name: str | None = None


@dataclass
class Person:
    key: str
    display_name: str | None = None
    merged_into: str | None = None
    created_at: datetime = field(default_factory=utcnow)


@dataclass
class Account:
    key: str
    source: str
    directory_key: str | None = None
    account_id: str = ""
    is_federated: bool = False
    provider: str | None = None
    last_seen: datetime = field(default_factory=utcnow)
    stale: bool = False


@dataclass
class IdentityGroup:
    key: str
    source: str
    directory_key: str
    name: str


@dataclass
class IdentityApp:
    key: str
    source: str
    directory_key: str
    name: str
    url: str | None = None
    access_model: str = "restricted"  # restricted | open
    enabled: bool = True


@dataclass
class IdentityEdge:
    kind: str  # IN_DIRECTORY | HAS_ACCOUNT | FEDERATED_AS | MEMBER_OF | CAN_ACCESS | HOSTED_BY
    src_key: str
    dst_key: str
    source: str
    observed_at: datetime
    stale: bool = False
    meta: dict[str, Any] = field(default_factory=dict)

    @property
    def key(self) -> tuple[str, str, str, str]:
        return (self.kind, self.src_key, self.dst_key, self.source)


@dataclass
class IdentityScore:
    person_key: str
    score: int
    reasons: list[str]
    computed_at: datetime


@dataclass
class FederatedLinkRef:
    provider: str
    external_id: str
    external_username: str | None = None


@dataclass
class IdentityGroupRef:
    group_id: str
    name: str


@dataclass
class IdentityAppRef:
    app_id: str
    name: str
    url: str | None = None
    access_model: str = "restricted"
    enabled: bool = True


@dataclass
class IdentityObservation:
    """Normalized identity facts emitted by one IdP source for one account."""

    source: str
    directory: str
    account_id: str
    observed_at: datetime = field(default_factory=utcnow)
    username: str | None = None
    display_name: str | None = None
    email: str | None = None
    email_verified: bool | None = None
    enabled: bool = True
    mfa_factors: list[str] = field(default_factory=list)
    groups: list[IdentityGroupRef] = field(default_factory=list)
    federated_links: list[FederatedLinkRef] = field(default_factory=list)
    granted_apps: list[IdentityAppRef] = field(default_factory=list)
    directory_apps: list[IdentityAppRef] = field(default_factory=list)

    @property
    def directory_key(self) -> str:
        return f"{self.source}:{self.directory}"

    @property
    def account_key(self) -> str:
        return f"{self.source}:{self.directory}:{self.account_id}"


@dataclass
class IdentityChangeSet:
    directories: list[Directory] = field(default_factory=list)
    people: list[Person] = field(default_factory=list)
    accounts: list[Account] = field(default_factory=list)
    groups: list[IdentityGroup] = field(default_factory=list)
    apps: list[IdentityApp] = field(default_factory=list)
    assertions: list[tuple[str, Assertion]] = field(default_factory=list)  # ("person"|"account", Assertion)
    edges: list[IdentityEdge] = field(default_factory=list)
    conflicts: list[tuple[str, ConflictPair]] = field(default_factory=list)  # (target_key, ConflictPair)
    possible_duplicates: list[tuple[str, str]] = field(default_factory=list)
    scores: list[IdentityScore] = field(default_factory=list)
    touched_person_keys: set[str] = field(default_factory=set)
    touched_account_keys: set[str] = field(default_factory=set)
