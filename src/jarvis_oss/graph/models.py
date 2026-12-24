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
        "radio_id",
        "firmware",
    }
)

# Display-only facts that are never merge keys and never compared across sources.
NON_CONFLICT_FIELDS = frozenset({"radio_local_id"})


def _parse_int(value: object, *, base: int = 10) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    text = str(value).strip().lower()
    if not text:
        return None
    try:
        if text.startswith("0x"):
            return int(text[2:], 16)
        return int(text, base)
    except ValueError:
        return None


def _hex_only(value: object) -> str:
    return "".join(ch for ch in str(value or "").lower() if ch in "0123456789abcdef")


def normalize_eui64(value: object) -> str | None:
    text = str(value or "").strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    hex_only = _hex_only(text)
    if len(hex_only) != 16 or hex_only in {"0" * 16, "f" * 16}:
        return None
    return ":".join(hex_only[i : i + 2] for i in range(0, 16, 2))


def normalize_radio_id(protocol: str, **parts: object) -> str | None:
    """Return a globally scoped radio id, or None when a scope part is missing.

    zigbee: eui64 (16 hex digits), optional coordinators (EUI-64s to reject)
    matter: fabric_id + node_id (hex)
    zwave: home_id (nonzero 32-bit) + node_id
    """
    proto = (protocol or "").strip().lower()
    if proto == "zigbee":
        eui = normalize_eui64(parts.get("eui64"))
        if eui is None:
            return None
        coordinators = {normalize_eui64(c) for c in (parts.get("coordinators") or [])}  # type: ignore[union-attr]
        if eui in coordinators:
            return None
        return f"zigbee:{eui}"
    if proto == "matter":
        fabric = _parse_int(parts.get("fabric_id"), base=16)
        node = _parse_int(parts.get("node_id"), base=16)
        if not fabric or not node or fabric < 0 or node < 0:
            return None
        return f"matter:{fabric:x}:{node:x}"
    if proto == "zwave":
        home = _parse_int(parts.get("home_id"), base=int(parts.get("home_base") or 10))  # type: ignore[arg-type]
        node = _parse_int(parts.get("node_id"))
        if not home or home > 0xFFFFFFFF or home < 0:
            return None
        if not node or node < 1 or node > 4000:
            return None
        return f"zwave:{home:08x}:{node}"
    return None


def radio_local_id(protocol: str, local_id: object) -> str | None:
    text = str(local_id if local_id is not None else "").strip().lower()
    if not text:
        return None
    return f"{(protocol or '').strip().lower()}:node:{text}"


def normalize_zwave_fingerprint(manufacturer: object, product_type: object, product_id: object, *, base: int) -> str | None:
    values = [_parse_int(v, base=base) for v in (manufacturer, product_type, product_id)]
    if any(v is None for v in values):
        return None
    return ":".join(f"0x{v:04x}" for v in values)  # type: ignore[str-format]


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
    # "any": Fragment 3 email resolution. "verified_only": join only a Person whose email an
    # IdP verified; never create an email Person (sources whose email is free text).
    email_join: str = "any"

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


# Fragment 4: Device Automation models

PRESENCE_DOMAINS = frozenset({"person", "device_tracker", "zone"})
DEFAULT_HISTORY_DOMAINS = (
    "binary_sensor",
    "lock",
    "cover",
    "alarm_control_panel",
    "climate",
    "switch",
    "light",
    "update",
)


@dataclass
class AutomationHub:
    key: str  # {source}:{instance}
    source: str
    instance: str
    url: str | None = None
    name: str | None = None
    last_seen: datetime = field(default_factory=utcnow)
    stale: bool = False


@dataclass
class Area:
    key: str  # {source}:{instance}:{area_id}
    source: str
    hub_key: str
    area_id: str
    name: str | None = None
    stale: bool = False


@dataclass
class Entity:
    key: str  # {source}:{instance}:{entity_id_or_item}
    source: str
    hub_key: str
    entity_id: str
    domain: str
    name: str | None = None
    device_class: str | None = None
    unit: str | None = None
    state: str | None = None
    last_changed: datetime | None = None
    available: bool = True
    last_seen: datetime = field(default_factory=utcnow)
    stale: bool = False
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class Automation:
    key: str  # {source}:{instance}:{automation_id}
    source: str
    hub_key: str
    automation_id: str
    name: str | None = None
    enabled: bool = True
    mode: str | None = None
    unresolved_refs: int = 0
    last_seen: datetime = field(default_factory=utcnow)
    stale: bool = False
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class StateChange:
    uid: str  # {entity_key}@{last_changed_iso}
    entity_key: str
    source: str
    from_state: str | None
    to_state: str | None
    at: datetime


@dataclass
class AutomationEdge:
    # HAS_ENTITY | MANAGED_BY | IN_AREA | IN_HUB | DEFINED_IN | TRIGGERED_BY | READS | ACTS_ON | CHANGED | RUNS_ON
    kind: str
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
class AutomationScore:
    asset_uid: str
    score: int
    reasons: list[str]
    computed_at: datetime


@dataclass
class AreaRef:
    area_id: str
    name: str | None = None


@dataclass
class EntityRef:
    entity_id: str
    domain: str
    device_id: str | None = None
    name: str | None = None
    device_class: str | None = None
    unit: str | None = None
    state: str | None = None
    last_changed: datetime | None = None
    available: bool = True
    attributes: dict[str, Any] = field(default_factory=dict)  # allowlisted only


@dataclass
class AutomationRef:
    automation_id: str
    name: str | None = None
    enabled: bool = True
    mode: str | None = None
    triggers: list[str] = field(default_factory=list)  # full entity keys
    reads: list[str] = field(default_factory=list)
    acts_on: list[str] = field(default_factory=list)
    unresolved_refs: int = 0
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class AutomationSnapshot:
    """One read-only sync of a hub. Devices are Fragment 1 observations."""

    source: str
    instance: str
    observed_at: datetime = field(default_factory=utcnow)
    url: str | None = None
    name: str | None = None
    devices: list[Observation] = field(default_factory=list)
    device_areas: dict[str, str] = field(default_factory=dict)  # device source_id -> area_id
    areas: list[AreaRef] = field(default_factory=list)
    entities: list[EntityRef] = field(default_factory=list)
    automations: list[AutomationRef] = field(default_factory=list)
    asserts_devices: bool = True

    @property
    def hub_key(self) -> str:
        return f"{self.source}:{self.instance}"

    def entity_key(self, entity_id: str) -> str:
        return f"{self.source}:{self.instance}:{entity_id}"


@dataclass
class StateChangeRecord:
    source: str
    instance: str
    entity_id: str
    domain: str
    at: datetime
    to_state: str | None
    from_state: str | None = None

    @property
    def entity_key(self) -> str:
        return f"{self.source}:{self.instance}:{self.entity_id}"

    @property
    def record_id(self) -> str:
        return f"{self.entity_key}@{ensure_aware(self.at).isoformat()}"


@dataclass
class AutomationChangeSet:
    hubs: list[AutomationHub] = field(default_factory=list)
    areas: list[Area] = field(default_factory=list)
    entities: list[Entity] = field(default_factory=list)
    automations: list[Automation] = field(default_factory=list)
    edges: list[AutomationEdge] = field(default_factory=list)
    state_changes: list[StateChange] = field(default_factory=list)
    pruned_state_changes: list[str] = field(default_factory=list)
    applied: list[AppliedRecord] = field(default_factory=list)
    scores: list[AutomationScore] = field(default_factory=list)
    touched_asset_uids: set[str] = field(default_factory=set)


# Fragment 5: Data domain models


@dataclass
class DataStore:
    key: str  # {source}:{instance}:{volume_or_repo}
    source: str
    instance: str
    name: str | None = None
    kind: str = "volume"  # volume | repository
    host: str | None = None  # literal hostname used for the exact-hostname HOSTED_BY join
    encrypted: bool | None = None
    last_seen: datetime = field(default_factory=utcnow)
    stale: bool = False
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class Dataset:
    key: str  # {source}:{instance}:{share}
    source: str
    store_key: str | None = None
    name: str | None = None
    path: str | None = None  # top-level path only
    public: bool = False
    encrypted: bool | None = None
    last_seen: datetime = field(default_factory=utcnow)
    stale: bool = False
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class BackupJob:
    key: str  # {source}:{instance}:{job_id}
    source: str
    instance: str
    name: str | None = None
    host: str | None = None
    paths: list[str] = field(default_factory=list)
    status: str = "unknown"  # ok | failed | unknown
    last_success_at: datetime | None = None
    last_snapshot_at: datetime | None = None
    first_snapshot_at: datetime | None = None
    snapshot_count: int = 0
    last_seen: datetime = field(default_factory=utcnow)
    stale: bool = False
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class DataEdge:
    kind: str  # STORED_ON | HOSTED_BY | BACKS_UP | WRITES_TO | CAN_READ | CAN_WRITE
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
class DataScore:
    asset_uid: str
    score: int
    reasons: list[str]
    computed_at: datetime


@dataclass
class PrincipalRef:
    kind: str  # user | group | public
    principal_id: str


@dataclass
class DataStoreRef:
    store_id: str
    name: str | None = None
    kind: str = "volume"
    encrypted: bool | None = None
    host: str | None = None  # literal hostname; joined to an Asset only on an exact match
    local: bool = False  # physically on the snapshot's own device (NAS volume, attached USB target)


@dataclass
class DatasetRef:
    dataset_id: str
    name: str | None = None
    store_id: str | None = None
    path: str | None = None
    public: bool = False
    encrypted: bool | None = None
    readers: list[PrincipalRef] = field(default_factory=list)
    writers: list[PrincipalRef] = field(default_factory=list)


@dataclass
class BackupJobRef:
    job_id: str
    name: str | None = None
    host: str | None = None  # hostname of the machine being backed up
    paths: list[str] = field(default_factory=list)
    dataset_ids: list[str] = field(default_factory=list)  # local datasets this job backs up
    store_id: str | None = None  # repository DataStore it writes to
    status: str = "unknown"
    last_success_at: datetime | None = None
    last_snapshot_at: datetime | None = None
    first_snapshot_at: datetime | None = None
    snapshot_count: int = 0


@dataclass
class DataSnapshot:
    """One read-only sync of a data source. The host is a Fragment 1 observation."""

    source: str
    instance: str
    observed_at: datetime = field(default_factory=utcnow)
    host_observation: Observation | None = None
    identities: list[IdentityObservation] = field(default_factory=list)
    stores: list[DataStoreRef] = field(default_factory=list)
    datasets: list[DatasetRef] = field(default_factory=list)
    jobs: list[BackupJobRef] = field(default_factory=list)

    def key(self, local_id: str) -> str:
        return f"{self.source}:{self.instance}:{local_id}"


@dataclass
class DataChangeSet:
    stores: list[DataStore] = field(default_factory=list)
    datasets: list[Dataset] = field(default_factory=list)
    jobs: list[BackupJob] = field(default_factory=list)
    edges: list[DataEdge] = field(default_factory=list)
    scores: list[DataScore] = field(default_factory=list)
    touched_asset_uids: set[str] = field(default_factory=set)
