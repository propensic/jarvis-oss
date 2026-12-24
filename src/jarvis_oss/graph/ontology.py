"""Fragment 5 ontology — the single source of truth for labels, keys, domains, and relationships.

Every node label and relationship type the graph may hold is declared here. The Cypher
dialects generate constraints from it, the projection refuses anything undeclared, the
sync loaders iterate it, and the query engine only traverses relationships marked
traversable.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

DOMAINS = ("Person", "Identity", "Device", "Application", "Network", "Data")

# Secondary labels are suffixed so they never collide with a primary label (Application, Person).
DOMAIN_LABELS = {domain: f"{domain}Domain" for domain in DOMAINS}

ASSERTED = "asserted"


@dataclass(frozen=True)
class NodeType:
    label: str
    key: str
    domain: str | None = None
    internal: bool = False
    display: tuple[str, ...] = ()

    @property
    def domain_label(self) -> str | None:
        if self.internal or not self.domain:
            return None
        return DOMAIN_LABELS[self.domain]


@dataclass(frozen=True)
class RelType:
    type: str
    pairs: tuple[tuple[str, str], ...]
    traversable: bool = False
    default_evidence: str = ASSERTED
    allowed_evidence: tuple[str, ...] = (ASSERTED,)
    reads: str = ""
    ident: tuple[str, ...] = ("source",)
    structural: bool = False

    def allows(self, src: str, dst: str) -> bool:
        return (src, dst) in self.pairs


NODE_TYPES: tuple[NodeType, ...] = (
    # Device
    NodeType("Asset", "uid", "Device", display=("display_name",)),
    NodeType("AssetSource", "key", "Device", internal=True),
    NodeType("Entity", "key", "Device", display=("name", "domain", "state")),
    NodeType("AutomationHub", "key", "Device", display=("name", "url")),
    NodeType("Area", "key", "Device", display=("name",)),
    NodeType("StateChange", "uid", "Device", internal=True),
    # Person
    NodeType("Person", "key", "Person", display=("display_name",)),
    # Identity
    NodeType("Account", "key", "Identity", display=("account_id", "provider", "is_federated")),
    NodeType("Directory", "key", "Identity", display=("name",)),
    NodeType("IdentityGroup", "key", "Identity", display=("name",)),
    # Application
    NodeType("Application", "key", "Application", display=("name", "version")),
    NodeType("IdentityApp", "key", "Application", display=("name", "url", "enabled")),
    NodeType("Automation", "key", "Application", display=("name", "enabled")),
    NodeType("Service", "key", "Application", display=("port", "proto", "product")),
    # Network
    NodeType("IpAddress", "value", "Network"),
    NodeType("NetworkSegment", "name", "Network"),
    NodeType("DnsName", "value", "Network"),
    NodeType("RiskSignal", "uid", "Network", display=("title", "severity", "status")),
    NodeType("SignalOccurrence", "uid", "Network", internal=True),
    # Data
    NodeType("DataStore", "key", "Data", display=("name", "kind", "encrypted")),
    NodeType("Dataset", "key", "Data", display=("name", "path", "public", "encrypted")),
    NodeType("BackupJob", "key", "Data", display=("name", "status", "last_success_at")),
    # Internal bookkeeping
    NodeType("Assertion", "uid", internal=True),
    NodeType("RiskScore", "asset_uid", internal=True),
    NodeType("SentinelScore", "asset_uid", internal=True),
    NodeType("IdentityScore", "person_key", internal=True),
    NodeType("AutomationScore", "asset_uid", internal=True),
    NodeType("DataScore", "asset_uid", internal=True),
    NodeType("AppliedRecord", "id", internal=True),
    NodeType("IngestCheckpoint", "key", internal=True),
    NodeType("Unattributed", "key", internal=True),
)

# Never projected from memory; managed by the sync layer only.
META_NODE_TYPES: tuple[NodeType, ...] = (
    NodeType("GraphMeta", "id", internal=True),
    NodeType("Tombstone", "uid", internal=True),
)

_DERIVED_HOST = "derived:exact_hostname"
_DERIVED_IP = "derived:ip_attribution"

REL_TYPES: tuple[RelType, ...] = (
    # Fragment 1 provenance (structural: implied by node rows, never traversed)
    RelType("DESCRIBES", (("AssetSource", "Asset"),), structural=True, ident=()),
    RelType("ABOUT", (("Assertion", "Asset"), ("Assertion", "Person"), ("Assertion", "Account")), structural=True, ident=()),
    RelType("ASSERTS", (("AssetSource", "Assertion"),), structural=True, ident=()),
    RelType(
        "CONFLICTS_WITH",
        (("Assertion", "Assertion"),),
        default_evidence="derived:normalized_compare",
        allowed_evidence=("derived:normalized_compare",),
        ident=(),
    ),
    RelType(
        "POSSIBLE_DUPLICATE",
        (("Asset", "Asset"), ("Person", "Person")),
        default_evidence="derived:strong_key_clash",
        allowed_evidence=("derived:strong_key_clash",),
        ident=(),
    ),
    RelType("HAS_IP", (("Asset", "IpAddress"),), traversable=True, ident=("source", "first_seen"), reads="has address"),
    RelType("IN_SEGMENT", (("Asset", "NetworkSegment"),), traversable=True, reads="is in segment"),
    RelType("ASSIGNED_TO", (("Asset", "Person"),), traversable=True, reads="is owned by"),
    RelType("RUNS_APP", (("Asset", "Application"),), traversable=True, reads="runs"),
    RelType("EXPOSES", (("Asset", "Service"),), traversable=True, reads="exposes"),
    RelType("HAS_RISK", (("Asset", "RiskScore"),), structural=True, ident=()),
    # Fragment 2
    RelType(
        "COMM_WITH",
        (("Asset", "Asset"), ("Asset", "IpAddress")),
        traversable=True,
        default_evidence=_DERIVED_IP,
        allowed_evidence=(_DERIVED_IP,),
        ident=("source", "proto", "service", "dst_port"),
        reads="talks to",
    ),
    RelType(
        "QUERIED",
        (("Asset", "DnsName"),),
        traversable=True,
        default_evidence=_DERIVED_IP,
        allowed_evidence=(_DERIVED_IP,),
        reads="resolved",
    ),
    RelType(
        "HAS_SIGNAL",
        (("Asset", "RiskSignal"),),
        traversable=True,
        default_evidence=_DERIVED_IP,
        allowed_evidence=(_DERIVED_IP, ASSERTED),
        structural=True,
        ident=(),
        reads="has signal",
    ),
    RelType("HAS_OCCURRENCE", (("RiskSignal", "SignalOccurrence"),), structural=True, ident=()),
    RelType("HAS_SENTINEL", (("Asset", "SentinelScore"),), structural=True, ident=()),
    # Fragment 3
    RelType("IN_DIRECTORY", (("Account", "Directory"),), traversable=True, reads="belongs to directory"),
    RelType(
        "HAS_ACCOUNT",
        (("Person", "Account"),),
        traversable=True,
        default_evidence="derived:person_resolution",
        allowed_evidence=(
            "derived:person_resolution",
            "derived:verified_email",
            "derived:unverified_email",
            "derived:account_identity",
        ),
        reads="has account",
    ),
    RelType("FEDERATED_AS", (("Account", "Account"),), traversable=True, reads="is federated as"),
    RelType("MEMBER_OF", (("Account", "IdentityGroup"),), traversable=True, reads="is member of"),
    RelType("CAN_ACCESS", (("Account", "IdentityApp"),), traversable=True, reads="can access"),
    RelType(
        "HOSTED_BY",
        (("IdentityApp", "Asset"), ("DataStore", "Asset")),
        traversable=True,
        default_evidence=_DERIVED_HOST,
        allowed_evidence=(_DERIVED_HOST, ASSERTED),
        reads="is hosted by",
    ),
    RelType("HAS_IDENTITY_SCORE", (("Person", "IdentityScore"),), structural=True, ident=()),
    # Fragment 4
    RelType("HAS_ENTITY", (("Asset", "Entity"),), traversable=True, reads="has entity"),
    RelType("MANAGED_BY", (("Entity", "AutomationHub"),), traversable=True, reads="is managed by"),
    RelType("IN_AREA", (("Asset", "Area"),), traversable=True, reads="is in area"),
    RelType("IN_HUB", (("Area", "AutomationHub"),), traversable=True, reads="is in hub"),
    RelType("DEFINED_IN", (("Automation", "AutomationHub"),), traversable=True, reads="is defined in"),
    RelType("TRIGGERED_BY", (("Automation", "Entity"),), traversable=True, reads="is triggered by"),
    RelType("READS", (("Automation", "Entity"),), traversable=True, reads="reads"),
    RelType("ACTS_ON", (("Automation", "Entity"),), traversable=True, reads="acts on"),
    RelType("CHANGED", (("Entity", "StateChange"),), reads="changed"),
    RelType(
        "RUNS_ON",
        (("AutomationHub", "Asset"),),
        traversable=True,
        default_evidence=_DERIVED_HOST,
        allowed_evidence=(_DERIVED_HOST,),
        reads="runs on",
    ),
    RelType("HAS_AUTOMATION_SCORE", (("Asset", "AutomationScore"),), structural=True, ident=()),
    # Fragment 5 data
    RelType("STORED_ON", (("Dataset", "DataStore"),), traversable=True, reads="is stored on"),
    RelType(
        "BACKS_UP",
        (("BackupJob", "Asset"), ("BackupJob", "Dataset")),
        traversable=True,
        allowed_evidence=(ASSERTED, _DERIVED_HOST),
        reads="backs up",
    ),
    RelType("WRITES_TO", (("BackupJob", "DataStore"),), traversable=True, reads="writes to"),
    RelType("CAN_READ", (("Account", "Dataset"), ("IdentityGroup", "Dataset")), traversable=True, reads="can read"),
    RelType("CAN_WRITE", (("Account", "Dataset"), ("IdentityGroup", "Dataset")), traversable=True, reads="can write"),
    RelType("HAS_DATA_SCORE", (("Asset", "DataScore"),), structural=True, ident=()),
)

NODES: dict[str, NodeType] = {n.label: n for n in NODE_TYPES}
META_NODES: dict[str, NodeType] = {n.label: n for n in META_NODE_TYPES}
RELS: dict[str, RelType] = {r.type: r for r in REL_TYPES}
TRAVERSABLE: frozenset[str] = frozenset(r.type for r in REL_TYPES if r.traversable)

# Identity and automation edge kinds map onto endpoints declared above.
IDENTITY_EDGE_ENDPOINTS = {
    "IN_DIRECTORY": ("Account", "Directory"),
    "HAS_ACCOUNT": ("Person", "Account"),
    "FEDERATED_AS": ("Account", "Account"),
    "MEMBER_OF": ("Account", "IdentityGroup"),
    "CAN_ACCESS": ("Account", "IdentityApp"),
    "HOSTED_BY": ("IdentityApp", "Asset"),
}
AUTOMATION_EDGE_ENDPOINTS = {
    "HAS_ENTITY": ("Asset", "Entity"),
    "MANAGED_BY": ("Entity", "AutomationHub"),
    "IN_AREA": ("Asset", "Area"),
    "IN_HUB": ("Area", "AutomationHub"),
    "DEFINED_IN": ("Automation", "AutomationHub"),
    "TRIGGERED_BY": ("Automation", "Entity"),
    "READS": ("Automation", "Entity"),
    "ACTS_ON": ("Automation", "Entity"),
    "CHANGED": ("Entity", "StateChange"),
    "RUNS_ON": ("AutomationHub", "Asset"),
}
ASSET_EDGE_TARGETS = {
    "HAS_IP": "IpAddress",
    "IN_SEGMENT": "NetworkSegment",
    "ASSIGNED_TO": "Person",
    "RUNS_APP": "Application",
    "EXPOSES": "Service",
}
DATA_EDGE_KINDS = ("STORED_ON", "HOSTED_BY", "BACKS_UP", "WRITES_TO", "CAN_READ", "CAN_WRITE")


def node_type(label: str) -> NodeType:
    found = NODES.get(label) or META_NODES.get(label)
    if found is None:
        raise KeyError(f"label not in ontology: {label}")
    return found


def rel_type(type_: str) -> RelType:
    found = RELS.get(type_)
    if found is None:
        raise KeyError(f"relationship type not in ontology: {type_}")
    return found


def evidence_for(type_: str, meta: dict | None) -> str:
    spec = rel_type(type_)
    value = (meta or {}).get("evidence") or spec.default_evidence
    if value not in spec.allowed_evidence:
        raise ValueError(f"evidence {value!r} not allowed on {type_}")
    return value


def schema_version() -> str:
    """Stable hash of the ontology; a change invalidates every cache."""
    payload = {
        "nodes": [(n.label, n.key, n.domain, n.internal) for n in NODE_TYPES + META_NODE_TYPES],
        "rels": [(r.type, r.pairs, r.ident, r.structural) for r in REL_TYPES],
        "format": 1,
    }
    raw = json.dumps(payload, sort_keys=True, default=list).encode()
    return hashlib.sha256(raw).hexdigest()[:16]
