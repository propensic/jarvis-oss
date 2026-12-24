"""Impact scenarios with evidence classes: verified vs derived vs inferred.

The graph stores facts only. Every relationship carries ``evidence``: ``asserted`` (a source
said it) or ``derived:<rule>`` (a deterministic JARVIS join). Exposure is never stored: it is
computed here, at query time, by named inference rules.

A finding's ``basis`` is the weakest link on its proof path:

- ``verified``: every edge is asserted and live, and every endpoint is active;
- ``derived``:  at least one edge is ``derived:*`` (and nothing weaker);
- ``inferred``: an inference rule fired, an edge or node is stale (``--include-stale``), or an
  endpoint is inactive (a disabled account). ``weakest_link`` names the step responsible.

Wording is enforced in code: only verified findings may say "has access" / "is backed up";
inferred findings must say "potentially exposed", "possibly accessible", or "possibly
reachable"; nothing ever says "compromised credentials" (sessions and tokens are never stored).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Callable, Iterable

from jarvis_oss.graph.models import ensure_aware, parse_event_time, utcnow
from jarvis_oss.graph.query import EdgeRef, QueryEngine, Subgraph

BASES = ("verified", "derived", "inferred")
GROUP_TITLES = {"verified": "Verified relationships", "derived": "Derived links", "inferred": "Inferred exposure"}
SCENARIOS = ("stolen", "compromised", "account_takeover")
BACKUP_FRESH = timedelta(days=7)

INFERRED_PHRASES = ("potentially exposed", "possibly accessible", "possibly reachable")
VERIFIED_ONLY_PHRASES = ("has access", "is backed up")
FORBIDDEN_PHRASES = ("compromised credential",)


class WordingError(ValueError):
    """A claim's wording does not match its evidence basis."""


def enforce_wording(basis: str, claim: str) -> None:
    text = claim.casefold()
    if any(p in text for p in FORBIDDEN_PHRASES):
        raise WordingError(f"forbidden wording in claim: {claim!r}")
    if basis == "inferred":
        if not any(p in text for p in INFERRED_PHRASES):
            raise WordingError(f"inferred claim must hedge: {claim!r}")
        if any(p in text for p in VERIFIED_ONLY_PHRASES):
            raise WordingError(f"inferred claim uses verified wording: {claim!r}")
    elif basis == "derived":
        if any(p in text for p in VERIFIED_ONLY_PHRASES + INFERRED_PHRASES):
            raise WordingError(f"derived claim must state the join, not certainty or exposure: {claim!r}")
    elif basis == "verified":
        if any(p in text for p in INFERRED_PHRASES):
            raise WordingError(f"verified claim must not hedge: {claim!r}")
    else:
        raise WordingError(f"unknown basis {basis!r}")


@dataclass(frozen=True)
class Rule:
    id: str
    claim: str
    assumptions: tuple[str, ...]
    requires: str
    mitigations: tuple[str, ...] = ()


RULES: dict[str, Rule] = {
    r.id: r
    for r in (
        Rule(
            "owner_session_exposure",
            "the owner's account sessions or credentials may be present on the device",
            ("owners sign in on their assigned devices",),
            "(:Asset)-[:ASSIGNED_TO]->(:Person)-[:HAS_ACCOUNT]->(:Account)",
            ("mfa", "disabled", "federated"),
        ),
        Rule(
            "federated_propagation",
            "an account federated from a possibly exposed account is possibly exposed",
            ("the federated login is usable with the exposed account's session",),
            "(:Account)-[:FEDERATED_AS]->(:Account)",
        ),
        Rule(
            "exposed_credential_data_reach",
            "datasets a possibly exposed account can read or write are possibly accessible",
            ("the exposed account's credentials or session satisfy the share ACL",),
            "(:Account)-[:CAN_READ|CAN_WRITE]->(:Dataset), directly or via [:MEMBER_OF]",
            ("mfa",),
        ),
        Rule(
            "hosted_data_on_device",
            "data stored on the device is possibly accessible to whoever holds it",
            ("local or physical access to the device's storage",),
            "(:Dataset)-[:STORED_ON]->(:DataStore)-[:HOSTED_BY]->(:Asset)",
            ("encrypted",),
        ),
        Rule(
            "public_share_reach",
            "a public share on the device's network segment is possibly reachable from it",
            ("hosts in one segment can reach each other's shares",),
            "(:Asset)-[:IN_SEGMENT]->()<-[:IN_SEGMENT]-(:Asset)<-[:HOSTED_BY]-(:DataStore)<-[:STORED_ON]-(:Dataset {public})",
        ),
    )
}


@dataclass(frozen=True)
class Step:
    """One proof step: a stored relationship or a query-time inference."""

    kind: str
    src: str
    dst: str
    evidence: str
    source: str | None = None
    observed_at: str | None = None
    stale: bool = False

    @property
    def inferred(self) -> bool:
        return self.evidence.startswith("inferred:")

    @classmethod
    def edge(cls, edge: EdgeRef) -> "Step":
        return cls(edge.kind, edge.src, edge.dst, edge.evidence, edge.source, edge.observed_at, edge.stale)

    @classmethod
    def rule(cls, rule_id: str, src: str, dst: str) -> "Step":
        if rule_id not in RULES:
            raise KeyError(rule_id)
        return cls("INFERRED", src, dst, f"inferred:{rule_id}")

    def describe(self) -> str:
        return f"{self.kind} {self.src} -> {self.dst} [{self.evidence}{', stale' if self.stale else ''}]"

    def to_json(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "src": self.src,
            "dst": self.dst,
            "evidence": self.evidence,
            "source": self.source,
            "observed_at": self.observed_at,
            "stale": self.stale,
        }


@dataclass
class Finding:
    scenario: str
    category: str
    subject: str
    subject_name: str
    claim: str
    basis: str
    path: list[Step]
    rules: list[str] = field(default_factory=list)
    assumptions: list[str] = field(default_factory=list)
    mitigations: list[str] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)
    weakest_link: str | None = None

    def __post_init__(self) -> None:
        enforce_wording(self.basis, self.claim)
        if self.rules and self.basis != "inferred":
            raise WordingError("a finding produced by an inference rule is always inferred")

    @property
    def counted(self) -> bool:
        return "inactive" not in self.flags

    def sort_key(self) -> tuple:
        return (BASES.index(self.basis), self.category, self.subject, tuple(s.describe() for s in self.path))

    def to_json(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "subject": self.subject,
            "subject_name": self.subject_name,
            "claim": self.claim,
            "basis": self.basis,
            "rules": list(self.rules),
            "assumptions": list(self.assumptions),
            "mitigations": list(self.mitigations),
            "flags": list(self.flags),
            "weakest_link": self.weakest_link,
            "path": [s.to_json() for s in self.path],
        }


@dataclass
class ImpactReport:
    scenario: str
    subject: str
    subject_name: str
    findings: list[Finding]
    notes: list[str] = field(default_factory=list)
    revision: int | None = None
    subgraph: Subgraph | None = None

    def group(self, basis: str) -> list[Finding]:
        return [f for f in self.findings if f.basis == basis]

    def counts(self) -> dict[str, int]:
        return {b: sum(1 for f in self.group(b) if f.counted) for b in BASES}

    def filtered(self, bases: Iterable[str]) -> "ImpactReport":
        keep = set(bases)
        return ImpactReport(
            self.scenario,
            self.subject,
            self.subject_name,
            [f for f in self.findings if f.basis in keep],
            list(self.notes),
            self.revision,
            self.subgraph,
        )

    def to_json(self) -> dict[str, Any]:
        return {
            "scenario": self.scenario,
            "subject": self.subject,
            "subject_name": self.subject_name,
            "revision": self.revision,
            "counts": self.counts(),
            "groups": {b: [f.to_json() for f in self.group(b)] for b in BASES},
            "notes": list(self.notes),
            "subgraph": self.subgraph.to_json() if self.subgraph else None,
        }


def _when(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        return ensure_aware(parse_event_time(str(value)))
    except (TypeError, ValueError):
        return None


class ImpactAnalyzer:
    def __init__(
        self,
        engine: QueryEngine,
        *,
        include_stale: bool = False,
        now: datetime | None = None,
        backup_fresh: timedelta = BACKUP_FRESH,
    ) -> None:
        self.q = engine
        self.include_stale = include_stale
        self.now = ensure_aware(now or utcnow())
        self.backup_fresh = backup_fresh
        self._findings: list[Finding] = []
        self._seen: set[tuple] = set()
        self._scenario = ""

    # ------------------------------------------------------------------ graph helpers

    def _edges(self, nid: str, types: Iterable[str], *, direction: str = "any", label: str | None = None) -> list[EdgeRef]:
        out = []
        for edge in self.q.incident(nid, types=list(types), include_stale=self.include_stale):
            if direction == "out" and edge.src != nid:
                continue
            if direction == "in" and edge.dst != nid:
                continue
            if label and self.q.label_of(edge.other(nid)) != label:
                continue
            out.append(edge)
        return out

    def _props(self, nid: str) -> dict[str, Any]:
        return self.q.node(nid) or {}

    def _name(self, nid: str) -> str:
        return self.q.name_of(nid)

    def account_disabled(self, nid: str) -> bool:
        return any(f["field"] == "enabled" and f["value"] == "false" for f in self.q.facts(nid))

    def account_mitigations(self, nid: str) -> list[str]:
        facts = self.q.facts(nid)
        out = []
        factors = sorted({str(f["value"]) for f in facts if f["field"] == "mfa"})
        if factors:
            out.append(f"MFA ({', '.join(factors)}) would still be required to sign in as {self._name(nid)}")
        if self.account_disabled(nid):
            out.append(f"{self._name(nid)} is disabled")
        props = self._props(nid)
        if props.get("is_federated"):
            out.append(f"{self._name(nid)} is federated; its credentials are held by {props.get('provider') or 'the provider'}")
        return out

    # ------------------------------------------------------------------ classification

    def classify(self, path: list[Step]) -> tuple[str, str | None, list[str], list[str]]:
        """(basis, weakest_link, flags, assumptions) for a proof path."""
        nodes = sorted({s.src for s in path} | {s.dst for s in path})
        flags: list[str] = []
        assumptions: list[str] = []
        stale_steps = [s for s in path if s.stale]
        stale_nodes = [n for n in nodes if self._props(n).get("stale")]
        inactive = [n for n in nodes if self.q.label_of(n) == "Account" and self.account_disabled(n)]
        if stale_steps or stale_nodes:
            flags.append("stale_evidence")
            assumptions.append("a relationship last observed as stale still holds")
        if inactive:
            flags.append("inactive")
            assumptions.append(f"{', '.join(self._name(n) for n in inactive)} would have to be re-enabled")

        inferred = next((s for s in path if s.inferred), None)
        if inferred is not None:
            return "inferred", inferred.describe(), flags, assumptions
        if stale_steps:
            return "inferred", f"stale: {stale_steps[0].describe()}", flags, assumptions
        if stale_nodes:
            return "inferred", f"stale node: {stale_nodes[0]}", flags, assumptions
        if inactive:
            return "inferred", f"inactive account: {inactive[0]}", flags, assumptions
        derived = next((s for s in path if s.evidence.startswith("derived:")), None)
        if derived is not None:
            return "derived", derived.describe(), flags, assumptions
        return "verified", None, flags, assumptions

    def emit(
        self,
        category: str,
        subject: str,
        path: list[Step],
        claims: dict[str, str] | Callable[[str], str],
        *,
        rules: Iterable[str] = (),
        mitigations: Iterable[str] = (),
        flags: Iterable[str] = (),
    ) -> Finding | None:
        key = (category, subject, tuple(s.describe() for s in path))
        if key in self._seen:
            return None
        self._seen.add(key)
        basis, weakest, cflags, assumptions = self.classify(path)
        rule_ids = list(dict.fromkeys(rules))
        for rule_id in rule_ids:
            assumptions = list(RULES[rule_id].assumptions) + assumptions
        if callable(claims):
            claim = claims(basis)
        elif basis in claims:
            claim = claims[basis]
        else:
            # A verified/derived fact capped by stale evidence or an inactive account.
            claim = f"{self._name(subject)} is potentially exposed through a relationship that may no longer hold ({weakest})"
        finding = Finding(
            scenario=self._scenario,
            category=category,
            subject=subject,
            subject_name=self._name(subject),
            claim=claim,
            basis=basis,
            path=list(path),
            rules=rule_ids,
            assumptions=list(dict.fromkeys(assumptions)),
            mitigations=list(dict.fromkeys(mitigations)),
            flags=sorted(set(flags) | set(cflags)),
            weakest_link=weakest,
        )
        self._findings.append(finding)
        return finding

    # ------------------------------------------------------------------ reusable blocks

    def _owner_edges(self, asset: str) -> list[EdgeRef]:
        return self._edges(asset, ["ASSIGNED_TO"], direction="out", label="Person")

    def _facts_about_device(self, asset: str) -> list[str]:
        notes: list[str] = []
        owners = self._owner_edges(asset)
        conflict = len({e.dst for e in owners}) > 1
        for edge in owners:
            self.emit(
                "owner",
                edge.dst,
                [Step.edge(edge)],
                {
                    "verified": f"{self._name(asset)} is owned by {self._name(edge.dst)} (per {edge.source})",
                    "derived": f"{self._name(asset)} is linked to owner {self._name(edge.dst)} by {edge.evidence}",
                },
                flags=["conflicting_owner"] if conflict else [],
            )
        if conflict:
            notes.append(f"{self._name(asset)} has {len({e.dst for e in owners})} live owners; each is reported separately")
        for edge in self._edges(asset, ["HAS_IP"], direction="out"):
            self.emit(
                "address",
                edge.dst,
                [Step.edge(edge)],
                {
                    "verified": f"{self._name(asset)} has address {self._name(edge.dst)} (per {edge.source})",
                    "derived": f"{self._name(asset)} is linked to address {self._name(edge.dst)} by {edge.evidence}",
                },
            )
        for edge in self._edges(asset, ["IN_SEGMENT"], direction="out"):
            self.emit(
                "segment",
                edge.dst,
                [Step.edge(edge)],
                {
                    "verified": f"{self._name(asset)} is in segment {self._name(edge.dst)} (per {edge.source})",
                    "derived": f"{self._name(asset)} is linked to segment {self._name(edge.dst)} by {edge.evidence}",
                },
            )
        for has_entity in self._edges(asset, ["HAS_ENTITY"], direction="out"):
            entity = has_entity.dst
            for acts in self._edges(entity, ["ACTS_ON"], direction="in", label="Automation"):
                self.emit(
                    "automation",
                    acts.src,
                    [Step.edge(has_entity), Step.edge(acts)],
                    {
                        "verified": f"{self._name(acts.src)} acts on {self._name(entity)} of {self._name(asset)}",
                        "derived": f"{self._name(acts.src)} is linked to {self._name(entity)} of {self._name(asset)}",
                    },
                )
        backups = self._edges(asset, ["BACKS_UP"], direction="in", label="BackupJob")
        for edge in backups:
            self._emit_backup(asset, edge.src, [Step.edge(edge)])
        covered_datasets = 0
        for hosted in self._hosted_stores(asset):
            for stored in self._edges(hosted.src, ["STORED_ON"], direction="in", label="Dataset"):
                for edge in self._edges(stored.src, ["BACKS_UP"], direction="in", label="BackupJob"):
                    covered_datasets += 1
                    self._emit_backup(stored.src, edge.src, [Step.edge(hosted), Step.edge(stored), Step.edge(edge)])
        if not backups and not covered_datasets:
            notes.append(f"no live backup job covers {self._name(asset)} or data hosted on it")
        elif not backups:
            notes.append(f"no live backup job covers {self._name(asset)} itself; only datasets hosted on it are backed up")
        return notes

    def _emit_backup(self, target: str, job: str, path: list[Step]) -> None:
        props = self._props(job)
        last = _when(props.get("last_success_at"))
        fresh = last is not None and props.get("status") != "failed" and self.now - last <= self.backup_fresh
        when = last.isoformat() if last else "never"
        days = self.backup_fresh.days
        status = f"recoverable: last success {when}" if fresh else f"NOT recoverable within {days} days: last success {when}"
        self.emit(
            "backup",
            job,
            path,
            {
                "verified": f"{self._name(target)} is backed up by {self._name(job)} ({status})",
                "derived": f"{self._name(job)} covers {self._name(target)} via {path[-1].evidence} ({status})",
            },
        )

    def _expose_accounts(self, seeds: list[tuple[str, list[Step], list[str], list[str]]]) -> list[tuple[str, list[Step], list[str], list[str]]]:
        """Federated propagation from seed accounts. Returns every (account, path, rules, flags)."""
        exposed = list(seeds)
        seen = {s[0] for s in seeds}
        queue = list(seeds)
        while queue:
            account, path, rules, flags = queue.pop(0)
            for fed in self._edges(account, ["FEDERATED_AS"], direction="out", label="Account"):
                other = fed.dst
                if other in seen:
                    continue
                seen.add(other)
                npath = path + [Step.edge(fed), Step.rule("federated_propagation", account, other)]
                nrules = rules + ["federated_propagation"]
                self.emit(
                    "federated_exposure",
                    other,
                    npath,
                    lambda b, o=other, a=account: f"{self._name(o)} is potentially exposed through federation with {self._name(a)}",
                    rules=nrules,
                    mitigations=self.account_mitigations(other),
                    flags=flags,
                )
                item = (other, npath, nrules, flags)
                exposed.append(item)
                queue.append(item)
        return exposed

    def _dataset_grants(self, account: str) -> list[tuple[str, list[EdgeRef], str | None, set[str]]]:
        """(dataset, edges, via_group, access kinds) for an account's direct and group ACLs."""
        grants: dict[tuple[str, str | None], tuple[list[EdgeRef], set[str]]] = {}
        for acl in self._edges(account, ["CAN_READ", "CAN_WRITE"], direction="out", label="Dataset"):
            edges, kinds = grants.setdefault((acl.dst, None), ([], set()))
            if not edges:
                edges.append(acl)
            kinds.add(acl.kind)
        for member in self._edges(account, ["MEMBER_OF"], direction="out", label="IdentityGroup"):
            for acl in self._edges(member.dst, ["CAN_READ", "CAN_WRITE"], direction="out", label="Dataset"):
                edges, kinds = grants.setdefault((acl.dst, member.dst), ([], set()))
                if not edges:
                    edges.extend([member, acl])
                kinds.add(acl.kind)
        return [(d, e, g, k) for (d, g), (e, k) in sorted(grants.items(), key=lambda kv: (kv[0][0], kv[0][1] or ""))]

    @staticmethod
    def _access(kinds: set[str]) -> str:
        return "read/write" if "CAN_WRITE" in kinds else "read"

    def _data_reach(self, exposed: list[tuple[str, list[Step], list[str], list[str]]]) -> None:
        for account, path, rules, flags in exposed:
            for dataset, edges, group, kinds in self._dataset_grants(account):
                npath = path + [Step.edge(e) for e in edges] + [Step.rule("exposed_credential_data_reach", account, dataset)]
                via = f" via group {self._name(group)}" if group else ""
                self.emit(
                    "data_reach",
                    dataset,
                    npath,
                    lambda b, d=dataset, a=account, v=via, k=kinds: (
                        f"{self._name(d)} is possibly accessible ({self._access(k)}) through {self._name(a)}{v}"
                    ),
                    rules=rules + ["exposed_credential_data_reach"],
                    mitigations=self.account_mitigations(account) + self._dataset_mitigations(dataset),
                    flags=list(flags) + (["via_group"] if group else []),
                )

    def _dataset_mitigations(self, dataset: str) -> list[str]:
        out = []
        if self._props(dataset).get("encrypted"):
            out.append(f"{self._name(dataset)} is encrypted at rest")
        return out

    def _hosted_stores(self, asset: str) -> list[EdgeRef]:
        return self._edges(asset, ["HOSTED_BY"], direction="in", label="DataStore")

    def _hosted_data(self, asset: str) -> None:
        for hosted in self._hosted_stores(asset):
            store = hosted.src
            for stored in self._edges(store, ["STORED_ON"], direction="in", label="Dataset"):
                dataset = stored.src
                mitigations = self._dataset_mitigations(dataset)
                if self._props(store).get("encrypted"):
                    mitigations.append(f"{self._name(store)} is encrypted at rest")
                self.emit(
                    "hosted_data",
                    dataset,
                    [Step.edge(hosted), Step.edge(stored), Step.rule("hosted_data_on_device", asset, dataset)],
                    lambda b, d=dataset, s=store: (
                        f"{self._name(d)} is possibly accessible: stored on {self._name(s)} hosted by {self._name(asset)}"
                    ),
                    rules=["hosted_data_on_device"],
                    mitigations=mitigations,
                )

    # ------------------------------------------------------------------ scenarios

    def stolen(self, asset: str) -> list[str]:
        notes = self._facts_about_device(asset)
        owners = self._owner_edges(asset)
        conflict = len({e.dst for e in owners}) > 1
        seeds = []
        for owner in owners:
            person = owner.dst
            for has in self._edges(person, ["HAS_ACCOUNT"], direction="out", label="Account"):
                account = has.dst
                path = [Step.edge(owner), Step.edge(has), Step.rule("owner_session_exposure", asset, account)]
                flags = ["conflicting_owner"] if conflict else []
                self.emit(
                    "account_exposure",
                    account,
                    path,
                    lambda b, a=account: f"{self._name(a)} is potentially exposed: its sessions or credentials may be on {self._name(asset)}",
                    rules=["owner_session_exposure"],
                    mitigations=self.account_mitigations(account),
                    flags=flags,
                )
                seeds.append((account, path, ["owner_session_exposure"], flags))
        self._data_reach(self._expose_accounts(seeds))
        self._hosted_data(asset)
        return notes

    def compromised(self, asset: str) -> list[str]:
        notes = self.stolen(asset)
        for edge in self._edges(asset, ["COMM_WITH"]):
            peer = edge.other(asset)
            self.emit(
                "peer",
                peer,
                [Step.edge(edge)],
                {
                    "verified": f"{self._name(asset)} talks to {self._name(peer)} (per {edge.source})",
                    "derived": f"{self._name(asset)} talks to {self._name(peer)} ({edge.evidence})",
                },
            )
        for edge in self._edges(asset, ["HOSTED_BY"], direction="in"):
            label = self.q.label_of(edge.src)
            self.emit(
                "hosted_app" if label == "IdentityApp" else "hosted_store",
                edge.src,
                [Step.edge(edge)],
                {
                    "verified": f"{self._name(edge.src)} is hosted on {self._name(asset)} (per {edge.source})",
                    "derived": f"{self._name(edge.src)} is linked to host {self._name(asset)} by {edge.evidence}",
                },
            )
        for hosted in self._hosted_stores(asset):
            for stored in self._edges(hosted.src, ["STORED_ON"], direction="in", label="Dataset"):
                dataset = stored.src
                grants: dict[str, tuple[EdgeRef, set[str]]] = {}
                for acl in self._edges(dataset, ["CAN_READ", "CAN_WRITE"], direction="in"):
                    first, kinds = grants.setdefault(acl.src, (acl, set()))
                    kinds.add(acl.kind)
                for principal, (acl, kinds) in sorted(grants.items()):
                    access = self._access(kinds)
                    self.emit(
                        "share_acl",
                        principal,
                        [Step.edge(hosted), Step.edge(stored), Step.edge(acl)],
                        {
                            "verified": f"{self._name(principal)} has access to {self._name(dataset)} ({access}) hosted on {self._name(asset)}",
                            "derived": f"{self._name(principal)} reaches {self._name(dataset)} ({access}), linked to host {self._name(asset)} by {hosted.evidence}",
                            "inferred": f"{self._name(dataset)} on {self._name(asset)} is possibly accessible ({access}) to {self._name(principal)} only if its grant still applies",
                        },
                    )
        for edge in self._edges(asset, ["HAS_SIGNAL"], direction="out", label="RiskSignal"):
            if str(self._props(edge.dst).get("status") or "").casefold() != "open":
                continue
            self.emit(
                "signal",
                edge.dst,
                [Step.edge(edge)],
                {
                    "verified": f"{self._name(asset)} has open signal {self._name(edge.dst)}",
                    "derived": f"{self._name(asset)} is linked to open signal {self._name(edge.dst)} by {edge.evidence}",
                },
            )
        self._public_share_reach(asset)
        return notes

    def _public_share_reach(self, asset: str) -> None:
        for mine in self._edges(asset, ["IN_SEGMENT"], direction="out", label="NetworkSegment"):
            segment = mine.dst
            for theirs in self._edges(segment, ["IN_SEGMENT"], direction="in", label="Asset"):
                host = theirs.src
                if host == asset:
                    continue
                for hosted in self._hosted_stores(host):
                    for stored in self._edges(hosted.src, ["STORED_ON"], direction="in", label="Dataset"):
                        dataset = stored.src
                        if not self._props(dataset).get("public"):
                            continue
                        self.emit(
                            "public_reach",
                            dataset,
                            [
                                Step.edge(mine),
                                Step.edge(theirs),
                                Step.edge(hosted),
                                Step.edge(stored),
                                Step.rule("public_share_reach", asset, dataset),
                            ],
                            lambda b, d=dataset, s=segment: (
                                f"{self._name(d)} is possibly reachable from {self._name(asset)}: public share on segment {self._name(s)}"
                            ),
                            rules=["public_share_reach"],
                        )

    def account_takeover(self, account: str) -> list[str]:
        notes = [f"premise: {self._name(account)} is controlled by someone else"]
        for edge in self._edges(account, ["CAN_ACCESS"], direction="out", label="IdentityApp"):
            self.emit(
                "app_access",
                edge.dst,
                [Step.edge(edge)],
                {
                    "verified": f"{self._name(account)} has access to {self._name(edge.dst)} (per {edge.source})",
                    "derived": f"{self._name(account)} is linked to {self._name(edge.dst)} by {edge.evidence}",
                },
            )
        for dataset, edges, group, kinds in self._dataset_grants(account):
            via = f" via group {self._name(group)}" if group else ""
            self.emit(
                "dataset_access",
                dataset,
                [Step.edge(e) for e in edges],
                {
                    "verified": f"{self._name(account)} has access to {self._name(dataset)} ({self._access(kinds)}){via}",
                    "derived": f"{self._name(account)} reaches {self._name(dataset)} ({self._access(kinds)}){via} through a derived link",
                    "inferred": f"{self._name(dataset)} is possibly accessible ({self._access(kinds)}) to {self._name(account)}{via} only if its grant still applies",
                },
                mitigations=self._dataset_mitigations(dataset),
                flags=["via_group"] if group else [],
            )
        for has in self._edges(account, ["HAS_ACCOUNT"], direction="in", label="Person"):
            if has.evidence == "derived:account_identity":
                continue
            person = has.src
            self.emit(
                "person",
                person,
                [Step.edge(has)],
                {
                    "verified": f"{self._name(account)} belongs to {self._name(person)} (per {has.source})",
                    "derived": f"{self._name(account)} belongs to {self._name(person)} ({has.evidence})",
                },
            )
            for owned in self._edges(person, ["ASSIGNED_TO"], direction="in", label="Asset"):
                self.emit(
                    "device",
                    owned.src,
                    [Step.edge(has), Step.edge(owned)],
                    {
                        "verified": f"{self._name(owned.src)} is assigned to {self._name(person)}, owner of {self._name(account)}",
                        "derived": f"{self._name(owned.src)} is assigned to {self._name(person)}, linked to {self._name(account)} by {has.evidence}",
                    },
                )
        exposed = self._expose_accounts([(account, [], [], [])])
        self._data_reach([item for item in exposed if item[0] != account])
        return notes

    # ------------------------------------------------------------------ entry point

    def run(self, scenario: str, key: str) -> ImpactReport:
        if scenario not in SCENARIOS:
            raise ValueError(f"unknown scenario {scenario!r}; choose from {', '.join(SCENARIOS)}")
        want = "Account" if scenario == "account_takeover" else "Asset"
        matches = [n for n in self.q.resolve(key) if self.q.label_of(n) == want]
        if not matches:
            raise LookupError(f"no {want} found for {key!r}")
        if len(matches) > 1:
            raise LookupError(f"{key!r} is ambiguous: {', '.join(matches)}")
        subject = matches[0]
        self._findings, self._seen, self._scenario = [], set(), scenario
        notes = getattr(self, scenario)(subject)
        findings = sorted(self._findings, key=Finding.sort_key)
        edges = {}
        nodes = {subject}
        for f in findings:
            for s in f.path:
                nodes |= {s.src, s.dst}
        for nid in nodes:
            for edge in self.q.incident(nid, include_stale=self.include_stale):
                if any(s.kind == edge.kind and {s.src, s.dst} == {edge.src, edge.dst} for f in findings for s in f.path):
                    edges[edge.ident] = edge
        return ImpactReport(
            scenario=scenario,
            subject=subject,
            subject_name=self._name(subject),
            findings=findings,
            notes=notes,
            revision=self.q.revision(),
            subgraph=self.q.subgraph_of(nodes, edges.values()),
        )


def impact(
    engine: QueryEngine,
    scenario: str,
    key: str,
    *,
    include_stale: bool = False,
    now: datetime | None = None,
    backup_fresh: timedelta = BACKUP_FRESH,
    bases: Iterable[str] | None = None,
) -> ImpactReport:
    report = ImpactAnalyzer(engine, include_stale=include_stale, now=now, backup_fresh=backup_fresh).run(scenario, key)
    return report.filtered(bases) if bases else report
