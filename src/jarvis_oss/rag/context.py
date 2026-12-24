"""Context packs: Fragment 5 findings and subgraphs as numbered, basis-tagged evidence items.

Every item carries an ``EvidenceFrame``: the machine-readable form of what it proves (entities,
relations on the proof path, typed qualifiers, stated absences). Claim support in ``support.py``
is checked against the frame, never against the item's prose.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Iterable

from jarvis_oss.graph.impact import BACKUP_FRESH, BASES, Finding, _when
from jarvis_oss.graph.models import ensure_aware, utcnow
from jarvis_oss.graph.projection import split_node_id
from jarvis_oss.graph.query import EdgeRef, QueryEngine
from jarvis_oss.rag.lexicon import INFERRED_MARK, fact_claim
from jarvis_oss.rag.linker import LinkIndex, norm
from jarvis_oss.rag.retrieve import Retrieval

SECTION_ORDER = ("Devices", "Accounts", "Applications", "Data", "Backups", "Automations", "Connections", "Other")

CATEGORY_SECTION = {
    "owner": "Devices",
    "address": "Devices",
    "segment": "Devices",
    "device": "Devices",
    "peer": "Devices",
    "signal": "Devices",
    "owner_conflict": "Devices",
    "account_exposure": "Accounts",
    "federated_exposure": "Accounts",
    "person": "Accounts",
    "app_access": "Applications",
    "hosted_app": "Applications",
    "data_reach": "Data",
    "hosted_data": "Data",
    "hosted_store": "Data",
    "share_acl": "Data",
    "dataset_access": "Data",
    "public_reach": "Data",
    "backup": "Backups",
    "backup_gap": "Backups",
    "automation": "Automations",
    "path": "Connections",
    "no_path": "Connections",
}

KIND_SECTION = {
    "ASSIGNED_TO": "Devices",
    "HAS_IP": "Devices",
    "IN_SEGMENT": "Devices",
    "RUNS_APP": "Devices",
    "EXPOSES": "Devices",
    "COMM_WITH": "Devices",
    "QUERIED": "Devices",
    "HAS_SIGNAL": "Devices",
    "HAS_ACCOUNT": "Accounts",
    "MEMBER_OF": "Accounts",
    "FEDERATED_AS": "Accounts",
    "IN_DIRECTORY": "Accounts",
    "CAN_ACCESS": "Applications",
    "CAN_READ": "Data",
    "CAN_WRITE": "Data",
    "STORED_ON": "Data",
    "BACKS_UP": "Backups",
    "WRITES_TO": "Backups",
}

REQUIRED_SECTIONS = {
    "stolen": ("Devices", "Accounts", "Backups"),
    "compromised": ("Devices", "Accounts", "Data"),
    "account_takeover": ("Applications", "Data"),
    "footprint": ("Accounts",),
    "paths": ("Connections",),
}

_GAPS: dict[str, tuple[str, tuple[str, ...]]] = {
    "tokens": (
        "Session tokens, cookies, and signed-in browser sessions are never stored in the graph; whether any are on a device is only inferred.",
        ("tokens_not_stored",),
    ),
    "secrets": (
        "Passwords, MFA secrets, and keys are never stored; the graph cannot tell whether a password was reused or saved on a device.",
        ("secrets_not_stored",),
    ),
    "files": (
        "File listings and contents are never stored; data exposure is stated per share, not per file.",
        ("files_not_stored",),
    ),
    "device": (
        "Disk encryption, screen lock, and remote-wipe status of devices are not recorded in the graph.",
        ("device_state_unknown",),
    ),
    "coverage": (
        "Only ingested sources are represented; accounts, devices, or backups outside them are unknown to the graph.",
        ("coverage_limited",),
    ),
}
_GAPS_FOR = {
    "stolen": ("tokens", "secrets", "device", "files", "coverage"),
    "compromised": ("tokens", "secrets", "device", "files", "coverage"),
    "account_takeover": ("tokens", "secrets", "files", "coverage"),
}
_DEFAULT_GAPS = ("secrets", "coverage")

_ISO = re.compile(r"\d{4}-\d{2}-\d{2}T[\d:.]+(?:[+-]\d{2}:\d{2}|Z)?")
_NUM = re.compile(r"(?<![\w.:/-])\d+(?:\.\d+)?(?![\w.:/-])")


def estimate_tokens(text: str) -> int:
    return max(1, len(text) // 4)


@dataclass(frozen=True)
class EntityRef:
    id: str
    key: str
    label: str
    name: str
    aliases: tuple[str, ...]

    def to_json(self) -> dict[str, Any]:
        return {"id": self.id, "key": self.key, "label": self.label, "name": self.name, "aliases": list(self.aliases)}


@dataclass
class EvidenceFrame:
    subject: EntityRef
    object: EntityRef | None
    path_entities: tuple[EntityRef, ...]
    relations: tuple[str, ...]
    qualifiers: dict[str, Any]
    negatives: tuple[str, ...]
    steps: tuple[tuple[str, str, str], ...] = ()

    def entities(self) -> list[EntityRef]:
        seen: dict[str, EntityRef] = {}
        for ref in (self.subject, self.object, *self.path_entities):
            if ref is not None:
                seen.setdefault(ref.id, ref)
        return list(seen.values())

    def entity_ids(self) -> set[str]:
        return {e.id for e in self.entities()}

    def to_json(self) -> dict[str, Any]:
        return {
            "subject": self.subject.to_json(),
            "object": self.object.to_json() if self.object else None,
            "path_entities": [e.to_json() for e in self.path_entities],
            "relations": list(self.relations),
            "qualifiers": self.qualifiers,
            "negatives": list(self.negatives),
            "steps": [list(s) for s in self.steps],
        }


@dataclass
class EvidenceItem:
    id: str
    kind: str  # finding | note | fact | path
    category: str
    section: str
    subject_name: str
    claim: str
    basis: str
    frame: EvidenceFrame
    rules: list[str] = field(default_factory=list)
    assumptions: list[str] = field(default_factory=list)
    mitigations: list[str] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)
    path_text: list[str] = field(default_factory=list)
    counted: bool = True

    def render(self) -> str:
        lines = [f"[{self.id}] {self.basis} | {self.section}/{self.category} | {self.claim}"]
        ents = ", ".join(f"{e.name} ({e.label})" for e in self.frame.entities())
        lines.append(f"  entities: {ents}")
        lines.append(f"  relations: {', '.join(self.frame.relations)}")
        quals = _render_qualifiers(self.frame.qualifiers)
        if quals:
            lines.append(f"  qualifiers: {quals}")
        if self.frame.negatives:
            lines.append(f"  states absence: {', '.join(self.frame.negatives)}")
        for label, values in (("rules", self.rules), ("assumptions", self.assumptions), ("mitigations", self.mitigations), ("flags", self.flags)):
            if values:
                lines.append(f"  {label}: {'; '.join(values)}")
        for step in self.path_text:
            lines.append(f"  | {step}")
        return "\n".join(lines)

    def to_json(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "category": self.category,
            "section": self.section,
            "subject_name": self.subject_name,
            "claim": self.claim,
            "basis": self.basis,
            "rules": list(self.rules),
            "assumptions": list(self.assumptions),
            "mitigations": list(self.mitigations),
            "flags": list(self.flags),
            "path_text": list(self.path_text),
            "counted": self.counted,
            "frame": self.frame.to_json(),
        }


@dataclass
class GapItem:
    id: str
    topic: str
    text: str
    negatives: tuple[str, ...]

    def render(self) -> str:
        return f"[{self.id}] {self.text}"

    def to_json(self) -> dict[str, Any]:
        return {"id": self.id, "topic": self.topic, "text": self.text, "negatives": list(self.negatives)}


@dataclass
class ContextPack:
    question: str
    intent: dict[str, Any]
    subject: EntityRef | None
    revision: int | None
    items: list[EvidenceItem]
    gaps: list[GapItem]
    dropped: list[EvidenceItem] = field(default_factory=list)
    truncated: dict[str, int] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    premise: str | None = None
    now: str = ""
    max_tokens: int = 3000

    @property
    def scenario(self) -> str | None:
        return self.intent.get("scenario")

    @property
    def topic(self) -> str:
        return self.intent.get("scenario") or self.intent.get("kind") or "lookup"

    def item(self, ref: str) -> EvidenceItem | GapItem | None:
        for item in (*self.items, *self.gaps):
            if item.id == ref:
                return item
        return None

    def dropped_item(self, ref: str) -> EvidenceItem | None:
        return next((i for i in self.dropped if i.id == ref), None)

    def section_items(self, section: str, *, counted_only: bool = True) -> list[EvidenceItem]:
        return [i for i in self.items if i.section == section and (i.counted or not counted_only)]

    def required_sections(self) -> list[str]:
        want = REQUIRED_SECTIONS.get(self.topic, ())
        return [s for s in want if self.section_items(s)]

    def sections(self) -> list[str]:
        present = {i.section for i in self.items}
        return [s for s in SECTION_ORDER if s in present]

    def all_entities(self) -> dict[str, EntityRef]:
        out: dict[str, EntityRef] = {}
        if self.subject:
            out[self.subject.id] = self.subject
        for item in self.items:
            for ref in item.frame.entities():
                out.setdefault(ref.id, ref)
        return out

    def header(self) -> str:
        subject = f"{self.subject.name} ({self.subject.label})" if self.subject else "-"
        bits = [f"Question: {self.question}", f"Subject: {subject}", f"Intent: {self.topic}", f"Graph revision: {self.revision}"]
        if self.premise:
            bits.append(f"Premise: {self.premise}")
        return "\n".join(bits)

    def to_prompt(self) -> str:
        out = [self.header(), "", "Evidence (cite by id; basis is fixed and must not be upgraded):"]
        for basis in BASES:
            group = [i for i in self.items if i.basis == basis]
            if group:
                out.append(f"## {basis}")
                out.extend(i.render() for i in group)
        if self.gaps:
            out.append("")
            out.append("Gaps (what the graph cannot know; cite by id):")
            out.extend(g.render() for g in self.gaps)
        if self.truncated:
            out.append("")
            out.append("Truncated (omitted for length; do not claim completeness in these sections): " + ", ".join(f"{s}: {n} item(s)" for s, n in self.truncated.items()))
        if self.notes:
            out.append("")
            out.extend(f"Note: {n}" for n in self.notes)
        return "\n".join(out)

    def to_json(self) -> dict[str, Any]:
        return {
            "question": self.question,
            "intent": self.intent,
            "subject": self.subject.to_json() if self.subject else None,
            "revision": self.revision,
            "now": self.now,
            "premise": self.premise,
            "items": [i.to_json() for i in self.items],
            "gaps": [g.to_json() for g in self.gaps],
            "dropped": [i.id for i in self.dropped],
            "truncated": dict(self.truncated),
            "notes": list(self.notes),
            "sections": self.sections(),
            "required_sections": self.required_sections(),
        }


_UNRENDERED = {"numbers", "observed_at", "sources", "backup_fresh_days"}


def _render_qualifiers(q: dict[str, Any]) -> str:
    """Prompt form: only values the path lines do not already show."""
    parts = []
    for key in sorted(q):
        value = q[key]
        if key in _UNRENDERED or value in (None, [], {}, False):
            continue
        if isinstance(value, dict):
            value = {k: v for k, v in value.items() if not k.startswith("id:")}
            if not value:
                continue
            value = ", ".join(f"{k}={v}" for k, v in sorted(value.items()))
        elif isinstance(value, list):
            value = ", ".join(str(v) for v in value)
        parts.append(f"{key}={value}")
    return "; ".join(parts)


# ---------------------------------------------------------------------------- builder


class _Builder:
    def __init__(self, engine: QueryEngine, index: LinkIndex, *, now: datetime, backup_fresh: timedelta) -> None:
        self.q = engine
        self.index = index
        self.now = now
        self.backup_fresh = backup_fresh
        self._refs: dict[str, EntityRef] = {}

    def ref(self, nid: str) -> EntityRef:
        if nid not in self._refs:
            label, key = split_node_id(nid)
            name = self.q.name_of(nid)
            aliases = set(self.index.aliases(nid)) | {norm(name), norm(key)}
            self._refs[nid] = EntityRef(nid, key, label, name, tuple(sorted(a for a in aliases if a)))
        return self._refs[nid]

    def name(self, nid: str) -> str:
        return self.ref(nid).name

    # ------------------------------------------------------------------ qualifiers

    def qualifiers(
        self,
        nids: Iterable[str],
        edges: Iterable[Any],
        *,
        texts: Iterable[str] = (),
        flags: Iterable[str] = (),
    ) -> tuple[dict[str, Any], list[str]]:
        q: dict[str, Any] = {
            "last_success_at": [],
            "last_snapshot_at": [],
            "observed_at": [],
            "status": [],
            "snapshot_count": [],
            "fresh": None,
            "encrypted": {},
            "public": {},
            "mfa": [],
            "enabled": {},
            "sources": [],
            "stale": False,
            "via_group": "via_group" in set(flags),
            "access": None,
            "backup_fresh_days": self.backup_fresh.days,
            "numbers": [],
        }
        negatives: set[str] = set()
        fresh_all: list[bool] = []
        for nid in sorted(set(nids)):
            label, _ = split_node_id(nid)
            props = self.q.node(nid) or {}
            if props.get("stale"):
                q["stale"] = True
                negatives.add("stale_evidence")
            if label == "BackupJob":
                last = _when(props.get("last_success_at"))
                for field_name in ("last_success_at", "last_snapshot_at"):
                    if props.get(field_name):
                        q[field_name].append(str(props[field_name]))
                if props.get("status"):
                    q["status"].append(str(props["status"]))
                if props.get("snapshot_count") is not None:
                    q["snapshot_count"].append(props["snapshot_count"])
                fresh = last is not None and props.get("status") != "failed" and self.now - last <= self.backup_fresh
                fresh_all.append(fresh)
                if not fresh:
                    negatives.add(f"not_recoverable:{nid}")
                if props.get("status") == "failed":
                    negatives.add(f"backup_failed:{nid}")
            if label in ("Dataset", "DataStore"):
                if "encrypted" in props and props["encrypted"] is not None:
                    q["encrypted"][nid] = bool(props["encrypted"])
                    if not props["encrypted"]:
                        negatives.add(f"not_encrypted:{nid}")
                if "public" in props and props["public"] is not None:
                    q["public"][nid] = bool(props["public"])
                    if not props["public"]:
                        negatives.add(f"not_public:{nid}")
            if label == "Account":
                facts = self.q.facts(nid)
                q["mfa"].extend(str(f["value"]) for f in facts if f["field"] == "mfa")
                enabled = [f["value"] for f in facts if f["field"] == "enabled"]
                if enabled:
                    q["enabled"][nid] = enabled[0] != "false"
                    if enabled[0] == "false":
                        negatives.add(f"inactive:{nid}")
        for edge in edges:
            if getattr(edge, "kind", "") == "INFERRED":
                continue
            if edge.source:
                q["sources"].append(edge.source)
            if edge.observed_at:
                q["observed_at"].append(str(edge.observed_at))
            if edge.stale:
                q["stale"] = True
                negatives.add("stale_evidence")
        if fresh_all:
            q["fresh"] = all(fresh_all)
        flags = set(flags)
        if "inactive" in flags:
            negatives.add("inactive")
        if "stale_evidence" in flags:
            negatives.add("stale_evidence")
        numbers: set[str] = {str(self.backup_fresh.days)}
        for text in texts:
            m = re.search(r"\((read/write|read)\)", text)
            if m and q["access"] is None:
                q["access"] = m.group(1)
            numbers |= set(_NUM.findall(_ISO.sub(" ", text)))
        numbers |= {str(n) for n in q["snapshot_count"]}
        q["numbers"] = sorted(numbers)
        for key in ("last_success_at", "last_snapshot_at", "observed_at", "status", "mfa", "sources"):
            q[key] = sorted(set(q[key]))
        q["encrypted"] = {self.name(k): v for k, v in q["encrypted"].items()} | {f"id:{k}": v for k, v in q["encrypted"].items()}
        q["public"] = {self.name(k): v for k, v in q["public"].items()} | {f"id:{k}": v for k, v in q["public"].items()}
        q["enabled"] = {self.name(k): v for k, v in q["enabled"].items()}
        return q, sorted(negatives)

    # ------------------------------------------------------------------ items

    def from_finding(self, f: Finding, anchor: str | None) -> EvidenceItem:
        nodes: list[str] = []
        for s in f.path:
            for nid in (s.src, s.dst):
                if nid not in nodes:
                    nodes.append(nid)
        if f.subject not in nodes:
            nodes.append(f.subject)
        relations = [s.kind for s in f.path if s.kind != "INFERRED"] + list(f.rules)
        if f.basis == "inferred":
            relations.append(INFERRED_MARK)
        quals, negatives = self.qualifiers(nodes, f.path, texts=[f.claim, *f.mitigations], flags=f.flags)
        obj = anchor if anchor and anchor in nodes and anchor != f.subject else next((n for n in nodes if n != f.subject), None)
        frame = EvidenceFrame(
            subject=self.ref(f.subject),
            object=self.ref(obj) if obj else None,
            path_entities=tuple(self.ref(n) for n in nodes),
            relations=tuple(dict.fromkeys(relations)),
            qualifiers=quals,
            negatives=tuple(negatives),
            steps=tuple((s.kind, s.src, s.dst) for s in f.path),
        )
        return EvidenceItem(
            id="",
            kind="finding",
            category=f.category,
            section=CATEGORY_SECTION.get(f.category, "Other"),
            subject_name=f.subject_name,
            claim=f.claim,
            basis=f.basis,
            frame=frame,
            rules=list(f.rules),
            assumptions=list(f.assumptions),
            mitigations=list(f.mitigations),
            flags=list(f.flags),
            path_text=[self._step_text(s.kind, s.src, s.dst, s.evidence, s.source, s.observed_at, s.stale) for s in f.path],
            counted=f.counted,
        )

    def _step_text(self, kind, src, dst, evidence, source, observed_at, stale) -> str:
        bits = f"{kind} {self.name(src)} -> {self.name(dst)} [{evidence}{', stale' if stale else ''}]"
        if source:
            bits += f" ({source})"
        if observed_at:
            bits += f" @ {observed_at}"
        return bits

    def from_note(self, note: str, anchor: str | None) -> EvidenceItem | None:
        if anchor is None:
            return None
        patterns = (
            (r"^no live backup job covers (.+) or data hosted on it$", "backup_gap", "absence:no_backup", ("no_backup",)),
            (r"^no live backup job covers (.+) itself; only datasets hosted on it are backed up$", "backup_gap", "absence:partial_backup", ("no_backup", "partial_backup")),
            (r"^(.+) has (\d+) live owners; each is reported separately$", "owner_conflict", "note:owner_conflict", ()),
        )
        for pattern, category, relation, negatives in patterns:
            m = re.match(pattern, note)
            if not m:
                continue
            quals, _ = self.qualifiers([anchor], [], texts=[note])
            if category == "owner_conflict":
                quals["owner_count"] = int(m.group(2))
            frame = EvidenceFrame(
                subject=self.ref(anchor),
                object=None,
                path_entities=(self.ref(anchor),),
                relations=(relation,),
                qualifiers=quals,
                negatives=tuple(negatives),
            )
            return EvidenceItem("", "note", category, CATEGORY_SECTION[category], self.name(anchor), note, "derived", frame)
        return None

    @staticmethod
    def edge_basis(edge: EdgeRef) -> str:
        if edge.stale:
            return "inferred"
        if edge.evidence.startswith("derived:"):
            return "derived"
        return "verified"

    def from_edge(self, edge: EdgeRef) -> EvidenceItem:
        basis = self.edge_basis(edge)
        claim = fact_claim(edge.kind, self.name(edge.src), self.name(edge.dst), basis=basis, evidence=edge.evidence, source=edge.source)
        relations = [edge.kind] + ([INFERRED_MARK] if basis == "inferred" else [])
        flags = ["stale_evidence"] if edge.stale else []
        quals, negatives = self.qualifiers([edge.src, edge.dst], [edge], texts=[claim], flags=flags)
        frame = EvidenceFrame(
            subject=self.ref(edge.src),
            object=self.ref(edge.dst),
            path_entities=(self.ref(edge.src), self.ref(edge.dst)),
            relations=tuple(relations),
            qualifiers=quals,
            negatives=tuple(negatives),
            steps=((edge.kind, edge.src, edge.dst),),
        )
        return EvidenceItem(
            "",
            "fact",
            edge.kind.lower(),
            KIND_SECTION.get(edge.kind, "Automations" if edge.kind in ("ACTS_ON", "TRIGGERED_BY", "READS", "HAS_ENTITY", "MANAGED_BY", "IN_AREA", "IN_HUB", "DEFINED_IN", "RUNS_ON") else "Other"),
            self.name(edge.src),
            claim,
            basis,
            frame,
            flags=flags,
            path_text=[self._step_text(edge.kind, edge.src, edge.dst, edge.evidence, edge.source, edge.observed_at, edge.stale)],
        )

    def from_path(self, start: str, path: list[EdgeRef]) -> EvidenceItem:
        nodes = [start]
        node = start
        for edge in path:
            node = edge.other(node)
            nodes.append(node)
        bases = [self.edge_basis(e) for e in path]
        basis = max(bases, key=BASES.index) if bases else "verified"
        a, b = self.name(nodes[0]), self.name(nodes[-1])
        via = ", ".join(self.name(n) for n in nodes[1:-1])
        kinds = ", ".join(e.kind for e in path)
        if basis == "inferred":
            claim = f"{b} is possibly reachable from {a} through a stale connection ({kinds})"
        else:
            claim = f"{a} is connected to {b}" + (f" through {via}" if via else "") + f" ({kinds})"
        relations = [e.kind for e in path] + ["path"] + ([INFERRED_MARK] if basis == "inferred" else [])
        flags = ["stale_evidence"] if any(e.stale for e in path) else []
        quals, negatives = self.qualifiers(nodes, path, texts=[claim], flags=flags)
        frame = EvidenceFrame(
            subject=self.ref(nodes[0]),
            object=self.ref(nodes[-1]),
            path_entities=tuple(self.ref(n) for n in nodes),
            relations=tuple(dict.fromkeys(relations)),
            qualifiers=quals,
            negatives=tuple(negatives),
            steps=tuple((e.kind, e.src, e.dst) for e in path),
        )
        return EvidenceItem(
            "",
            "path",
            "path",
            "Connections",
            a,
            claim,
            basis,
            frame,
            flags=flags,
            path_text=[self._step_text(e.kind, e.src, e.dst, e.evidence, e.source, e.observed_at, e.stale) for e in path],
        )

    def no_path(self, a: str, b: str, hops: int) -> EvidenceItem:
        claim = f"no connection of at most {hops} hops joins {self.name(a)} and {self.name(b)} in the graph"
        quals, _ = self.qualifiers([a, b], [], texts=[claim])
        frame = EvidenceFrame(
            subject=self.ref(a),
            object=self.ref(b),
            path_entities=(self.ref(a), self.ref(b)),
            relations=("absence:no_path", "path"),
            qualifiers=quals,
            negatives=("no_path",),
        )
        return EvidenceItem("", "note", "no_path", "Connections", self.name(a), claim, "derived", frame)


def _priority(item: EvidenceItem, order: int) -> tuple:
    section = SECTION_ORDER.index(item.section) if item.section in SECTION_ORDER else len(SECTION_ORDER)
    return (0 if item.counted else 1, BASES.index(item.basis), section, order)


def build_pack(
    retrieval: Retrieval,
    engine: QueryEngine,
    *,
    question: str,
    index: LinkIndex | None = None,
    now: datetime | None = None,
    backup_fresh: timedelta = BACKUP_FRESH,
    max_tokens: int = 3000,
) -> ContextPack:
    index = index or LinkIndex.for_engine(engine)
    now = ensure_aware(now or utcnow())
    b = _Builder(engine, index, now=now, backup_fresh=backup_fresh)
    intent = retrieval.intent
    items: list[EvidenceItem] = []
    notes: list[str] = []
    premise = None
    anchor = retrieval.subject
    if retrieval.report is not None:
        report = retrieval.report
        for finding in report.findings:
            items.append(b.from_finding(finding, report.subject))
        for note in report.notes:
            if note.startswith("premise:"):
                premise = note.split(":", 1)[1].strip()
                continue
            item = b.from_note(note, report.subject)
            if item is not None:
                items.append(item)
            else:
                notes.append(note)
    elif intent.kind == "paths" and retrieval.endpoints:
        a, z = retrieval.endpoints
        if retrieval.paths:
            items.extend(b.from_path(a, path) for path in retrieval.paths)
        else:
            items.append(b.no_path(a, z, retrieval.max_hops))
    elif retrieval.subgraph is not None:
        for ident in sorted(retrieval.subgraph.edges):
            items.append(b.from_edge(retrieval.subgraph.edges[ident]))

    gap_topics = _GAPS_FOR.get(intent.scenario or "", _DEFAULT_GAPS)
    gaps = [GapItem(f"G{i}", topic, *_GAPS[topic]) for i, topic in enumerate(gap_topics, 1)]

    for i, item in enumerate(items, 1):
        item.id = f"E{i}"

    subject = b.ref(anchor) if anchor else None
    pack = ContextPack(
        question=question,
        intent=intent.to_json(),
        subject=subject,
        revision=retrieval.report.revision if retrieval.report is not None else engine.revision(),
        items=items,
        gaps=gaps,
        notes=notes,
        premise=premise,
        now=now.isoformat(),
        max_tokens=max_tokens,
    )
    _apply_budget(pack)
    return pack


def _apply_budget(pack: ContextPack) -> None:
    budget = pack.max_tokens - estimate_tokens(pack.header()) - sum(estimate_tokens(g.render()) for g in pack.gaps) - 60
    order = {item.id: n for n, item in enumerate(pack.items)}
    keep: set[str] = set()
    for item in sorted(pack.items, key=lambda i: _priority(i, order[i.id])):
        cost = estimate_tokens(item.render())
        if cost <= budget:
            keep.add(item.id)
            budget -= cost
        else:
            budget = -1  # strictly by priority: once one item does not fit, nothing lower-priority is added
    pack.dropped = [i for i in pack.items if i.id not in keep]
    pack.items = [i for i in pack.items if i.id in keep]
    truncated: dict[str, int] = {}
    for item in pack.dropped:
        truncated[item.section] = truncated.get(item.section, 0) + 1
    pack.truncated = {s: truncated[s] for s in SECTION_ORDER if s in truncated} | {
        s: n for s, n in truncated.items() if s not in SECTION_ORDER
    }


def item_numbers(items: Iterable[EvidenceItem]) -> set[str]:
    out: set[str] = set()
    for item in items:
        out |= set(item.frame.qualifiers.get("numbers", []))
        if item.frame.qualifiers.get("owner_count") is not None:
            out.add(str(item.frame.qualifiers["owner_count"]))
    return out
