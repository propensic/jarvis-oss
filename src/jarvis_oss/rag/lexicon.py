"""Relation lexicon: which edge kinds and inference rules license which verb phrases.

Claim support uses it in both directions. A claim's declared ``relation`` must map to a kind or
rule on a cited proof path, and every relation phrase found in the claim's text must belong to a
class whose kinds appear on the cited paths. Citing a backup item for "Rahul has access to
finance" therefore fails: "has access" needs ``CAN_ACCESS``/``CAN_READ``/``CAN_WRITE`` on the path.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache

from jarvis_oss.graph.impact import RULES
from jarvis_oss.graph.ontology import RELS, TRAVERSABLE

INFERRED_MARK = "inferred"
EXPOSURE_RULES = frozenset(RULES)


@dataclass(frozen=True)
class RelationClass:
    name: str
    kinds: frozenset[str]
    phrases: tuple[str, ...]  # regex fragments, matched on word boundaries


CLASSES: tuple[RelationClass, ...] = (
    RelationClass("owned_by", frozenset({"ASSIGNED_TO", "note:owner_conflict"}), (r"owned by", r"owns?", r"owners?", r"assigned to", r"belongs? to")),
    RelationClass("has_account", frozenset({"HAS_ACCOUNT"}), (r"belongs? to", r"has (?:an |the )?accounts?", r"accounts? (?:of|for)", r"holds? (?:an |the )?accounts?")),
    RelationClass("directory", frozenset({"IN_DIRECTORY"}), (r"belongs? to director(?:y|ies)", r"director(?:y|ies)")),
    RelationClass("address", frozenset({"HAS_IP"}), (r"has address", r"ip address(?:es)?", r"address(?:es)?")),
    RelationClass("segment", frozenset({"IN_SEGMENT", "public_share_reach"}), (r"segments?", r"subnets?", r"vlans?")),
    RelationClass(
        "access",
        frozenset({"CAN_ACCESS", "CAN_READ", "CAN_WRITE", "exposed_credential_data_reach"}),
        (r"ha(?:s|ve) access", r"can access", r"access to", r"signs? in to", r"log(?:s|ged)? in to", r"can read", r"can write", r"read/write", r"read-only", r"read", r"write access", r"reach(?:es)?"),
    ),
    RelationClass("member", frozenset({"MEMBER_OF"}), (r"members? of", r"membership", r"via group", r"groups?")),
    RelationClass("federated", frozenset({"FEDERATED_AS", "federated_propagation"}), (r"federat\w*",)),
    RelationClass(
        "hosted",
        frozenset({"HOSTED_BY", "hosted_data_on_device", "public_share_reach", "absence:no_backup", "absence:partial_backup"}),
        (r"hosted (?:by|on)", r"hosts?", r"hosting"),
    ),
    RelationClass("stored", frozenset({"STORED_ON", "hosted_data_on_device"}), (r"stored on", r"stores?", r"lives on")),
    RelationClass(
        "backup",
        frozenset({"BACKS_UP", "WRITES_TO", "absence:no_backup", "absence:partial_backup"}),
        (r"backed up", r"backs? up", r"backups?", r"covers?", r"covered", r"recoverable", r"recover\w*", r"restor\w*", r"snapshots?", r"writes to", r"writes backups to"),
    ),
    RelationClass("talks", frozenset({"COMM_WITH", "QUERIED"}), (r"talks? to", r"communicat\w*", r"traffic", r"resolved")),
    RelationClass(
        "automation",
        frozenset({"ACTS_ON", "TRIGGERED_BY", "READS", "HAS_ENTITY", "MANAGED_BY", "IN_AREA", "IN_HUB", "DEFINED_IN", "RUNS_ON"}),
        (r"acts? on", r"controls?", r"trigger\w*", r"automat\w*", r"reads", r"has entity", r"entit(?:y|ies)", r"managed by", r"is in area", r"is in hub", r"defined in", r"runs on"),
    ),
    RelationClass("signal", frozenset({"HAS_SIGNAL"}), (r"signals?", r"alerts?")),
    RelationClass("runs", frozenset({"RUNS_APP"}), (r"runs", r"installed")),
    RelationClass("exposes", frozenset({"EXPOSES"}), (r"exposes", r"open ports?", r"listens? on")),
    RelationClass(
        "exposure",
        frozenset(EXPOSURE_RULES | {INFERRED_MARK}),
        (r"potentially exposed", r"possibly accessible", r"possibly reachable", r"exposed", r"exposure", r"sessions?", r"credentials? may"),
    ),
    RelationClass("path", frozenset({"path"}), (r"connected", r"path",)),
)
CLASS_BY_NAME = {c.name: c for c in CLASSES}


@lru_cache(maxsize=1)
def _phrase_patterns() -> tuple[tuple[re.Pattern[str], frozenset[str]], ...]:
    by_phrase: dict[str, set[str]] = {}
    for cls in CLASSES:
        for phrase in cls.phrases:
            by_phrase.setdefault(phrase, set()).add(cls.name)
    # Longest first so "has access" wins over "access to" inside the same words.
    ordered = sorted(by_phrase.items(), key=lambda kv: -len(kv[0]))
    return tuple((re.compile(rf"(?<![\w/-]){p}(?![\w/-])", re.I), frozenset(names)) for p, names in ordered)


def phrases_in(text: str) -> list[tuple[str, frozenset[str]]]:
    """Relation phrases in ``text`` with the classes that license each; overlapping matches are consumed once."""
    taken = [False] * len(text)
    out: list[tuple[str, frozenset[str]]] = []
    for pattern, names in _phrase_patterns():
        for m in pattern.finditer(text):
            if any(taken[m.start() : m.end()]):
                continue
            for i in range(m.start(), m.end()):
                taken[i] = True
            out.append((m.group(0), names))
    return out


def kinds_for(declared: str | None) -> frozenset[str]:
    """Kinds/rules a declared relation stands for: a class name, an edge kind, or a rule id."""
    if not declared:
        return frozenset()
    token = declared.strip()
    if token in CLASS_BY_NAME:
        return CLASS_BY_NAME[token].kinds
    upper = token.upper().replace(" ", "_")
    if upper in RELS:
        return frozenset({upper})
    if token in EXPOSURE_RULES or token.startswith(("absence:", "note:", "path")):
        return frozenset({token})
    lowered = token.casefold()
    for cls in CLASSES:
        if any(re.fullmatch(p, lowered) for p in cls.phrases):
            return cls.kinds
    return frozenset()


def licensed(relations: set[str] | frozenset[str], classes: frozenset[str]) -> bool:
    return any(CLASS_BY_NAME[c].kinds & set(relations) for c in classes)


def fact_phrase(kind: str) -> str:
    rel = RELS.get(kind)
    return (rel.reads if rel and rel.reads else kind.lower().replace("_", " "))


def fact_claim(kind: str, src_name: str, dst_name: str, *, basis: str, evidence: str, source: str | None) -> str:
    """A one-edge claim whose wording matches its basis (see ``impact.enforce_wording``)."""
    phrase = fact_phrase(kind)
    if basis == "verified":
        return f"{src_name} {phrase} {dst_name}" + (f" (per {source})" if source else "")
    if basis == "derived":
        return f"{src_name} {phrase} {dst_name} ({evidence})"
    return f"{dst_name} is possibly reachable from {src_name} through a stale {phrase} relationship"


def coverage_problems() -> list[str]:
    """Traversable kinds whose ``reads`` phrase no class licenses (kept empty by a test)."""
    problems = []
    for kind in sorted(TRAVERSABLE):
        hits = phrases_in(fact_phrase(kind))
        if not hits or not any(kind in CLASS_BY_NAME[c].kinds for _, names in hits for c in names):
            problems.append(kind)
    return problems
