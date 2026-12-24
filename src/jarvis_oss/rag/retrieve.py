"""Intent -> Fragment 5 query/impact calls. Never guesses: ambiguous links return candidates."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Iterable

from jarvis_oss.graph.impact import BACKUP_FRESH, ImpactReport, impact
from jarvis_oss.graph.projection import split_node_id
from jarvis_oss.graph.query import EdgeRef, QueryEngine, Subgraph
from jarvis_oss.rag.intent import Intent
from jarvis_oss.rag.linker import Candidate, LinkIndex, LinkResult

SUBJECT_LABELS: dict[str, list[str]] = {
    "stolen": ["Asset"],
    "compromised": ["Asset"],
    "account_takeover": ["Account"],
}
NEIGHBOR_DEPTH = {"neighbors": 2, "lookup": 1}
PATH_HOPS = 4


@dataclass
class Retrieval:
    intent: Intent
    status: str  # ok | ambiguous | not_found
    subject: str | None = None
    report: ImpactReport | None = None
    subgraph: Subgraph | None = None
    paths: list[list[EdgeRef]] = field(default_factory=list)
    endpoints: tuple[str, ...] = ()
    links: list[LinkResult] = field(default_factory=list)
    message: str = ""
    max_hops: int = PATH_HOPS

    @property
    def candidates(self) -> list[Candidate]:
        out: list[Candidate] = []
        for link in self.links:
            if link.status != "unique":
                out.extend(link.candidates)
        return out

    def to_json(self) -> dict[str, Any]:
        return {
            "intent": self.intent.to_json(),
            "status": self.status,
            "subject": self.subject,
            "message": self.message,
            "links": [link.to_json() for link in self.links],
        }


def _failed(intent: Intent, links: list[LinkResult]) -> Retrieval:
    bad = next(link for link in links if link.status != "unique")
    status = "ambiguous" if bad.status == "ambiguous" else "not_found"
    return Retrieval(intent, status, links=links, message=bad.note or f"could not resolve {bad.mention!r}")


def retrieve(
    engine: QueryEngine,
    intent: Intent,
    *,
    index: LinkIndex | None = None,
    include_stale: bool = False,
    now: datetime | None = None,
    backup_fresh: timedelta = BACKUP_FRESH,
    bases: Iterable[str] | None = None,
) -> Retrieval:
    index = index or LinkIndex.for_engine(engine)
    if intent.kind == "impact":
        link = index.link(intent.mentions[0], labels=SUBJECT_LABELS[intent.scenario or ""])
        if link.status != "unique":
            return _failed(intent, [link])
        return _impact(engine, intent, link, include_stale=include_stale, now=now, backup_fresh=backup_fresh, bases=bases)
    if intent.kind == "paths":
        links = [index.link(m) for m in intent.mentions[:2]]
        if any(link.status != "unique" for link in links):
            return _failed(intent, links)
        a, b = (link.id or "" for link in links)
        result = engine.paths(a, b, max_hops=PATH_HOPS, include_stale=include_stale)
        return Retrieval(intent, "ok", subject=a, subgraph=result.subgraph, paths=result.paths, endpoints=(a, b), links=links)
    if intent.kind == "footprint":
        link = index.link(intent.mentions[0], labels=["Person"])
        if link.status != "unique":
            return _failed(intent, [link])
        sg = engine.footprint(link.id or "", include_stale=include_stale)
        return Retrieval(intent, "ok", subject=link.id, subgraph=sg, links=[link])
    link = index.link(intent.mentions[0] if intent.mentions else "")
    if link.status != "unique":
        return _failed(intent, [link])
    depth = int(intent.options.get("depth") or NEIGHBOR_DEPTH.get(intent.kind, 1))
    sg = engine.neighbors(link.id or "", depth=depth, include_stale=include_stale)
    return Retrieval(intent, "ok", subject=link.id, subgraph=sg, links=[link])


def _impact(engine, intent, link, *, include_stale, now, backup_fresh, bases) -> Retrieval:
    try:
        report = impact(
            engine,
            intent.scenario or "",
            link.id or "",
            include_stale=include_stale,
            now=now,
            backup_fresh=backup_fresh,
            bases=list(bases) if bases else None,
        )
    except LookupError as exc:
        return Retrieval(intent, "not_found", links=[link], message=str(exc))
    return Retrieval(intent, "ok", subject=report.subject, report=report, subgraph=report.subgraph, links=[link])


def retrieve_key(
    engine: QueryEngine,
    key: str,
    *,
    scenario: str | None = None,
    include_stale: bool = False,
    now: datetime | None = None,
    backup_fresh: timedelta = BACKUP_FRESH,
    bases: Iterable[str] | None = None,
) -> Retrieval:
    """No routing: a known key with an explicit scenario, or its footprint / neighborhood."""
    matches = engine.resolve(key)
    if scenario:
        intent = Intent("impact", scenario=scenario, mentions=[key], routed_by="key")
        want = SUBJECT_LABELS[scenario]
        matches = [m for m in matches if split_node_id(m)[0] in want]
    elif matches and all(split_node_id(m)[0] == "Person" for m in matches):
        intent = Intent("footprint", mentions=[key], routed_by="key")
    else:
        intent = Intent("neighbors", mentions=[key], routed_by="key")
    index = LinkIndex.for_engine(engine)
    if len(matches) != 1:
        cands = [index.candidate(m, key, "key") for m in matches]
        status = "ambiguous" if matches else "none"
        link = LinkResult(status, matches, cands, mention=key, note=f"{len(matches)} nodes match key {key!r}")
        return _failed(intent, [link])
    link = LinkResult("unique", matches, [index.candidate(matches[0], key, "key")], mention=key)
    if intent.kind == "impact":
        return _impact(engine, intent, link, include_stale=include_stale, now=now, backup_fresh=backup_fresh, bases=bases)
    if intent.kind == "footprint":
        return Retrieval(intent, "ok", subject=matches[0], subgraph=engine.footprint(matches[0], include_stale=include_stale), links=[link])
    sg = engine.neighbors(matches[0], depth=NEIGHBOR_DEPTH["neighbors"], include_stale=include_stale)
    return Retrieval(intent, "ok", subject=matches[0], subgraph=sg, links=[link])
