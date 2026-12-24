"""Shared retrieval for the framework adapters: one document per evidence item or gap."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from jarvis_oss.graph.query import QueryEngine, engine_for
from jarvis_oss.rag.ask import candidates_text
from jarvis_oss.rag.config import RagConfig
from jarvis_oss.rag.context import build_pack
from jarvis_oss.rag.intent import route
from jarvis_oss.rag.linker import LinkIndex
from jarvis_oss.rag.retrieve import retrieve


def install_hint(extra: str, package: str) -> str:
    return f"{package} is not installed; run: pip install 'jarvis-oss[{extra}]'"


def evidence_documents(
    question: str,
    *,
    store: Any = None,
    engine: QueryEngine | None = None,
    cfg: RagConfig | None = None,
    now: datetime | None = None,
    include_stale: bool = False,
) -> list[tuple[str, dict[str, Any]]]:
    """(text, metadata) per evidence item and gap. Metadata keeps ``id`` and ``basis`` so citations
    and evidence classes survive inside a framework pipeline. An unresolved question yields one
    ``kind: unresolved`` document listing the candidates instead of a guess."""
    cfg = cfg or RagConfig()
    engine = engine or engine_for(store)
    index = LinkIndex.for_engine(engine)
    fresh = timedelta(days=cfg.backup_fresh_days)
    retrieval = retrieve(engine, route(question), index=index, include_stale=include_stale, now=now, backup_fresh=fresh)
    if retrieval.status != "ok":
        meta = {"id": "unresolved", "kind": "unresolved", "basis": None, "status": retrieval.status, "revision": engine.revision()}
        return [(candidates_text(retrieval), meta)]
    pack = build_pack(retrieval, engine, question=question, index=index, now=now, backup_fresh=fresh, max_tokens=cfg.max_context_tokens)
    docs = []
    for item in pack.items:
        docs.append(
            (
                item.render(),
                {
                    "id": item.id,
                    "kind": item.kind,
                    "basis": item.basis,
                    "category": item.category,
                    "section": item.section,
                    "subject": item.frame.subject.id,
                    "subject_name": item.subject_name,
                    "claim": item.claim,
                    "rules": list(item.rules),
                    "revision": pack.revision,
                },
            )
        )
    for gap in pack.gaps:
        docs.append((gap.render(), {"id": gap.id, "kind": "gap", "basis": "gap", "topic": gap.topic, "revision": pack.revision}))
    return docs
