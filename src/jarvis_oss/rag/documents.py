"""``graph export`` rows and one text document per node, for users who want a framework vector index.

The JARVIS core never depends on embeddings; these documents are an optional feed for
LlamaIndex / Haystack / LangChain indexes. Each carries node metadata so answers built on them can
still be traced back to graph keys.
"""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Iterator

from jarvis_oss.graph.ontology import NODES, TRAVERSABLE
from jarvis_oss.graph.query import display_name, public_props
from jarvis_oss.rag.lexicon import fact_phrase


def export_rows(proj: Any) -> Iterator[dict[str, Any]]:
    """Ontology-shaped node and edge rows of a projection (internal labels and structural edges excluded)."""
    for nid in sorted(proj.nodes):
        label, key = nid.split("|", 1)
        spec = NODES[label]
        if spec.internal:
            continue
        yield {"type": "node", "id": nid, "label": label, "domain": spec.domain, "key": key, "props": public_props(label, proj.nodes[nid])}
    for ident in sorted(proj.rels):
        props = proj.rels[ident]
        if props["_type"] not in TRAVERSABLE:
            continue
        yield {
            "type": "edge",
            "kind": props["_type"],
            "src": props["_src"],
            "dst": props["_dst"],
            "source": props.get("source"),
            "observed_at": props.get("observed_at"),
            "stale": bool(props.get("stale", False)),
            "evidence": props.get("evidence"),
        }


@dataclass
class GraphDocument:
    id: str
    text: str
    metadata: dict[str, Any]

    def to_json(self) -> dict[str, Any]:
        return {"id": self.id, "text": self.text, "metadata": self.metadata}


def documents_from_rows(rows: Iterable[dict[str, Any]]) -> list[GraphDocument]:
    nodes: dict[str, dict[str, Any]] = {}
    edges: dict[str, list[tuple[str, dict[str, Any]]]] = defaultdict(list)
    for row in rows:
        if row.get("type") == "node":
            nodes[row["id"]] = row
        elif row.get("type") == "edge":
            edges[row["src"]].append(("out", row))
            edges[row["dst"]].append(("in", row))

    def name(nid: str) -> str:
        row = nodes.get(nid)
        if row is None:
            return nid
        return display_name(row["label"], row.get("props"), row["key"])

    docs = []
    for nid in sorted(nodes):
        row = nodes[nid]
        props = row.get("props") or {}
        lines = [f"{row['label']} {name(nid)} (key {row['key']}; domain {row.get('domain')})."]
        shown = {k: v for k, v in props.items() if k not in ("key", "uid", "display_name", "name")}
        if shown:
            lines.append("Properties: " + "; ".join(f"{k}={v}" for k, v in sorted(shown.items())))
        facts = []
        for direction, edge in sorted(edges.get(nid, []), key=lambda e: (e[1]["kind"], e[1]["src"], e[1]["dst"])):
            phrase = fact_phrase(edge["kind"])
            tag = f" [{edge.get('evidence') or 'asserted'}{', stale' if edge.get('stale') else ''}{', ' + edge['source'] if edge.get('source') else ''}]"
            if direction == "out":
                facts.append(f"- {name(nid)} {phrase} {name(edge['dst'])}{tag}")
            else:
                facts.append(f"- {name(edge['src'])} {phrase} {name(nid)}{tag}")
        if facts:
            lines.append("Facts:")
            lines.extend(facts)
        docs.append(
            GraphDocument(
                id=nid,
                text="\n".join(lines),
                metadata={
                    "id": nid,
                    "key": row["key"],
                    "label": row["label"],
                    "domain": row.get("domain"),
                    "name": name(nid),
                    "degree": len(edges.get(nid, [])),
                    "stale": bool(props.get("stale", False)),
                },
            )
        )
    return docs


def documents_from_jsonl(path: str | Path) -> list[GraphDocument]:
    with open(path, encoding="utf-8") as fh:
        return documents_from_rows(json.loads(line) for line in fh if line.strip())
