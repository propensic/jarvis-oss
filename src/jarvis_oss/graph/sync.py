"""Revision bookkeeping, tombstones, and the validated local cache behind delta hydration.

Invariant (enforced by CypherStore.commit): revisions are gap-free and commit in strictly
increasing order, so once revision R has been read no transaction with revision <= R can
commit later. A delta ``_rev > lo`` therefore never misses a late-committing write.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from jarvis_oss.graph.ontology import schema_version
from jarvis_oss.graph.projection import Projection, node_id

CACHE_FORMAT = 1
META_ID = "jarvis"


class StaleView(RuntimeError):
    """Another writer committed after the revision this working set was computed from."""

    def __init__(self, base_rev: int, current_rev: int) -> None:
        super().__init__(f"working set at revision {base_rev}, graph at {current_rev}")
        self.base_rev = base_rev
        self.current_rev = current_rev


class GraphImporting(RuntimeError):
    """The graph is mid-migration; writers must wait until state=ready."""


class CommitOutcomeUnknown(RuntimeError):
    """The commit call failed after the transaction was sent; the working set is poisoned."""


class DeltaMismatch(RuntimeError):
    """Staged projection disagrees with the database checksums."""


@dataclass
class GraphMeta:
    graph_id: str
    revision: int
    schema_version: str
    tombstone_floor: int = 0
    state: str = "ready"

    @classmethod
    def from_props(cls, props: dict[str, Any]) -> GraphMeta:
        return cls(
            graph_id=str(props.get("graph_id") or ""),
            revision=int(props.get("revision") or 0),
            schema_version=str(props.get("schema_version") or ""),
            tombstone_floor=int(props.get("tombstone_floor") or 0),
            state=str(props.get("state") or "ready"),
        )


@dataclass
class Tombstone:
    kind: str  # node | rel
    label: str  # node label or relationship type
    ident: str  # node key or relationship natural key
    rev: int
    at: str = ""

    @property
    def uid(self) -> str:
        return hashlib.sha1(f"{self.kind}|{self.label}|{self.ident}|{self.rev}".encode()).hexdigest()

    def props(self) -> dict[str, Any]:
        return {
            "uid": self.uid,
            "kind": self.kind,
            "label": self.label,
            "ident": self.ident,
            "rev": self.rev,
            "at": self.at,
        }

    @classmethod
    def from_props(cls, props: dict[str, Any]) -> Tombstone:
        return cls(
            kind=str(props["kind"]),
            label=str(props["label"]),
            ident=str(props["ident"]),
            rev=int(props["rev"]),
            at=str(props.get("at") or ""),
        )


@dataclass
class Pull:
    """Everything read inside one validated window ``(lo, revision]``."""

    meta: GraphMeta
    nodes: dict[str, tuple[dict[str, Any], int]] = field(default_factory=dict)
    rels: dict[str, tuple[dict[str, Any], int]] = field(default_factory=dict)
    tombstones: list[Tombstone] = field(default_factory=list)
    checksums: dict[str, list[int]] = field(default_factory=dict)


def apply_pull(base: Projection | None, pull: Pull) -> Projection:
    """Stage a pull on a copy of ``base`` (or empty for a full reload). Never mutates ``base``."""
    staging = base.copy() if base is not None else Projection()
    for nid, (props, rev) in pull.nodes.items():
        staging.nodes[nid] = props
        staging.node_rev[nid] = rev
    for ident, (props, rev) in pull.rels.items():
        staging.rels[ident] = props
        staging.rel_rev[ident] = rev
    for tomb in sorted(pull.tombstones, key=lambda t: t.rev):
        if tomb.kind == "node":
            nid = node_id(tomb.label, tomb.ident)
            if nid in staging.nodes and staging.node_rev.get(nid, 0) < tomb.rev:
                staging.remove_node(nid, before_rev=tomb.rev)
            else:
                # The node came back later; still drop incident relationships that died with it.
                for ident in [
                    i
                    for i, p in staging.rels.items()
                    if (p.get("_src") == nid or p.get("_dst") == nid) and staging.rel_rev.get(i, 0) < tomb.rev
                ]:
                    staging.rels.pop(ident, None)
                    staging.rel_rev.pop(ident, None)
        elif tomb.kind == "rel":
            if tomb.ident in staging.rels and staging.rel_rev.get(tomb.ident, 0) < tomb.rev:
                staging.rels.pop(tomb.ident, None)
                staging.rel_rev.pop(tomb.ident, None)
    return staging


def verify_checksums(staging: Projection, expected: dict[str, list[int]]) -> None:
    actual = staging.checksums()
    keys = set(actual) | set(expected)
    bad = {
        k: (actual.get(k, [0, 0]), expected.get(k, [0, 0]))
        for k in sorted(keys)
        if list(actual.get(k, [0, 0])) != list(expected.get(k, [0, 0]))
    }
    if bad:
        sample = ", ".join(f"{k} local={a} db={e}" for k, (a, e) in list(bad.items())[:5])
        raise DeltaMismatch(f"checksum mismatch: {sample}")


@dataclass
class CacheFile:
    graph_id: str
    backend: str
    revision: int
    schema_version: str
    checksums: dict[str, list[int]]
    projection: Projection


def _content_hash(body: dict[str, Any]) -> str:
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str).encode()
    return hashlib.sha256(raw).hexdigest()


def cache_path(cache_dir: Path, backend: str, graph_id: str) -> Path:
    return cache_dir / f"{backend}-{graph_id}.json"


def write_cache(path: Path, cache: CacheFile) -> None:
    body = {
        "format": CACHE_FORMAT,
        "graph_id": cache.graph_id,
        "backend": cache.backend,
        "revision": cache.revision,
        "schema_version": cache.schema_version,
        "checksums": cache.checksums,
        "projection": cache.projection.to_json(),
    }
    payload = {"content_hash": _content_hash(body), **body}
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, separators=(",", ":"), default=str), encoding="utf-8")
    os.replace(tmp, path)


def read_cache(path: Path) -> CacheFile | None:
    """Return the cache only if it parses and its content hash matches; otherwise None."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(raw, dict) or raw.get("format") != CACHE_FORMAT:
        return None
    claimed = raw.pop("content_hash", None)
    if claimed != _content_hash(raw):
        return None
    try:
        return CacheFile(
            graph_id=str(raw["graph_id"]),
            backend=str(raw["backend"]),
            revision=int(raw["revision"]),
            schema_version=str(raw["schema_version"]),
            checksums=dict(raw.get("checksums") or {}),
            projection=Projection.from_json(raw["projection"]),
        )
    except (KeyError, TypeError, ValueError):
        return None


def cache_usable(cache: CacheFile | None, meta: GraphMeta, backend: str) -> tuple[bool, str]:
    """Decide delta vs full reload. The database always wins."""
    if cache is None:
        return False, "no valid cache"
    if cache.backend != backend:
        return False, "cache from another backend"
    if cache.graph_id != meta.graph_id:
        return False, "different graph_id"
    if cache.schema_version != schema_version() or meta.schema_version != schema_version():
        return False, "schema_version changed"
    if meta.state != "ready":
        return False, f"graph state {meta.state}"
    if cache.revision > meta.revision:
        return False, "database is behind the cache (restored or rolled back)"
    if cache.revision < meta.tombstone_floor:
        return False, "cache older than tombstone_floor"
    try:
        verify_checksums(cache.projection, cache.checksums)
    except DeltaMismatch:
        return False, "cache checksums inconsistent"
    return True, "delta"
