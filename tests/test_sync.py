"""Revision consistency and cache correctness.

Pure tests cover delta staging, tombstones, and the cache gate. Live tests (Neo4j + Memgraph,
JARVIS_TEST_WIPE=1) cover interrupted commits and syncs, relationship changes and deletions,
and concurrent writers.
"""

from __future__ import annotations

import json
import threading
from dataclasses import replace
from pathlib import Path

import pytest

from graph_fixtures import FINANCE, NOW, build_home
from jarvis_oss.graph.models import IngestCheckpoint
from jarvis_oss.graph.ontology import schema_version
from jarvis_oss.graph.persist import FileGraphStore, dump_store, load_store, read_revision
from jarvis_oss.graph.projection import Projection, diff, hydrate, node_id, project, stamp
from jarvis_oss.graph.store import InMemoryStore
from jarvis_oss.graph.sync import (
    CacheFile,
    DeltaMismatch,
    GraphMeta,
    Pull,
    StaleView,
    Tombstone,
    apply_pull,
    cache_path,
    cache_usable,
    read_cache,
    verify_checksums,
    write_cache,
)


def _committed(old: Projection, new: Projection, rev: int) -> Projection:
    out = new.copy()
    stamp(old, out, diff(old, out), rev)
    return out


def _delta(old: Projection, new: Projection, rev: int, meta: GraphMeta) -> Pull:
    """What the database returns for ``_rev > old_rev``: changed rows plus tombstones."""
    changes = diff(old, new)
    pull = Pull(meta=meta, checksums=new.checksums())
    for nid in changes.upsert_nodes:
        pull.nodes[nid] = (new.nodes[nid], new.node_rev[nid])
    for ident in changes.upsert_rels:
        pull.rels[ident] = (new.rels[ident], new.rel_rev[ident])
    for nid in changes.delete_nodes:
        label, key = nid.split("|", 1)
        pull.tombstones.append(Tombstone("node", label, key, rev))
    for ident in changes.delete_rels:
        pull.tombstones.append(Tombstone("rel", old.rels[ident]["_type"], ident, rev))
    return pull


def _full(proj: Projection, meta: GraphMeta) -> Pull:
    pull = Pull(meta=meta, checksums=proj.checksums())
    pull.nodes = {nid: (p, proj.node_rev[nid]) for nid, p in proj.nodes.items()}
    pull.rels = {i: (p, proj.rel_rev[i]) for i, p in proj.rels.items()}
    return pull


@pytest.fixture
def two_revisions():
    """Revision 1: the fixture home. Revision 2: an evidence change, a dropped grant, and a deleted dataset."""
    store = InMemoryStore()
    build_home(store)
    r1 = _committed(Projection(), project(store), 1)

    grant = next(e for e in store.data_edges_for(kind="CAN_READ") if e.dst_key == FINANCE)
    del store.data_edges[grant.key]
    hosted = next(e for e in store.data_edges_for(kind="HOSTED_BY") if e.meta.get("evidence") == "asserted")
    store.data_edges[hosted.key] = replace(hosted, stale=True)
    public = "synology:home-nas:public"
    del store.datasets[public]
    for key in [k for k, e in store.data_edges.items() if public in (e.src_key, e.dst_key)]:
        del store.data_edges[key]
    r2 = _committed(r1, project(store), 2)
    meta = GraphMeta(graph_id="g1", revision=2, schema_version=schema_version())
    return r1, r2, meta


def _same(a: Projection, b: Projection) -> None:
    assert a.nodes == b.nodes
    assert a.rels == b.rels
    assert a.node_rev == b.node_rev
    assert a.rel_rev == b.rel_rev


# ---------------------------------------------------------------- delta staging


def test_delta_equals_full_reload_with_changes_and_deletions(two_revisions) -> None:
    r1, r2, meta = two_revisions
    changes = diff(r1, r2)
    assert changes.delete_nodes and changes.delete_rels and changes.upsert_rels
    staged = apply_pull(r1, _delta(r1, r2, 2, meta))
    verify_checksums(staged, r2.checksums())
    _same(staged, apply_pull(None, _full(r2, meta)))
    assert node_id("Dataset", "synology:home-nas:public") not in staged.nodes


def test_apply_pull_never_mutates_the_base(two_revisions) -> None:
    r1, r2, meta = two_revisions
    before = json.dumps(r1.to_json(), sort_keys=True)
    apply_pull(r1, _delta(r1, r2, 2, meta))
    assert json.dumps(r1.to_json(), sort_keys=True) == before


def test_missed_tombstone_is_caught_by_the_checksum_gate(two_revisions) -> None:
    r1, r2, meta = two_revisions
    pull = _delta(r1, r2, 2, meta)
    pull.tombstones = pull.tombstones[1:]
    with pytest.raises(DeltaMismatch):
        verify_checksums(apply_pull(r1, pull), pull.checksums)


def test_tombstone_then_recreate_keeps_the_new_node_but_drops_dead_relationships() -> None:
    base = Projection()
    a, b = node_id("Dataset", "a"), node_id("DataStore", "s")
    base.nodes = {a: {"key": "a"}, b: {"key": "s"}}
    base.node_rev = {a: 1, b: 1}
    base.rels = {"r1": {"_type": "STORED_ON", "_src": a, "_dst": b}}
    base.rel_rev = {"r1": 1}
    pull = Pull(meta=GraphMeta("g", 3, schema_version()))
    pull.tombstones = [Tombstone("node", "Dataset", "a", 2)]
    pull.nodes = {a: ({"key": "a", "name": "again"}, 3)}
    staged = apply_pull(base, pull)
    assert staged.nodes[a] == {"key": "a", "name": "again"} and staged.node_rev[a] == 3
    assert "r1" not in staged.rels


# ---------------------------------------------------------------- cache gate


def _cache(tmp_path: Path, proj: Projection, *, revision: int = 2, graph_id: str = "g1", backend: str = "neo4j") -> Path:
    path = cache_path(tmp_path, backend, graph_id)
    write_cache(
        path,
        CacheFile(graph_id, backend, revision, schema_version(), proj.checksums(), proj),
    )
    return path


def test_cache_round_trip_and_tamper_detection(tmp_path: Path, two_revisions) -> None:
    _, r2, _ = two_revisions
    path = _cache(tmp_path, r2)
    loaded = read_cache(path)
    assert loaded is not None and loaded.revision == 2
    _same(loaded.projection, r2)

    raw = json.loads(path.read_text(encoding="utf-8"))
    raw["revision"] = 99
    path.write_text(json.dumps(raw), encoding="utf-8")
    assert read_cache(path) is None

    path.write_text(path.read_text(encoding="utf-8")[:100], encoding="utf-8")
    assert read_cache(path) is None
    assert read_cache(tmp_path / "missing.json") is None


@pytest.mark.parametrize(
    ("meta_kwargs", "cache_kwargs", "reason"),
    [
        ({}, {"backend": "memgraph"}, "cache from another backend"),
        ({"graph_id": "other"}, {}, "different graph_id"),
        ({"schema_version": "old"}, {}, "schema_version changed"),
        ({"state": "importing"}, {}, "graph state importing"),
        ({"revision": 1}, {}, "database is behind the cache (restored or rolled back)"),
        ({"tombstone_floor": 3, "revision": 5}, {}, "cache older than tombstone_floor"),
    ],
)
def test_cache_usable_rejections(tmp_path: Path, two_revisions, meta_kwargs, cache_kwargs, reason) -> None:
    _, r2, _ = two_revisions
    cache = read_cache(_cache(tmp_path, r2, **cache_kwargs))
    meta = GraphMeta(**{"graph_id": "g1", "revision": 2, "schema_version": schema_version(), **meta_kwargs})
    assert cache_usable(cache, meta, "neo4j") == (False, reason)


def test_cache_with_inconsistent_checksums_is_rejected(tmp_path: Path, two_revisions) -> None:
    _, r2, meta = two_revisions
    bad = r2.copy()
    bad.node_rev[next(iter(bad.node_rev))] += 1
    path = cache_path(tmp_path, "neo4j", "g1")
    write_cache(path, CacheFile("g1", "neo4j", 2, schema_version(), r2.checksums(), bad))
    assert cache_usable(read_cache(path), meta, "neo4j") == (False, "cache checksums inconsistent")
    assert cache_usable(read_cache(_cache(tmp_path, r2)), meta, "neo4j") == (True, "delta")


# ---------------------------------------------------------------- memory backend (graph.json)


def _checkpoint(i: int) -> IngestCheckpoint:
    return IngestCheckpoint(source="test", stream=f"s{i}", offset=i)


def test_file_store_revisions_and_stale_view(tmp_path: Path) -> None:
    path = tmp_path / "graph.json"
    store = FileGraphStore.open(path)
    store.put_checkpoint(_checkpoint(1))
    assert store.save() and read_revision(path) == 1
    assert not store.save(), "unchanged graph must not bump the revision"

    # a writer that ignored the lock
    other = load_store(path)
    other.revision = 2
    dump_store(other, path)
    store.put_checkpoint(_checkpoint(2))
    with pytest.raises(StaleView):
        store.save()
    store.close()


def test_file_store_concurrent_writers_are_serialized(tmp_path: Path) -> None:
    path = tmp_path / "graph.json"
    errors: list[BaseException] = []

    def writer(i: int) -> None:
        try:
            store = FileGraphStore.open(path)
            try:
                store.put_checkpoint(_checkpoint(i))
                store.save()
            finally:
                store.close()
        except BaseException as exc:  # pragma: no cover - surfaced below
            errors.append(exc)

    threads = [threading.Thread(target=writer, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    final = load_store(path)
    assert final.revision == 8
    assert len(final.checkpoints) == 8


# ---------------------------------------------------------------- live: Neo4j + Memgraph


def test_live_delta_hydration_matches_full_reload(fresh_cypher, tmp_path: Path) -> None:
    writer = fresh_cypher()
    build_home(writer, atomic=True)
    reader = fresh_cypher()
    assert reader.revision == writer.revision

    grant = next(e for e in writer._memory.data_edges_for(kind="CAN_READ") if e.dst_key == FINANCE)
    del writer._memory.data_edges[grant.key]
    hosted = next(e for e in writer._memory.data_edges_for(kind="HOSTED_BY") if e.meta.get("evidence") == "asserted")
    writer._memory.data_edges[hosted.key] = replace(hosted, stale=True)
    writer.sync_memory()
    writer.put_checkpoint(_checkpoint(1))

    assert reader.load() == "delta"
    _same(reader.projection, writer.projection)
    assert reader.verify() == []
    full = fresh_cypher(cache_dir=tmp_path / "empty-cache")
    assert full.last_load == "full"
    _same(full.projection, writer.projection)


def test_live_interrupted_commit_rolls_back(fresh_cypher, monkeypatch) -> None:
    store = fresh_cypher()
    build_home(store, atomic=True)
    rev, before = store.revision, store.projection.copy()

    def boom(*args, **kwargs):
        raise RuntimeError("connection reset mid-write")

    monkeypatch.setattr(store, "_write_upserts", boom)
    with pytest.raises(RuntimeError):
        store.put_checkpoint(_checkpoint(1))
    monkeypatch.undo()

    assert store.revision == rev
    _same(store.projection, before)
    assert project(store._memory).nodes == before.nodes
    assert store.verify() == []
    store.put_checkpoint(_checkpoint(1))
    assert store.revision == rev + 1 and store.verify() == []


def test_live_interrupted_sync_keeps_the_previous_state(fresh_cypher, monkeypatch) -> None:
    writer = fresh_cypher()
    build_home(writer, atomic=True)
    reader = fresh_cypher()
    rev, before = reader.revision, reader.projection.copy()
    writer.put_checkpoint(_checkpoint(1))

    def boom(*args, **kwargs):
        raise RuntimeError("socket closed during pull")

    monkeypatch.setattr(reader, "_pull", boom)
    with pytest.raises(RuntimeError):
        reader.load()
    monkeypatch.undo()
    assert reader.revision == rev
    _same(reader.projection, before)

    assert reader.load() in ("delta", "full")
    _same(reader.projection, writer.projection)


def test_live_corrupt_cache_forces_full_reload(fresh_cypher, tmp_path: Path) -> None:
    writer = fresh_cypher()
    build_home(writer, atomic=True)
    writer.persist_cache()
    path = cache_path(tmp_path / "cache", writer.backend, writer.graph_id)
    path.write_text(path.read_text(encoding="utf-8").replace('"revision"', '"revisi0n"', 1), encoding="utf-8")
    reader = fresh_cypher()
    assert reader.last_load == "full" and reader.last_load_reason == "no valid cache"
    assert reader.verify() == []


def test_live_stale_view_is_refused_without_run_atomic(fresh_cypher) -> None:
    a, b = fresh_cypher(), fresh_cypher()
    a.put_checkpoint(_checkpoint(1))
    with pytest.raises(StaleView):
        b.put_checkpoint(_checkpoint(2))
    assert b.revision == a.revision - 1
    assert "stream=s2" not in repr(list(b._memory.checkpoints.values()))
    b.run_atomic(lambda: b.put_checkpoint(_checkpoint(2)))
    assert b.revision == a.revision + 1
    assert len(b._memory.checkpoints) == 2


def test_live_concurrent_writers_produce_gap_free_revisions(fresh_cypher) -> None:
    stores = [fresh_cypher(), fresh_cypher()]
    start = stores[0].revision
    per_writer = 10
    errors: list[BaseException] = []

    def writer(idx: int) -> None:
        store = stores[idx]
        try:
            for i in range(per_writer):
                cp = _checkpoint(idx * 100 + i)
                store.run_atomic(lambda: store.put_checkpoint(cp), attempts=50)
        except BaseException as exc:  # pragma: no cover - surfaced below
            errors.append(exc)

    threads = [threading.Thread(target=writer, args=(i,)) for i in range(len(stores))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    for store in stores:
        store.load()
        assert store.revision == start + per_writer * len(stores)
        assert len(store._memory.checkpoints) == per_writer * len(stores)
        assert store.verify() == []
        revs = sorted(set(store.projection.node_rev.values()))
        assert revs[-1] == store.revision
