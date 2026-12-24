"""Cypher-backed system of record (Neo4j 5 Community or Memgraph).

The InMemoryStore stays the working set for merges. Every mutation is committed by
projecting the working set through the ontology, diffing it against the last committed
projection, and writing the difference in ONE transaction that:

1. locks ``(:GraphMeta {id: "jarvis"})`` before reading anything,
2. reads the revision after the lock and aborts with StaleView if it is not ``base_rev``,
3. stamps every touched node, relationship, and tombstone with ``revision + 1``.

If the transaction fails the working set is restored from the committed projection, so
memory only ever reflects committed state. Startup loads a validated cache plus a delta
(``_rev > cache_rev``) and falls back to a full reload whenever correctness is in doubt.
"""

from __future__ import annotations

import logging
import random
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, TypeVar

from jarvis_oss.graph.dialect import Dialect, MemgraphDialect, Neo4jDialect
from jarvis_oss.graph.models import (
    AutomationChangeSet,
    ChangeSet,
    DataChangeSet,
    IdentityChangeSet,
    IngestCheckpoint,
    utcnow,
)
from jarvis_oss.graph.ontology import NODES, RELS, node_type, schema_version
from jarvis_oss.graph.projection import (
    Diff,
    Projection,
    diff,
    hydrate,
    node_id,
    project,
    split_node_id,
    stamp,
)
from jarvis_oss.graph.store import GraphStore, InMemoryStore
from jarvis_oss.graph.sync import (
    META_ID,
    CacheFile,
    CommitOutcomeUnknown,
    DeltaMismatch,
    GraphImporting,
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

log = logging.getLogger(__name__)
T = TypeVar("T")

DEFAULT_MAX_ATTEMPTS = 5
READ_WINDOW_ATTEMPTS = 3


def _swap_into(target: InMemoryStore, source: InMemoryStore) -> None:
    """Replace the contents of ``target`` in place so every held reference sees the new state."""
    target.__dict__.clear()
    target.__dict__.update(source.__dict__)


class CypherStore(GraphStore):
    backend = "cypher"

    def __init__(
        self,
        uri: str = "bolt://localhost:7687",
        user: str = "neo4j",
        password: str = "jarvis-dev",
        *,
        dialect: Dialect | None = None,
        cache_dir: str | Path | None = ".jarvis/cache",
        tombstone_retain: timedelta = timedelta(days=30),
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
        database: str | None = None,
    ) -> None:
        from neo4j import GraphDatabase

        self.dialect = dialect or Neo4jDialect()
        auth = (user, password) if user else None
        self._driver = GraphDatabase.driver(uri, auth=auth, **self.dialect.driver_kwargs())
        self._database = database
        self._bookmarks = GraphDatabase.bookmark_manager() if self.dialect.supports_bookmarks else None
        self._memory = InMemoryStore()
        self._projection = Projection()
        # -1 until load(): a store that has not read the graph can never pass the base_rev check.
        self._revision = -1
        self._graph_id: str | None = None
        self._floor = 0
        self._poisoned = False
        self._cache_dir = Path(cache_dir) if cache_dir else None
        self._tombstone_retain = tombstone_retain
        self._max_attempts = max(1, int(max_attempts))
        self.last_load: str | None = None
        self.last_load_reason: str | None = None
        self.stats = {"commits": 0, "stale_views": 0, "retries": 0, "locked_reads": 0}

    # ------------------------------------------------------------------ plumbing

    def _session(self, *, write: bool = True):
        from neo4j import READ_ACCESS, WRITE_ACCESS

        kwargs: dict[str, Any] = {"default_access_mode": WRITE_ACCESS if write else READ_ACCESS}
        if self._database:
            kwargs["database"] = self._database
        if self._bookmarks is not None:
            kwargs["bookmark_manager"] = self._bookmarks
        return self._driver.session(**kwargs)

    def _backoff(self, attempt: int) -> None:
        time.sleep(min(0.5, 0.02 * (2**attempt)) * (0.5 + random.random()))

    @property
    def revision(self) -> int:
        return self._revision

    @property
    def graph_id(self) -> str | None:
        return self._graph_id

    @property
    def poisoned(self) -> bool:
        return self._poisoned

    @property
    def projection(self) -> Projection:
        return self._projection

    def close(self) -> None:
        try:
            self.persist_cache()
        finally:
            self._driver.close()

    # ------------------------------------------------------------------ schema + migration

    def ensure_schema(self) -> None:
        with self._session() as session:
            self.dialect.verify(session)
            for statement in self.dialect.schema_statements():
                try:
                    session.run(statement).consume()
                except Exception as exc:  # noqa: BLE001
                    if self.dialect.is_already_exists(exc):
                        continue
                    raise
        self._ensure_meta()
        self._migrate_legacy_if_needed()
        self.load()

    def _ensure_meta(self) -> GraphMeta:
        def work(tx: Any) -> GraphMeta:
            record = tx.run(
                """
                MERGE (m:GraphMeta {id: $id})
                ON CREATE SET m.graph_id = $gid, m.revision = 0, m.state = 'ready',
                              m.tombstone_floor = 0, m.created_at = $now
                SET m.schema_version = $sv
                RETURN properties(m) AS p
                """,
                id=META_ID,
                gid=uuid.uuid4().hex,
                now=utcnow().isoformat(),
                sv=schema_version(),
            ).single()
            return GraphMeta.from_props(dict(record["p"]))

        meta = self._run_write(work)
        self._graph_id = meta.graph_id
        return meta

    def _legacy_counts(self) -> tuple[int, int]:
        with self._session(write=False) as session:
            nodes = session.run(
                "MATCH (n) WHERE n._rev IS NULL AND NOT n:GraphMeta AND NOT n:Tombstone RETURN count(n) AS c"
            ).single()["c"]
            rels = session.run("MATCH ()-[r]->() WHERE r._ident IS NULL RETURN count(r) AS c").single()["c"]
        return int(nodes), int(rels)

    def _migrate_legacy_if_needed(self) -> bool:
        nodes, rels = self._legacy_counts()
        if not nodes and not rels:
            return False
        if not isinstance(self.dialect, Neo4jDialect):
            raise RuntimeError(
                f"{self.dialect.name} holds {nodes} nodes / {rels} relationships without revisions; "
                "only Neo4j graphs written before Fragment 5 can be migrated"
            )
        from jarvis_oss.graph.legacy_neo4j import LegacyNeo4jLoader

        log.warning("migrating pre-Fragment-5 graph (%s nodes, %s relationships)", nodes, rels)
        legacy = LegacyNeo4jLoader(self._driver).load()
        proj = project(legacy)
        everything = Diff(upsert_nodes=list(proj.nodes), upsert_rels=list(proj.rels))

        def work(tx: Any) -> int:
            meta = self._lock_meta(tx)
            rev = meta.revision + 1 if meta.revision > 0 else 0
            self._write_upserts(tx, proj, everything, rev)
            tx.run("MATCH ()-[r]->() WHERE r._ident IS NULL DELETE r").consume()
            tx.run(
                "MATCH (n) WHERE n._rev IS NULL AND NOT n:GraphMeta AND NOT n:Tombstone DETACH DELETE n"
            ).consume()
            tx.run(
                "MATCH (m:GraphMeta {id: $id}) SET m.revision = $rev, m.migrated_at = $now REMOVE m._lock",
                id=META_ID,
                rev=rev,
                now=utcnow().isoformat(),
            ).consume()
            return rev

        self._run_write(work)
        self._poisoned = True  # force the next load to be a full reload of the migrated shape
        return True

    # ------------------------------------------------------------------ transactions

    def _run_write(self, work: Callable[[Any], T]) -> T:
        """One write transaction with bounded retry on transient errors.

        StaleView and GraphImporting are never retried here; the caller must catch up and
        recompute. A failure inside ``commit()`` that is not a transient rejection makes the
        outcome unknown, so the working set is poisoned.
        """
        last: BaseException | None = None
        for attempt in range(self._max_attempts):
            session = self._session(write=True)
            tx = session.begin_transaction()
            try:
                result = work(tx)
            except (StaleView, GraphImporting):
                self._safe_rollback(tx, session)
                raise
            except Exception as exc:  # noqa: BLE001
                self._safe_rollback(tx, session)
                if self.dialect.is_retryable(exc) and attempt + 1 < self._max_attempts:
                    self.stats["retries"] += 1
                    last = exc
                    self._backoff(attempt)
                    continue
                raise
            try:
                tx.commit()
            except Exception as exc:  # noqa: BLE001
                session.close()
                if self.dialect.is_retryable(exc) and attempt + 1 < self._max_attempts:
                    self.stats["retries"] += 1
                    last = exc
                    self._backoff(attempt)
                    continue
                self._poisoned = True
                raise CommitOutcomeUnknown(str(exc)) from exc
            session.close()
            return result
        raise last or RuntimeError("write transaction failed")

    @staticmethod
    def _safe_rollback(tx: Any, session: Any) -> None:
        try:
            tx.rollback()
        except Exception:  # noqa: BLE001
            pass
        try:
            session.close()
        except Exception:  # noqa: BLE001
            pass

    def _lock_meta(self, tx: Any) -> GraphMeta:
        # Take the exclusive lock first; read the revision only after holding it.
        tx.run("MATCH (m:GraphMeta {id: $id}) SET m._lock = $txid", id=META_ID, txid=uuid.uuid4().hex).consume()
        record = tx.run("MATCH (m:GraphMeta {id: $id}) RETURN properties(m) AS p", id=META_ID).single()
        if record is None:
            raise RuntimeError("GraphMeta missing; call ensure_schema() first")
        return GraphMeta.from_props(dict(record["p"]))

    def _write_upserts(self, tx: Any, proj: Projection, changes: Diff, rev: int) -> None:
        by_label: dict[str, list[dict[str, Any]]] = {}
        for nid in changes.upsert_nodes:
            label, _ = split_node_id(nid)
            spec = node_type(label)
            props = proj.nodes[nid]
            by_label.setdefault(label, []).append({"key": props[spec.key], "props": {**props, "_rev": rev}})
        for label, rows in by_label.items():
            spec = node_type(label)
            cypher = f"UNWIND $rows AS row MERGE (n:{label} {{{spec.key}: row.key}}) SET n = row.props"
            if spec.domain_label:
                cypher += f" SET n:{spec.domain_label}"
            tx.run(cypher, rows=rows).consume()

        by_shape: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
        for ident in changes.upsert_rels:
            props = proj.rels[ident]
            src_label, _ = split_node_id(props["_src"])
            dst_label, _ = split_node_id(props["_dst"])
            src_key = proj.nodes[props["_src"]][node_type(src_label).key]
            dst_key = proj.nodes[props["_dst"]][node_type(dst_label).key]
            by_shape.setdefault((props["_type"], src_label, dst_label), []).append(
                {"src": src_key, "dst": dst_key, "ident": ident, "props": {**props, "_rev": rev}}
            )
        for (type_, src_label, dst_label), rows in by_shape.items():
            sk = node_type(src_label).key
            dk = node_type(dst_label).key
            written = tx.run(
                f"""
                UNWIND $rows AS row
                MATCH (a:{src_label} {{{sk}: row.src}})
                MATCH (b:{dst_label} {{{dk}: row.dst}})
                MERGE (a)-[r:{type_} {{_ident: row.ident}}]->(b)
                SET r = row.props
                RETURN count(r) AS c
                """,
                rows=rows,
            ).single()["c"]
            if int(written) != len(rows):
                raise RuntimeError(f"{type_}: wrote {written} of {len(rows)} relationships (missing endpoint)")

    def _write_commit(self, changes: Diff, new: Projection, base_rev: int) -> tuple[int, int]:
        now = utcnow()

        def work(tx: Any) -> tuple[int, int]:
            meta = self._lock_meta(tx)
            if meta.state != "ready":
                raise GraphImporting(f"graph state is {meta.state}")
            if meta.revision != base_rev:
                raise StaleView(base_rev, meta.revision)
            rev = meta.revision + 1
            old = self._projection
            tombstones: list[Tombstone] = []

            by_type: dict[str, list[str]] = {}
            for ident in changes.delete_rels:
                type_ = old.rels[ident]["_type"]
                by_type.setdefault(type_, []).append(ident)
                tombstones.append(Tombstone("rel", type_, ident, rev, now.isoformat()))
            for type_, idents in by_type.items():
                tx.run(f"UNWIND $idents AS i MATCH ()-[r:{type_} {{_ident: i}}]->() DELETE r", idents=idents).consume()

            by_label: dict[str, list[Any]] = {}
            for nid in changes.delete_nodes:
                label, key = split_node_id(nid)
                by_label.setdefault(label, []).append(old.nodes[nid][node_type(label).key])
                tombstones.append(Tombstone("node", label, key, rev, now.isoformat()))
            for label, keys in by_label.items():
                spec = node_type(label)
                tx.run(
                    f"UNWIND $keys AS k MATCH (n:{label} {{{spec.key}: k}}) DETACH DELETE n", keys=keys
                ).consume()

            if tombstones:
                tx.run(
                    "UNWIND $rows AS t MERGE (x:Tombstone {uid: t.uid}) SET x = t",
                    rows=[t.props() for t in tombstones],
                ).consume()

            self._write_upserts(tx, new, changes, rev)

            cutoff = (now - self._tombstone_retain).isoformat()
            pruned = tx.run(
                "MATCH (t:Tombstone) WHERE t.at < $cutoff RETURN max(t.rev) AS mx", cutoff=cutoff
            ).single()["mx"]
            floor = meta.tombstone_floor
            if pruned is not None:
                tx.run("MATCH (t:Tombstone) WHERE t.at < $cutoff DELETE t", cutoff=cutoff).consume()
                floor = max(floor, int(pruned))
            tx.run(
                """
                MATCH (m:GraphMeta {id: $id})
                SET m.revision = $rev, m.tombstone_floor = $floor, m.updated_at = $now
                REMOVE m._lock
                """,
                id=META_ID,
                rev=rev,
                floor=floor,
                now=now.isoformat(),
            ).consume()
            return rev, floor

        return self._run_write(work)

    def _flush(self) -> int:
        new = project(self._memory)
        changes = diff(self._projection, new)
        if changes.empty:
            return self._revision
        rev, floor = self._write_commit(changes, new, self._revision)
        stamp(self._projection, new, changes, rev)
        self._projection = new
        self._revision = rev
        self._floor = floor
        self._memory.revision = rev
        self.stats["commits"] += 1
        return rev

    def _rollback(self) -> None:
        restored = hydrate(self._projection)
        restored.revision = self._revision
        _swap_into(self._memory, restored)

    def _ensure_usable(self) -> None:
        if self._poisoned:
            self.load()

    def _transact(self, mutate: Callable[[InMemoryStore], T]) -> T:
        self._ensure_usable()
        try:
            result = mutate(self._memory)
            self._flush()
            return result
        except BaseException:
            self._rollback()
            raise

    def run_atomic(self, fn: Callable[[], T], *, attempts: int | None = None) -> T:
        """Run a merge-and-apply function; on StaleView catch up by delta and recompute."""
        limit = attempts or self._max_attempts
        for attempt in range(limit):
            try:
                return fn()
            except StaleView:
                self.stats["stale_views"] += 1
                if attempt + 1 >= limit:
                    raise
                self.load()
        raise RuntimeError("unreachable")

    # ------------------------------------------------------------------ writes

    def apply(self, changeset: ChangeSet) -> None:
        self._transact(lambda mem: mem.apply(changeset))

    def apply_identity(self, changeset: IdentityChangeSet) -> None:
        self._transact(lambda mem: mem.apply_identity(changeset))

    def apply_automation(self, changeset: AutomationChangeSet) -> None:
        self._transact(lambda mem: mem.apply_automation(changeset))

    def apply_data(self, changeset: DataChangeSet) -> None:
        self._transact(lambda mem: mem.apply_data(changeset))

    def put_checkpoint(self, checkpoint: IngestCheckpoint) -> None:
        self._transact(lambda mem: mem.put_checkpoint(checkpoint))

    write_checkpoint = put_checkpoint

    def close_ip_conflicts(self, ip: str, holder_uid: str, at: datetime, mac: str | None = None) -> None:
        self._transact(lambda mem: mem.close_ip_conflicts(ip, holder_uid, at, mac))

    def close_missing_ips(self, asset_uid: str, source: str, current_ips: set[str], at: datetime) -> None:
        self._transact(lambda mem: mem.close_missing_ips(asset_uid, source, current_ips, at))

    def sync_memory(self) -> None:
        """Commit direct mutations of the working set (promotion, signal expiry, ledger pruning)."""
        self._transact(lambda mem: None)

    def apply_visibility_tx(self, mutator: Callable[[InMemoryStore], bool]) -> bool:
        """Apply one ingest record atomically; recompute it against a fresh view on StaleView."""
        for attempt in range(self._max_attempts):
            self._ensure_usable()
            try:
                applied = mutator(self._memory)
                if not applied:
                    if not diff(self._projection, project(self._memory)).empty:
                        self._rollback()
                    return False
                self._flush()
                return True
            except StaleView:
                self._rollback()
                self.stats["stale_views"] += 1
                if attempt + 1 >= self._max_attempts:
                    raise
                self.load()
            except BaseException:
                self._rollback()
                raise
        return False

    # ------------------------------------------------------------------ reads: load / delta

    def _read_meta(self, tx: Any) -> GraphMeta:
        record = tx.run("MATCH (m:GraphMeta {id: $id}) RETURN properties(m) AS p", id=META_ID).single()
        if record is None:
            raise RuntimeError("GraphMeta missing; call ensure_schema() first")
        return GraphMeta.from_props(dict(record["p"]))

    def _read_window(self, tx: Any, lo: int, *, locked: bool = False) -> Pull | None:
        first = self._read_meta(tx)
        pull = Pull(meta=first)
        for label, spec in NODES.items():
            for record in tx.run(f"MATCH (n:{label}) WHERE n._rev > $lo RETURN properties(n) AS p", lo=lo):
                props = dict(record["p"])
                rev = int(props.pop("_rev"))
                pull.nodes[node_id(label, props[spec.key])] = (props, rev)
        for type_ in RELS:
            for record in tx.run(f"MATCH ()-[r:{type_}]->() WHERE r._rev > $lo RETURN properties(r) AS p", lo=lo):
                props = dict(record["p"])
                rev = int(props.pop("_rev"))
                pull.rels[props["_ident"]] = (props, rev)
        if lo >= 0:
            for record in tx.run("MATCH (t:Tombstone) WHERE t.rev > $lo RETURN properties(t) AS p", lo=lo):
                pull.tombstones.append(Tombstone.from_props(dict(record["p"])))
        for label in NODES:
            row = tx.run(f"MATCH (n:{label}) RETURN count(n) AS c, sum(n._rev) AS s").single()
            pull.checksums[f"node:{label}"] = [int(row["c"] or 0), int(row["s"] or 0)]
        for type_ in RELS:
            row = tx.run(f"MATCH ()-[r:{type_}]->() RETURN count(r) AS c, sum(r._rev) AS s").single()
            pull.checksums[f"rel:{type_}"] = [int(row["c"] or 0), int(row["s"] or 0)]
        last = self._read_meta(tx)
        if last.revision != first.revision and not locked:
            return None
        pull.meta = last
        return pull

    def _pull(self, lo: int) -> Pull:
        """Read ``_rev > lo`` inside a window whose revision did not move; else a locked read."""
        for _ in range(READ_WINDOW_ATTEMPTS):
            with self._session(write=False) as session:
                tx = session.begin_transaction()
                try:
                    pull = self._read_window(tx, lo)
                finally:
                    tx.close()
            if pull is not None:
                return pull
        self.stats["locked_reads"] += 1

        def work(tx: Any) -> Pull:
            self._lock_meta(tx)
            pull = self._read_window(tx, lo, locked=True)
            assert pull is not None
            raise _LockedRead(pull)

        try:
            self._run_write(work)
        except _LockedRead as done:
            return done.pull
        raise RuntimeError("locked read returned nothing")

    def load(self) -> str:
        """Hydrate the working set: in-process catch-up, cache + delta, or full reload."""
        reason = "full reload requested"
        base: Projection | None = None
        lo = -1
        with self._session(write=False) as session:
            meta = session.execute_read(self._read_meta)
        same_graph = self._graph_id == meta.graph_id and not self._poisoned and self._revision >= 0
        if same_graph and meta.tombstone_floor <= self._revision <= meta.revision:
            base, lo, reason = self._projection, self._revision, "in-process catch-up"
        elif not self._poisoned and self._cache_dir is not None:
            cache = read_cache(cache_path(self._cache_dir, self.backend, meta.graph_id))
            usable, reason = cache_usable(cache, meta, self.backend)
            if usable and cache is not None:
                base, lo = cache.projection, cache.revision
        elif self._poisoned:
            reason = "working set poisoned"

        mode = "full"
        staging: Projection | None = None
        pull: Pull | None = None
        if base is not None:
            try:
                pull = self._pull(lo)
                if pull.meta.graph_id != meta.graph_id or pull.meta.tombstone_floor > lo:
                    raise DeltaMismatch("graph changed identity or floor during delta")
                staging = apply_pull(base, pull)
                verify_checksums(staging, pull.checksums)
                mode = "delta"
            except DeltaMismatch as exc:
                reason = f"delta rejected: {exc}"
                staging = None
        if staging is None:
            pull = self._pull(-1)
            staging = apply_pull(None, pull)
            verify_checksums(staging, pull.checksums)
        assert pull is not None
        mem = hydrate(staging)
        mem.revision = pull.meta.revision
        _swap_into(self._memory, mem)
        self._projection = staging
        self._revision = pull.meta.revision
        self._graph_id = pull.meta.graph_id
        self._floor = pull.meta.tombstone_floor
        self._poisoned = False
        self.last_load = mode
        self.last_load_reason = reason
        self.persist_cache()
        return mode

    load_from_neo4j = load

    def refresh(self) -> str:
        return self.load()

    def persist_cache(self) -> None:
        if self._cache_dir is None or self._poisoned or not self._graph_id:
            return
        write_cache(
            cache_path(self._cache_dir, self.backend, self._graph_id),
            CacheFile(
                graph_id=self._graph_id,
                backend=self.backend,
                revision=self._revision,
                schema_version=schema_version(),
                checksums=self._projection.checksums(),
                projection=self._projection,
            ),
        )

    def db_checksums(self) -> tuple[GraphMeta, dict[str, list[int]]]:
        pull = self._pull(2**62)
        return pull.meta, pull.checksums

    def verify(self) -> list[str]:
        """Compare the working set's projection with the database; returns mismatching keys."""
        meta, expected = self.db_checksums()
        if meta.revision != self._revision:
            return [f"revision local={self._revision} db={meta.revision}"]
        actual = self._projection.checksums()
        keys = sorted(set(actual) | set(expected))
        return [
            f"{k} local={actual.get(k, [0, 0])} db={expected.get(k, [0, 0])}"
            for k in keys
            if list(actual.get(k, [0, 0])) != list(expected.get(k, [0, 0]))
        ]

    # ------------------------------------------------------------------ import (graph migrate)

    def import_projection(self, proj: Projection, *, batch_size: int = 500) -> None:
        """Replace this graph with ``proj`` under a NEW graph_id. Writers refuse it until ready."""
        new_gid = uuid.uuid4().hex

        def begin(tx: Any) -> None:
            self._lock_meta(tx)
            tx.run(
                "MATCH (m:GraphMeta {id: $id}) SET m.state = 'importing', m.graph_id = $gid REMOVE m._lock",
                id=META_ID,
                gid=new_gid,
            ).consume()

        self._run_write(begin)

        def wipe(tx: Any) -> None:
            tx.run("MATCH (n) WHERE NOT n:GraphMeta DETACH DELETE n").consume()

        self._run_write(wipe)
        nids = list(proj.nodes)
        for start in range(0, len(nids), batch_size):
            chunk = Diff(upsert_nodes=nids[start : start + batch_size])
            self._run_write(lambda tx, c=chunk: self._write_upserts(tx, proj, c, 1))
        idents = list(proj.rels)
        for start in range(0, len(idents), batch_size):
            chunk = Diff(upsert_rels=idents[start : start + batch_size])
            self._run_write(lambda tx, c=chunk: self._write_upserts(tx, proj, c, 1))

        def finish(tx: Any) -> None:
            tx.run(
                """
                MATCH (m:GraphMeta {id: $id})
                SET m.revision = 1, m.state = 'ready', m.tombstone_floor = 1, m.schema_version = $sv,
                    m.imported_at = $now
                """,
                id=META_ID,
                sv=schema_version(),
                now=datetime.now(timezone.utc).isoformat(),
            ).consume()

        self._run_write(finish)
        self._graph_id = new_gid
        self._poisoned = True
        self.load()

    # ------------------------------------------------------------------ read delegation

    def __getattr__(self, name: str) -> Any:
        memory = self.__dict__.get("_memory")
        if name.startswith("_") or memory is None:
            raise AttributeError(name)
        return getattr(memory, name)

    def get_asset(self, uid):
        return self._memory.get_asset(uid)

    def list_assets(self):
        return self._memory.list_assets()

    def asset_sources_for(self, asset_uid):
        return self._memory.asset_sources_for(asset_uid)

    def assertions_for(self, asset_uid, *, include_stale=False):
        return self._memory.assertions_for(asset_uid, include_stale=include_stale)

    def edges_for(self, asset_uid, *, include_stale=False):
        return self._memory.edges_for(asset_uid, include_stale=include_stale)

    def conflicts_for(self, asset_uid):
        return self._memory.conflicts_for(asset_uid)

    def risk_for(self, asset_uid):
        return self._memory.risk_for(asset_uid)

    def find_asset_by_serial(self, serial):
        return self._memory.find_asset_by_serial(serial)

    def find_asset_by_mac(self, mac):
        return self._memory.find_asset_by_mac(mac)

    def find_asset_by_asset_tag(self, tag):
        return self._memory.find_asset_by_asset_tag(tag)

    def find_asset_by_hostname_site(self, hostname, site):
        return self._memory.find_asset_by_hostname_site(hostname, site)

    def find_assets_by_ip(self, ip):
        return self._memory.find_assets_by_ip(ip)

    def find_asset_by_radio_id(self, radio_id):
        return self._memory.find_asset_by_radio_id(radio_id)

    def get_asset_source(self, key):
        return self._memory.get_asset_source(key)


class _LockedRead(Exception):
    """Carries a locked-read result out of a write transaction that is then rolled back."""

    def __init__(self, pull: Pull) -> None:
        super().__init__("locked read")
        self.pull = pull


class Neo4jStore(CypherStore):
    backend = "neo4j"

    def __init__(self, uri: str = "bolt://localhost:7687", user: str = "neo4j", password: str = "jarvis-dev", **kwargs: Any) -> None:
        kwargs.setdefault("dialect", Neo4jDialect())
        super().__init__(uri, user, password, **kwargs)


class MemgraphStore(CypherStore):
    backend = "memgraph"

    def __init__(self, uri: str = "bolt://localhost:7688", user: str = "", password: str = "", **kwargs: Any) -> None:
        kwargs.setdefault("dialect", MemgraphDialect())
        super().__init__(uri, user, password, **kwargs)
