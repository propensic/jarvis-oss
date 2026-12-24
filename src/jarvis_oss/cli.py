"""jarvis-oss CLI — discover assets, observe network visibility, identity, automation, print trees."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import defaultdict
from datetime import timedelta
from pathlib import Path

from jarvis_oss.config import graph_settings, load_sources_config, models_settings, network_settings, rag_settings
from jarvis_oss.graph.attribute import DEFAULT_HOME_CIDRS, NetworkConfig
from jarvis_oss.graph.automation_merge import (
    DEFAULT_HISTORY_MAX_PER_ENTITY,
    apply_automation_snapshot,
    apply_state_history,
    history_since,
)
from jarvis_oss.graph.data_merge import apply_data_snapshot
from jarvis_oss.graph.data_risk import backup_is_fresh, principals_with_access
from jarvis_oss.graph.identity_merge import apply_identity_observations
from jarvis_oss.graph.impact import BASES, GROUP_TITLES, SCENARIOS, impact
from jarvis_oss.graph.ingest import ingest_records
from jarvis_oss.graph.merge import apply_observations
from jarvis_oss.graph.models import DEFAULT_HISTORY_DOMAINS, Assertion, IngestCheckpoint, normalize_key, utcnow
from jarvis_oss.graph.ontology import DOMAINS, NODES, TRAVERSABLE
from jarvis_oss.graph.persist import FileGraphStore, dump_store, graph_lock, read_revision
from jarvis_oss.graph.projection import hydrate, project
from jarvis_oss.graph.query import engine_for
from jarvis_oss.graph.sync import cache_path, read_cache
from jarvis_oss.graph.store import (
    CypherStore,
    GraphStore,
    InMemoryStore,
    MemgraphStore,
    Neo4jStore,
    working_memory,
)
from jarvis_oss.models.cli import add_models_parser
from jarvis_oss.models.config import ROLES, ModelsConfig
from jarvis_oss.models.context import TokenizerRequiredError
from jarvis_oss.models.registry import Registry
from jarvis_oss.models.roles import IndependenceError, build_role_clients
from jarvis_oss.models.traces import TraceWriter
from jarvis_oss.rag.ask import ask, candidates_text
from jarvis_oss.rag.config import ROUTER_MODES, RagConfig
from jarvis_oss.rag.context import build_pack
from jarvis_oss.rag.documents import export_rows
from jarvis_oss.rag.eval import load_yaml, run_eval
from jarvis_oss.rag.llm import ChatClient, LLMError, LocalOnlyError
from jarvis_oss.rag.retrieve import retrieve_key
from jarvis_oss.sources.registry import (
    automation_registry,
    build_automation_source,
    build_data_source,
    build_identity_source,
    data_registry,
    build_source,
    build_visibility_source,
    identity_registry,
    source_registry,
    visibility_registry,
)


def _memory_path(graph: dict) -> Path:
    return Path(graph.get("path") or os.environ.get("JARVIS_GRAPH_PATH") or ".jarvis/graph.json")


def graph_backend(graph: dict) -> str:
    return (graph.get("backend") or os.environ.get("JARVIS_GRAPH_BACKEND") or "memory").lower()


def _cypher_kwargs(graph: dict) -> dict:
    return {
        "cache_dir": graph.get("cache_path") or os.environ.get("JARVIS_GRAPH_CACHE") or ".jarvis/cache",
        "tombstone_retain": timedelta(days=float(graph.get("tombstone_retain") or 30)),
    }


def build_store(graph: dict, backend: str | None = None) -> GraphStore:
    backend = backend or graph_backend(graph)
    if backend == "neo4j":
        store: CypherStore = Neo4jStore(
            uri=graph.get("uri") or os.environ.get("NEO4J_URI", "bolt://localhost:7687"),
            user=graph.get("user") or os.environ.get("NEO4J_USER", "neo4j"),
            password=graph.get("password") or os.environ.get("NEO4J_PASSWORD", "jarvis-dev"),
            **_cypher_kwargs(graph),
        )
    elif backend == "memgraph":
        store = MemgraphStore(
            uri=graph.get("uri") or os.environ.get("MEMGRAPH_URI", "bolt://localhost:7688"),
            user=graph.get("user") or os.environ.get("MEMGRAPH_USER", ""),
            password=graph.get("password") or os.environ.get("MEMGRAPH_PASSWORD", ""),
            **_cypher_kwargs(graph),
        )
    elif backend == "memory":
        return FileGraphStore.open(_memory_path(graph))
    else:
        raise ValueError(f"unknown graph backend: {backend}")
    try:
        store.ensure_schema()
    except BaseException:
        store.close()
        raise
    return store


def save_store(store: GraphStore, graph: dict) -> None:
    if isinstance(store, FileGraphStore):
        store.save()
    elif isinstance(store, CypherStore):
        store.persist_cache()
    elif isinstance(store, InMemoryStore):
        dump_store(store, _memory_path(graph))


def network_config_from(options: dict) -> NetworkConfig:
    home = options.get("home_cidrs") or list(DEFAULT_HOME_CIDRS)
    if isinstance(home, str):
        home = [home]
    return NetworkConfig(
        home_cidrs=tuple(home),
        ip_hold=timedelta(hours=float(options.get("ip_hold") or 24)),
        lookback=timedelta(minutes=float(options.get("lookback") or 15)),
        ledger_retain=timedelta(days=float(options.get("ledger_retain") or 7)),
        signal_open_ttl=timedelta(days=float(options.get("signal_open_ttl") or 7)),
    )


def cmd_discover(args: argparse.Namespace) -> int:
    config_path = Path(args.config)
    configs = load_sources_config(config_path) if config_path.exists() else {}
    graph = graph_settings(configs) if configs else {}
    store = build_store(graph)

    names: list[str]
    if args.all:
        names = [n for n in source_registry if configs.get(n) and configs[n].enabled]
        if not names:
            names = list(source_registry)
    elif args.source:
        names = [args.source]
    else:
        print("specify --source or --all", file=sys.stderr)
        return 2

    for name in names:
        cfg = configs.get(name)
        options = dict(cfg.options) if cfg else {}
        if name == "nmap" and args.target:
            options["target"] = args.target
            options["force_live"] = True
        if cfg and not cfg.enabled and not args.source:
            continue
        if cfg is None:
            from jarvis_oss.sources.base import SourceConfig

            cfg = SourceConfig(name=name, options=options)
        else:
            cfg.options.update(options)

        source = build_source(name, cfg)
        try:
            observations = list(source.discover())
        except (RuntimeError, ValueError, FileNotFoundError) as exc:
            print(f"error ({name}): {exc}", file=sys.stderr)
            store.close()
            return 1
        store.run_atomic(lambda: apply_observations(store, observations))
        print(f"{name}: {len(observations)} observation(s)")

    save_store(store, graph)
    print(f"assets in graph: {len(store.list_assets())}")
    store.close()
    return 0


def _checkpoint_for(name: str, cfg) -> IngestCheckpoint:
    options = cfg.options if cfg else {}
    path = options.get("log_dir") or options.get("eve_path") or options.get("sessions_path") or options.get("alerts_path")
    inode = None
    offset = None
    if path and Path(path).exists():
        stat = Path(path).stat()
        inode = getattr(stat, "st_ino", None)
        offset = stat.st_size
    return IngestCheckpoint(
        source=name,
        stream=name,
        path=str(path) if path else None,
        inode=inode,
        offset=offset,
        last_event_ts=utcnow(),
    )


def cmd_observe(args: argparse.Namespace) -> int:
    config_path = Path(args.config)
    configs = load_sources_config(config_path) if config_path.exists() else {}
    graph = graph_settings(configs) if configs else {}
    network = network_config_from(network_settings(configs) if configs else {})
    store = build_store(graph)

    names: list[str]
    if args.all:
        names = [n for n in visibility_registry if configs.get(n) and configs[n].enabled]
        if not names:
            names = list(visibility_registry)
    elif args.source:
        names = [args.source]
    else:
        print("specify --source or --all", file=sys.stderr)
        return 2

    for name in names:
        cfg = configs.get(name)
        options = dict(cfg.options) if cfg else {}
        if cfg and not cfg.enabled and not args.source:
            continue
        if cfg is None:
            from jarvis_oss.sources.base import SourceConfig

            cfg = SourceConfig(name=name, options=options)
        else:
            cfg.options.update(options)
        source = build_visibility_source(name, cfg)
        try:
            records = list(source.observe())
        except (RuntimeError, ValueError, FileNotFoundError, KeyError) as exc:
            print(f"error ({name}): {exc}", file=sys.stderr)
            store.close()
            return 1
        stats = ingest_records(store, records, network)
        store.put_checkpoint(_checkpoint_for(name, cfg))
        print(f"{name}: {stats['applied']} applied, {stats['skipped']} skipped")

    save_store(store, graph)
    print(f"assets in graph: {len(store.list_assets())}")
    store.close()
    return 0


def format_asset_tree(store: GraphStore, uid: str) -> str:
    resolved = store.resolve_uid(uid) if hasattr(store, "resolve_uid") else uid
    asset = store.get_asset(uid)
    if asset is None:
        return f"asset not found: {uid}"

    assertions = store.assertions_for(resolved)
    edges = store.edges_for(resolved)
    conflicts = store.conflicts_for(resolved)
    sources = store.asset_sources_for(resolved)
    risk = store.risk_for(resolved)
    sentinel = store.sentinel_for(resolved) if hasattr(store, "sentinel_for") else None

    by_field: dict[str, list[Assertion]] = defaultdict(list)
    for a in assertions:
        by_field[a.field].append(a)

    lines: list[str] = []
    title = asset.display_name or resolved
    lines.append(title)
    lines.append(f"  uid: {resolved}")
    if uid != resolved:
        lines.append(f"  redirected_from: {uid}")

    for field in sorted(by_field):
        if field in {"owner", "segment"}:
            continue
        values = by_field[field]
        unique = {normalize_key(v.value) or v.value: v.value for v in values}
        if len(unique) == 1:
            value = next(iter(unique.values()))
            srcs = sorted({v.source for v in values})
            lines.append(f"  {field}: {value}  [{', '.join(srcs)}]")
        else:
            lines.append(f"  {field}:")
            for v in values:
                lines.append(f"    - {v.value} ({v.source})")

    ips = sorted({e.target_key for e in edges if e.kind == "HAS_IP"})
    if ips:
        lines.append("  IPs:")
        for ip in ips:
            srcs = sorted({e.source for e in edges if e.kind == "HAS_IP" and e.target_key == ip})
            lines.append(f"    - {ip}  [{', '.join(srcs)}]")

    people = [e for e in edges if e.kind == "ASSIGNED_TO"]
    if people:
        lines.append("  Users:")
        for edge in people:
            name = edge.meta.get("name") or edge.target_key
            lines.append(f"    - {name} ({edge.source})")

        mem = working_memory(store)
        id_lines: list[str] = []
        seen_people: set[str] = set()
        for edge in people:
            pkey = mem.resolve_person_key(edge.target_key)
            if pkey in seen_people:
                continue
            seen_people.add(pkey)
            accts = mem.accounts_for_person(pkey, include_stale=False)
            if not accts:
                continue
            id_lines.append(f"    - Person: {pkey}")
            for acct in sorted(accts, key=lambda a: a.key):
                id_lines.append(f"      - Account: {acct.key}")
                for fed_edge in mem.identity_edges_for(src_key=acct.key, kind="FEDERATED_AS", include_stale=False):
                    id_lines.append(f"        - Federated: {fed_edge.dst_key}")
                for app_edge in mem.identity_edges_for(src_key=acct.key, kind="CAN_ACCESS", include_stale=False):
                    app = mem.identity_apps.get(app_edge.dst_key)
                    label = app.name if app else app_edge.dst_key
                    id_lines.append(f"        - App: {label}")
        if id_lines:
            lines.append("  Identities:")
            lines.extend(id_lines)

    apps = [e for e in edges if e.kind == "RUNS_APP"]
    if apps:
        lines.append("  Applications:")
        for edge in apps:
            label = edge.meta.get("name") or edge.target_key
            version = edge.meta.get("version")
            if version:
                label = f"{label} {version}"
            lines.append(f"    - {label} ({edge.source})")

    segments = [e for e in edges if e.kind == "IN_SEGMENT"]
    if segments:
        lines.append("  Network Segment:")
        for edge in segments:
            lines.append(f"    - {edge.target_key} ({edge.source})")

    services = [e for e in edges if e.kind == "EXPOSES"]
    if services:
        lines.append("  Services:")
        for edge in services:
            label = f"{edge.meta.get('proto')}/{edge.meta.get('port')}"
            product = edge.meta.get("product")
            if product:
                label = f"{label} {product}"
            lines.append(f"    - {label} ({edge.source})")

    if hasattr(store, "comm_for"):
        comms = store.comm_for(resolved)
        if comms:
            lines.append("  Traffic:")
            for comm in comms:
                direction = "->" if comm.src_uid == resolved else "<-"
                peer = comm.dst_key if comm.src_uid == resolved else comm.src_uid
                lines.append(
                    f"    - {direction} {peer} {comm.proto}/{comm.dst_port} "
                    f"conns={comm.conn_count} bytes={comm.bytes_orig + comm.bytes_resp} ({comm.source})"
                )

        queries = store.queried_for(resolved)
        if queries:
            lines.append("  Queries:")
            for query in queries:
                lines.append(f"    - {query.name} count={query.count} ({query.source})")

        open_signals = store.signals_for(resolved, include_closed=False)
        all_signals = store.signals_for(resolved, include_closed=True)
        historical = len(all_signals) - len(open_signals)
        lines.append("  Risk Signals:")
        if not open_signals:
            lines.append("    - none")
        else:
            for signal in open_signals:
                occ = len(store.occurrences_for(signal.uid))
                lines.append(
                    f"    - {signal.title or signal.uid} status={signal.status} occurrences={occ} ({signal.source})"
                )
        if historical:
            lines.append(f"  Historical signals: {historical}")

    mem = working_memory(store)
    lines.extend(format_automation_section(mem, resolved))
    lines.extend(format_data_section(mem, resolved))

    if risk:
        lines.append(f"  Risk Score: {risk.score} ({', '.join(risk.reasons) or 'none'})")
    if sentinel:
        lines.append(f"  Sentinel Score: {sentinel.score} ({', '.join(sentinel.reasons) or 'none'})")
    auto_score = mem.automation_score_for(resolved)
    if auto_score:
        lines.append(f"  Automation Score: {auto_score.score} ({', '.join(auto_score.reasons) or 'none'})")

    lines.append("  Sources:")
    for src in sorted(sources, key=lambda s: s.key):
        lines.append(f"    - {src.key}  last_seen={src.last_seen.isoformat()}")

    lines.append("  Conflicts:")
    if not conflicts:
        lines.append("    - none")
    else:
        assertion_map = {a.uid: a for a in assertions}
        for a in store.assertions_for(resolved, include_stale=True):
            assertion_map.setdefault(a.uid, a)
        seen: set[tuple[str, str, str]] = set()
        for conflict in conflicts:
            left = assertion_map.get(conflict.left_uid)
            right = assertion_map.get(conflict.right_uid)
            if not left or not right:
                lines.append(f"    - {conflict.field}: {conflict.left_uid} vs {conflict.right_uid}")
                continue
            key = (conflict.field, left.value, right.value)
            if key in seen:
                continue
            seen.add(key)
            lines.append(
                f"    - {conflict.field}: {left.value} ({left.source}) vs {right.value} ({right.source})"
            )

    return "\n".join(lines)


RECENT_CHANGES = 5


def format_automation_section(mem: InMemoryStore, uid: str) -> list[str]:
    entities = mem.entities_for_asset(uid)
    hubs_run = [e.src_key for e in mem.automation_edges_for(kind="RUNS_ON") if mem.resolve_uid(e.dst_key) == uid]
    areas = [e for e in mem.automation_edges_for(kind="IN_AREA") if mem.resolve_uid(e.src_key) == uid]
    if not entities and not hubs_run and not areas:
        return []
    lines = ["  Automation:"]
    for hub_key in sorted(hubs_run):
        lines.append(f"    - Runs hub: {hub_key}")
    hub_keys = sorted({e.hub_key for e in entities})
    for hub_key in hub_keys:
        lines.append(f"    - Hub: {hub_key}")
    for edge in sorted(areas, key=lambda e: e.dst_key):
        area = mem.areas.get(edge.dst_key)
        label = area.name if area and area.name else edge.dst_key
        lines.append(f"    - Area: {label} ({edge.dst_key})")
    if entities:
        lines.append("    - Entities:")
        for entity in entities:
            state = entity.state if entity.state is not None else "-"
            tag = "" if entity.available else "  [unavailable]"
            lines.append(f"      - {entity.entity_id} = {state} ({entity.source}){tag}")
    rule_lines: list[str] = []
    for entity in entities:
        for kind, verb in (("TRIGGERED_BY", "triggered by"), ("READS", "reads"), ("ACTS_ON", "acts on")):
            for edge in mem.automation_edges_for(dst_key=entity.key, kind=kind):
                auto = mem.automations.get(edge.src_key)
                name = auto.name if auto and auto.name else edge.src_key
                disabled = "" if not auto or auto.enabled else " [disabled]"
                rule_lines.append(f"      - {name} ({edge.src_key}) {verb} {entity.entity_id}{disabled}")
    if rule_lines:
        lines.append("    - Automations:")
        lines.extend(sorted(set(rule_lines)))
    changes = sorted(
        (c for e in entities for c in mem.state_changes_for(e.key)),
        key=lambda c: c.at,
        reverse=True,
    )[:RECENT_CHANGES]
    if changes:
        lines.append("    - Recent changes:")
        for change in changes:
            entity_id = change.entity_key.rsplit(":", 1)[-1]
            lines.append(f"      - {entity_id}: {change.from_state or '-'} -> {change.to_state or '-'} at {change.at.isoformat()}")
    return lines


def _backup_line(job, now) -> str:
    fresh = backup_is_fresh(job, now)
    last = job.last_success_at.isoformat() if job.last_success_at else "never"
    tag = "fresh" if fresh else "NOT fresh"
    return f"{job.name or job.key} ({job.source}) status={job.status} last_success={last} [{tag}]"


def format_data_section(mem: InMemoryStore, uid: str) -> list[str]:
    hosted = mem.datasets_hosted_on(uid)
    backups = [j for j in mem.backups_of(uid) if not j.stale]
    score = mem.data_score_for(uid)
    stores = sorted(
        {e.src_key for e in mem.data_edges_for(kind="HOSTED_BY") if mem.resolve_uid(e.dst_key) == uid}
    )
    if not hosted and not backups and not score and not stores:
        return []
    now = utcnow()
    lines = ["  Data:"]
    for key in stores:
        store = mem.data_stores.get(key)
        if store is None or store.stale:
            continue
        enc = " encrypted" if store.encrypted else ""
        lines.append(f"    - Store: {store.name or key} ({store.kind}{enc}, {store.source})")
    if hosted:
        lines.append("    - Datasets:")
        for dataset in hosted:
            tags = [t for t, on in (("public", dataset.public), ("encrypted", dataset.encrypted)) if on]
            access = principals_with_access(mem, dataset.key)
            suffix = f" [{', '.join(tags)}]" if tags else ""
            lines.append(f"      - {dataset.name or dataset.key}{suffix} accounts_with_access={len(access)}")
            for edge in mem.data_edges_for(kind="BACKS_UP", dst_key=dataset.key):
                job = mem.backup_jobs.get(edge.src_key)
                if job and not job.stale:
                    lines.append(f"        backup: {_backup_line(job, now)}")
    lines.append("    - Backups:")
    if not backups:
        lines.append("      - none")
    for job in backups:
        lines.append(f"      - {_backup_line(job, now)}")
    if score:
        lines.append(f"  Data Score: {score.score} ({', '.join(score.reasons) or 'none'})")
    return lines


def format_rule(store: GraphStore, key: str) -> str:
    mem = working_memory(store)
    auto = mem.automations.get(key)
    if auto is None:
        return f"automation not found: {key}"
    lines = [auto.name or key, f"  key: {key}", f"  hub: {auto.hub_key}", f"  enabled: {str(auto.enabled).lower()}"]
    if auto.mode:
        lines.append(f"  mode: {auto.mode}")
    if auto.stale:
        lines.append("  stale: true")
    for kind, title in (("TRIGGERED_BY", "Triggers"), ("READS", "Reads"), ("ACTS_ON", "Targets")):
        edges = mem.automation_edges_for(src_key=key, kind=kind)
        lines.append(f"  {title}:")
        if not edges:
            lines.append("    - none")
            continue
        for edge in sorted(edges, key=lambda e: e.dst_key):
            entity = mem.entities.get(edge.dst_key)
            state = f" = {entity.state}" if entity and entity.state is not None else ""
            lines.append(f"    - {edge.dst_key}{state}")
            asset_uid = mem.asset_for_entity(edge.dst_key)
            if asset_uid:
                asset = mem.get_asset(asset_uid)
                label = asset.display_name if asset and asset.display_name else asset_uid
                lines.append(f"      asset: {label} ({asset_uid})")
                owners = [e for e in mem.edges_for(asset_uid) if e.kind == "ASSIGNED_TO"]
                for owner in owners:
                    lines.append(f"      owner: {owner.meta.get('name') or owner.target_key} ({owner.source})")
    lines.append(f"  Unresolved refs: {auto.unresolved_refs}")
    for meta_key in ("mqtt_topics", "http_hosts"):
        values = auto.meta.get(meta_key) or []
        if values:
            lines.append(f"  {meta_key}: {', '.join(values)}")
    return "\n".join(lines)


def cmd_automation(args: argparse.Namespace) -> int:
    config_path = Path(args.config)
    configs = load_sources_config(config_path) if config_path.exists() else {}
    graph = graph_settings(configs) if configs else {}
    network = network_config_from(network_settings(configs) if configs else {})
    store = build_store(graph)

    names: list[str]
    if args.all:
        names = [n for n in automation_registry if configs.get(n) and configs[n].enabled]
        if not names:
            names = list(automation_registry)
    elif args.source:
        names = [args.source]
    else:
        print("specify --source or --all", file=sys.stderr)
        return 2

    for name in names:
        cfg = configs.get(name)
        options = dict(cfg.options) if cfg else {}
        if cfg and not cfg.enabled and not args.source:
            continue
        if cfg is None:
            from jarvis_oss.sources.base import SourceConfig

            cfg = SourceConfig(name=name, options=options)
        else:
            cfg.options.update(options)
        source = build_automation_source(name, cfg)
        try:
            snapshot = source.snapshot()
            now = source.reference_time() or utcnow()
            store.run_atomic(lambda: apply_automation_snapshot(store, snapshot, now=now))
            print(
                f"{name}: {len(snapshot.devices)} device(s), {len(snapshot.entities)} entities, "
                f"{len(snapshot.automations)} automation(s)"
            )
            if args.history:
                opts = cfg.options
                since = history_since(
                    store,
                    name,
                    source.instance,
                    now=now,
                    window=timedelta(hours=float(opts.get("history_window") or 24)),
                    lookback=network.lookback,
                )
                records = source.history(since, now)
                stats = store.run_atomic(
                    lambda: apply_state_history(
                        store,
                        records,
                        source=name,
                        instance=source.instance,
                        now=now,
                        retain=timedelta(days=float(opts.get("history_retain") or 7)),
                        max_per_entity=int(opts.get("history_max_per_entity") or DEFAULT_HISTORY_MAX_PER_ENTITY),
                        domains=opts.get("history_domains") or DEFAULT_HISTORY_DOMAINS,
                        include_presence=source.include_presence,
                    )
                )
                print(
                    f"{name}: history {stats['applied']} applied, {stats['skipped']} skipped, "
                    f"{stats['filtered']} filtered, {stats['pruned']} pruned"
                )
        except (RuntimeError, ValueError, FileNotFoundError, KeyError) as exc:
            print(f"error ({name}): {exc}", file=sys.stderr)
            store.close()
            return 1

    save_store(store, graph)
    print(f"assets in graph: {len(store.list_assets())}")
    store.close()
    return 0


def cmd_automations(args: argparse.Namespace) -> int:
    config_path = Path(args.config)
    configs = load_sources_config(config_path) if config_path.exists() else {}
    graph = graph_settings(configs) if configs else {}
    store = build_store(graph)
    mem = working_memory(store)
    for auto in sorted(mem.automations.values(), key=lambda a: a.key):
        flags = []
        if not auto.enabled:
            flags.append("disabled")
        if auto.stale:
            flags.append("stale")
        suffix = f"\t[{', '.join(flags)}]" if flags else ""
        print(f"{auto.key}\t{auto.name or ''}{suffix}")
    store.close()
    return 0


def cmd_rule(args: argparse.Namespace) -> int:
    config_path = Path(args.config)
    configs = load_sources_config(config_path) if config_path.exists() else {}
    graph = graph_settings(configs) if configs else {}
    store = build_store(graph)
    print(format_rule(store, args.key))
    store.close()
    return 0


def cmd_areas(args: argparse.Namespace) -> int:
    config_path = Path(args.config)
    configs = load_sources_config(config_path) if config_path.exists() else {}
    graph = graph_settings(configs) if configs else {}
    store = build_store(graph)
    mem = working_memory(store)
    by_hub: dict[str, list] = defaultdict(list)
    for area in mem.areas.values():
        by_hub[area.hub_key].append(area)
    for hub_key in sorted(by_hub):
        print(hub_key)
        for area in sorted(by_hub[hub_key], key=lambda a: a.key):
            assets = [e.src_key for e in mem.automation_edges_for(dst_key=area.key, kind="IN_AREA")]
            stale = " [stale]" if area.stale else ""
            print(f"  {area.key}\t{area.name or ''}\tassets={len(set(assets))}{stale}")
    store.close()
    return 0


def cmd_asset(args: argparse.Namespace) -> int:
    config_path = Path(args.config)
    configs = load_sources_config(config_path) if config_path.exists() else {}
    graph = graph_settings(configs) if configs else {}
    store = build_store(graph)
    print(format_asset_tree(store, args.uid))
    store.close()
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    config_path = Path(args.config)
    configs = load_sources_config(config_path) if config_path.exists() else {}
    graph = graph_settings(configs) if configs else {}
    store = build_store(graph)
    for asset in store.list_assets():
        print(f"{asset.uid}\t{asset.display_name or ''}")
    store.close()
    return 0


def cmd_identify(args: argparse.Namespace) -> int:
    config_path = Path(args.config)
    configs = load_sources_config(config_path) if config_path.exists() else {}
    graph = graph_settings(configs) if configs else {}
    store = build_store(graph)

    names: list[str]
    if args.all:
        names = [n for n in identity_registry if configs.get(n) and configs[n].enabled]
        if not names:
            names = list(identity_registry)
    elif args.source:
        names = [args.source]
    else:
        print("specify --source or --all", file=sys.stderr)
        return 2

    for name in names:
        cfg = configs.get(name)
        options = dict(cfg.options) if cfg else {}
        if cfg and not cfg.enabled and not args.source:
            continue
        if cfg is None:
            from jarvis_oss.sources.base import SourceConfig

            cfg = SourceConfig(name=name, options=options)
        else:
            cfg.options.update(options)
        source = build_identity_source(name, cfg)
        try:
            observations = list(source.identify())
        except (RuntimeError, ValueError, FileNotFoundError, KeyError) as exc:
            print(f"error ({name}): {exc}", file=sys.stderr)
            store.close()
            return 1
        store.run_atomic(lambda: apply_identity_observations(store, observations))
        print(f"{name}: {len(observations)} account(s)")

    save_store(store, graph)
    print(f"people in graph: {len(store.list_people())}")
    store.close()
    return 0


def format_person_tree(store: GraphStore, key: str) -> str:
    mem = working_memory(store)
    mem.hydrate_people_from_edges()
    resolved = mem.resolve_person_key(key)
    person = mem.get_person(key)
    if person is None:
        return f"person not found: {key}"

    lines: list[str] = [person.display_name or resolved, f"  key: {resolved}"]
    if key != resolved:
        lines.append(f"  redirected_from: {key}")

    accounts = mem.accounts_for_person(resolved, include_stale=True)
    lines.append("  Accounts:")
    if not accounts:
        lines.append("    - none")
    else:
        for acct in sorted(accounts, key=lambda a: a.key):
            stale_tag = " [stale]" if acct.stale else ""
            lines.append(f"    - {acct.key}{stale_tag}")
            feds = mem.identity_edges_for(src_key=acct.key, kind="FEDERATED_AS", include_stale=False)
            for fed in feds:
                lines.append(f"      - federated: {fed.dst_key}")
            grps = mem.identity_edges_for(src_key=acct.key, kind="MEMBER_OF", include_stale=False)
            for grp in grps:
                gnode = mem.identity_groups.get(grp.dst_key)
                lines.append(f"      - group: {gnode.name if gnode else grp.dst_key}")
            apps = mem.identity_edges_for(src_key=acct.key, kind="CAN_ACCESS", include_stale=False)
            for app_edge in apps:
                anode = mem.identity_apps.get(app_edge.dst_key)
                lines.append(f"      - app: {anode.name if anode else app_edge.dst_key}")

    devices = mem.assets_assigned_to(resolved)
    lines.append("  Devices:")
    if not devices:
        lines.append("    - none")
    else:
        for uid in devices:
            asset = mem.get_asset(uid)
            label = asset.display_name if asset and asset.display_name else uid
            lines.append(f"    - {label} ({uid})")

    share_lines: list[str] = []
    for acct in sorted(accounts, key=lambda a: a.key):
        if acct.stale:
            continue
        direct = [(e, None) for e in mem.data_edges_for(src_key=acct.key) if e.kind in ("CAN_READ", "CAN_WRITE")]
        via = [
            (e, grp.dst_key)
            for grp in mem.identity_edges_for(src_key=acct.key, kind="MEMBER_OF", include_stale=False)
            for e in mem.data_edges_for(src_key=grp.dst_key)
            if e.kind in ("CAN_READ", "CAN_WRITE")
        ]
        grants: dict[tuple[str, str | None], set[str]] = defaultdict(set)
        for edge, group in direct + via:
            grants[(edge.dst_key, group)].add("write" if edge.kind == "CAN_WRITE" else "read")
        for (dataset_key, group), kinds in sorted(grants.items(), key=lambda kv: (kv[0][0], kv[0][1] or "")):
            dataset = mem.datasets.get(dataset_key)
            label = dataset.name if dataset and dataset.name else dataset_key
            access = "read/write" if "write" in kinds else "read"
            via_text = f" via group {group}" if group else ""
            share_lines.append(f"    - {label} ({access}) as {acct.key}{via_text}")
    lines.append("  Share access:")
    lines.extend(share_lines or ["    - none"])

    score = mem.identity_score_for(resolved)
    if score:
        lines.append(f"  Identity Score: {score.score} ({', '.join(score.reasons) or 'none'})")

    assertions = mem.identity_assertions_for(resolved, include_stale=True)
    if assertions:
        lines.append("  Assertions:")
        for a in sorted(assertions, key=lambda x: (x.field, x.stale, x.source, x.value)):
            stale_tag = " [stale]" if a.stale else ""
            lines.append(f"    - {a.field}: {a.value} ({a.source}){stale_tag}")

    conflicts = mem.identity_conflicts_for(resolved)
    lines.append("  Conflicts:")
    if not conflicts:
        lines.append("    - none")
    else:
        amap = {a.uid: a for a in assertions}
        seen: set[tuple[str, str, str]] = set()
        for conflict in conflicts:
            left = amap.get(conflict.left_uid)
            right = amap.get(conflict.right_uid)
            if not left or not right:
                lines.append(f"    - {conflict.field}: {conflict.left_uid} vs {conflict.right_uid}")
                continue
            ckey = (conflict.field, left.value, right.value)
            if ckey in seen:
                continue
            seen.add(ckey)
            lines.append(
                f"    - {conflict.field}: {left.value} ({left.source}) vs {right.value} ({right.source})"
            )

    return "\n".join(lines)


def cmd_people(args: argparse.Namespace) -> int:
    config_path = Path(args.config)
    configs = load_sources_config(config_path) if config_path.exists() else {}
    graph = graph_settings(configs) if configs else {}
    store = build_store(graph)
    for person in sorted(store.list_people(), key=lambda p: p.key):
        print(f"{person.key}\t{person.display_name or ''}")
    store.close()
    return 0


def cmd_person(args: argparse.Namespace) -> int:
    config_path = Path(args.config)
    configs = load_sources_config(config_path) if config_path.exists() else {}
    graph = graph_settings(configs) if configs else {}
    store = build_store(graph)
    print(format_person_tree(store, args.key))
    store.close()
    return 0


def cmd_signals(args: argparse.Namespace) -> int:
    config_path = Path(args.config)
    configs = load_sources_config(config_path) if config_path.exists() else {}
    graph = graph_settings(configs) if configs else {}
    store = build_store(graph)
    mem = working_memory(store)
    signals = list(mem.signals.values())
    if not args.all:
        signals = [s for s in signals if s.status == "open"]
    for signal in sorted(signals, key=lambda s: s.uid):
        occs = mem.occurrences_for(signal.uid)
        print(
            f"{signal.uid}\tasset={signal.asset_uid or '-'}\tstatus={signal.status}\t"
            f"occurrences={len(occs)}\tsource={signal.source}\t{signal.title or ''}"
        )
        if args.all:
            for occ in occs:
                print(f"  occurrence {occ.uid} status={occ.status} at={occ.observed_at.isoformat()}")
    store.close()
    return 0


def _open(args: argparse.Namespace) -> tuple[dict, dict, GraphStore]:
    config_path = Path(args.config)
    configs = load_sources_config(config_path) if config_path.exists() else {}
    graph = graph_settings(configs) if configs else {}
    return configs, graph, build_store(graph)


def cmd_data(args: argparse.Namespace) -> int:
    configs, graph, store = _open(args)
    if args.all:
        names = [n for n in data_registry if configs.get(n) and configs[n].enabled] or list(data_registry)
    elif args.source:
        names = [args.source]
    else:
        print("specify --source or --all", file=sys.stderr)
        store.close()
        return 2
    for name in names:
        cfg = configs.get(name)
        if cfg and not cfg.enabled and not args.source:
            continue
        if cfg is None:
            from jarvis_oss.sources.base import SourceConfig

            cfg = SourceConfig(name=name)
        source = build_data_source(name, cfg)
        try:
            snapshot = source.snapshot()
        except (RuntimeError, ValueError, FileNotFoundError, KeyError) as exc:
            print(f"error ({name}): {exc}", file=sys.stderr)
            store.close()
            return 1
        store.run_atomic(lambda: apply_data_snapshot(store, snapshot))
        print(
            f"{name}: {len(snapshot.stores)} store(s), {len(snapshot.datasets)} dataset(s), "
            f"{len(snapshot.jobs)} backup job(s), {len(snapshot.identities)} account(s)"
        )
    save_store(store, graph)
    print(f"datasets in graph: {sum(1 for d in working_memory(store).datasets.values() if not d.stale)}")
    store.close()
    return 0


def cmd_datasets(args: argparse.Namespace) -> int:
    _, _, store = _open(args)
    mem = working_memory(store)
    for dataset in sorted(mem.datasets.values(), key=lambda d: d.key):
        if dataset.stale and not args.all:
            continue
        hosts = sorted(
            {
                mem.resolve_uid(e.dst_key)
                for e in mem.data_edges_for(kind="HOSTED_BY", src_key=dataset.store_key or "")
            }
        )
        host_names = [(mem.get_asset(h).display_name if mem.get_asset(h) else None) or h for h in hosts]
        tags = [t for t, on in (("public", dataset.public), ("encrypted", dataset.encrypted), ("stale", dataset.stale)) if on]
        print(
            f"{dataset.key}\t{dataset.name or ''}\thost={','.join(host_names) or '-'}\t"
            f"accounts={len(principals_with_access(mem, dataset.key))}" + (f"\t[{', '.join(tags)}]" if tags else "")
        )
    store.close()
    return 0


def cmd_backups(args: argparse.Namespace) -> int:
    _, _, store = _open(args)
    mem = working_memory(store)
    now = utcnow()
    for job in sorted(mem.backup_jobs.values(), key=lambda j: j.key):
        if job.stale and not args.all:
            continue
        targets = []
        for edge in mem.data_edges_for(kind="BACKS_UP", src_key=job.key):
            asset = mem.get_asset(edge.dst_key)
            dataset = mem.datasets.get(edge.dst_key)
            targets.append((asset.display_name if asset else None) or (dataset.name if dataset else None) or edge.dst_key)
        print(f"{job.key}\t{_backup_line(job, now)}\tcovers={','.join(sorted(targets)) or '-'}")
    store.close()
    return 0


def _print_report(report) -> None:
    print(f"{report.scenario}: {report.subject_name} ({report.subject})  revision={report.revision}")
    for note in report.notes:
        print(f"  note: {note}")
    counts = report.counts()
    for basis in ("verified", "derived", "inferred"):
        group = report.group(basis)
        print(f"{GROUP_TITLES[basis]} ({counts[basis]}):")
        if not group:
            print("  - none")
        for finding in group:
            tags = f"  [{', '.join(finding.flags)}]" if finding.flags else ""
            print(f"  - {finding.claim}{tags}")
            if finding.rules:
                print(f"      rules: {', '.join(finding.rules)}")
            for assumption in finding.assumptions:
                print(f"      assumes: {assumption}")
            for mitigation in finding.mitigations:
                print(f"      mitigation: {mitigation}")
            if finding.weakest_link:
                print(f"      weakest link: {finding.weakest_link}")
            for step in finding.path:
                when = f" @ {step.observed_at}" if step.observed_at else ""
                src = f" ({step.source})" if step.source else ""
                print(f"      | {step.kind} {step.src} -> {step.dst} [{step.evidence}]{src}{when}")


def cmd_impact(args: argparse.Namespace) -> int:
    _, _, store = _open(args)
    try:
        engine = engine_for(store, prefer="memory" if args.engine == "memory" else None)
        report = impact(
            engine,
            args.scenario,
            args.key,
            include_stale=args.include_stale,
            backup_fresh=timedelta(days=float(args.backup_fresh)),
            bases=args.basis or None,
        )
    except LookupError as exc:
        print(str(exc), file=sys.stderr)
        store.close()
        return 1
    if args.json:
        print(json.dumps(report.to_json(), indent=2, default=str))
    else:
        _print_report(report)
    store.close()
    return 0


def _print_subgraph(sg) -> None:
    for node in sorted(sg.nodes.values(), key=lambda n: n.id):
        name = node.props.get("display_name") or node.props.get("name") or ""
        print(f"node {node.id}\t{node.domain or '-'}\t{name}")
    for edge in sorted(sg.edges.values(), key=lambda e: e.ident):
        stale = " [stale]" if edge.stale else ""
        print(f"edge {edge.src} -[{edge.kind} {edge.evidence}]-> {edge.dst} ({edge.source}){stale}")


def cmd_neighbors(args: argparse.Namespace) -> int:
    _, _, store = _open(args)
    engine = engine_for(store, prefer="memory" if args.engine == "memory" else None)
    sg = engine.neighbors(args.key, depth=args.depth, rels=args.rels or None, include_stale=args.include_stale)
    if args.json:
        print(json.dumps(sg.to_json(), indent=2, default=str))
    else:
        _print_subgraph(sg)
    store.close()
    return 0 if sg.nodes else 1


def cmd_paths(args: argparse.Namespace) -> int:
    _, _, store = _open(args)
    engine = engine_for(store, prefer="memory" if args.engine == "memory" else None)
    result = engine.paths(args.src, args.dst, max_hops=args.max_hops, include_stale=args.include_stale)
    if args.json:
        print(json.dumps(result.to_json(), indent=2, default=str))
    else:
        if not result.paths:
            print("no path")
        starts = set(engine.resolve(args.src))
        for i, path in enumerate(result.paths, 1):
            node = path[0].src if path[0].src in starts else path[0].dst
            chain = node
            for edge in path:
                node = edge.other(node)
                chain += f" -[{edge.kind} {edge.evidence}]- {node}"
            print(f"{i}: {chain}")
    store.close()
    return 0 if result.paths else 1


def _graph_counts(store: GraphStore) -> tuple[dict[str, int], dict[str, int]]:
    proj = store.projection if isinstance(store, CypherStore) else project(working_memory(store))
    labels: dict[str, int] = defaultdict(int)
    rels: dict[str, int] = defaultdict(int)
    for nid in proj.nodes:
        labels[nid.split("|", 1)[0]] += 1
    for props in proj.rels.values():
        rels[props["_type"]] += 1
    return dict(labels), dict(rels)


def cmd_graph(args: argparse.Namespace) -> int:
    configs, graph, store = _open(args)
    try:
        return _GRAPH_ACTIONS[args.action](args, graph, store)
    finally:
        store.close()


def _graph_stats(args, graph, store) -> int:
    labels, rels = _graph_counts(store)
    backend = store.backend if isinstance(store, CypherStore) else "memory"
    print(f"backend: {backend}")
    print(f"revision: {store.revision}")
    if isinstance(store, CypherStore):
        print(f"graph_id: {store.graph_id}")
        print(f"load: {store.last_load} ({store.last_load_reason})")
        cache = store._cache_dir and cache_path(store._cache_dir, store.backend, store.graph_id or "")
        cached = read_cache(cache) if cache else None
        print(f"cache: {cache} revision={cached.revision if cached else '-'}")
    by_domain: dict[str, int] = defaultdict(int)
    for label, count in labels.items():
        spec = NODES.get(label)
        by_domain[(spec.domain if spec and not spec.internal else None) or "internal"] += count
    print("domains:")
    for domain in [*DOMAINS, "internal"]:
        if by_domain.get(domain):
            print(f"  {domain}: {by_domain[domain]}")
    print("labels:")
    for label in sorted(labels):
        print(f"  {label}: {labels[label]}")
    print("relationships:")
    for type_ in sorted(rels):
        print(f"  {type_}: {rels[type_]}")
    return 0


def _graph_verify(args, graph, store) -> int:
    if not isinstance(store, CypherStore):
        mem = working_memory(store)
        proj = project(mem)
        ok = project(hydrate(proj)).nodes == proj.nodes and project(hydrate(proj)).rels == proj.rels
        print(f"memory backend revision {store.revision}: round-trip {'ok' if ok else 'MISMATCH'}")
        return 0 if ok else 1
    problems = store.verify()
    if problems and args.repair:
        print(f"{len(problems)} mismatch(es); forcing a full reload")
        store._poisoned = True
        store.load()
        problems = store.verify()
    if problems:
        for line in problems:
            print(f"MISMATCH {line}")
        return 1
    print(f"ok: revision {store.revision}, memory matches the database ({store.last_load})")
    return 0


def _graph_export(args, graph, store) -> int:
    if args.format != "jsonl":
        print("only --format jsonl is supported", file=sys.stderr)
        return 2
    proj = store.projection if isinstance(store, CypherStore) else project(working_memory(store))
    out = open(args.out, "w", encoding="utf-8") if args.out else sys.stdout
    try:
        for row in export_rows(proj):
            out.write(json.dumps(row, default=str) + "\n")
    finally:
        if args.out:
            out.close()
    return 0


def _graph_migrate(args, graph, store) -> int:
    source_backend = store.backend if isinstance(store, CypherStore) else "memory"
    if args.to == source_backend:
        print(f"already on {args.to}", file=sys.stderr)
        return 2
    proj = (store.projection if isinstance(store, CypherStore) else project(working_memory(store))).copy()
    if args.to == "memory":
        path = Path(args.path) if args.path else _memory_path(graph)
        if path.exists() and not args.force:
            print(f"{path} already exists; pass --force to replace it", file=sys.stderr)
            return 2
        target_mem = hydrate(proj)
        with graph_lock(path):
            target_mem.revision = read_revision(path) + 1
            dump_store(target_mem, path)
        print(f"migrated {len(proj.nodes)} nodes / {len(proj.rels)} relationships to {path}")
        return 0
    target_graph = {k: v for k, v in graph.items() if k in ("cache_path", "tombstone_retain")}
    if args.uri:
        target_graph["uri"] = args.uri
    target = build_store(target_graph, backend=args.to)
    try:
        if target.projection.nodes and not args.force:
            print(
                f"{args.to} already holds {len(target.projection.nodes)} nodes; pass --force to replace them",
                file=sys.stderr,
            )
            return 2
        target.import_projection(proj)
        problems = target.verify()
        print(
            f"migrated {len(proj.nodes)} nodes / {len(proj.rels)} relationships to {args.to} "
            f"(graph_id {target.graph_id}, revision {target.revision}, verify {'ok' if not problems else problems})"
        )
        return 0 if not problems else 1
    finally:
        target.close()


_GRAPH_ACTIONS = {
    "stats": _graph_stats,
    "verify": _graph_verify,
    "export": _graph_export,
    "migrate": _graph_migrate,
}


def _rag_config(configs: dict) -> RagConfig:
    return RagConfig.from_dict(rag_settings(configs) if configs else {})


def _models_config(configs: dict) -> ModelsConfig:
    return ModelsConfig.from_dict(models_settings(configs) if configs else None)


def _role_models(values: list[str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for value in values or []:
        role, sep, model = value.partition("=")
        if not sep or role not in ROLES or not model:
            raise ValueError(f"--role-model expects role=model with role in {', '.join(ROLES)}; got {value!r}")
        out[role] = model
    return out


def _print_explain(answer) -> None:
    g = answer.grounding
    if g is not None:
        print("")
        print(
            f"grounding: {g.status}  claims={g.total}  citation_valid={g.citation_valid}  supported={g.supported}  "
            f"deterministic_supported={g.deterministic_supported}  rounds={g.rounds}  model={answer.model or '-'}  revision={answer.revision}"
        )
        if g.judged or g.judge_errors:
            print(f"  judge: judged={g.judged} rejected={g.judge_rejected} errors={g.judge_errors} (can only reject; never rescues)")
        for reason in g.reasons:
            print(f"  repair reason: {reason}")
    if answer.models:
        print("models: " + "  ".join(f"{role}={model}" for role, model in answer.models.items() if model))
    if answer.context:
        c = answer.context
        print(
            f"context: check={c.get('context_check')} prompt={c.get('prompt_tokens')} x{c.get('safety_factor')} "
            f"+ reply {c.get('reply_tokens')} + margin {c.get('margin')} = {c.get('required')}  num_ctx={c.get('num_ctx')} cap={c.get('cap')}"
        )
    for note in answer.notes:
        print(f"  note: {note}")
    for i, attempt in enumerate(answer.attempts, 1):
        print(f"model round {i}:")
        for check in attempt:
            _print_check(check)
    if answer.claims and (answer.model == "template" or not answer.attempts):
        print("rendered claims:")
        for check in answer.claims:
            _print_check(check)


def _print_check(check) -> None:
    cites = ",".join(check.claim.cites) or "-"
    validity = "valid" if check.citation_valid else "INVALID"
    failed = f"  failed: {', '.join(check.failed)}" if check.failed else ""
    judge = f"  judge: {check.judge}" if check.judge else ""
    print(f"  [{check.status}] cites={cites} ({validity}) {check.claim.text}{failed}{judge}")


def cmd_ask(args: argparse.Namespace) -> int:
    configs, _, store = _open(args)
    try:
        cfg = _rag_config(configs)
        models_cfg = _models_config(configs)
        role_models = _role_models(args.role_model)
        if role_models and not models_cfg.enabled:
            raise ValueError("--role-model needs a models: section in the config (Ollama roles)")
        tracer = TraceWriter(models_cfg.traces_path) if models_cfg.enabled and models_cfg.traces.enabled else None
        answer = ask(
            args.question,
            store,
            cfg=cfg,
            no_llm=args.no_llm,
            context_only=args.context_only,
            include_stale=args.include_stale,
            bases=args.basis or None,
            model=args.model,
            engine_prefer="memory" if args.engine == "memory" else None,
            models_cfg=models_cfg,
            registry=Registry(models_cfg.registry_path) if models_cfg.enabled else None,
            role_models=role_models,
            tracer=tracer,
        )
    except (LocalOnlyError, LLMError, IndependenceError, TokenizerRequiredError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()
    if args.json:
        print(json.dumps(answer.to_json(), indent=2, default=str))
    else:
        print(answer.text)
        if args.explain:
            _print_explain(answer)
    return 0 if answer.status in ("answered", "context_only") else 1


def cmd_rag(args: argparse.Namespace) -> int:
    configs, _, store = _open(args)
    try:
        return _RAG_ACTIONS[args.action](args, configs, store)
    except (LocalOnlyError, LLMError, IndependenceError, TokenizerRequiredError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()


def _rag_context(args, configs, store) -> int:
    cfg = _rag_config(configs)
    engine = engine_for(store, prefer="memory" if args.engine == "memory" else None)
    fresh = timedelta(days=cfg.backup_fresh_days)
    retrieval = retrieve_key(engine, args.key, scenario=args.scenario, include_stale=args.include_stale, backup_fresh=fresh)
    if retrieval.status != "ok":
        print(candidates_text(retrieval), file=sys.stderr)
        return 1
    pack = build_pack(retrieval, engine, question=args.key, backup_fresh=fresh, max_tokens=cfg.max_context_tokens)
    print(json.dumps(pack.to_json(), indent=2, default=str) if args.json else pack.to_prompt())
    return 0


FIXTURE_DIR = Path(__file__).resolve().parents[2] / "tests"


def _rag_eval(args, configs, store) -> int:
    cfg = _rag_config(configs)
    questions_path = Path(args.questions) if args.questions else FIXTURE_DIR / "fixtures" / "rag" / "questions.yaml"
    adversarial_path = Path(args.adversarial) if args.adversarial else FIXTURE_DIR / "fixtures" / "rag" / "adversarial_answers.yaml"
    if not questions_path.exists():
        print(f"golden set not found: {questions_path} (pass --questions)", file=sys.stderr)
        return 2
    now = None
    if args.fixture:
        sys.path.insert(0, str(FIXTURE_DIR))
        try:
            from graph_fixtures import NOW, build_home
        except ImportError:
            print(f"--fixture needs a source checkout with {FIXTURE_DIR}/graph_fixtures.py", file=sys.stderr)
            return 2
        fixture_store = InMemoryStore()
        build_home(fixture_store)
        engine, now = engine_for(fixture_store), NOW
    else:
        engine = engine_for(store, prefer="memory" if args.engine == "memory" else None)
    questions = load_yaml(questions_path)
    adversarial = load_yaml(adversarial_path) if adversarial_path.exists() else []
    mode = args.router
    models_cfg = _models_config(configs)
    need_chat = not args.no_llm or mode != "rules"
    chat = roles = None
    if need_chat and models_cfg.enabled:
        roles = build_role_clients(
            models_cfg, cfg, registry=Registry(models_cfg.registry_path),
            overrides={"answer": args.model} if args.model else None,
            need_router=mode != "rules", need_judge=cfg.support.judge == "llm" and not args.no_llm,
        )
    elif need_chat:
        chat = ChatClient.from_settings(cfg.llm, model=args.model)
    try:
        report = run_eval(engine, questions, adversarial, cfg=cfg, chat=chat, roles=roles, no_llm=args.no_llm, now=now,
                          router_mode=mode, on_error=models_cfg.judge.on_error)
    finally:
        if chat is not None:
            chat.close()
        if roles is not None:
            roles.close()
    if args.json:
        print(json.dumps(report, indent=2, default=str))
        return 0
    for row in report["rows"]:
        g = row.get("grounding") or {}
        mark = "ok" if row["routing_ok"] and row["linking_ok"] else "MISS"
        print(
            f"{mark:4} {row['id']}: {row['status']}  support={g.get('support_rate', '-')}  "
            f"citations={g.get('citation_validity', '-')}  grounding={g.get('status', '-')}"
        )
    for row in report["adversarial"]:
        mark = "caught" if row.get("caught") else "MISSED"
        print(f"{mark:6} {row['id']}: expected {row.get('expected')} got {row.get('status')} {row.get('failed', row.get('error'))}")
    print("")
    for key in (
        "questions",
        "models",
        "router_mode",
        "routing_accuracy",
        "linking_accuracy",
        "answers",
        "citation_validity",
        "support_rate",
        "support_rate_deterministic",
        "judge_reject_rate",
        "unsupported_by_check",
        "wording_violations",
        "fallback_rate",
        "repair_rate",
        "latency_p50_s",
        "latency_p95_s",
    ):
        print(f"{key}: {report[key]}")
    print(f"adversarial caught: {report['adversarial_caught']}/{report['adversarial_cases']}")
    return 0


_RAG_ACTIONS = {
    "context": _rag_context,
    "eval": _rag_eval,
}


def main(argv: list[str] | None = None) -> int:
    default_config = str(Path("config/sources.yaml"))
    parser = argparse.ArgumentParser(prog="jarvis-oss", description="JARVIS OSS — asset discovery and network visibility")
    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument(
        "--config",
        default=argparse.SUPPRESS,
        help=f"path to sources YAML (default: {default_config})",
    )
    parser.add_argument("--config", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    sub = parser.add_subparsers(dest="command", required=True)

    discover = sub.add_parser(
        "discover",
        parents=[shared],
        help="run discovery sources into the asset graph",
    )
    discover.add_argument("--source", choices=sorted(source_registry), help="single source")
    discover.add_argument("--all", action="store_true", help="all enabled sources")
    discover.add_argument("--target", help="nmap target override")
    discover.add_argument("--persist-memory", action="store_true", help=argparse.SUPPRESS)
    discover.set_defaults(func=cmd_discover)

    observe = sub.add_parser(
        "observe",
        parents=[shared],
        help="ingest network visibility sources into the asset graph",
    )
    observe.add_argument("--source", choices=sorted(visibility_registry), help="single visibility source")
    observe.add_argument("--all", action="store_true", help="all enabled visibility sources")
    observe.set_defaults(func=cmd_observe)

    asset = sub.add_parser("asset", parents=[shared], help="print asset tree")
    asset.add_argument("uid")
    asset.set_defaults(func=cmd_asset)

    list_cmd = sub.add_parser("list", parents=[shared], help="list asset uids")
    list_cmd.set_defaults(func=cmd_list)

    signals = sub.add_parser("signals", parents=[shared], help="list risk signals")
    signals.add_argument("--all", action="store_true", help="include resolved and expired signals")
    signals.set_defaults(func=cmd_signals)

    identify = sub.add_parser(
        "identify",
        parents=[shared],
        help="ingest identity provider sources into the identity graph",
    )
    identify.add_argument("--source", choices=sorted(identity_registry), help="single identity source")
    identify.add_argument("--all", action="store_true", help="all enabled identity sources")
    identify.set_defaults(func=cmd_identify)

    people_cmd = sub.add_parser("people", parents=[shared], help="list person keys")
    people_cmd.set_defaults(func=cmd_people)

    person_cmd = sub.add_parser("person", parents=[shared], help="print person identity tree")
    person_cmd.add_argument("key")
    person_cmd.set_defaults(func=cmd_person)

    automation = sub.add_parser(
        "automation",
        parents=[shared],
        help="ingest device automation hubs (read-only) into the asset graph",
    )
    automation.add_argument("--source", choices=sorted(automation_registry), help="single automation source")
    automation.add_argument("--all", action="store_true", help="all enabled automation sources")
    automation.add_argument("--history", action="store_true", help="also pull bounded state-change history")
    automation.set_defaults(func=cmd_automation)

    automations_cmd = sub.add_parser("automations", parents=[shared], help="list automation keys")
    automations_cmd.set_defaults(func=cmd_automations)

    rule_cmd = sub.add_parser("rule", parents=[shared], help="print an automation's triggers, reads, and targets")
    rule_cmd.add_argument("key")
    rule_cmd.set_defaults(func=cmd_rule)

    areas_cmd = sub.add_parser("areas", parents=[shared], help="list areas per automation hub")
    areas_cmd.set_defaults(func=cmd_areas)

    data_cmd = sub.add_parser("data", parents=[shared], help="ingest data/backup sources (read-only) into the graph")
    data_cmd.add_argument("--source", choices=sorted(data_registry), help="single data source")
    data_cmd.add_argument("--all", action="store_true", help="all enabled data sources")
    data_cmd.set_defaults(func=cmd_data)

    datasets_cmd = sub.add_parser("datasets", parents=[shared], help="list datasets (shares, backed-up path sets)")
    datasets_cmd.add_argument("--all", action="store_true", help="include stale datasets")
    datasets_cmd.set_defaults(func=cmd_datasets)

    backups_cmd = sub.add_parser("backups", parents=[shared], help="list backup jobs and freshness")
    backups_cmd.add_argument("--all", action="store_true", help="include stale jobs")
    backups_cmd.set_defaults(func=cmd_backups)

    engine_help = "query engine: database (default for neo4j/memgraph) or the in-memory working set"
    impact_cmd = sub.add_parser("impact", parents=[shared], help="impact scenario with verified/derived/inferred findings")
    impact_cmd.add_argument("key", help="asset uid (stolen/compromised) or account key (account_takeover)")
    impact_cmd.add_argument("--scenario", choices=SCENARIOS, required=True)
    impact_cmd.add_argument("--basis", choices=BASES, action="append", help="only show these evidence classes")
    impact_cmd.add_argument("--include-stale", action="store_true", help="follow stale edges (never verified)")
    impact_cmd.add_argument("--backup-fresh", default=7, type=float, help="days a backup counts as recoverable")
    impact_cmd.add_argument("--engine", choices=("auto", "memory"), default="auto", help=engine_help)
    impact_cmd.add_argument("--json", action="store_true")
    impact_cmd.set_defaults(func=cmd_impact)

    neighbors_cmd = sub.add_parser("neighbors", parents=[shared], help="traversable neighborhood of a node")
    neighbors_cmd.add_argument("key")
    neighbors_cmd.add_argument("--depth", type=int, default=2, help="1-3 hops")
    neighbors_cmd.add_argument("--rels", action="append", choices=sorted(TRAVERSABLE), help="restrict relationship types")
    neighbors_cmd.add_argument("--include-stale", action="store_true")
    neighbors_cmd.add_argument("--engine", choices=("auto", "memory"), default="auto", help=engine_help)
    neighbors_cmd.add_argument("--json", action="store_true")
    neighbors_cmd.set_defaults(func=cmd_neighbors)

    paths_cmd = sub.add_parser("paths", parents=[shared], help="shortest paths between two nodes")
    paths_cmd.add_argument("src")
    paths_cmd.add_argument("dst")
    paths_cmd.add_argument("--max-hops", type=int, default=4, help="1-5 hops")
    paths_cmd.add_argument("--include-stale", action="store_true")
    paths_cmd.add_argument("--engine", choices=("auto", "memory"), default="auto", help=engine_help)
    paths_cmd.add_argument("--json", action="store_true")
    paths_cmd.set_defaults(func=cmd_paths)

    graph_cmd = sub.add_parser("graph", parents=[shared], help="graph system-of-record maintenance")
    graph_sub = graph_cmd.add_subparsers(dest="action", required=True)
    graph_sub.add_parser("stats", parents=[shared], help="counts per domain/label, revision, cache status")
    verify_cmd = graph_sub.add_parser("verify", parents=[shared], help="compare memory with the database checksums")
    verify_cmd.add_argument("--repair", action="store_true", help="force a full reload and rewrite the cache")
    export_cmd = graph_sub.add_parser("export", parents=[shared], help="ontology-shaped node/edge dump")
    export_cmd.add_argument("--format", default="jsonl", choices=("jsonl",))
    export_cmd.add_argument("--out", help="write to a file instead of stdout")
    migrate_cmd = graph_sub.add_parser("migrate", parents=[shared], help="full write of this graph to another backend")
    migrate_cmd.add_argument("--to", required=True, choices=("neo4j", "memgraph", "memory"))
    migrate_cmd.add_argument("--uri", help="target Bolt URI (default from NEO4J_URI / MEMGRAPH_URI)")
    migrate_cmd.add_argument("--path", help="target graph.json for --to memory")
    migrate_cmd.add_argument("--force", action="store_true", help="replace a non-empty target")
    graph_cmd.set_defaults(func=cmd_graph)

    ask_cmd = sub.add_parser("ask", parents=[shared], help="answer a question from the graph with cited, checked claims")
    ask_cmd.add_argument("question")
    ask_cmd.add_argument("--no-llm", action="store_true", help="template answer from the evidence; no model call")
    ask_cmd.add_argument("--context-only", action="store_true", help="print the context pack the model would see")
    ask_cmd.add_argument("--json", action="store_true", help="answer, claims, support checks, and context pack")
    ask_cmd.add_argument("--explain", action="store_true", help="show each claim with citations, support status, failed checks")
    ask_cmd.add_argument("--model", help="override rag.llm.model (the answer model)")
    ask_cmd.add_argument("--role-model", action="append", metavar="ROLE=MODEL", help="override one role's model (router, answer, judge); repeatable")
    ask_cmd.add_argument("--basis", choices=BASES, action="append", help="only use these evidence classes")
    ask_cmd.add_argument("--include-stale", action="store_true", help="follow stale edges (never verified)")
    ask_cmd.add_argument("--engine", choices=("auto", "memory"), default="auto", help=engine_help)
    ask_cmd.set_defaults(func=cmd_ask)

    rag_cmd = sub.add_parser("rag", parents=[shared], help="RAG context packs and grounding evaluation")
    rag_sub = rag_cmd.add_subparsers(dest="action", required=True)
    context_cmd = rag_sub.add_parser("context", parents=[shared], help="context pack for a known key (no routing)")
    context_cmd.add_argument("key")
    context_cmd.add_argument("--scenario", choices=SCENARIOS, help="impact scenario; default: a person's footprint, otherwise the neighborhood")
    context_cmd.add_argument("--include-stale", action="store_true")
    context_cmd.add_argument("--engine", choices=("auto", "memory"), default="auto", help=engine_help)
    context_cmd.add_argument("--json", action="store_true")
    eval_cmd = rag_sub.add_parser("eval", parents=[shared], help="routing, linking, citation validity, and claim support")
    eval_cmd.add_argument("--no-llm", action="store_true", help="score the template answerer instead of the model")
    eval_cmd.add_argument("--questions", help="golden set YAML (default tests/fixtures/rag/questions.yaml)")
    eval_cmd.add_argument("--adversarial", help="adversarial answers YAML (default tests/fixtures/rag/adversarial_answers.yaml)")
    eval_cmd.add_argument("--fixture", action="store_true", help="evaluate against the test fixture home, not your graph")
    eval_cmd.add_argument("--model", help="override rag.llm.model")
    eval_cmd.add_argument("--engine", choices=("auto", "memory"), default="auto", help=engine_help)
    eval_cmd.add_argument("--json", action="store_true")
    eval_cmd.add_argument("--router", choices=ROUTER_MODES, default="rules", help="how routing accuracy is measured; llm-only scores the router model alone")
    rag_cmd.set_defaults(func=cmd_rag)

    add_models_parser(sub, shared, open_fn=_open, fixture_dir=FIXTURE_DIR, engine_help=engine_help)

    args = parser.parse_args(argv)
    if not getattr(args, "config", None):
        args.config = default_config
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
