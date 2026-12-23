"""jarvis-oss CLI — discover assets, observe network visibility, identity, automation, print trees."""

from __future__ import annotations

import argparse
import os
import sys
from collections import defaultdict
from datetime import timedelta
from pathlib import Path

from jarvis_oss.config import graph_settings, load_sources_config, network_settings
from jarvis_oss.graph.attribute import DEFAULT_HOME_CIDRS, NetworkConfig
from jarvis_oss.graph.automation_merge import (
    DEFAULT_HISTORY_MAX_PER_ENTITY,
    apply_automation_snapshot,
    apply_state_history,
    history_since,
)
from jarvis_oss.graph.identity_merge import apply_identity_observations
from jarvis_oss.graph.ingest import ingest_records
from jarvis_oss.graph.merge import apply_observations
from jarvis_oss.graph.models import DEFAULT_HISTORY_DOMAINS, Assertion, IngestCheckpoint, normalize_key, utcnow
from jarvis_oss.graph.persist import dump_store, load_store
from jarvis_oss.graph.store import GraphStore, InMemoryStore, Neo4jStore
from jarvis_oss.sources.registry import (
    automation_registry,
    build_automation_source,
    build_identity_source,
    build_source,
    build_visibility_source,
    identity_registry,
    source_registry,
    visibility_registry,
)


def _memory_path(graph: dict) -> Path:
    return Path(graph.get("path") or os.environ.get("JARVIS_GRAPH_PATH") or ".jarvis/graph.json")


def build_store(graph: dict) -> GraphStore:
    backend = (graph.get("backend") or os.environ.get("JARVIS_GRAPH_BACKEND") or "memory").lower()
    if backend == "neo4j":
        store = Neo4jStore(
            uri=graph.get("uri") or os.environ.get("NEO4J_URI", "bolt://localhost:7687"),
            user=graph.get("user") or os.environ.get("NEO4J_USER", "neo4j"),
            password=graph.get("password") or os.environ.get("NEO4J_PASSWORD", "jarvis-dev"),
        )
        store.ensure_schema()
        store.load_from_neo4j()
        return store
    return load_store(_memory_path(graph))


def save_store(store: GraphStore, graph: dict) -> None:
    if isinstance(store, InMemoryStore):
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
        apply_observations(store, observations)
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
        ckpt = _checkpoint_for(name, cfg)
        if isinstance(store, Neo4jStore):
            store.put_checkpoint(ckpt)
        else:
            store.put_checkpoint(ckpt)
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

        mem = store._memory if isinstance(store, Neo4jStore) else store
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

    mem = store._memory if isinstance(store, Neo4jStore) else store
    lines.extend(format_automation_section(mem, resolved))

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


def format_rule(store: GraphStore, key: str) -> str:
    mem = store._memory if isinstance(store, Neo4jStore) else store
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
            apply_automation_snapshot(store, snapshot, now=now)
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
                stats = apply_state_history(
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
    mem = store._memory if isinstance(store, Neo4jStore) else store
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
    mem = store._memory if isinstance(store, Neo4jStore) else store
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
        apply_identity_observations(store, observations)
        print(f"{name}: {len(observations)} account(s)")

    save_store(store, graph)
    print(f"people in graph: {len(store.list_people())}")
    store.close()
    return 0


def format_person_tree(store: GraphStore, key: str) -> str:
    mem = store._memory if isinstance(store, Neo4jStore) else store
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
    mem = store._memory if isinstance(store, Neo4jStore) else store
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

    args = parser.parse_args(argv)
    if not getattr(args, "config", None):
        args.config = default_config
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
