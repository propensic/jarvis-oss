"""jarvis-oss CLI — discover assets and print the asset tree."""

from __future__ import annotations

import argparse
import os
import sys
from collections import defaultdict
from pathlib import Path

from jarvis_oss.config import graph_settings, load_sources_config
from jarvis_oss.graph.merge import apply_observations
from jarvis_oss.graph.models import Assertion, normalize_key
from jarvis_oss.graph.persist import dump_store, load_store
from jarvis_oss.graph.store import GraphStore, InMemoryStore, Neo4jStore
from jarvis_oss.sources.registry import build_source, source_registry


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
        return store
    return load_store(_memory_path(graph))


def save_store(store: GraphStore, graph: dict) -> None:
    if isinstance(store, InMemoryStore):
        dump_store(store, _memory_path(graph))
    elif isinstance(store, Neo4jStore):
        # Neo4j writes happen in apply(); also mirror memory side already applied
        pass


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
        if cfg and not cfg.enabled and not args.source:
            continue
        if cfg is None:
            from jarvis_oss.sources.base import SourceConfig

            cfg = SourceConfig(name=name, options=options)
        else:
            cfg.options.update(options)

        source = build_source(name, cfg)
        observations = list(source.discover())
        apply_observations(store, observations)
        print(f"{name}: {len(observations)} observation(s)")

    save_store(store, graph)
    print(f"assets in graph: {len(store.list_assets())}")
    store.close()
    return 0


def format_asset_tree(store: GraphStore, uid: str) -> str:
    asset = store.get_asset(uid)
    if asset is None:
        return f"asset not found: {uid}"

    assertions = store.assertions_for(uid)
    edges = store.edges_for(uid)
    conflicts = store.conflicts_for(uid)
    sources = store.asset_sources_for(uid)
    risk = store.risk_for(uid)

    by_field: dict[str, list[Assertion]] = defaultdict(list)
    for a in assertions:
        by_field[a.field].append(a)

    lines: list[str] = []
    title = asset.display_name or uid
    lines.append(title)
    lines.append(f"  uid: {uid}")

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

    if risk:
        lines.append(f"  Risk Score: {risk.score} ({', '.join(risk.reasons) or 'none'})")

    lines.append("  Sources:")
    for src in sorted(sources, key=lambda s: s.key):
        lines.append(f"    - {src.key}  last_seen={src.last_seen.isoformat()}")

    lines.append("  Conflicts:")
    if not conflicts:
        lines.append("    - none")
    else:
        assertion_map = {a.uid: a for a in assertions}
        # also include any owner/segment assertions that might only be in conflict set
        for a in store.assertions_for(uid, include_stale=True):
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


def cmd_asset(args: argparse.Namespace) -> int:
    config_path = Path(args.config)
    configs = load_sources_config(config_path) if config_path.exists() else {}
    graph = graph_settings(configs) if configs else {}
    store = build_store(graph)
    if isinstance(store, Neo4jStore):
        store.load_from_neo4j()
    print(format_asset_tree(store, args.uid))
    store.close()
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    config_path = Path(args.config)
    configs = load_sources_config(config_path) if config_path.exists() else {}
    graph = graph_settings(configs) if configs else {}
    store = build_store(graph)
    if isinstance(store, Neo4jStore):
        store.load_from_neo4j()
    for asset in store.list_assets():
        print(f"{asset.uid}\t{asset.display_name or ''}")
    store.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="jarvis-oss", description="JARVIS OSS Fragment 1 — Asset Discovery")
    parser.add_argument(
        "--config",
        default=str(Path("config/sources.yaml")),
        help="path to sources YAML (default: config/sources.yaml)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    discover = sub.add_parser("discover", help="run discovery sources into the asset graph")
    discover.add_argument("--source", choices=sorted(source_registry), help="single source")
    discover.add_argument("--all", action="store_true", help="all enabled sources")
    discover.add_argument("--target", help="nmap target override")
    discover.add_argument("--persist-memory", action="store_true", help=argparse.SUPPRESS)
    discover.set_defaults(func=cmd_discover)

    asset = sub.add_parser("asset", help="print asset tree")
    asset.add_argument("uid")
    asset.set_defaults(func=cmd_asset)

    list_cmd = sub.add_parser("list", help="list asset uids")
    list_cmd.set_defaults(func=cmd_list)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
