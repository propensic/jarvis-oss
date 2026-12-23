from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path

import pytest

from jarvis_oss.graph.identity_merge import apply_identity_observations
from jarvis_oss.graph.store import Neo4jStore
from jarvis_oss.sources.keycloak import parse_keycloak

FIXTURES = Path(__file__).parent / "fixtures" / "identity"
NOW = datetime(2026, 12, 23, 9, 0, 0, tzinfo=timezone.utc)


def _neo4j_store_or_skip() -> Neo4jStore:
    uri = os.environ.get("NEO4J_URI", "bolt://localhost:7687")
    user = os.environ.get("NEO4J_USER", "neo4j")
    password = os.environ.get("NEO4J_PASSWORD", "jarvis-dev")
    try:
        store = Neo4jStore(uri=uri, user=user, password=password)
        store._driver.verify_connectivity()
        return store
    except Exception as exc:
        pytest.skip(f"Neo4j Bolt not reachable: {exc}")


def test_neo4j_identity_hydration_roundtrip() -> None:
    store = _neo4j_store_or_skip()
    try:
        store.ensure_schema()
        data = json.loads((FIXTURES / "keycloak_dump.json").read_text(encoding="utf-8"))
        obs = list(parse_keycloak(data["users"], clients=data["clients"], realm=data["realm"], observed_at=NOW))
        apply_identity_observations(store, obs, now=NOW)

        # Change email so both stale and live email assertions exist in Neo4j
        obs[0].email = "rahul.neo4j@example.com"
        apply_identity_observations(store, obs, now=NOW)

        reloaded = _neo4j_store_or_skip()
        try:
            reloaded.load_from_neo4j()
            assert reloaded.get_person("email:rahul@example.com") is not None
            assert reloaded.get_account("keycloak:home:kc-u-1") is not None
            emails = [
                a
                for a in reloaded.identity_assertions_for("keycloak:home:kc-u-1", include_stale=True)
                if a.field == "email"
            ]
            assert any(a.stale and a.value == "rahul@example.com" for a in emails)
            assert any((not a.stale) and a.value == "rahul.neo4j@example.com" for a in emails)
            assert any(
                e.dst_key == "github:12345"
                for e in reloaded.identity_edges_for(src_key="keycloak:home:kc-u-1", kind="FEDERATED_AS")
            )
            assert any(
                e.dst_key == "keycloak:home:client-synology"
                for e in reloaded.identity_edges_for(src_key="keycloak:home:kc-u-1", kind="CAN_ACCESS")
            )
            assert reloaded.identity_score_for("email:rahul@example.com") is not None
        finally:
            reloaded.close()
    finally:
        store.close()
