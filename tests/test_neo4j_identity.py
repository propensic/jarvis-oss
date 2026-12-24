"""Identity hydration round trip on every Cypher backend (Neo4j and Memgraph; skipped if unreachable)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from conftest import open_cypher_store
from jarvis_oss.graph.identity_merge import apply_identity_observations
from jarvis_oss.sources.keycloak import parse_keycloak

FIXTURES = Path(__file__).parent / "fixtures" / "identity"
NOW = datetime(2026, 12, 23, 9, 0, 0, tzinfo=timezone.utc)


def test_cypher_identity_hydration_roundtrip(cypher_store, cypher_backend, tmp_path) -> None:
    store = cypher_store
    data = json.loads((FIXTURES / "keycloak_dump.json").read_text(encoding="utf-8"))
    obs = list(parse_keycloak(data["users"], clients=data["clients"], realm=data["realm"], observed_at=NOW))
    store.run_atomic(lambda: apply_identity_observations(store, obs, now=NOW))

    # Change email so both stale and live email assertions exist in the database
    obs[0].email = "rahul.neo4j@example.com"
    store.run_atomic(lambda: apply_identity_observations(store, obs, now=NOW))

    reloaded = open_cypher_store(cypher_backend, cache_dir=tmp_path / "reload-cache")
    try:
        reloaded.load()
        assert reloaded.get_person("email:rahul@example.com") is not None
        assert reloaded.get_account("keycloak:home:kc-u-1") is not None
        emails = [
            a for a in reloaded.identity_assertions_for("keycloak:home:kc-u-1", include_stale=True) if a.field == "email"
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
        has_account = [
            e for e in reloaded.identity_edges_for(dst_key="keycloak:home:kc-u-1", kind="HAS_ACCOUNT", include_stale=False)
        ]
        assert has_account and all(e.meta.get("evidence", "").startswith("derived:") for e in has_account)
        assert reloaded.identity_score_for("email:rahul@example.com") is not None
    finally:
        reloaded.close()
