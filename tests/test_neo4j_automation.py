from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path

import pytest

from jarvis_oss.graph.automation_merge import apply_automation_snapshot, apply_state_history
from jarvis_oss.graph.store import Neo4jStore
from jarvis_oss.sources.homeassistant import parse_ha_history, parse_homeassistant
from jarvis_oss.sources.nodered import parse_nodered
from jarvis_oss.sources.openhab import parse_openhab

FIXTURES = Path(__file__).parent / "fixtures" / "automation"
NOW = datetime(2026, 12, 23, 9, 0, 0, tzinfo=timezone.utc)


def _load(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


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


def test_neo4j_automation_hydration_roundtrip() -> None:
    store = _neo4j_store_or_skip()
    try:
        store.ensure_schema()
        apply_automation_snapshot(store, parse_homeassistant(_load("ha_dump.json")), now=NOW)
        apply_automation_snapshot(store, parse_openhab(_load("openhab_dump.json")), now=NOW)
        apply_automation_snapshot(store, parse_nodered(_load("nodered_flows.json")["flows"], observed_at=NOW), now=NOW)
        apply_state_history(
            store,
            parse_ha_history(_load("ha_history.json"), instance="home"),
            source="homeassistant",
            instance="home",
            now=NOW,
        )
        lock_uid = store.resolve_uid(store.get_asset_source("homeassistant:home:dev-lock").asset_uid)

        reloaded = _neo4j_store_or_skip()
        try:
            reloaded.load_from_neo4j()
            mem = reloaded._memory
            assert "homeassistant:home" in mem.automation_hubs
            assert "openhab:home" in mem.automation_hubs
            assert "homeassistant:home:living_room" in mem.areas
            lock_entity = mem.entities["homeassistant:home:lock.front_door_lock"]
            assert lock_entity.state == "locked"
            assert "homeassistant:home:1001" in mem.automations
            assert mem.automations["homeassistant:home:1002"].unresolved_refs == 2
            assert any(
                e.dst_key == "homeassistant:home:lock.front_door_lock"
                for e in mem.automation_edges_for(src_key="nodered:home:tab1", kind="ACTS_ON")
            )
            assert mem.state_changes_for("homeassistant:home:lock.front_door_lock")
            assert reloaded.find_asset_by_radio_id("zwave:c16d02a3:5") == [lock_uid]
            assert mem.asset_for_entity("openhab:home:Front_Door_Lock") == lock_uid
            score = mem.automation_score_for(lock_uid)
            assert score is not None and "automated_security_actuator" in score.reasons
        finally:
            reloaded.close()
    finally:
        store.close()
