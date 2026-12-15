from __future__ import annotations

from jarvis_oss.cli import format_asset_tree
from jarvis_oss.graph.merge import apply_observations
from jarvis_oss.graph.models import Observation
from jarvis_oss.graph.store import InMemoryStore


def test_format_asset_tree_shows_conflicts() -> None:
    store = InMemoryStore()
    apply_observations(
        store,
        [
            Observation(
                source="netbox",
                source_id="1",
                fields={"name": "host", "serial": "AAA", "mac": "AA:BB:CC:DD:EE:FF"},
                macs=["AA:BB:CC:DD:EE:FF"],
                ips=["10.0.0.1"],
            ),
            Observation(
                source="snipeit",
                source_id="2",
                fields={"name": "host", "serial": "BBB", "mac": "AA:BB:CC:DD:EE:FF"},
                macs=["AA:BB:CC:DD:EE:FF"],
            ),
        ],
    )
    uid = store.list_assets()[0].uid
    tree = format_asset_tree(store, uid)
    assert "Conflicts:" in tree
    assert "serial:" in tree
    assert "AAA" in tree and "BBB" in tree
    assert "Risk Score:" in tree
