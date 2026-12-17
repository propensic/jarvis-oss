from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from jarvis_oss.cli import format_asset_tree
from jarvis_oss.graph.ingest import IngestCrash, ingest_records
from jarvis_oss.graph.merge import apply_observations
from jarvis_oss.graph.models import FlowRecord, Observation, parse_event_time
from jarvis_oss.graph.store import InMemoryStore
from jarvis_oss.sources.arkime import parse_arkime_sessions
from jarvis_oss.sources.nmap import parse_nmap_xml
from jarvis_oss.sources.suricata import parse_suricata_events
from jarvis_oss.sources.wazuh import parse_wazuh
from jarvis_oss.sources.zabbix_problems import parse_zabbix_problems
from jarvis_oss.sources.zeek import parse_zeek_log

FIXTURES = Path(__file__).parent / "fixtures"


def _zeek_records():
    records = []
    for name in ("dhcp", "known_hosts", "conn", "dns", "ssl", "http", "notice", "weird"):
        records.extend(parse_zeek_log(name, (FIXTURES / "zeek" / f"{name}.log").read_text(encoding="utf-8")))
    return records


def _discover_lab(store: InMemoryStore, nmap_xml: str) -> None:
    apply_observations(store, parse_nmap_xml(nmap_xml))


def test_parse_zeek_json_and_tsv() -> None:
    json_rows = parse_zeek_log("conn", (FIXTURES / "zeek" / "conn.log").read_text(encoding="utf-8"))
    tsv_rows = parse_zeek_log("conn", (FIXTURES / "zeek" / "conn_tsv.log").read_text(encoding="utf-8"))
    assert json_rows[0].record_id == "zeek:conn:CKnown1"
    assert tsv_rows[0].record_id == "zeek:conn:CTsv1"
    assert tsv_rows[0].dst_ip == "9.9.9.9"


def test_parse_other_visibility_fixtures() -> None:
    events = [
        json.loads(line)
        for line in (FIXTURES / "suricata_eve.json").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    suricata = parse_suricata_events(events)
    assert any(getattr(r, "record_id", "").startswith("suricata:alert:") for r in suricata)
    arkime = parse_arkime_sessions(json.loads((FIXTURES / "arkime_sessions.json").read_text())["sessions"])
    assert arkime[0].record_id == "arkime:session:ark-1"
    wazuh = parse_wazuh(
        json.loads((FIXTURES / "wazuh_agents.json").read_text()),
        json.loads((FIXTURES / "wazuh_alerts.json").read_text()),
    )
    assert any(getattr(r, "signal_id", "") == "wazuh:rule:5710:agent:001" for r in wazuh)
    problems = json.loads((FIXTURES / "zabbix_problems.json").read_text())
    zbx = parse_zabbix_problems(problems["problems"], problems["recoveries"])
    assert zbx[0].signal_id == "zabbix:trigger:2001:host:10001"
    assert zbx[0].record_id == "zabbix:event:1001"


def test_ingest_is_idempotent_and_aggregates(nmap_xml: str) -> None:
    store = InMemoryStore()
    _discover_lab(store, nmap_xml)
    records = _zeek_records()
    first = ingest_records(store, records)
    counts = {k: v.conn_count for k, v in store.comm_with.items()}
    second = ingest_records(store, records)
    assert first["applied"] > 0
    assert second["applied"] == 0
    assert {k: v.conn_count for k, v in store.comm_with.items()} == counts
    macbook = next(
        a
        for a in store.list_assets()
        if any(x.field == "mac" and x.value == "AA:BB:CC:DD:EE:01" for x in store.assertions_for(a.uid))
    )
    dns_comms = [
        c
        for c in store.comm_for(macbook.uid)
        if c.src_uid == macbook.uid and c.dst_key == "8.8.8.8" and c.dst_port == 53
    ]
    assert dns_comms
    assert dns_comms[0].conn_count == 2
    tree = format_asset_tree(store, macbook.uid)
    assert "Traffic:" in tree
    assert "Sentinel Score:" in tree
    assert "Queries:" in tree


def test_overlapping_windows_do_not_double_count(nmap_xml: str) -> None:
    store = InMemoryStore()
    _discover_lab(store, nmap_xml)
    records = parse_zeek_log("conn", (FIXTURES / "zeek" / "conn.log").read_text(encoding="utf-8"))
    ingest_records(store, records[:2])
    ingest_records(store, records)
    macbook = next(
        a
        for a in store.list_assets()
        if any(x.field == "mac" and x.value == "AA:BB:CC:DD:EE:01" for x in store.assertions_for(a.uid))
    )
    dns_comms = [
        c
        for c in store.comm_for(macbook.uid)
        if c.src_uid == macbook.uid and c.dst_key == "8.8.8.8"
    ]
    assert dns_comms[0].conn_count == 2


def test_crash_before_commit_rolls_back(nmap_xml: str) -> None:
    store = InMemoryStore()
    _discover_lab(store, nmap_xml)
    records = parse_zeek_log("conn", (FIXTURES / "zeek" / "conn.log").read_text(encoding="utf-8"))
    try:
        ingest_records(store, records[:1], crash_before_commit=True)
        raise AssertionError("expected crash")
    except IngestCrash:
        pass
    assert not store.comm_with
    assert records[0].record_id not in store.applied
    ingest_records(store, records[:1])
    assert records[0].record_id in store.applied
    assert store.comm_with


def test_unknown_local_ip_creates_one_observed_host(nmap_xml: str) -> None:
    store = InMemoryStore()
    _discover_lab(store, nmap_xml)
    zeek = parse_zeek_log("conn", (FIXTURES / "zeek" / "conn.log").read_text(encoding="utf-8"))
    events = [
        json.loads(line)
        for line in (FIXTURES / "suricata_eve.json").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    ingest_records(store, zeek)
    ingest_records(store, parse_suricata_events(events))
    observed = [
        a
        for a in store.list_assets()
        if any(x.field == "kind" and x.value == "observed_host" for x in store.assertions_for(a.uid))
    ]
    assert len(observed) == 1
    assert observed[0].display_name == "192.168.1.77"
    public = [
        c
        for c in store.comm_with.values()
        if c.dst_kind == "ip" and c.dst_key == "8.8.8.8"
    ]
    assert public


def test_promotion_moves_visibility_state(nmap_xml: str) -> None:
    store = InMemoryStore()
    _discover_lab(store, nmap_xml)
    zeek = parse_zeek_log("conn", (FIXTURES / "zeek" / "conn.log").read_text(encoding="utf-8"))
    ingest_records(store, zeek)
    observed = next(
        a
        for a in store.list_assets()
        if any(x.field == "kind" and x.value == "observed_host" for x in store.assertions_for(a.uid))
    )
    apply_observations(
        store,
        [
            Observation(
                source="nmap",
                source_id="192.168.1.77",
                fields={"name": "phone", "mac": "AA:BB:CC:DD:EE:77", "kind": "device"},
                ips=["192.168.1.77"],
                macs=["AA:BB:CC:DD:EE:77"],
            )
        ],
    )
    survivor = store.find_asset_by_mac("AA:BB:CC:DD:EE:77")
    assert survivor is not None
    assert store.assets[observed.uid].merged_into == survivor
    assert store.get_asset(observed.uid).uid == survivor
    assert any(c.src_uid == survivor or c.dst_key == survivor for c in store.comm_with.values())
    assert any(s.key.startswith("observed:") for s in store.asset_sources_for(survivor))
    tree = format_asset_tree(store, observed.uid)
    assert "redirected_from:" in tree


def test_dhcp_reuse_and_ambiguous_overlap() -> None:
    store = InMemoryStore()
    monday = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
    tuesday = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
    apply_observations(
        store,
        [
            Observation(
                source="nmap",
                source_id="a",
                observed_at=monday,
                fields={"name": "laptop", "mac": "AA:AA:AA:AA:AA:01", "kind": "device"},
                ips=["192.168.1.50"],
                macs=["AA:AA:AA:AA:AA:01"],
            )
        ],
    )
    apply_observations(
        store,
        [
            Observation(
                source="nmap",
                source_id="b",
                observed_at=tuesday,
                fields={"name": "nas", "mac": "AA:AA:AA:AA:AA:02", "kind": "device"},
                ips=["192.168.1.50"],
                macs=["AA:AA:AA:AA:AA:02"],
            )
        ],
    )
    laptop = store.find_asset_by_mac("AA:AA:AA:AA:AA:01")
    nas = store.find_asset_by_mac("AA:AA:AA:AA:AA:02")
    ingest_records(
        store,
        [
            FlowRecord(
                source="zeek",
                record_id="zeek:conn:reuse-tue",
                observed_at=tuesday + timedelta(hours=1),
                src_ip="192.168.1.50",
                dst_ip="8.8.8.8",
                dst_port=53,
                proto="udp",
                service="dns",
                bytes_orig=10,
                bytes_resp=10,
            )
        ],
    )
    assert any(c.src_uid == nas for c in store.comm_with.values())
    assert not any(c.src_uid == laptop for c in store.comm_with.values())

    # Force overlapping open intervals and confirm ambiguous_ip, not recency.
    store2 = InMemoryStore()
    apply_observations(
        store2,
        [
            Observation(
                source="netbox",
                source_id="a",
                observed_at=monday,
                fields={"name": "a", "mac": "AA:AA:AA:AA:AA:11", "kind": "device"},
                ips=["192.168.1.60"],
                macs=["AA:AA:AA:AA:AA:11"],
            ),
            Observation(
                source="glpi",
                source_id="b",
                observed_at=monday + timedelta(minutes=5),
                fields={"name": "b", "mac": "AA:AA:AA:AA:AA:12", "kind": "device"},
                ips=["192.168.1.60"],
                macs=["AA:AA:AA:AA:AA:12"],
            ),
        ],
    )
    # Re-open both intervals without closing, simulating missed conflict close.
    for uid in store2.list_assets():
        for edge in store2.edges[uid.uid]:
            if edge.kind == "HAS_IP":
                edge.stale = False
                edge.meta["closed_at"] = None
    store2._rebuild_ip_index()
    ingest_records(
        store2,
        [
            FlowRecord(
                source="zeek",
                record_id="zeek:conn:ambig",
                observed_at=monday + timedelta(hours=1),
                src_ip="192.168.1.60",
                dst_ip="1.1.1.1",
                dst_port=443,
                proto="tcp",
            )
        ],
    )
    assert any(u.reason == "ambiguous_ip" for u in store2.unattributed)
    assert not store2.comm_with


def test_suricata_alert_raises_sentinel_not_discovery(nmap_xml: str) -> None:
    store = InMemoryStore()
    _discover_lab(store, nmap_xml)
    macbook = next(
        a
        for a in store.list_assets()
        if any(x.field == "mac" and x.value == "AA:BB:CC:DD:EE:01" for x in store.assertions_for(a.uid))
    )
    before = store.risk_for(macbook.uid).score
    events = [
        json.loads(line)
        for line in (FIXTURES / "suricata_eve.json").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    ingest_records(store, parse_suricata_events(events))
    sentinel = store.sentinel_for(macbook.uid)
    assert sentinel is not None
    assert sentinel.score >= 20
    assert store.risk_for(macbook.uid).score == before


def test_zabbix_resolve_reopen_occurrences() -> None:
    store = InMemoryStore()
    apply_observations(
        store,
        [
            Observation(
                source="zabbix",
                source_id="10001",
                fields={"name": "macbook", "kind": "device"},
                ips=["192.168.1.10"],
            )
        ],
    )
    opened = json.loads((FIXTURES / "zabbix_problems.json").read_text())
    ingest_records(store, parse_zabbix_problems(opened["problems"], opened["recoveries"]))
    signal = store.signals["zabbix:trigger:2001:host:10001"]
    assert signal.status == "open"
    asset = store.list_assets()[0]
    open_score = store.sentinel_for(asset.uid).score
    ingest_records(store, parse_zabbix_problems(opened["problems"], opened["recoveries"]))
    assert len(store.occurrences_for(signal.uid)) == 1

    recovered = json.loads((FIXTURES / "zabbix_problems_recovered.json").read_text())
    ingest_records(store, parse_zabbix_problems(recovered["problems"], recovered["recoveries"]))
    signal = store.signals["zabbix:trigger:2001:host:10001"]
    assert signal.status == "resolved"
    assert len(store.occurrences_for(signal.uid)) == 2
    assert store.sentinel_for(asset.uid).score < open_score

    reopen = json.loads((FIXTURES / "zabbix_problems_reopen.json").read_text())
    ingest_records(store, parse_zabbix_problems(reopen["problems"], reopen["recoveries"]))
    signal = store.signals["zabbix:trigger:2001:host:10001"]
    assert signal.status == "open"
    assert len(store.occurrences_for(signal.uid)) == 3
    assert store.sentinel_for(asset.uid).score >= open_score


def test_wazuh_alert_expires_without_deleting() -> None:
    store = InMemoryStore()
    apply_observations(
        store,
        [
            Observation(
                source="nmap",
                source_id="192.168.1.10",
                fields={"name": "macbook", "mac": "AA:BB:CC:DD:EE:01", "kind": "device"},
                ips=["192.168.1.10"],
                macs=["AA:BB:CC:DD:EE:01"],
            )
        ],
    )
    records = parse_wazuh(
        json.loads((FIXTURES / "wazuh_agents.json").read_text()),
        json.loads((FIXTURES / "wazuh_alerts.json").read_text()),
    )
    ingest_records(store, records)
    signal = store.signals["wazuh:rule:5710:agent:001"]
    assert signal.status == "open"
    signal.last_seen = parse_event_time("2026-12-01T00:00:00+00:00")
    from jarvis_oss.graph.attribute import NetworkConfig
    from jarvis_oss.graph.ingest import expire_signals, recompute_scores

    expire_signals(store, NetworkConfig(), now=parse_event_time("2026-12-16T00:00:00+00:00"))
    recompute_scores(store, [signal.asset_uid])
    assert store.signals[signal.uid].status == "expired"
    assert signal.uid in store.signals
    asset = store.find_asset_by_mac("AA:BB:CC:DD:EE:01")
    sentinel = store.sentinel_for(asset)
    assert sentinel is not None
    assert "high_severity_signal" not in sentinel.reasons


def test_zeek_and_suricata_edges_both_remain(nmap_xml: str) -> None:
    store = InMemoryStore()
    _discover_lab(store, nmap_xml)
    ingest_records(store, parse_zeek_log("conn", (FIXTURES / "zeek" / "conn.log").read_text()))
    events = [
        json.loads(line)
        for line in (FIXTURES / "suricata_eve.json").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    ingest_records(store, parse_suricata_events(events))
    sources = {c.source for c in store.comm_with.values() if c.dst_key == "8.8.8.8"}
    assert "zeek" in sources
    assert "suricata" in sources
