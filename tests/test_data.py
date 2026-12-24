from __future__ import annotations

import copy
import json
from datetime import timedelta
from pathlib import Path

import httpx
import pytest

from graph_fixtures import (
    FIXTURES,
    LAPTOP_MAC,
    NAS_MAC,
    NOW,
    RAHUL,
    RAHUL_NAS,
    build_home,
    restic_snapshot,
    synology_snapshot,
)
from jarvis_oss import cli
from jarvis_oss.graph.data_merge import apply_data_snapshot
from jarvis_oss.graph.data_risk import compute_data, principals_with_access
from jarvis_oss.graph.store import InMemoryStore
from jarvis_oss.sources.readonly import SYNOLOGY_API, ReadOnlyViolation
from jarvis_oss.sources.restic import job_id, parse_restic_snapshots, redact_repository
from jarvis_oss.sources.synology import SynologyClient, fetch_dump, parse_synology

PLANTED_SECRETS = (
    "NAS-ADMIN-PASSWORD-NEVER-STORED",
    "NAS-OTP-SECRET-NEVER-STORED",
    "SHARE-KEY-NEVER-STORED",
    "C2-TARGET-PASSWORD-NEVER-STORED",
)
SYNOLOGY_DUMP = FIXTURES / "data" / "synology_dump.json"
RESTIC_SNAPSHOTS = FIXTURES / "data" / "restic_snapshots.json"


@pytest.fixture
def home() -> InMemoryStore:
    store = InMemoryStore()
    build_home(store)
    return store


def _edges(store: InMemoryStore, kind: str, *, include_stale: bool = False):
    return store.data_edges_for(kind=kind, include_stale=include_stale)


# ---------------------------------------------------------------- adapters


def test_fixture_plants_secrets_the_parser_must_drop() -> None:
    raw = SYNOLOGY_DUMP.read_text(encoding="utf-8")
    assert all(secret in raw for secret in PLANTED_SECRETS)
    snap = synology_snapshot()
    assert not any(secret in repr(snap) for secret in PLANTED_SECRETS)


def test_synology_parse_host_users_shares_tasks() -> None:
    snap = synology_snapshot()
    host = snap.host_observation
    assert host.fields["serial"] == "2040PDN123456"
    assert host.macs == [NAS_MAC] and host.ips == ["192.168.1.20"]

    users = {o.account_id: o for o in snap.identities}
    assert users["rahul"].mfa_factors == ["otp"] and users["rahul"].enabled
    assert not users["admin"].enabled and not users["olduser"].enabled
    assert all(o.email_join == "verified_only" for o in snap.identities)

    datasets = {d.dataset_id: d for d in snap.datasets}
    assert datasets["finance"].encrypted
    assert datasets["public"].public
    finance_readers = {p.principal_id for p in datasets["finance"].readers}
    assert finance_readers == {"rahul", "olduser"}  # priya's deny entry grants nothing

    stores = {s.store_id: s for s in snap.stores}
    assert stores["volume1"].local and stores["volumeUSB1_usbshare"].local
    assert stores["target-3"].host == "c2.synology.com" and not stores["target-3"].local
    jobs = {j.job_id: j for j in snap.jobs}
    assert jobs["4"].status == "failed" and jobs["4"].store_id == "volumeUSB1_usbshare"


def test_restic_groups_snapshots_and_redacts_repository() -> None:
    snap = restic_snapshot()
    assert len(snap.stores) == 1 and snap.stores[0].encrypted
    jobs = {j.host: j for j in snap.jobs}
    assert jobs["macbook-pro.local"].snapshot_count == 3
    assert jobs["macbook-pro.local"].job_id == job_id("macbook-pro.local", ["/Users/rahul"])
    assert redact_repository("rest:https://user:pw@backup.lan:8000/repo") == "rest:https://***@backup.lan:8000/repo"
    assert redact_repository("sftp:nas.local:/volume1/restic") == "sftp:nas.local:/volume1/restic"
    leaked = parse_restic_snapshots(
        json.loads(RESTIC_SNAPSHOTS.read_text(encoding="utf-8")),
        instance="laptops",
        repository="rest:https://jarvis:hunter2@backup.lan/repo",
        observed_at=NOW,
    )
    assert "hunter2" not in repr(leaked)


# ---------------------------------------------------------------- read-only guard


def test_synology_allowlist_denies_writes_and_file_access() -> None:
    SYNOLOGY_API.check("SYNO.Core.Share", "list")
    for api, method in (
        ("SYNO.Core.Share", "set"),
        ("SYNO.Core.Share", "delete"),
        ("SYNO.Core.User", "create"),
        ("SYNO.Backup.Task", "start"),
        ("SYNO.FileStation.List", "list"),
        ("SYNO.FileStation.Download", "download"),
    ):
        with pytest.raises(ReadOnlyViolation):
            SYNOLOGY_API.check(api, method)


def _dsm_transport(seen: list[httpx.Request]) -> httpx.MockTransport:
    dump = json.loads(SYNOLOGY_DUMP.read_text(encoding="utf-8"))
    groups = {g["name"]: g for g in dump["groups"]}
    shares = {s["name"]: s for s in dump["shares"]}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        form = dict(httpx.QueryParams(request.content.decode()))
        api, method = form["api"], form["method"]
        data: object = {}
        if api == "SYNO.API.Auth" and method == "login":
            data = {"sid": "sid-1"}
        elif api == "SYNO.Core.System":
            data = dump["system"]
        elif api == "SYNO.Core.Network.Interface":
            data = dump["network"]
        elif api == "SYNO.Core.Storage.Volume":
            data = {"volumes": dump["volumes"]}
        elif api == "SYNO.Core.User":
            data = {"users": dump["users"]}
        elif api == "SYNO.Core.Group":
            data = {"groups": [{k: v for k, v in g.items() if k != "members"} for g in dump["groups"]]}
        elif api == "SYNO.Core.Group.Member":
            data = {"users": [{"name": m} for m in groups[form["group"]].get("members", [])]}
        elif api == "SYNO.Core.Share":
            data = {"shares": [{k: v for k, v in s.items() if k != "permissions"} for s in dump["shares"]]}
        elif api == "SYNO.Core.Share.Permission":
            kind = form["user_group_type"]
            items = [p for p in shares[form["name"]].get("permissions", []) if p.get("user_group_type") == kind]
            data = {"items": items}
        elif api == "SYNO.Backup.Task":
            data = {"task_list": dump["backup_tasks"]}
        return httpx.Response(200, json={"success": True, "data": data})

    return httpx.MockTransport(handler)


def test_live_synology_uses_only_allowlisted_calls_and_never_puts_password_in_url() -> None:
    seen: list[httpx.Request] = []
    client = SynologyClient("https://nas.local:5001", transport=_dsm_transport(seen))
    client.login("jarvis", "dsm-password-123")
    dump = fetch_dump(client, instance="home-nas")
    client.close()

    calls = set()
    for request in seen:
        assert request.method == "POST"
        assert "dsm-password-123" not in str(request.url)
        form = dict(httpx.QueryParams(request.content.decode()))
        calls.add((form["api"], form["method"]))
    assert calls <= SYNOLOGY_API.calls
    assert ("SYNO.API.Auth", "logout") in calls

    live = parse_synology(dump, instance="home-nas")
    recorded = synology_snapshot()
    assert {d.dataset_id for d in live.datasets} == {d.dataset_id for d in recorded.datasets}
    assert not any(secret in repr(live) for secret in PLANTED_SECRETS)


def test_denied_call_never_reaches_the_network() -> None:
    seen: list[httpx.Request] = []
    client = SynologyClient("https://nas.local:5001", transport=_dsm_transport(seen))
    with pytest.raises(ReadOnlyViolation):
        client.call("SYNO.Core.Share", "set", name="finance")
    assert seen == []


# ---------------------------------------------------------------- joins


def test_hosting_joins_and_near_miss_hostname(home: InMemoryStore) -> None:
    nas = home.find_asset_by_mac(NAS_MAC)
    laptop = home.find_asset_by_mac(LAPTOP_MAC)
    hosted = {(e.src_key, e.meta.get("evidence")) for e in _edges(home, "HOSTED_BY") if e.dst_key == nas}
    assert ("synology:home-nas:volume1", "asserted") in hosted
    assert ("restic:laptops:repository", "derived:exact_hostname") in hosted

    backs_up = {(e.src_key, e.dst_key) for e in _edges(home, "BACKS_UP")}
    good = "restic:laptops:" + job_id("macbook-pro.local", ["/Users/rahul"])
    near_miss = "restic:laptops:" + job_id("macbook-pro", ["/etc/homeassistant", "/var/lib/homeassistant"])
    assert (good, laptop) in backs_up
    assert not any(src == near_miss for src, _ in backs_up)


def test_acl_edges_and_verified_only_person_join(home: InMemoryStore) -> None:
    readers = principals_with_access(home, "synology:home-nas:finance")
    assert set(readers) == {RAHUL_NAS, "synology:home-nas:olduser"}
    assert "synology:home-nas:priya" not in readers
    assert home.person_for_account(RAHUL_NAS, include_stale=False) == RAHUL
    # free-text NAS emails never create or join a Person on their own
    assert home.person_for_account("synology:home-nas:priya", include_stale=False) == "synology:home-nas:priya"
    assert home.get_person("email:priya@example.com") is None


def test_missing_share_goes_stale_not_deleted(home: InMemoryStore) -> None:
    dump = json.loads(SYNOLOGY_DUMP.read_text(encoding="utf-8"))
    later = copy.deepcopy(dump)
    later["shares"] = [s for s in later["shares"] if s["name"] != "finance"]
    later["observed_at"] = (NOW + timedelta(days=1)).isoformat()
    apply_data_snapshot(home, parse_synology(later), now=NOW + timedelta(days=1))

    finance = home.datasets["synology:home-nas:finance"]
    assert finance.stale
    acl = [e for e in _edges(home, "CAN_READ", include_stale=True) if e.dst_key == finance.key]
    assert acl and all(e.stale for e in acl)
    assert not principals_with_access(home, finance.key)


# ---------------------------------------------------------------- DataScore


def test_data_score_reasons(home: InMemoryStore) -> None:
    nas = home.find_asset_by_mac(NAS_MAC)
    laptop = home.find_asset_by_mac(LAPTOP_MAC)
    nas_score = compute_data(home, nas, now=NOW)
    assert nas_score.reasons == ["stale_backup", "backup_colocated", "public_share", "orphan_share_access"]
    assert nas_score.score == 60
    assert compute_data(home, laptop, now=NOW).reasons == []
    assert compute_data(home, laptop, now=NOW + timedelta(days=30)).reasons == ["stale_backup"]
    unbacked = [
        uid for uid in home.assets if uid not in (nas, laptop) and "no_backup" in compute_data(home, uid, now=NOW).reasons
    ]
    assert unbacked, "the second owned laptop has no backup job"


# ---------------------------------------------------------------- CLI never prints secrets


def _cli_config(tmp_path: Path) -> Path:
    cfg = tmp_path / "sources.yaml"
    cfg.write_text(
        f"""
graph:
  backend: memory
  path: {tmp_path / 'graph.json'}
sources:
  synology:
    enabled: true
    instance: home-nas
    dump_path: {SYNOLOGY_DUMP}
  restic:
    enabled: true
    instance: laptops
    snapshots_path: {RESTIC_SNAPSHOTS}
    repository: sftp:nas.local:/volume1/restic
    repository_host: nas.local
""",
        encoding="utf-8",
    )
    return cfg


def test_cli_data_commands_never_store_or_print_secrets(tmp_path: Path, capsys) -> None:
    cfg = str(_cli_config(tmp_path))
    assert cli.main(["data", "--config", cfg, "--all"]) == 0
    assert cli.main(["datasets", "--config", cfg]) == 0
    assert cli.main(["backups", "--config", cfg]) == 0
    assert cli.main(["impact", RAHUL_NAS, "--scenario", "account_takeover", "--config", cfg, "--json"]) == 0
    out = capsys.readouterr().out
    assert "synology:home-nas:finance" in out
    stored = (tmp_path / "graph.json").read_text(encoding="utf-8")
    for secret in PLANTED_SECRETS:
        assert secret not in out
        assert secret not in stored
