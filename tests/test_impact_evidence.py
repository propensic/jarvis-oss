"""Impact accuracy: verified relationships vs derived links vs inferred exposure."""

from __future__ import annotations

import json
from datetime import timedelta

import pytest

from graph_fixtures import FINANCE, LAPTOP_MAC, NAS_MAC, NOW, RAHUL, RAHUL_KC, RAHUL_NAS, SYNOLOGY_DUMP_PATH, build_home
from jarvis_oss.graph.data_merge import apply_data_snapshot
from jarvis_oss.graph.impact import BASES, Finding, Step, WordingError, enforce_wording, impact
from jarvis_oss.graph.query import MemoryQueryEngine
from jarvis_oss.graph.store import InMemoryStore
from jarvis_oss.sources.synology import parse_synology

FINANCE_ID = f"Dataset|{FINANCE}"


@pytest.fixture
def home() -> InMemoryStore:
    store = InMemoryStore()
    build_home(store)
    return store


def _report(store: InMemoryStore, scenario: str, key: str, **kwargs):
    return impact(MemoryQueryEngine(store), scenario, key, now=NOW, **kwargs)


def _by(report, category: str, subject: str) -> list[Finding]:
    return [f for f in report.findings if f.category == category and f.subject == subject]


# ---------------------------------------------------------------- wording


@pytest.mark.parametrize(
    ("basis", "claim"),
    [
        ("inferred", "rahul has access to finance"),
        ("inferred", "finance is backed up by job 4, possibly accessible"),
        ("inferred", "finance is exposed"),
        ("derived", "laptop is possibly accessible via verified email"),
        ("derived", "rahul has access to finance"),
        ("verified", "finance is possibly accessible"),
        ("verified", "rahul's compromised credential reaches finance"),
        ("bogus", "anything"),
    ],
)
def test_wording_rejected(basis: str, claim: str) -> None:
    with pytest.raises(WordingError):
        enforce_wording(basis, claim)


def test_wording_accepted() -> None:
    enforce_wording("verified", "rahul has access to finance (read/write)")
    enforce_wording("derived", "laptop is assigned to Rahul, linked to rahul by derived:verified_email")
    enforce_wording("inferred", "github:1 is potentially exposed through federation")
    enforce_wording("inferred", "public is possibly reachable from the laptop")


def test_rule_findings_are_always_inferred() -> None:
    path = [Step("CAN_READ", "Account|a", FINANCE_ID, "asserted")]
    with pytest.raises(WordingError):
        Finding("stolen", "data_reach", FINANCE_ID, "finance", "a can read finance", "verified", path, rules=["owner_session_exposure"])


# ---------------------------------------------------------------- scenarios


def test_stolen_laptop_separates_verified_derived_inferred(home: InMemoryStore) -> None:
    laptop = home.find_asset_by_mac(LAPTOP_MAC)
    report = _report(home, "stolen", laptop)

    (owner,) = _by(report, "owner", f"Person|{RAHUL}")
    assert owner.basis == "verified" and all(s.evidence == "asserted" for s in owner.path)

    (backup,) = [f for f in report.findings if f.category == "backup"]
    assert backup.basis == "derived" and "derived:exact_hostname" in backup.weakest_link

    (kc,) = _by(report, "account_exposure", f"Account|{RAHUL_KC}")
    assert kc.basis == "inferred" and kc.rules == ["owner_session_exposure"]
    assert "potentially exposed" in kc.claim
    assert any("MFA" in m for m in kc.mitigations)
    assert kc.path[-1].inferred

    finance = [f for f in _by(report, "data_reach", FINANCE_ID)]
    assert finance and all(f.basis == "inferred" for f in finance)
    assert all(f.rules == ["owner_session_exposure", "exposed_credential_data_reach"] for f in finance)
    assert any("encrypted" in m for f in finance for m in f.mitigations)


def test_account_takeover_verified_access_and_derived_devices(home: InMemoryStore) -> None:
    report = _report(home, "account_takeover", RAHUL_NAS)
    access = _by(report, "dataset_access", FINANCE_ID)
    assert access and all(f.basis == "verified" and "has access" in f.claim for f in access)
    devices = [f for f in report.findings if f.category == "device"]
    assert devices and all(f.basis == "derived" for f in devices)
    assert all("derived:verified_email" in f.claim for f in devices)
    assert report.counts()["inferred"] == 0


def test_unverified_email_link_is_derived_and_named(home: InMemoryStore) -> None:
    report = _report(home, "account_takeover", "keycloak:home:kc-u-2")
    people = [f for f in report.findings if f.category == "person"]
    assert people and all(f.basis == "derived" and "derived:unverified_email" in f.claim for f in people)


def test_disabled_account_is_inferred_and_not_counted(home: InMemoryStore) -> None:
    nas = home.find_asset_by_mac(NAS_MAC)
    report = _report(home, "compromised", nas)
    olduser = _by(report, "share_acl", "Account|synology:home-nas:olduser")
    assert olduser and all(f.basis == "inferred" and "inactive" in f.flags for f in olduser)
    assert all("has access" not in f.claim for f in olduser)

    takeover = _report(home, "account_takeover", "synology:home-nas:olduser")
    assert takeover.counts() == {"verified": 0, "derived": 0, "inferred": 0}
    assert takeover.findings and all("inactive" in f.flags for f in takeover.findings)


def test_stale_grant_is_hidden_by_default_and_inferred_when_included(home: InMemoryStore) -> None:
    dump = json.loads(SYNOLOGY_DUMP_PATH.read_text(encoding="utf-8"))
    later = dict(dump, observed_at=(NOW + timedelta(days=1)).isoformat())
    for share in later["shares"]:
        if share["name"] == "finance":
            share["permissions"] = [p for p in share["permissions"] if p.get("name") != "rahul"]
    apply_data_snapshot(home, parse_synology(later), now=NOW + timedelta(days=1))

    live = _report(home, "account_takeover", RAHUL_NAS)
    assert not _by(live, "dataset_access", FINANCE_ID)

    with_stale = _report(home, "account_takeover", RAHUL_NAS, include_stale=True)
    stale = _by(with_stale, "dataset_access", FINANCE_ID)
    assert stale and all(f.basis == "inferred" and "stale_evidence" in f.flags for f in stale)
    assert all(any(s.stale for s in f.path) for f in stale)


def test_every_claim_respects_its_basis_and_json_carries_proof(home: InMemoryStore) -> None:
    laptop, nas = home.find_asset_by_mac(LAPTOP_MAC), home.find_asset_by_mac(NAS_MAC)
    for scenario, key in (("stolen", laptop), ("compromised", nas), ("account_takeover", RAHUL_KC)):
        report = _report(home, scenario, key, include_stale=True)
        payload = report.to_json()
        node_ids = {n["id"] for n in payload["subgraph"]["nodes"]}
        for finding in report.findings:
            enforce_wording(finding.basis, finding.claim)
            assert "compromised credential" not in finding.claim.casefold()
            assert finding.path
            for step in finding.path:
                if not step.inferred:
                    assert step.src in node_ids and step.dst in node_ids
        assert set(payload["groups"]) == set(BASES)

        only_verified = _report(home, scenario, key, include_stale=True, bases=["verified"])
        assert [f.to_json() for f in only_verified.findings] == [f.to_json() for f in report.group("verified")]
