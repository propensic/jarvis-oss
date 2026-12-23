from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import yaml

from jarvis_oss.cli import format_asset_tree, format_person_tree
from jarvis_oss.graph.identity_merge import apply_identity_observations
from jarvis_oss.graph.merge import apply_observations
from jarvis_oss.graph.models import Observation, PersonRef
from jarvis_oss.graph.persist import dump_store, load_store
from jarvis_oss.graph.store import InMemoryStore
from jarvis_oss.sources.authelia import parse_authelia
from jarvis_oss.sources.authentik import parse_authentik
from jarvis_oss.sources.keycloak import parse_keycloak
from jarvis_oss.sources.zitadel import parse_zitadel

FIXTURES = Path(__file__).parent / "fixtures" / "identity"
NOW = datetime(2026, 12, 23, 9, 0, 0, tzinfo=timezone.utc)


def _load_keycloak():
    data = json.loads((FIXTURES / "keycloak_dump.json").read_text(encoding="utf-8"))
    return list(
        parse_keycloak(
            data["users"],
            clients=data["clients"],
            realm=data["realm"],
            observed_at=NOW,
        )
    )


def _load_authentik():
    data = json.loads((FIXTURES / "authentik_dump.json").read_text(encoding="utf-8"))
    return list(
        parse_authentik(
            data["users"],
            groups=data["groups"],
            applications=data["applications"],
            user_connections=data["user_connections"],
            directory=data["directory"],
            observed_at=NOW,
        )
    )


def _load_zitadel():
    data = json.loads((FIXTURES / "zitadel_dump.json").read_text(encoding="utf-8"))
    return list(
        parse_zitadel(
            data["users"],
            apps=data["apps"],
            grants=data["grants"],
            org=data["org"],
            observed_at=NOW,
        )
    )


def _load_authelia():
    users = yaml.safe_load((FIXTURES / "authelia_users.yml").read_text(encoding="utf-8"))
    cfg = yaml.safe_load((FIXTURES / "authelia_config.yml").read_text(encoding="utf-8"))
    return list(parse_authelia(users, cfg, observed_at=NOW))


def test_parsers_and_secret_stripping(tmp_path: Path) -> None:
    kc = _load_keycloak()
    ak = _load_authentik()
    zt = _load_zitadel()
    au = _load_authelia()

    assert len(kc) == 2
    assert len(ak) == 1
    assert len(zt) == 1
    assert len(au) == 2

    store = InMemoryStore()
    apply_identity_observations(store, kc + ak + zt + au, now=NOW)

    # Persist and inspect serialized JSON + CLI output for any leaked secret/hash
    out_path = tmp_path / "graph.json"
    dump_store(store, out_path)
    raw = out_path.read_text(encoding="utf-8")
    assert "SUPER-SECRET-KEYCLOAK-CLIENT-SECRET" not in raw
    assert "SECRET_HASH_MUST_NOT_LEAK" not in raw
    assert "ANOTHER_SECRET_HASH" not in raw

    person_out = format_person_tree(store, "email:rahul@example.com")
    assert "SECRET_HASH_MUST_NOT_LEAK" not in person_out
    assert "keycloak:home:kc-u-1" in person_out
    assert "authentik:home:42" in person_out
    assert "github:12345" in person_out

    # Reload roundtrip
    reloaded = load_store(out_path)
    assert reloaded.get_person("email:rahul@example.com") is not None
    assert reloaded.get_account("keycloak:home:kc-u-1") is not None
    assert reloaded.identity_score_for("email:rahul@example.com") is not None


def test_email_joins_snipeit_and_keeps_idp_accounts_distinct() -> None:
    store = InMemoryStore()
    apply_observations(
        store,
        [
            Observation(
                source="snipeit",
                source_id="hw-1",
                fields={"name": "macbook-pro", "serial": "C02XYZ", "kind": "laptop"},
                people=[PersonRef(source_id="u-1", name="Rahul Khanna", email="rahul@example.com")],
            ),
            Observation(
                source="glpi",
                source_id="comp-1",
                fields={"name": "glpi-host", "serial": "GLPI01", "kind": "computer"},
                people=[PersonRef(source_id="12", name="Rahul")],  # no email
            ),
        ],
    )
    apply_identity_observations(store, _load_keycloak(), now=NOW)
    apply_identity_observations(store, _load_authentik(), now=NOW)
    apply_identity_observations(store, _load_authelia(), now=NOW)

    # Same email on Snipe-IT, Keycloak, Authentik, Authelia -> one Person, distinct Accounts
    rahul_accts = {a.key for a in store.accounts_for_person("email:rahul@example.com")}
    assert "keycloak:home:kc-u-1" in rahul_accts
    assert "authentik:home:42" in rahul_accts
    assert "authelia:file:rahul" in rahul_accts

    # Username-only Authelia user ("localonly" named Rahul) must NOT join GLPI owner ("glpi:12" named Rahul)
    assert store.person_for_account("authelia:file:localonly") == "authelia:file:localonly"
    assert store.accounts_for_person("glpi:12") == []

    # GitHub federated identity is a separate Account with FEDERATED_AS
    fed_edges = store.identity_edges_for(src_key="keycloak:home:kc-u-1", kind="FEDERATED_AS")
    assert any(e.dst_key == "github:12345" for e in fed_edges)
    assert store.get_account("github:12345").is_federated is True

    # Conflicting display names ("Rahul Khanna" vs "Rahul K." vs "Rahul") remain with CONFLICTS_WITH
    conflicts = store.identity_conflicts_for("email:rahul@example.com")
    assert any(c.field == "name" for c in conflicts)

    # Asset tree lists owner's federated GitHub/Google accounts
    macbook = store.find_asset_by_serial("C02XYZ")
    tree = format_asset_tree(store, macbook)
    assert "Identities:" in tree
    assert "github:12345" in tree
    assert "google:g-999" in tree


def test_email_change_preserves_account_records_assertion_and_never_moves_ownership() -> None:
    store = InMemoryStore()
    apply_observations(
        store,
        [
            Observation(
                source="snipeit",
                source_id="hw-1",
                fields={"name": "macbook-pro", "serial": "C02XYZ", "kind": "laptop"},
                people=[PersonRef(source_id="u-1", name="Rahul Khanna", email="rahul@example.com")],
            )
        ],
    )
    apply_identity_observations(store, _load_keycloak(), now=NOW)
    macbook_uid = store.find_asset_by_serial("C02XYZ")
    assert macbook_uid in store.assets_assigned_to("email:rahul@example.com")

    # Re-identify the same Keycloak account after its email changes
    changed = _load_keycloak()
    changed[0].email = "rahul.new@example.com"
    apply_identity_observations(store, changed, now=NOW)

    # Account.key is unchanged
    assert store.get_account("keycloak:home:kc-u-1") is not None
    # Existing HAS_ACCOUNT stays on the original Person
    assert store.person_for_account("keycloak:home:kc-u-1") == "email:rahul@example.com"
    # Laptop ASSIGNED_TO does NOT move to email:rahul.new@example.com
    assert macbook_uid in store.assets_assigned_to("email:rahul@example.com")
    assert store.assets_assigned_to("email:rahul.new@example.com") == []

    # Prior Keycloak email assertion is stale, new email assertion is live
    kc_acct_emails = [
        a
        for a in store.identity_assertions_for("keycloak:home:kc-u-1", include_stale=True)
        if a.field == "email" and a.source == "keycloak"
    ]
    by_val = {a.value: a.stale for a in kc_acct_emails}
    assert by_val["rahul@example.com"] is True
    assert by_val["rahul.new@example.com"] is False

    # Snipe-IT still asserts old email, Keycloak asserts new email -> CONFLICTS_WITH on Person
    person_conflicts = store.identity_conflicts_for("email:rahul@example.com")
    assert any(c.field == "email" for c in person_conflicts)

    # A first-seen account whose email conflicts with a live Person email does not join or inherit devices
    ak = _load_authentik()
    ak[0].email = "rahul@example.com"  # email:rahul@example.com now has live conflict (rahul@ + rahul.new@)
    apply_identity_observations(store, ak, now=NOW)
    assert store.person_for_account("authentik:home:42") == "authentik:home:42"
    assert store.assets_assigned_to("authentik:home:42") == []


def test_idempotent_resync_and_missing_user_marks_stale() -> None:
    store = InMemoryStore()
    kc = _load_keycloak()
    apply_identity_observations(store, kc, now=NOW)
    count_after_first = len(store.identity_assertions)
    apply_identity_observations(store, kc, now=NOW)
    assert len(store.identity_assertions) == count_after_first

    # Re-sync with kc-u-2 removed -> marked stale, not deleted
    apply_identity_observations(store, [kc[0]], now=NOW)
    guest = store.get_account("keycloak:home:kc-u-2")
    assert guest is not None
    assert guest.stale is True


def test_hosted_by_exact_hostname_only() -> None:
    store = InMemoryStore()
    apply_observations(
        store,
        [
            Observation(
                source="nmap",
                source_id="192.168.1.50",
                fields={"name": "nas.local", "mac": "AA:BB:CC:DD:EE:50", "kind": "device"},
                ips=["192.168.1.50"],
                macs=["AA:BB:CC:DD:EE:50"],
            )
        ],
    )
    nas_uid = store.find_asset_by_mac("AA:BB:CC:DD:EE:50")
    apply_identity_observations(store, _load_keycloak(), now=NOW)

    hosted = store.identity_edges_for(kind="HOSTED_BY")
    assert any(e.src_key == "keycloak:home:client-synology" and e.dst_key == nas_uid for e in hosted)
    # aws.example.com has no matching asset -> no HOSTED_BY edge
    assert not any(e.src_key == "keycloak:home:client-aws" for e in hosted)


def test_identity_risk_independent_of_discovery_and_sentinel() -> None:
    store = InMemoryStore()
    apply_observations(
        store,
        [
            Observation(
                source="snipeit",
                source_id="hw-2",
                fields={"name": "guest-laptop", "serial": "C02GST", "kind": "laptop"},
                people=[PersonRef(source_id="u-2", name="Guest User", email="guest@example.com")],
            )
        ],
    )
    laptop_uid = store.find_asset_by_serial("C02GST")
    risk_before = store.risk_for(laptop_uid).score

    kc = _load_keycloak()
    # kc-u-2 has no MFA; disable kc-u-2 while still assigned a device
    kc[1].enabled = False
    apply_identity_observations(store, kc, now=NOW)

    guest_score = store.identity_score_for("email:guest@example.com")
    assert guest_score is not None
    assert "disabled_owner" in guest_score.reasons

    # Enable kc-u-2 with no MFA -> no_mfa
    kc[1].enabled = True
    apply_identity_observations(store, kc, now=NOW)
    guest_score = store.identity_score_for("email:guest@example.com")
    assert "no_mfa" in guest_score.reasons

    # Discovery RiskScore unchanged
    assert store.risk_for(laptop_uid).score == risk_before
    assert store.sentinel_for(laptop_uid) is None


def test_keycloak_live_requires_realm_and_fetches_consents_with_tls_options(monkeypatch) -> None:
    import pytest
    from jarvis_oss.sources.base import SourceConfig
    from jarvis_oss.sources.keycloak import KeycloakSource

    # Missing realm in live mode must fail rather than defaulting to master
    src_no_realm = KeycloakSource(
        SourceConfig(name="keycloak", options={"url": "https://kc.local", "token": "tok"})
    )
    with pytest.raises(ValueError, match="realm"):
        list(src_no_realm.identify())

    seen_verify: list[object] = []

    class _FakeResp:
        def __init__(self, body, status_code=200):
            self._body = body
            self.status_code = status_code

        def raise_for_status(self):
            return None

        def json(self):
            return self._body

    class _FakeClient:
        def __init__(self, *args, verify=True, **kwargs):
            seen_verify.append(verify)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def get(self, url, headers=None, params=None):
            if url.endswith("/users"):
                return _FakeResp([{"id": "u1", "username": "rahul", "email": "rahul@example.com", "enabled": True}])
            if url.endswith("/federated-identity"):
                return _FakeResp([])
            if url.endswith("/groups"):
                return _FakeResp([])
            if url.endswith("/credentials"):
                return _FakeResp([{"type": "otp"}])
            if url.endswith("/consents"):
                return _FakeResp([{"clientId": "synology-nas"}])
            if url.endswith("/clients"):
                return _FakeResp(
                    [{"id": "c1", "clientId": "synology-nas", "name": "Synology", "consentRequired": True}]
                )
            return _FakeResp([], status_code=404)

    import jarvis_oss.sources.keycloak as kc_mod

    monkeypatch.setattr(kc_mod.httpx, "Client", _FakeClient)
    src = KeycloakSource(
        SourceConfig(
            name="keycloak",
            options={"url": "https://kc.local", "realm": "home", "token": "tok", "ca_file": "/tmp/ca.pem"},
        )
    )
    obs = list(src.identify())
    assert seen_verify == ["/tmp/ca.pem"]
    assert len(obs) == 1
    assert [a.app_id for a in obs[0].granted_apps] == ["c1"]
    assert obs[0].granted_apps[0].access_model == "restricted"
