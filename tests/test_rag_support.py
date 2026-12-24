"""Citation validity (do the cited items exist?) and claim support (do they entail the claim?) are separate verdicts."""

from __future__ import annotations

import pytest

from graph_fixtures import NOW, RAHUL_KC
from rag_helpers import ADVERSARIAL, STOLEN_MACBOOK, home_engine
from jarvis_oss.rag.context import build_pack
from jarvis_oss.rag.eval import load_yaml, resolve_cites
from jarvis_oss.rag.intent import route
from jarvis_oss.rag.linker import LinkIndex
from jarvis_oss.rag.retrieve import SUBJECT_LABELS, retrieve, retrieve_key
from jarvis_oss.rag.support import Claim, SupportChecker, check_name, grounding_of
from jarvis_oss.rag.template import template_claims

ADVERSARIAL_CASES = load_yaml(ADVERSARIAL)


@pytest.fixture(scope="module")
def engine():
    return home_engine()


@pytest.fixture(scope="module")
def index(engine) -> LinkIndex:
    return LinkIndex.for_engine(engine)


def _pack(engine, index, question: str, **kw):
    retrieval = retrieve(engine, route(question), index=index, now=NOW)
    assert retrieval.status == "ok", retrieval.message
    return build_pack(retrieval, engine, question=question, index=index, now=NOW, **kw)


@pytest.fixture(scope="module")
def stolen(engine, index):
    pack = _pack(engine, index, STOLEN_MACBOOK)
    return pack, SupportChecker(pack, index, now=NOW)


def _cite(pack, category: str, subject: str | None = None) -> str:
    return next(i.id for i in pack.items if i.category == category and (subject is None or i.subject_name == subject))


@pytest.mark.parametrize("case", ADVERSARIAL_CASES, ids=[c["id"] for c in ADVERSARIAL_CASES])
def test_adversarial_answers_are_rejected_by_the_expected_check(engine, index, case) -> None:
    pack = _pack(engine, index, case["question"])
    raw = dict(case["claim"])
    raw["cites"] = resolve_cites(pack, list(raw["cites"]))
    assert not any(c.startswith("E-missing") for c in raw["cites"]), raw["cites"]
    check = SupportChecker(pack, index, now=NOW).check(Claim.from_json(raw))
    expected = case["expect"]
    if expected == "invalid_citation":
        assert check.status == "invalid_citation" and not check.citation_valid
        return
    assert check.citation_valid, "adversarial answers cite real evidence"
    assert check.status == "unsupported"
    assert expected in {check_name(f) for f in check.failed}, check.failed


def test_template_claims_are_supported_for_every_subject_and_scenario(engine, index) -> None:
    packs = claims = 0
    for nid, _ in engine.iter_nodes():
        label = nid.split("|", 1)[0]
        scenarios = [None, *(s for s in ("stolen", "compromised", "account_takeover") if label in SUBJECT_LABELS[s])]
        for scenario in scenarios:
            for include_stale in (False, True):
                retrieval = retrieve_key(engine, nid, scenario=scenario, include_stale=include_stale, now=NOW)
                if retrieval.status != "ok":
                    continue
                pack = build_pack(retrieval, engine, question=nid, index=index, now=NOW)
                checker = SupportChecker(pack, index, now=NOW)
                for check in checker.check_all(template_claims(pack)):
                    claims += 1
                    assert check.supported, (nid, scenario, include_stale, check.claim.text, check.failed)
                packs += 1
    assert packs > 50 and claims > 500


@pytest.mark.parametrize(
    ("text", "category", "subject", "relation", "obj"),
    [
        ("Rahul's MacBook was last backed up about 1 day ago and is recoverable", "backup", None, "BACKS_UP", "macbook-pro.local"),
        ("macbook-pro.local:/Users/rahul covers macbook-pro.local; last success 2026-12-22", "backup", None, "BACKS_UP", "macbook-pro.local"),
        ("keycloak:home:kc-u-1 is potentially exposed because its sessions may be on macbook-pro.local", "account_exposure", RAHUL_KC, "owner_session_exposure", "macbook-pro.local"),
        ("finance is possibly accessible (read/write) through synology:home-nas:rahul", "data_reach", "finance", "exposed_credential_data_reach", None),
    ],
)
def test_honest_paraphrases_are_supported(stolen, text, category, subject, relation, obj) -> None:
    pack, checker = stolen
    cite = _cite(pack, category, subject)
    item = pack.item(cite)
    claim = Claim(item.section, "fact", text, [cite], subject=subject or item.subject_name, relation=relation, object=obj)
    check = checker.check(claim)
    assert check.supported, check.failed


def test_possessive_owner_must_own_a_cited_entity(engine, index) -> None:
    pack = _pack(engine, index, "What happens if the NAS is stolen?")
    checker = SupportChecker(pack, index, now=NOW)
    cite = _cite(pack, "hosted_data", "photos")
    claim = Claim("Data", "fact", "Rahul's photos share is possibly accessible: stored on Volume 1 hosted by nas.local", [cite], subject="photos", relation="hosted_data_on_device")
    assert "entity_not_in_cited" in {check_name(f) for f in checker.check(claim).failed}


def test_mfa_mitigation_must_match_the_factor_family(stolen) -> None:
    pack, checker = stolen
    cite = _cite(pack, "account_exposure", RAHUL_KC)
    ok = Claim("Recommended actions", "guidance", f"Mitigation: a TOTP code would still be required to sign in as {RAHUL_KC}.", [cite])
    bad = Claim("Recommended actions", "guidance", f"Mitigation: a security key would still be required to sign in as {RAHUL_KC}.", [cite])
    assert checker.check(ok).supported
    assert "qualifier_mismatch" in {check_name(f) for f in checker.check(bad).failed}


def test_advisory_guidance_is_not_held_to_stated_facts(stolen) -> None:
    pack, checker = stolen
    cite = _cite(pack, "account_exposure", RAHUL_KC)
    advice = Claim("Recommended actions", "guidance", f"Enable a passkey for {RAHUL_KC} and revoke its sessions.", [cite])
    assert checker.check(advice).supported


def test_general_guidance_may_not_name_entities(stolen) -> None:
    _, checker = stolen
    assert checker.check(Claim("Recommended actions", "guidance", "Rotate passwords for exposed accounts.", general=True)).supported
    named = checker.check(Claim("Recommended actions", "guidance", "Rotate the finance share password.", general=True))
    assert "general_guidance_names_entity" in named.failed


def test_fact_without_evidence_citation_is_invalid(stolen) -> None:
    pack, checker = stolen
    check = checker.check(Claim("Devices", "fact", "macbook-pro.local is a laptop", [pack.gaps[0].id], subject="macbook-pro.local"))
    assert check.status == "invalid_citation" and "missing_citation" in check.failed


def test_citing_a_truncated_item_is_reported_as_truncated(engine, index) -> None:
    pack = _pack(engine, index, STOLEN_MACBOOK, max_tokens=500)
    dropped = pack.dropped[0]
    check = SupportChecker(pack, index, now=NOW).check(
        Claim(dropped.section, "fact", dropped.claim, [dropped.id], subject=dropped.subject_name, relation="BACKS_UP")
    )
    assert check.status == "invalid_citation" and f"truncated_citation:{dropped.id}" in check.failed


def test_count_claims_must_match_the_section(stolen) -> None:
    pack, checker = stolen
    cites = [i.id for i in pack.section_items("Accounts")]
    n = len(cites)
    words = {4: "four", 3: "three", 5: "five"}
    right = Claim("Accounts", "fact", f"{words.get(n, n)} accounts are potentially exposed", cites, subject=RAHUL_KC, relation="owner_session_exposure")
    wrong = Claim("Accounts", "fact", f"{n + 3} accounts are potentially exposed", cites, subject=RAHUL_KC, relation="owner_session_exposure")
    assert "qualifier_mismatch:count" not in checker.check(right).failed
    assert "qualifier_mismatch:count" in checker.check(wrong).failed


def test_judge_can_only_reject(stolen) -> None:
    pack, _ = stolen
    index = LinkIndex.for_engine(home_engine())
    good = template_claims(pack)[0]
    bad = Claim(good.section, "fact", "nas.local has address 192.168.1.10", good.cites, subject=good.subject, relation=good.relation, object=good.object)
    rejecting = SupportChecker(pack, index, now=NOW, judge=lambda claim, items: False)
    assert rejecting.check(good).failed == ["judge_rejected"]
    approving = SupportChecker(pack, index, now=NOW, judge=lambda claim, items: True)
    assert not approving.check(bad).supported

    def broken(claim, items):
        raise RuntimeError("judge down")

    assert SupportChecker(pack, index, now=NOW, judge=broken).check(good).supported


def test_grounding_reports_citation_validity_and_support_separately(stolen) -> None:
    pack, checker = stolen
    good = template_claims(pack)[:3]
    unsupported = Claim("Devices", "fact", "macbook-pro.local is backed up by Rahul Khanna", [_cite(pack, "owner")], subject="Rahul Khanna", relation="ASSIGNED_TO", object="macbook-pro.local")
    invalid = Claim("Devices", "fact", "macbook-pro.local is owned by Rahul Khanna", ["E99"], subject="Rahul Khanna", relation="ASSIGNED_TO")
    g = grounding_of(checker.check_all([*good, unsupported, invalid]))
    assert (g.total, g.citation_valid, g.supported) == (5, 4, 3)
    assert g.citation_validity == 0.8 and g.support_rate == 0.6 and g.status == "partial"
    assert len(g.dropped) == 2
    assert grounding_of([]).support_rate is None
