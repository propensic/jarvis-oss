from __future__ import annotations

import json

import pytest

from graph_fixtures import NOW, RAHUL_KC, RAHUL_NAS
from rag_helpers import STOLEN_MACBOOK, home_engine, home_store
from jarvis_oss.graph.projection import project
from jarvis_oss.graph.store import working_memory
from jarvis_oss.rag.context import SECTION_ORDER, build_pack
from jarvis_oss.rag.documents import documents_from_jsonl, documents_from_rows, export_rows
from jarvis_oss.rag.intent import route
from jarvis_oss.rag.lexicon import coverage_problems, phrases_in
from jarvis_oss.rag.linker import LinkIndex
from jarvis_oss.rag.retrieve import retrieve, retrieve_key


@pytest.fixture(scope="module")
def engine():
    return home_engine()


def _pack(engine, question: str, **kw):
    retrieval = retrieve(engine, route(question), now=NOW)
    assert retrieval.status == "ok", retrieval.message
    return build_pack(retrieval, engine, question=question, now=NOW, **kw)


def test_stolen_pack_mirrors_the_impact_report(engine) -> None:
    pack = _pack(engine, STOLEN_MACBOOK)
    assert pack.subject.name == "macbook-pro.local" and pack.scenario == "stolen"
    assert [i.id for i in pack.items] == [f"E{n}" for n in range(1, len(pack.items) + 1)]
    findings = [i for i in pack.items if i.kind == "finding"]
    counts = {b: sum(1 for i in findings if i.basis == b) for b in ("verified", "derived", "inferred")}
    assert counts == {"verified": 2, "derived": 1, "inferred": 8}
    assert pack.sections() == [s for s in SECTION_ORDER if s in {"Devices", "Accounts", "Data", "Backups"}]
    assert set(pack.required_sections()) <= set(pack.sections())


def test_inferred_items_carry_rules_paths_and_frames(engine) -> None:
    pack = _pack(engine, STOLEN_MACBOOK)
    kc = next(i for i in pack.items if i.subject_name == RAHUL_KC and i.category == "account_exposure")
    assert kc.basis == "inferred" and kc.rules == ["owner_session_exposure"]
    assert kc.frame.steps and kc.path_text
    assert {"ASSIGNED_TO", "HAS_ACCOUNT", "owner_session_exposure"} <= set(kc.frame.relations)
    assert "otp" in kc.frame.qualifiers["mfa"]
    assert any("MFA" in m for m in kc.mitigations)


def test_negatives_are_explicit(engine) -> None:
    pack = _pack(engine, "What happens if the NAS is stolen?")
    finance_backup = next(i for i in pack.items if i.category == "backup" and i.subject_name == "finance-to-usb")
    assert any(n.startswith("not_recoverable:") for n in finance_backup.frame.negatives)
    gap = next(i for i in pack.items if i.category == "backup_gap")
    assert {"no_backup", "partial_backup"} <= set(gap.frame.negatives)


def test_gaps_say_what_the_graph_cannot_tell(engine) -> None:
    pack = _pack(engine, STOLEN_MACBOOK)
    topics = [g.topic for g in pack.gaps]
    assert topics[:2] == ["tokens", "secrets"] and "device" in topics and "coverage" in topics
    assert [g.id for g in pack.gaps] == [f"G{n}" for n in range(1, len(pack.gaps) + 1)]
    takeover = _pack(engine, "What if Rahul's NAS account is taken over?")
    assert "device" not in [g.topic for g in takeover.gaps]


def test_prompt_lists_every_item_by_id_and_basis(engine) -> None:
    pack = _pack(engine, STOLEN_MACBOOK)
    prompt = pack.to_prompt()
    for item in pack.items:
        assert f"[{item.id}] {item.basis}" in prompt
    for gap in pack.gaps:
        assert f"[{gap.id}]" in prompt
    assert "must not be upgraded" in prompt
    assert json.loads(json.dumps(pack.to_json(), default=str))["revision"] == pack.revision


def test_pack_is_deterministic(engine) -> None:
    assert _pack(engine, STOLEN_MACBOOK).to_json() == _pack(engine, STOLEN_MACBOOK).to_json()


def test_budget_drops_lowest_priority_items_and_keeps_their_ids(engine) -> None:
    full = _pack(engine, STOLEN_MACBOOK)
    tight = _pack(engine, STOLEN_MACBOOK, max_tokens=500)
    assert tight.dropped and len(tight.items) < len(full.items)
    assert sum(tight.truncated.values()) == len(tight.dropped)
    kept = {i.basis for i in tight.items}
    assert "verified" in kept
    dropped = tight.dropped[0]
    assert tight.item(dropped.id) is None and tight.dropped_item(dropped.id) is dropped
    assert dropped.id in tight.to_json()["dropped"]
    assert "do not claim completeness" in tight.to_prompt()


def test_neighbors_and_paths_packs(engine) -> None:
    neighbors = _pack(engine, "Show me what is connected to the finance share")
    assert neighbors.subject.name == "finance" and all(i.kind == "fact" for i in neighbors.items)
    paths = _pack(engine, "How is keycloak:home:kc-u-1 connected to finance?")
    assert paths.sections() == ["Connections"] and all(i.kind == "path" for i in paths.items)
    assert all(i.frame.steps for i in paths.items)


def test_retrieve_key_without_routing(engine) -> None:
    retrieval = retrieve_key(engine, RAHUL_NAS, scenario="account_takeover", now=NOW)
    assert retrieval.status == "ok" and retrieval.report.scenario == "account_takeover"
    assert retrieve_key(engine, RAHUL_NAS, scenario="stolen", now=NOW).status == "not_found"
    assert retrieve_key(engine, "nothing:here", now=NOW).status == "not_found"


def test_ambiguous_retrieval_lists_candidates(engine) -> None:
    retrieval = retrieve(engine, route("What happens if Rahul's laptop is stolen?"), now=NOW)
    assert retrieval.status == "ambiguous" and len(retrieval.candidates) == 2
    assert retrieval.report is None


def test_lexicon_covers_every_traversable_relationship_and_rule() -> None:
    assert coverage_problems() == []


def test_lexicon_matches_longest_phrase_first() -> None:
    found = [p for p, _ in phrases_in("synology:home-nas:rahul has access to finance and is backed up")]
    assert found == ["has access", "backed up"]


def test_documents_from_export_rows(tmp_path) -> None:
    store = home_store()
    rows = list(export_rows(project(working_memory(store))))
    docs = documents_from_rows(rows)
    by_id = {d.id: d for d in docs}
    nas_account = by_id[f"Account|{RAHUL_NAS}"]
    assert "finance" in nas_account.text and nas_account.metadata["label"] == "Account"
    path = tmp_path / "graph.jsonl"
    path.write_text("".join(json.dumps(r, default=str) + "\n" for r in rows), encoding="utf-8")
    assert [d.to_json() for d in documents_from_jsonl(path)] == [d.to_json() for d in docs]


def test_linker_and_pack_share_the_cached_index(engine) -> None:
    index = LinkIndex.for_engine(engine)
    retrieval = retrieve(engine, route(STOLEN_MACBOOK), index=index, now=NOW)
    assert build_pack(retrieval, engine, question=STOLEN_MACBOOK, index=index, now=NOW).items
