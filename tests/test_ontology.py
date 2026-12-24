from __future__ import annotations

import pytest

from graph_fixtures import build_home
from jarvis_oss.graph import ontology
from jarvis_oss.graph.ontology import DOMAIN_LABELS, NODES, RELS, TRAVERSABLE, evidence_for, schema_version
from jarvis_oss.graph.projection import ProjectionError, _Builder, hydrate, project, split_node_id
from jarvis_oss.graph.store import InMemoryStore


@pytest.fixture(scope="module")
def home() -> InMemoryStore:
    store = InMemoryStore()
    build_home(store)
    return store


def test_labels_unique_and_every_pair_declared() -> None:
    labels = [n.label for n in ontology.NODE_TYPES + ontology.META_NODE_TYPES]
    assert len(labels) == len(set(labels))
    for rel in ontology.REL_TYPES:
        assert rel.pairs, rel.type
        for src, dst in rel.pairs:
            assert src in NODES and dst in NODES, (rel.type, src, dst)
        assert rel.default_evidence in rel.allowed_evidence, rel.type


def test_domain_labels_never_collide_with_primary_labels() -> None:
    assert set(DOMAIN_LABELS) == set(ontology.DOMAINS)
    for secondary in DOMAIN_LABELS.values():
        assert secondary not in NODES
    assert NODES["Asset"].domain_label == "DeviceDomain"
    assert NODES["Assertion"].domain_label is None


def test_traversable_excludes_bookkeeping() -> None:
    for type_ in ("DESCRIBES", "ASSERTS", "ABOUT", "HAS_RISK", "HAS_DATA_SCORE", "CHANGED"):
        assert type_ not in TRAVERSABLE
    for type_ in ("HAS_ACCOUNT", "CAN_READ", "CAN_WRITE", "STORED_ON", "HOSTED_BY", "BACKS_UP", "FEDERATED_AS"):
        assert type_ in TRAVERSABLE
    for type_ in TRAVERSABLE:
        for src, dst in RELS[type_].pairs:
            assert not NODES[src].internal and not NODES[dst].internal, type_


def test_evidence_is_validated_per_relationship_type() -> None:
    assert evidence_for("CAN_READ", None) == "asserted"
    assert evidence_for("HAS_ACCOUNT", None) == "derived:person_resolution"
    assert evidence_for("HAS_ACCOUNT", {"evidence": "derived:verified_email"}) == "derived:verified_email"
    assert evidence_for("HOSTED_BY", {"evidence": "asserted"}) == "asserted"
    with pytest.raises(ValueError):
        evidence_for("CAN_READ", {"evidence": "derived:guess"})
    with pytest.raises(ValueError):
        evidence_for("HAS_ACCOUNT", {"evidence": "asserted"})
    with pytest.raises(KeyError):
        ontology.rel_type("KNOWS")


def test_schema_version_is_stable() -> None:
    assert schema_version() == schema_version()
    assert len(schema_version()) == 16


def test_projection_refuses_undeclared_shapes() -> None:
    builder = _Builder()
    with pytest.raises(ProjectionError):
        builder.rel("CAN_READ", ("Asset", "a"), ("Dataset", "d"))
    with pytest.raises(KeyError):
        builder.node("Spaceship", "x", "nodes", {})
    builder.node("Asset", "a", "assets", {"uid": "a"})
    with pytest.raises(ProjectionError):
        builder.node("Asset", "a", "assets", {"uid": "a"})


def test_fixture_home_projects_only_declared_labels_and_evidence(home: InMemoryStore) -> None:
    proj = project(home)
    labels = {split_node_id(nid)[0] for nid in proj.nodes}
    assert labels <= set(NODES)
    assert {"Asset", "Person", "Account", "DataStore", "Dataset", "BackupJob"} <= labels
    for props in proj.rels.values():
        spec = RELS[props["_type"]]
        assert spec.allows(split_node_id(props["_src"])[0], split_node_id(props["_dst"])[0])
        assert props["evidence"] in spec.allowed_evidence


def test_projection_round_trip_is_lossless(home: InMemoryStore) -> None:
    proj = project(home)
    again = project(hydrate(proj))
    assert again.nodes == proj.nodes
    assert again.rels == proj.rels
