from __future__ import annotations

import importlib
import importlib.util

import pytest

from graph_fixtures import NOW
from rag_helpers import STOLEN_MACBOOK, home_store
from jarvis_oss.rag.adapters._common import evidence_documents

FRAMEWORKS = {
    "langchain": ("langchain_core", "langchain-core"),
    "llamaindex": ("llama_index.core", "llama-index-core"),
    "haystack": ("haystack", "haystack-ai"),
}


def _installed(module: str) -> bool:
    try:
        return importlib.util.find_spec(module) is not None
    except ModuleNotFoundError:
        return False


@pytest.fixture(scope="module")
def store():
    return home_store()


def test_evidence_documents_keep_ids_and_basis(store) -> None:
    docs = evidence_documents(STOLEN_MACBOOK, store=store, now=NOW)
    evidence = [m for _, m in docs if m["kind"] != "gap"]
    gaps = [m for _, m in docs if m["kind"] == "gap"]
    assert [m["id"] for m in evidence] == [f"E{n}" for n in range(1, len(evidence) + 1)]
    assert {m["basis"] for m in evidence} == {"verified", "derived", "inferred"}
    assert gaps and all(m["basis"] == "gap" for m in gaps)
    assert all(text.startswith(f"[{m['id']}]") for text, m in docs)
    assert len({m["revision"] for _, m in docs}) == 1


def test_unresolved_question_is_one_candidate_document(store) -> None:
    docs = evidence_documents("What happens if Rahul's laptop is stolen?", store=store, now=NOW)
    assert len(docs) == 1
    text, meta = docs[0]
    assert meta["kind"] == "unresolved" and meta["status"] == "ambiguous"
    assert "Conflict Laptop" in text and "macbook-pro.local" in text


@pytest.mark.parametrize("extra", sorted(FRAMEWORKS))
def test_missing_framework_raises_install_hint(extra: str) -> None:
    module, package = FRAMEWORKS[extra]
    if _installed(module):
        pytest.skip(f"{package} is installed")
    adapter = importlib.import_module(f"jarvis_oss.rag.adapters.{extra}")
    with pytest.raises(ImportError, match=rf"jarvis-oss\[{extra}\]"):
        adapter.JarvisGraphRetriever()


def test_langchain_retriever(store) -> None:
    pytest.importorskip("langchain_core")
    from jarvis_oss.rag.adapters.langchain import JarvisGraphRetriever

    docs = JarvisGraphRetriever(store=store, now=NOW).invoke(STOLEN_MACBOOK)
    assert docs[0].metadata["id"] == "E1" and docs[0].page_content.startswith("[E1]")
    assert {d.metadata["basis"] for d in docs} >= {"verified", "inferred", "gap"}


def test_llamaindex_retriever(store) -> None:
    pytest.importorskip("llama_index.core")
    from jarvis_oss.rag.adapters.llamaindex import JarvisGraphRetriever

    nodes = JarvisGraphRetriever(store, now=NOW).retrieve(STOLEN_MACBOOK)
    assert nodes[0].node.node_id == "E1" and nodes[0].node.metadata["basis"] == "verified"
    assert all(n.score == 1.0 for n in nodes)


def test_haystack_component(store) -> None:
    pytest.importorskip("haystack")
    from haystack import Pipeline

    from jarvis_oss.rag.adapters.haystack import JarvisGraphRetriever

    pipeline = Pipeline()
    pipeline.add_component("jarvis", JarvisGraphRetriever(store=store, now=NOW))
    docs = pipeline.run({"jarvis": {"query": STOLEN_MACBOOK}})["jarvis"]["documents"]
    assert docs[0].id == "E1" and docs[0].meta["basis"] == "verified"
    assert any(d.meta["kind"] == "gap" for d in docs)
