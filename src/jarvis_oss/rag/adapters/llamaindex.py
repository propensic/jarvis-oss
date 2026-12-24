"""LlamaIndex retriever over the JARVIS graph (``pip install 'jarvis-oss[llamaindex]'``)."""

from __future__ import annotations

from typing import Any

from jarvis_oss.rag.adapters._common import evidence_documents, install_hint

try:
    from llama_index.core.retrievers import BaseRetriever
    from llama_index.core.schema import NodeWithScore, QueryBundle, TextNode

    _IMPORT_ERROR: ImportError | None = None
except ImportError as exc:  # pragma: no cover - exercised only without the extra
    _IMPORT_ERROR = exc


if _IMPORT_ERROR is None:

    class JarvisGraphRetriever(BaseRetriever):
        """Returns ``NodeWithScore(TextNode)`` per evidence item; graph order is the ranking (score 1.0)."""

        def __init__(
            self, store: Any = None, *, engine: Any = None, cfg: Any = None, now: Any = None, include_stale: bool = False, **kwargs: Any
        ) -> None:
            self._store, self._engine, self._cfg, self._now, self._include_stale = store, engine, cfg, now, include_stale
            super().__init__(**kwargs)

        def _retrieve(self, query_bundle: QueryBundle) -> list[NodeWithScore]:
            docs = evidence_documents(
                query_bundle.query_str,
                store=self._store,
                engine=self._engine,
                cfg=self._cfg,
                now=self._now,
                include_stale=self._include_stale,
            )
            return [NodeWithScore(node=TextNode(text=text, id_=str(meta["id"]), metadata=meta), score=1.0) for text, meta in docs]

else:

    class JarvisGraphRetriever:  # type: ignore[no-redef]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            raise ImportError(install_hint("llamaindex", "llama-index-core")) from _IMPORT_ERROR
