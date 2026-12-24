"""LangChain retriever over the JARVIS graph (``pip install 'jarvis-oss[langchain]'``)."""

from __future__ import annotations

from typing import Any

from jarvis_oss.rag.adapters._common import evidence_documents, install_hint

try:
    from langchain_core.callbacks import CallbackManagerForRetrieverRun
    from langchain_core.documents import Document
    from langchain_core.retrievers import BaseRetriever
    from pydantic import ConfigDict

    _IMPORT_ERROR: ImportError | None = None
except ImportError as exc:  # pragma: no cover - exercised only without the extra
    _IMPORT_ERROR = exc


if _IMPORT_ERROR is None:

    class JarvisGraphRetriever(BaseRetriever):
        """Returns one ``Document`` per evidence item; ``metadata`` carries ``id``, ``basis``, and ``revision``."""

        model_config = ConfigDict(arbitrary_types_allowed=True)

        store: Any = None
        engine: Any = None
        cfg: Any = None
        include_stale: bool = False
        now: Any = None

        def _get_relevant_documents(self, query: str, *, run_manager: CallbackManagerForRetrieverRun) -> list[Document]:
            docs = evidence_documents(
                query, store=self.store, engine=self.engine, cfg=self.cfg, now=self.now, include_stale=self.include_stale
            )
            return [Document(page_content=text, metadata=meta) for text, meta in docs]

else:

    class JarvisGraphRetriever:  # type: ignore[no-redef]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            raise ImportError(install_hint("langchain", "langchain-core")) from _IMPORT_ERROR
