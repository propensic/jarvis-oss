"""Haystack 2 component over the JARVIS graph (``pip install 'jarvis-oss[haystack]'``)."""

from __future__ import annotations

from typing import Any

from jarvis_oss.rag.adapters._common import evidence_documents, install_hint

try:
    from haystack import Document, component

    _IMPORT_ERROR: ImportError | None = None
except ImportError as exc:  # pragma: no cover - exercised only without the extra
    _IMPORT_ERROR = exc


if _IMPORT_ERROR is None:

    @component
    class JarvisGraphRetriever:
        """Pipeline component: ``run(query)`` -> ``{"documents": [Document, ...]}`` with ``meta`` carrying ``id`` and ``basis``."""

        def __init__(
            self, store: Any = None, *, engine: Any = None, cfg: Any = None, now: Any = None, include_stale: bool = False
        ) -> None:
            self.store, self.engine, self.cfg, self.now, self.include_stale = store, engine, cfg, now, include_stale

        @component.output_types(documents=list[Document])
        def run(self, query: str) -> dict[str, list[Document]]:
            docs = evidence_documents(
                query, store=self.store, engine=self.engine, cfg=self.cfg, now=self.now, include_stale=self.include_stale
            )
            return {"documents": [Document(id=str(meta["id"]), content=text, meta=meta) for text, meta in docs]}

else:

    class JarvisGraphRetriever:  # type: ignore[no-redef]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            raise ImportError(install_hint("haystack", "haystack-ai")) from _IMPORT_ERROR
