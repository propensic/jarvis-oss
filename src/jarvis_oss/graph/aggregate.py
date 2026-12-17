"""Traffic and DNS aggregate upserts. Counts grow only for newly applied records."""

from __future__ import annotations

from jarvis_oss.graph.models import CommWith, QueriedName
from jarvis_oss.graph.store import InMemoryStore

EVIDENCE_CAP = 5


def add_comm(store: InMemoryStore, comm: CommWith) -> None:
    comm.evidence = comm.evidence[-EVIDENCE_CAP:]
    store.upsert_comm(comm)


def add_query(store: InMemoryStore, row: QueriedName) -> None:
    store.upsert_queried(row)
