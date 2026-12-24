"""Opt-in ``ask`` traces (``models.traces.enabled``): one JSONL record per call, kept on this machine.

Each record holds what training needs and nothing it has to re-derive: the question, the routed
intent, the subject, the exact prompt, every model attempt (raw text plus per-claim support status
and failed checks), the final grounding, the models per role, and the context plan.
Directory mode 0700, file mode 0600.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator


def trace_record(answer: Any) -> dict[str, Any]:
    retrieval = answer.retrieval
    pack = answer.pack
    return {
        "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "question": answer.question,
        "status": answer.status,
        "intent": retrieval.intent.to_json(),
        "routed_by": retrieval.intent.routed_by,
        "subject": retrieval.subject,
        "revision": answer.revision,
        "model": answer.model,
        "models": dict(answer.models),
        "context": answer.context,
        "prompt": list(answer.prompt),
        "attempts": [
            {"raw": answer.raw_attempts[i] if i < len(answer.raw_attempts) else None, "claims": [c.to_json() for c in attempt]}
            for i, attempt in enumerate(answer.attempts)
        ],
        "final": [c.to_json() for c in answer.claims],
        "grounding": answer.grounding.to_json() if answer.grounding else None,
        "gaps": [g.id for g in pack.gaps] if pack else [],
        "notes": list(answer.notes),
    }


class TraceWriter:
    def __init__(self, directory: str | Path) -> None:
        self.dir = Path(directory)

    def _ensure(self) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.dir, 0o700)

    def write(self, answer: Any) -> Path | None:
        if answer.status == "context_only":
            return None
        self._ensure()
        path = self.dir / f"{datetime.now(timezone.utc):%Y-%m-%d}.jsonl"
        new = not path.exists()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(trace_record(answer), default=str) + "\n")
        if new:
            os.chmod(path, 0o600)
        return path


def read_traces(directory: str | Path) -> Iterator[dict[str, Any]]:
    d = Path(directory)
    if not d.is_dir():
        return
    for path in sorted(d.glob("*.jsonl")):
        with path.open(encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue
