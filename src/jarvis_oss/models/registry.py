"""Per-role model registry: current model, history, provenance, promote, rollback, prune.

The registry is the only thing ``models use``/``promote``/``rollback`` write; your YAML is never edited.
Fine-tunes record their base and base family so judge independence follows the weights, not the name.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jarvis_oss.models.config import ROLES

FINETUNE_PREFIX = "jarvis-"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class Entry:
    model: str
    source: str = "use"  # use | promote | forced
    base: str | None = None
    base_family: str | None = None
    adapter: str | None = None
    dataset_hash: str | None = None
    revision: int | None = None
    gate: dict[str, Any] | None = None
    router_llm_first: bool = False
    at: str = field(default_factory=_now)

    @classmethod
    def from_json(cls, raw: dict[str, Any]) -> "Entry":
        known = {k: raw[k] for k in cls.__dataclass_fields__ if k in raw}
        return cls(**known)

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


class Registry:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.data: dict[str, Any] = {"roles": {}, "runs": []}
        if self.path.exists():
            self.data = json.loads(self.path.read_text(encoding="utf-8")) or self.data
            self.data.setdefault("roles", {})
            self.data.setdefault("runs", [])

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(self.path.parent, 0o700)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, indent=2, default=str), encoding="utf-8")
        tmp.replace(self.path)

    def _role(self, role: str) -> dict[str, Any]:
        if role not in ROLES:
            raise ValueError(f"unknown role {role!r} (use {', '.join(ROLES)})")
        return self.data["roles"].setdefault(role, {"current": None, "history": []})

    def current(self, role: str) -> Entry | None:
        raw = self.data["roles"].get(role, {}).get("current")
        return Entry.from_json(raw) if raw else None

    def history(self, role: str) -> list[Entry]:
        return [Entry.from_json(r) for r in self.data["roles"].get(role, {}).get("history", [])]

    def set(self, role: str, entry: Entry) -> Entry:
        slot = self._role(role)
        if slot["current"]:
            slot["history"].append(slot["current"])
        slot["current"] = entry.to_json()
        self.save()
        return entry

    def use(self, role: str, model: str) -> Entry:
        known = self.find(model)
        entry = Entry(model=model, source="use")
        if known is not None:
            entry.base, entry.base_family, entry.adapter = known.base, known.base_family, known.adapter
        return self.set(role, entry)

    def promote(self, role: str, entry: Entry) -> Entry:
        return self.set(role, entry)

    def rollback(self, role: str) -> Entry | None:
        slot = self._role(role)
        if not slot["history"]:
            return None
        slot["current"] = slot["history"].pop()
        self.save()
        return Entry.from_json(slot["current"])

    def find(self, model: str) -> Entry | None:
        """Latest provenance for a model anywhere in the registry (current, history, or runs)."""
        for role in self.data["roles"].values():
            for raw in [role.get("current"), *reversed(role.get("history", []))]:
                if raw and raw.get("model") == model:
                    return Entry.from_json(raw)
        for run in reversed(self.data["runs"]):
            if run.get("model") == model:
                return Entry.from_json({**run, "source": "run"})
        return None

    def base_family(self, model: str) -> str | None:
        entry = self.find(model)
        return entry.base_family if entry else None

    def record_run(self, run: dict[str, Any]) -> None:
        self.data["runs"].append({**run, "at": run.get("at") or _now()})
        self.save()

    def runs(self, role: str | None = None) -> list[dict[str, Any]]:
        return [r for r in self.data["runs"] if role is None or r.get("role") == role]

    def last_dataset_hash(self, role: str) -> str | None:
        for run in reversed(self.runs(role)):
            if run.get("dataset_hash"):
                return run["dataset_hash"]
        return None

    def router_llm_first(self) -> bool:
        cur = self.current("router")
        return bool(cur and cur.router_llm_first and cur.gate and cur.gate.get("passed"))

    def prunable(self, keep: int) -> list[str]:
        """Superseded ``jarvis-*`` models beyond the newest ``keep`` per role, never a current one."""
        current = {r.get("current", {}).get("model") for r in self.data["roles"].values() if r.get("current")}
        out: list[str] = []
        for role in self.data["roles"].values():
            old = [h["model"] for h in role.get("history", []) if h.get("model", "").startswith(FINETUNE_PREFIX)]
            out.extend(m for m in old[: max(0, len(old) - keep)] if m not in current)
        trained = [r["model"] for r in self.data["runs"] if r.get("model", "").startswith(FINETUNE_PREFIX)]
        referenced = current | {h.get("model") for r in self.data["roles"].values() for h in r.get("history", [])}
        out.extend(m for m in trained[: max(0, len(trained) - keep)] if m not in referenced)
        return list(dict.fromkeys(out))
