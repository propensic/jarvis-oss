"""``models cycle``: export -> train -> create -> bench -> gate -> promote (only if the gate passes).

Run with no data change (same dataset hash as the last recorded run for the role) it does nothing.
Scheduling is left to cron or launchd; nothing here runs in the background.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable

from jarvis_oss.graph.query import QueryEngine
from jarvis_oss.models.bench import BenchResult, bench_model, save_result
from jarvis_oss.models.config import ModelsConfig
from jarvis_oss.models.dataset import build_dataset, export
from jarvis_oss.models.gate import GateResult, compare
from jarvis_oss.models.registry import Entry, Registry
from jarvis_oss.models.roles import resolve_models
from jarvis_oss.models.traces import read_traces
from jarvis_oss.models.train import TRAIN_ROLES, Trainer
from jarvis_oss.rag.config import RagConfig


@dataclass
class CycleResult:
    role: str
    status: str  # no_new_data | <train status> | gate_failed | promoted
    dataset_hash: str | None = None
    dataset_dir: str | None = None
    train: dict[str, Any] | None = None
    candidate: dict[str, Any] | None = None
    current: dict[str, Any] | None = None
    gate: dict[str, Any] | None = None
    notes: list[str] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return {k: getattr(self, k) for k in self.__dataclass_fields__}


def cycle(
    role: str,
    *,
    engine: QueryEngine,
    models_cfg: ModelsConfig,
    rag_cfg: RagConfig,
    registry: Registry,
    trainer: Trainer,
    client_factory: Callable[[str], Any],
    golden: list[dict[str, Any]],
    adversarial: list[dict[str, Any]] | None = None,
    base: str | None = None,
    admin: Any = None,
    now: datetime | None = None,
    force: bool = False,
) -> CycleResult:
    if role not in TRAIN_ROLES:
        raise ValueError(f"cycle role must be one of {', '.join(TRAIN_ROLES)}")
    base = base or models_cfg.train.bases.get(role)
    if not base:
        raise ValueError(f"no base model for {role}: set models.train.bases.{role} or pass --base")
    teacher = client_factory(models_cfg.train.teacher) if models_cfg.train.teacher else None
    try:
        ds = build_dataset(
            role,
            engine,
            traces=read_traces(models_cfg.traces_path),
            golden=golden,
            teacher=teacher,
            paraphrases=models_cfg.train.paraphrases if teacher else 0,
            holdout_pct=models_cfg.train.holdout_pct,
            now=now,
        )
    finally:
        if teacher is not None and hasattr(teacher, "close"):
            teacher.close()
    digest = ds.content_hash()
    result = CycleResult(role, "no_new_data", dataset_hash=digest)
    if not force and registry.last_dataset_hash(role) == digest:
        result.notes.append("dataset unchanged since the last run; nothing to do")
        return result
    out = export(ds, models_cfg.data_path / "datasets")
    result.dataset_dir = str(out)
    run = trainer.train(role, base, out)
    result.train = run.to_json()
    result.status = run.status
    if run.status != "ok" or not run.model:
        return result

    questions = list(golden) + list(ds.holdout_questions)
    current_model = resolve_models(models_cfg, rag_cfg, registry)[role]

    def measure(model: str) -> BenchResult:
        try:
            res = bench_model(role, model, engine=engine, questions=questions, adversarial=adversarial, rag_cfg=rag_cfg,
                              client_factory=client_factory, admin=admin, now=now, dataset_hash=digest,
                              on_error=models_cfg.judge.on_error)
        except Exception as exc:  # noqa: BLE001 - a failed bench blocks promotion, it does not crash the cycle
            res = BenchResult(role, model, {}, {}, revision=engine.revision(), questions=len(questions), error=str(exc))
        save_result(models_cfg.data_path, res)
        return res

    cand = measure(run.model)
    cur = measure(current_model) if current_model and current_model != run.model else None
    result.candidate, result.current = cand.to_json(), cur.to_json() if cur else None
    gate: GateResult = compare(role, cand, cur, models_cfg.gate)
    result.gate = gate.to_json()
    if not gate.passed:
        result.status = "gate_failed"
        return result
    report = run.preflight
    registry.promote(
        role,
        Entry(
            model=run.model,
            source="promote",
            base=base,
            base_family=report.base_family if report else None,
            adapter=str(run.run_dir / "adapters") if run.run_dir else None,
            dataset_hash=digest,
            revision=run.revision,
            gate=gate.to_json(),
            router_llm_first=gate.llm_first if role == "router" else False,
        ),
    )
    result.status = "promoted"
    return result
