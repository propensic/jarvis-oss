"""``models bench``: ``rag eval`` per candidate and role, with latency, throughput, and memory.

- answer: grounding metrics with the candidate writing claims (routing by rules, so only the answer
  model is measured). Deterministic support and judge rejections are separate numbers.
- router: routing and linking accuracy with ``router_mode=llm-only`` (the model's own understanding);
  answers come from the template so nothing else varies.
- judge: on adversarial claims (cited but unsupported by design) the share it rejects, and on template
  claims (supported by construction) the share it wrongly rejects. It never changes a verdict here either.

Results are saved per role and model with the graph revision and dataset hash they were measured on.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from jarvis_oss.graph.query import QueryEngine
from jarvis_oss.models.roles import RoleClients
from jarvis_oss.rag.config import RagConfig, SupportSettings
from jarvis_oss.rag.context import EvidenceItem, build_pack
from jarvis_oss.rag.eval import _pct, resolve_cites, run_eval
from jarvis_oss.rag.intent import route
from jarvis_oss.rag.linker import LinkIndex
from jarvis_oss.rag.retrieve import retrieve
from jarvis_oss.rag.support import Claim, SupportChecker
from jarvis_oss.rag.template import template_claims

BENCH_ROLES = ("answer", "router", "judge")


@dataclass
class BenchResult:
    role: str
    model: str
    metrics: dict[str, Any]
    speed: dict[str, Any]
    memory: dict[str, Any] = field(default_factory=dict)
    revision: int | None = None
    dataset_hash: str | None = None
    questions: int = 0
    at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))
    error: str | None = None

    def to_json(self) -> dict[str, Any]:
        return {
            "role": self.role,
            "model": self.model,
            "metrics": dict(self.metrics),
            "speed": dict(self.speed),
            "memory": dict(self.memory),
            "revision": self.revision,
            "dataset_hash": self.dataset_hash,
            "questions": self.questions,
            "at": self.at,
            "error": self.error,
        }

    @classmethod
    def from_json(cls, raw: dict[str, Any]) -> "BenchResult":
        return cls(**{k: raw[k] for k in cls.__dataclass_fields__ if k in raw})


def speed_of(client: Any) -> dict[str, Any]:
    calls = list(getattr(client, "calls", []) or [])
    lat = [c.latency_s for c in calls]
    ev = sum(c.eval_count or 0 for c in calls)
    dur = sum(c.eval_duration or 0 for c in calls)
    return {
        "calls": len(calls),
        "latency_p50_s": _pct(lat, 0.5),
        "latency_p95_s": _pct(lat, 0.95),
        "tokens_per_s": round(ev / (dur / 1e9), 2) if ev and dur else None,
        "context_checks": sorted({p.check for p in getattr(client, "plans", []) or []}),
    }


def memory_of(admin: Any, model: str) -> dict[str, Any]:
    if admin is None:
        return {}
    try:
        loaded = admin.ps()
    except Exception:  # noqa: BLE001 - memory is informational
        return {}
    for m in loaded:
        if (m.get("name") or m.get("model")) == model:
            return {"size_gb": round((m.get("size") or 0) / 1024**3, 2), "vram_gb": round((m.get("size_vram") or 0) / 1024**3, 2)}
    return {}


def _strip(report: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in report.items() if k not in ("rows", "adversarial")}


def judge_metrics(engine: QueryEngine, judge_client: Any, questions: list[dict[str, Any]], adversarial: list[dict[str, Any]], *, now: datetime | None) -> dict[str, Any]:
    from jarvis_oss.rag.ask import _judge  # noqa: PLC0415

    judge = _judge(judge_client)
    index = LinkIndex.for_engine(engine)
    caught = adv_total = false_rejects = good_total = errors = 0
    for case in adversarial:
        retrieval = retrieve(engine, route(case["question"]), index=index, now=now)
        if retrieval.status != "ok":
            continue
        pack = build_pack(retrieval, engine, question=case["question"], index=index, now=now)
        raw = dict(case["claim"])
        raw["cites"] = resolve_cites(pack, list(raw.get("cites") or []))
        claim = Claim.from_json(raw)
        items = [i for i in (pack.item(c) for c in claim.cites) if isinstance(i, EvidenceItem)]
        adv_total += 1
        try:
            caught += judge(claim, items) is False
        except Exception:  # noqa: BLE001
            errors += 1
    for case in questions:
        retrieval = retrieve(engine, route(case["question"]), index=index, now=now)
        if retrieval.status != "ok":
            continue
        pack = build_pack(retrieval, engine, question=case["question"], index=index, now=now)
        checker = SupportChecker(pack, index, now=now)
        for check in checker.check_all(template_claims(pack)):
            if not check.supported or check.claim.kind != "fact":
                continue
            items = [i for i in (pack.item(c) for c in check.claim.cites) if isinstance(i, EvidenceItem)]
            good_total += 1
            try:
                false_rejects += judge(check.claim, items) is False
            except Exception:  # noqa: BLE001
                errors += 1
    return {
        "adversarial_reject_rate": round(caught / adv_total, 4) if adv_total else None,
        "false_reject_rate": round(false_rejects / good_total, 4) if good_total else None,
        "judge_errors": errors,
        "adversarial_claims": adv_total,
        "supported_claims": good_total,
    }


def bench_model(
    role: str,
    model: str,
    *,
    engine: QueryEngine,
    questions: list[dict[str, Any]],
    adversarial: list[dict[str, Any]] | None,
    rag_cfg: RagConfig,
    client_factory: Callable[[str], Any],
    admin: Any = None,
    judge_client: Any = None,
    on_error: str = "keep",
    now: datetime | None = None,
    dataset_hash: str | None = None,
) -> BenchResult:
    if role not in BENCH_ROLES:
        raise ValueError(f"bench role must be one of {', '.join(BENCH_ROLES)}")
    client = client_factory(model)
    try:
        if role == "answer":
            cfg = RagConfig(
                llm=rag_cfg.llm,
                support=SupportSettings(judge="llm" if judge_client is not None else "off", max_drop_ratio=rag_cfg.support.max_drop_ratio),
                max_context_tokens=rag_cfg.max_context_tokens,
                router="rules",
                backup_fresh_days=rag_cfg.backup_fresh_days,
            )
            roles = RoleClients(answer=client, judge=judge_client, models={"answer": model, **({"judge": judge_client.model} if judge_client else {})})
            report = run_eval(engine, questions, adversarial, cfg=cfg, roles=roles, no_llm=False, now=now, router_mode="rules", on_error=on_error)
            metrics = _strip(report)
        elif role == "router":
            report = run_eval(engine, questions, None, cfg=rag_cfg, router_chat=client, router_mode="llm-only", no_llm=True, now=now)
            baseline = run_eval(engine, questions, None, cfg=rag_cfg, router_mode="rules", no_llm=True, now=now)
            metrics = {k: report[k] for k in ("questions", "routing_accuracy", "linking_accuracy", "router_mode")}
            metrics["rules_routing_accuracy"] = baseline["routing_accuracy"]
            metrics["rules_linking_accuracy"] = baseline["linking_accuracy"]
        else:
            metrics = judge_metrics(engine, client, questions, adversarial or [], now=now)
        return BenchResult(
            role, model, metrics, speed_of(client), memory_of(admin, model),
            revision=engine.revision(), dataset_hash=dataset_hash, questions=len(questions),
        )
    finally:
        close = getattr(client, "close", None)
        if close:
            close()


def rank(results: list[BenchResult]) -> list[BenchResult]:
    inf = float("inf")

    def key(r: BenchResult) -> tuple:
        if r.error:
            return (1, 0, 0, 0, inf)
        m, p95 = r.metrics, r.speed.get("latency_p95_s") or inf
        if r.role == "router":
            return (0, -(m.get("routing_accuracy") or 0), -(m.get("linking_accuracy") or 0), 0, p95)
        if r.role == "judge":
            return (0, -(m.get("adversarial_reject_rate") or 0), m.get("false_reject_rate") or 1, 0, p95)
        return (0, -(m.get("support_rate_deterministic") or 0), m.get("fallback_rate") if m.get("fallback_rate") is not None else 1, m.get("wording_violations") or 0, p95)

    return sorted(results, key=key)


def _slug(model: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", model)


def result_path(data_dir: Path, role: str, model: str) -> Path:
    return Path(data_dir) / "bench" / role / f"{_slug(model)}.json"


def save_result(data_dir: Path, result: BenchResult) -> Path:
    path = result_path(data_dir, result.role, result.model)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result.to_json(), indent=2, default=str), encoding="utf-8")
    return path


def load_result(data_dir: Path, role: str, model: str) -> BenchResult | None:
    path = result_path(data_dir, role, model)
    if not path.exists():
        return None
    return BenchResult.from_json(json.loads(path.read_text(encoding="utf-8")))


def format_table(results: list[BenchResult]) -> str:
    lines = []
    for n, r in enumerate(rank(results), 1):
        if r.error:
            lines.append(f"{n:2}. {r.model:28} ERROR {r.error}")
            continue
        m, s = r.metrics, r.speed
        p50, p95, tps = s.get("latency_p50_s"), s.get("latency_p95_s"), s.get("tokens_per_s")
        speed = f"p50={p50 if p50 is not None else '-'}s p95={p95 if p95 is not None else '-'}s tok/s={tps if tps is not None else '-'}"
        mem = f" mem={r.memory.get('size_gb')}GB" if r.memory else ""
        if r.role == "router":
            body = f"routing={m.get('routing_accuracy')} linking={m.get('linking_accuracy')}"
        elif r.role == "judge":
            body = f"adversarial_reject={m.get('adversarial_reject_rate')} false_reject={m.get('false_reject_rate')} errors={m.get('judge_errors')}"
        else:
            body = (
                f"support={m.get('support_rate_deterministic')} citations={m.get('citation_validity')} "
                f"fallback={m.get('fallback_rate')} repair={m.get('repair_rate')} wording={m.get('wording_violations')}"
            )
            if m.get("judge_reject_rate") is not None:
                body += f" judge_reject={m.get('judge_reject_rate')}"
        lines.append(f"{n:2}. {r.model:28} {body}  {speed}{mem}")
    return "\n".join(lines)
