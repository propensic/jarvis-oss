"""``rag eval``: routing, linking, and answer grounding over a golden set, plus adversarial answers.

Citation validity and claim support are reported as separate metrics, with unsupported claims
broken down by the check that rejected them.
"""

from __future__ import annotations

import time
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

from jarvis_oss.graph.query import QueryEngine
from jarvis_oss.rag.ask import ask
from jarvis_oss.rag.config import RagConfig
from jarvis_oss.rag.context import ContextPack, build_pack
from jarvis_oss.rag.intent import route
from jarvis_oss.rag.linker import LinkIndex
from jarvis_oss.rag.retrieve import retrieve
from jarvis_oss.rag.support import Claim, SupportChecker, check_name

WORDING_CHECKS = {"basis_upgrade", "basis_downgrade", "forbidden_wording"}


def load_yaml(path: str | Path) -> list[dict[str, Any]]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or []
    if isinstance(data, dict):
        data = data.get("cases") or []
    return list(data)


def _subject_ok(engine: QueryEngine, subject_id: str | None, expect: dict[str, Any]) -> bool:
    if "subject_name" not in expect:
        return True
    if subject_id is None:
        return False
    label = subject_id.split("|", 1)[0]
    return engine.name_of(subject_id) == expect["subject_name"] and label == expect.get("subject_label", label)


def resolve_cites(pack: ContextPack, cites: list[str]) -> list[str]:
    """``@category`` / ``@category:subject_name`` selectors -> evidence ids; plain ids pass through."""
    out = []
    for ref in cites:
        if not ref.startswith("@"):
            out.append(ref)
            continue
        category, _, name = ref[1:].partition(":")
        match = next(
            (i.id for i in pack.items if i.category == category and (not name or i.subject_name == name)),
            None,
        )
        out.append(match or f"E-missing({ref})")
    return out


def _pct(values: list[float], q: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    k = max(0, min(len(ordered) - 1, int(round(q * (len(ordered) - 1)))))
    return round(ordered[k], 4)


def run_eval(
    engine: QueryEngine,
    questions: list[dict[str, Any]],
    adversarial: list[dict[str, Any]] | None = None,
    *,
    cfg: RagConfig | None = None,
    chat: Any = None,
    no_llm: bool = True,
    now: datetime | None = None,
    roles: Any = None,
    router_chat: Any = None,
    router_mode: str | None = None,
    on_error: str = "keep",
) -> dict[str, Any]:
    """Routing/linking accuracy and answer grounding over a golden set.

    ``router_mode`` (default ``rules``) decides how routing accuracy is measured; ``llm-only`` scores the
    router model alone. ``roles`` (a ``RoleClients``) supplies per-role clients instead of one ``chat``.
    """
    cfg = cfg or RagConfig()
    index = LinkIndex.for_engine(engine)
    mode = router_mode or "rules"
    router_chat = router_chat or (roles.router if roles is not None else (chat if mode != "rules" else None))
    routing = linking = 0
    failures: Counter[str] = Counter()
    totals = {
        "claims": 0, "citation_valid": 0, "supported": 0, "det_supported": 0, "judged": 0, "judge_rejected": 0,
        "answers": 0, "fallback": 0, "wording": 0, "repaired": 0,
    }
    latencies: list[float] = []
    rows = []
    for case in questions:
        expect = case.get("expect") or {}
        intent = route(case["question"], chat=router_chat if mode != "rules" else None, mode=mode)
        route_ok = intent.kind == expect.get("kind", intent.kind) and intent.scenario == expect.get("scenario", intent.scenario)
        retrieval = retrieve(engine, intent, index=index, now=now)
        want_status = expect.get("status", "ok")
        link_ok = retrieval.status == want_status and _subject_ok(engine, retrieval.subject, expect)
        if want_status == "ambiguous" and "candidates" in expect:
            link_ok = link_ok and len(retrieval.candidates) == expect["candidates"]
        routing += route_ok
        linking += link_ok
        row: dict[str, Any] = {"id": case.get("id"), "routing_ok": route_ok, "linking_ok": link_ok, "status": retrieval.status, "routed_by": intent.routed_by}
        if retrieval.status == "ok":
            started = time.perf_counter()
            answer = ask(
                case["question"], cfg=cfg, engine=engine, chat=None if roles is not None else chat, roles=roles,
                no_llm=no_llm, now=now, router_mode="rules", judge_on_error=on_error,
            )
            row["latency_s"] = round(time.perf_counter() - started, 4)
            if not no_llm:
                latencies.append(row["latency_s"])
            row["model"] = answer.model
            row["context"] = answer.context
            g = answer.grounding
            if g is not None:
                totals["answers"] += 1
                totals["fallback"] += g.status == "fallback"
                totals["repaired"] += g.rounds > 1
                judged = answer.attempts[-1] if answer.attempts else answer.claims
                totals["claims"] += len(judged)
                totals["citation_valid"] += sum(1 for c in judged if c.citation_valid)
                totals["supported"] += sum(1 for c in judged if c.supported)
                totals["det_supported"] += sum(1 for c in judged if c.deterministic_supported)
                totals["judged"] += sum(1 for c in judged if c.judge in ("passed", "rejected"))
                totals["judge_rejected"] += sum(1 for c in judged if c.judge == "rejected")
                for c in judged:
                    for f in c.failed:
                        failures[check_name(f)] += 1
                        totals["wording"] += check_name(f) in WORDING_CHECKS
                row["grounding"] = g.to_json()
                missing = [s for s in expect.get("sections", []) if s not in answer.pack.sections()] if answer.pack else []
                row["missing_sections"] = missing
        rows.append(row)

    adversarial_rows = []
    caught = 0
    for case in adversarial or []:
        intent = route(case["question"])
        retrieval = retrieve(engine, intent, index=index, now=now)
        if retrieval.status != "ok":
            adversarial_rows.append({"id": case.get("id"), "error": retrieval.message})
            continue
        pack = build_pack(retrieval, engine, question=case["question"], index=index, now=now, max_tokens=cfg.max_context_tokens)
        checker = SupportChecker(pack, index, now=now)
        raw = dict(case["claim"])
        raw["cites"] = resolve_cites(pack, list(raw.get("cites") or []))
        check = checker.check(Claim.from_json(raw))
        names = {check_name(f) for f in check.failed}
        expected = case["expect"]
        hit = expected in names or expected == check.status
        caught += hit
        adversarial_rows.append(
            {"id": case.get("id"), "expected": expected, "status": check.status, "citation_valid": check.citation_valid, "failed": check.failed, "caught": hit}
        )

    n = len(questions)
    claims = totals["claims"]
    answers = totals["answers"]
    models: dict[str, Any] = {}
    if roles is not None:
        models = dict(roles.models)
    elif chat is not None or router_chat is not None:
        models = {"answer": getattr(chat, "model", None), "router": getattr(router_chat, "model", None)}
    return {
        "questions": n,
        "models": models,
        "router_mode": mode,
        "routing_accuracy": round(routing / n, 4) if n else None,
        "linking_accuracy": round(linking / n, 4) if n else None,
        "answers": answers,
        "citation_validity": round(totals["citation_valid"] / claims, 4) if claims else None,
        "support_rate": round(totals["supported"] / claims, 4) if claims else None,
        "support_rate_deterministic": round(totals["det_supported"] / claims, 4) if claims else None,
        "judge_reject_rate": round(totals["judge_rejected"] / totals["judged"], 4) if totals["judged"] else None,
        "unsupported_by_check": dict(sorted(failures.items())),
        "wording_violations": totals["wording"],
        "fallback_rate": round(totals["fallback"] / answers, 4) if answers else None,
        "repair_rate": round(totals["repaired"] / answers, 4) if answers else None,
        "latency_p50_s": _pct(latencies, 0.5),
        "latency_p95_s": _pct(latencies, 0.95),
        "adversarial_cases": len(adversarial or []),
        "adversarial_caught": caught,
        "rows": rows,
        "adversarial": adversarial_rows,
    }
