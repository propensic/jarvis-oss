"""``ask``: question -> intent -> retrieval -> context pack -> structured claims -> checks -> answer.

Answer policy: unsupported and invalid claims are dropped. One repair round runs when a required
section lost every claim, too many claims were dropped, or any claim upgraded its basis. If the
repaired answer still fails (or the model is unreachable), the template answer is used and the
grounding status is ``fallback``.

Roles (Fragment 7): the router client routes, the answer client writes claims, the judge client may
only reject claims the deterministic checks passed. Before the answer call, the pack is shrunk through
its own priority budget until the prompt fits the answer model's context plan; a prompt that cannot
fit is never sent and the template answers instead.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Iterable

from jarvis_oss.graph.models import ensure_aware, utcnow
from jarvis_oss.graph.query import QueryEngine, engine_for
from jarvis_oss.rag.config import RagConfig
from jarvis_oss.rag.context import ContextPack, EvidenceItem, build_pack
from jarvis_oss.rag.intent import route
from jarvis_oss.rag.linker import LinkIndex
from jarvis_oss.rag.llm import ChatClient, ContextTruncatedError, LLMError, parse_json_content
from jarvis_oss.rag.prompts import ANSWER_SCHEMA, JUDGE_SCHEMA, build_messages, judge_messages, repair_messages
from jarvis_oss.rag.retrieve import Retrieval, retrieve
from jarvis_oss.rag.support import Claim, ClaimCheck, Grounding, SupportChecker, grounding_of
from jarvis_oss.rag.template import render, template_claims


@dataclass
class Answer:
    question: str
    status: str  # answered | ambiguous | not_found | context_only
    text: str
    retrieval: Retrieval
    pack: ContextPack | None = None
    claims: list[ClaimCheck] = field(default_factory=list)
    attempts: list[list[ClaimCheck]] = field(default_factory=list)
    model: str | None = None
    grounding: Grounding | None = None
    notes: list[str] = field(default_factory=list)
    models: dict[str, str] = field(default_factory=dict)
    context: dict[str, Any] | None = None
    prompt: list[dict[str, str]] = field(default_factory=list)
    raw_attempts: list[str] = field(default_factory=list)

    @property
    def revision(self) -> int | None:
        return self.pack.revision if self.pack else None

    def to_json(self) -> dict[str, Any]:
        return {
            "question": self.question,
            "status": self.status,
            "text": self.text,
            "revision": self.revision,
            "model": self.model,
            "models": dict(self.models),
            "context": self.context,
            "retrieval": self.retrieval.to_json(),
            "grounding": self.grounding.to_json() if self.grounding else None,
            "claims": [c.to_json() for c in self.claims],
            "attempts": [[c.to_json() for c in attempt] for attempt in self.attempts],
            "notes": list(self.notes),
            "pack": self.pack.to_json() if self.pack else None,
        }


def _no_answer(status: str) -> Grounding:
    return Grounding(0, 0, 0, [], status)


def candidates_text(retrieval: Retrieval) -> str:
    lines = [retrieval.message or "no answer"]
    for cand in retrieval.candidates:
        lines.append(f"  - {cand.id}  {cand.name}  (matched {cand.matched!r} by {cand.how})")
    if retrieval.candidates:
        lines.append("Ask again naming one of these, or run: jarvis-oss rag context <key> --scenario <scenario>")
    return "\n".join(lines)


def parse_claims(data: Any, checker: SupportChecker) -> list[ClaimCheck]:
    raw_claims = data.get("claims") if isinstance(data, dict) else None
    if not isinstance(raw_claims, list):
        return [ClaimCheck(Claim("", "fact", str(data)[:200]), "invalid_citation", False, ["malformed_answer"])]
    checks = []
    for raw in raw_claims:
        try:
            claim = Claim.from_json(raw)
        except ValueError as exc:
            checks.append(ClaimCheck(Claim("", "fact", str(raw)[:200]), "invalid_citation", False, [f"malformed_claim:{exc}"]))
            continue
        checks.append(checker.check(claim))
    return checks


def repair_reasons(pack: ContextPack, checks: list[ClaimCheck], max_drop_ratio: float) -> list[str]:
    reasons: list[str] = []
    facts = [c for c in checks if c.claim.kind == "fact"]
    if not facts and pack.items:
        reasons.append("no fact claims")
    covered: set[str] = set()
    for check in facts:
        if not check.supported:
            continue
        for ref in check.claim.cites:
            item = pack.item(ref)
            if isinstance(item, EvidenceItem):
                covered.add(item.section)
    for section in pack.required_sections():
        if section not in covered:
            reasons.append(f"required section {section} has no supported claim")
    if checks:
        dropped = sum(1 for c in checks if not c.supported)
        if dropped / len(checks) > max_drop_ratio:
            reasons.append(f"{dropped} of {len(checks)} claims dropped (limit {max_drop_ratio:.0%})")
    if any(f == "basis_upgrade" for c in checks for f in c.failed):
        reasons.append("a claim upgraded its evidence basis")
    return reasons


class JudgeError(LLMError):
    """The judge replied with something that is not ``{"entailed": bool}``."""


def _judge(chat: Any):
    def judge(claim: Claim, items: list[EvidenceItem]) -> bool:
        raw = chat.chat_json(judge_messages(claim.text, items), JUDGE_SCHEMA, name="jarvis_judge")
        if not isinstance(raw, dict) or not isinstance(raw.get("entailed"), bool):
            raise JudgeError("judge reply is not {entailed: bool}")
        return raw["entailed"]

    return judge


MIN_PACK_TOKENS = 400


def fit_pack(pack: ContextPack, rebuild: Any, chat: Any, notes: list[str]) -> tuple[ContextPack, Any]:
    """Shrink the pack (through its own priority budget, so ``truncated`` stays honest) until the
    answer prompt fits the client's context plan. Returns (pack, plan); plan is None when the client
    does not budget (OpenAI-compatible endpoints)."""
    planner = getattr(chat, "plan", None)
    plan = planner(build_messages(pack)) if planner else None
    while plan is not None and not plan.fits and pack.max_tokens > MIN_PACK_TOKENS:
        ratio = plan.allowed_prompt / max(1, plan.prompt_tokens)
        smaller = max(MIN_PACK_TOKENS, min(int(pack.max_tokens * ratio * 0.9), pack.max_tokens - 200))
        notes.append(f"context: pack budget {pack.max_tokens} -> {smaller} tokens to fit num_ctx cap {plan.cap} ({plan.check} count)")
        pack = rebuild(smaller)
        plan = planner(build_messages(pack))
    return pack, plan


def ask(
    question: str,
    store: Any = None,
    *,
    cfg: RagConfig | None = None,
    engine: QueryEngine | None = None,
    chat: Any = None,
    no_llm: bool = False,
    context_only: bool = False,
    now: datetime | None = None,
    include_stale: bool = False,
    bases: Iterable[str] | None = None,
    model: str | None = None,
    engine_prefer: str | None = None,
    roles: Any = None,
    models_cfg: Any = None,
    registry: Any = None,
    role_models: dict[str, str] | None = None,
    router_mode: str | None = None,
    tracer: Any = None,
    judge_on_error: str | None = None,
) -> Answer:
    cfg = cfg or RagConfig()
    engine = engine or engine_for(store, prefer=engine_prefer)
    index = LinkIndex.for_engine(engine)
    now = ensure_aware(now or utcnow())
    backup_fresh = timedelta(days=cfg.backup_fresh_days)
    own_chat = own_roles = False
    if roles is None and chat is None and not (no_llm or context_only):
        if models_cfg is not None and getattr(models_cfg, "enabled", False):
            from jarvis_oss.models.registry import Registry  # noqa: PLC0415 - avoids an import cycle
            from jarvis_oss.models.roles import build_role_clients  # noqa: PLC0415

            overrides = dict(role_models or {})
            if model:
                overrides.setdefault("answer", model)
            if router_mode:
                overrides["router_mode"] = router_mode
            roles = build_role_clients(models_cfg, cfg, registry=registry or Registry(models_cfg.registry_path), overrides=overrides)
            own_roles = True
        else:
            chat = ChatClient.from_settings(cfg.llm, model=model)
            own_chat = True
    router_chat = roles.router if roles is not None else chat
    answer_chat = roles.answer if roles is not None else chat
    judge_chat = roles.judge if roles is not None else chat
    mode = router_mode or (roles.router_mode if roles is not None else cfg.router)
    role_names = dict(roles.models) if roles is not None else ({"answer": getattr(chat, "model", None)} if chat is not None else {})
    on_error = judge_on_error or getattr(getattr(models_cfg, "judge", None), "on_error", "keep")
    try:
        intent = route(question, chat=router_chat if mode != "rules" and not no_llm else None, mode=mode)
        retrieval = retrieve(engine, intent, index=index, include_stale=include_stale, now=now, backup_fresh=backup_fresh, bases=bases)
        if retrieval.status != "ok":
            answer = Answer(question, retrieval.status, candidates_text(retrieval), retrieval, grounding=_no_answer("no_answer"), models=role_names)
            return _finish(answer, tracer)

        def rebuild(max_tokens: int) -> ContextPack:
            return build_pack(retrieval, engine, question=question, index=index, now=now, backup_fresh=backup_fresh, max_tokens=max_tokens)

        pack = rebuild(cfg.max_context_tokens)
        if context_only:
            return Answer(question, "context_only", pack.to_prompt(), retrieval, pack, grounding=_no_answer("context_only"))
        notes: list[str] = list(roles.notes) if roles is not None else []
        plan = None
        if not no_llm:
            pack, plan = fit_pack(pack, rebuild, answer_chat, notes)
        judge = _judge(judge_chat) if judge_chat is not None and cfg.support.judge == "llm" and not no_llm else None
        checker = SupportChecker(pack, index, now=now, judge=judge, judge_on_error=on_error)
        if no_llm:
            checks = checker.check_all(template_claims(pack))
            answer = Answer(question, "answered", render(pack, checks), retrieval, pack, checks, model="template", grounding=grounding_of(checks))
            return _finish(answer, tracer)
        if plan is not None and not plan.fits:
            notes.append(f"context: prompt needs {plan.required} tokens, cap is {plan.cap}; not sent")
            fallback = checker.check_all(template_claims(pack))
            grounding = grounding_of([], status="fallback", rounds=0, reasons=["context does not fit"])
            answer = Answer(question, "answered", render(pack, fallback), retrieval, pack, fallback, [], "template", grounding, notes, role_names, plan.to_json())
            return _finish(answer, tracer)
        answer = _generate(question, retrieval, pack, checker, answer_chat, cfg, notes)
        answer.models = role_names
        return _finish(answer, tracer)
    finally:
        if own_chat and chat is not None:
            chat.close()
        if own_roles and roles is not None:
            roles.close()


def _finish(answer: Answer, tracer: Any) -> Answer:
    if tracer is not None:
        try:
            tracer.write(answer)
        except OSError as exc:
            answer.notes.append(f"trace not written: {exc}")
    return answer


def _plan_json(chat: Any) -> dict[str, Any] | None:
    plan = getattr(chat, "last_plan", None)
    return plan.to_json() if plan is not None else None


def _generate(
    question: str,
    retrieval: Retrieval,
    pack: ContextPack,
    checker: SupportChecker,
    chat: Any,
    cfg: RagConfig,
    notes: list[str] | None = None,
) -> Answer:
    attempts: list[list[ClaimCheck]] = []
    raw_attempts: list[str] = []
    notes = notes if notes is not None else []
    reasons: list[str] = []
    prompt = build_messages(pack)
    messages = prompt
    for round_no in (1, 2):
        try:
            raw_text = chat.chat(messages, schema=ANSWER_SCHEMA, name="jarvis_answer")
            data = parse_json_content(raw_text)
        except ContextTruncatedError as exc:
            # The output is not trusted; one more try on the original prompt, then the template.
            notes.append(f"llm round {round_no}: {exc}")
            reasons = [str(exc)]
            messages = prompt
            continue
        except LLMError as exc:  # includes ContextOverflowError: an oversized prompt (e.g. a repair) is never sent
            notes.append(f"llm round {round_no}: {exc}")
            reasons = [str(exc)]
            break
        raw_attempts.append(raw_text)
        checks = parse_claims(data, checker)
        attempts.append(checks)
        reasons = repair_reasons(pack, checks, cfg.support.max_drop_ratio)
        if not reasons:
            grounding = grounding_of(checks, rounds=round_no)
            return Answer(
                question, "answered", render(pack, checks), retrieval, pack, checks, attempts, getattr(chat, "model", None), grounding, notes,
                context=_plan_json(chat), prompt=prompt, raw_attempts=raw_attempts,
            )
        if round_no == 1:
            messages = repair_messages(pack, raw_text, checks, reasons)
    fallback = checker.check_all(template_claims(pack))
    last = attempts[-1] if attempts else []
    grounding = grounding_of(last, status="fallback", rounds=len(attempts), reasons=reasons)
    return Answer(
        question, "answered", render(pack, fallback), retrieval, pack, fallback, attempts, "template", grounding, notes,
        context=_plan_json(chat), prompt=prompt, raw_attempts=raw_attempts,
    )
