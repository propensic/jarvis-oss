"""``ask``: question -> intent -> retrieval -> context pack -> structured claims -> checks -> answer.

Answer policy: unsupported and invalid claims are dropped. One repair round runs when a required
section lost every claim, too many claims were dropped, or any claim upgraded its basis. If the
repaired answer still fails (or the model is unreachable), the template answer is used and the
grounding status is ``fallback``.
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
from jarvis_oss.rag.llm import ChatClient, LLMError, parse_json_content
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


def _judge(chat: ChatClient):
    def judge(claim: Claim, items: list[EvidenceItem]) -> bool:
        raw = chat.chat_json(judge_messages(claim.text, items), JUDGE_SCHEMA, name="jarvis_judge")
        return not (isinstance(raw, dict) and raw.get("entailed") is False)

    return judge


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
) -> Answer:
    cfg = cfg or RagConfig()
    engine = engine or engine_for(store, prefer=engine_prefer)
    index = LinkIndex.for_engine(engine)
    now = ensure_aware(now or utcnow())
    backup_fresh = timedelta(days=cfg.backup_fresh_days)
    own_chat = False
    if chat is None and not (no_llm or context_only):
        chat = ChatClient.from_settings(cfg.llm, model=model)
        own_chat = True
    try:
        intent = route(question, chat=chat if cfg.router == "rules+llm" and not no_llm else None)
        retrieval = retrieve(engine, intent, index=index, include_stale=include_stale, now=now, backup_fresh=backup_fresh, bases=bases)
        if retrieval.status != "ok":
            return Answer(question, retrieval.status, candidates_text(retrieval), retrieval, grounding=_no_answer("no_answer"))
        pack = build_pack(retrieval, engine, question=question, index=index, now=now, backup_fresh=backup_fresh, max_tokens=cfg.max_context_tokens)
        if context_only:
            return Answer(question, "context_only", pack.to_prompt(), retrieval, pack, grounding=_no_answer("context_only"))
        judge = _judge(chat) if chat is not None and cfg.support.judge == "llm" and not no_llm else None
        checker = SupportChecker(pack, index, now=now, judge=judge)
        if no_llm:
            checks = checker.check_all(template_claims(pack))
            return Answer(question, "answered", render(pack, checks), retrieval, pack, checks, model="template", grounding=grounding_of(checks))
        return _generate(question, retrieval, pack, checker, chat, cfg)
    finally:
        if own_chat and chat is not None:
            chat.close()


def _generate(question: str, retrieval: Retrieval, pack: ContextPack, checker: SupportChecker, chat: Any, cfg: RagConfig) -> Answer:
    attempts: list[list[ClaimCheck]] = []
    notes: list[str] = []
    reasons: list[str] = []
    messages = build_messages(pack)
    for round_no in (1, 2):
        try:
            raw_text = chat.chat(messages, schema=ANSWER_SCHEMA, name="jarvis_answer")
            data = parse_json_content(raw_text)
        except LLMError as exc:
            notes.append(f"llm round {round_no}: {exc}")
            reasons = [str(exc)]
            break
        checks = parse_claims(data, checker)
        attempts.append(checks)
        reasons = repair_reasons(pack, checks, cfg.support.max_drop_ratio)
        if not reasons:
            grounding = grounding_of(checks, rounds=round_no)
            return Answer(question, "answered", render(pack, checks), retrieval, pack, checks, attempts, getattr(chat, "model", None), grounding, notes)
        if round_no == 1:
            messages = repair_messages(pack, raw_text, checks, reasons)
    fallback = checker.check_all(template_claims(pack))
    last = attempts[-1] if attempts else []
    grounding = grounding_of(last, status="fallback", rounds=len(attempts), reasons=reasons)
    return Answer(question, "answered", render(pack, fallback), retrieval, pack, fallback, attempts, "template", grounding, notes)
