"""Training data from the graph and from graded traces, in MLX-LM chat JSONL.

Three sets:

- router SFT: seed questions from templates over graph entities (label known from the seed), plus
  optional teacher paraphrases. A paraphrase survives only if every labelled mention appears verbatim
  (the ``validate_router_output`` rule). Traces where the LLM router and the rules agreed are added.
- answer SFT: prompt = ``build_messages(pack)``; target = claim JSON. Preference: a fully grounded
  trace attempt, then a grounded teacher run, then the template claims (the floor). Every target is
  re-checked with ``SupportChecker`` and must pass deterministically; a judge rejection disqualifies it.
- answer DPO: same prompt; chosen = a grounded claim set, rejected = an attempt with unsupported claims,
  labelled by the checks that failed.

Leak control: the split is by subject entity (hash of the node id) and by seed template (the last
template of each kind is held out); golden questions are never used. A manifest records the hash.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

import yaml

from jarvis_oss.graph.projection import split_node_id
from jarvis_oss.graph.query import QueryEngine
from jarvis_oss.rag.context import build_pack
from jarvis_oss.rag.intent import ROUTER_PROMPT, Intent, normalize_question, validate_router_output
from jarvis_oss.rag.linker import LinkIndex
from jarvis_oss.rag.prompts import build_messages
from jarvis_oss.rag.retrieve import retrieve
from jarvis_oss.rag.support import Claim, SupportChecker, check_name
from jarvis_oss.rag.template import template_claims

DATASET_ROLES = ("router", "answer")

# kind, scenario, subject labels, templates. The last template per kind is held out of training.
SEED_TEMPLATES: tuple[tuple[str, str | None, tuple[str, ...], tuple[str, ...]], ...] = (
    ("impact", "stolen", ("Asset",), ("What happens if {a} is stolen?", "What if {a} gets lost?", "Someone stole {a}. What is exposed?")),
    ("impact", "compromised", ("Asset",), ("What if {a} is compromised?", "What happens if {a} gets malware?", "Suppose {a} is infected with ransomware. What then?")),
    ("impact", "account_takeover", ("Account",), ("What if {a} is taken over?", "What happens if the password for {a} is phished?", "If {a} gets hijacked, what can the attacker reach?")),
    ("footprint", None, ("Person",), ("What can {a} access?", "Which accounts does {a} have?", "What devices does {a} use?")),
    ("neighbors", None, ("Dataset", "Asset"), ("What is connected to {a}?", "Show me what is linked to {a}", "What's around {a}?")),
    ("paths", None, ("Person", "Dataset"), ("How is {a} connected to {b}?", "Show the paths from {a} to {b}", "What is the relationship between {a} and {b}?")),
)

PARAPHRASE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["paraphrases"],
    "properties": {"paraphrases": {"type": "array", "items": {"type": "string"}}},
}
PARAPHRASE_PROMPT = (
    "Rewrite the user's question {n} different ways a person might ask it at home. Keep its meaning. "
    "Copy every quoted name exactly, character for character. Reply with JSON only."
)


@dataclass
class Seed:
    question: str
    kind: str
    scenario: str | None
    mentions: list[str]
    subject: str
    template: str
    held_template: bool
    source: str = "seed"

    def label(self) -> dict[str, Any]:
        return {"kind": self.kind, "scenario": self.scenario, "mentions": list(self.mentions)}

    def intent(self) -> Intent:
        mentions = [self.question] if self.kind == "impact" else list(self.mentions)
        return Intent(self.kind, scenario=self.scenario, mentions=mentions, routed_by="seed")


@dataclass
class Dataset:
    role: str
    splits: dict[str, list[dict[str, Any]]] = field(default_factory=lambda: {"train": [], "valid": [], "test": []})
    dpo: list[dict[str, Any]] = field(default_factory=list)
    holdout_questions: list[dict[str, Any]] = field(default_factory=list)
    revision: int | None = None
    golden_excluded: int = 0
    dropped: dict[str, int] = field(default_factory=dict)

    def counts(self) -> dict[str, int]:
        return {**{k: len(v) for k, v in self.splits.items()}, "dpo": len(self.dpo), "holdout_questions": len(self.holdout_questions)}

    def content_hash(self) -> str:
        h = hashlib.sha256()
        for split in ("train", "valid", "test"):
            for ex in self.splits[split]:
                h.update(split.encode() + json.dumps(ex, sort_keys=True).encode())
        for ex in self.dpo:
            h.update(b"dpo" + json.dumps(ex, sort_keys=True).encode())
        return h.hexdigest()


def _drop(ds: Dataset, why: str) -> None:
    ds.dropped[why] = ds.dropped.get(why, 0) + 1


def held_out_subject(subject: str, pct: int) -> bool:
    return int(hashlib.sha256(subject.encode()).hexdigest(), 16) % 100 < pct


def golden_set(questions: Iterable[dict[str, Any]]) -> set[str]:
    return {normalize_question(q["question"]).casefold() for q in questions if q.get("question")}


def seeds_from_graph(engine: QueryEngine, *, index: LinkIndex | None = None, now: datetime | None = None, max_per_label: int = 40) -> list[Seed]:
    """Template seeds whose label intent resolves to the intended node (ambiguous names are skipped)."""
    index = index or LinkIndex.for_engine(engine)
    by_label: dict[str, list[tuple[str, str]]] = {}
    for nid, _props in engine.iter_nodes():
        label = split_node_id(nid)[0]
        name = engine.name_of(nid)
        if name and len(by_label.setdefault(label, [])) < max_per_label:
            by_label[label].append((nid, name))
    seeds: list[Seed] = []
    for kind, scenario, labels, templates in SEED_TEMPLATES:
        tag = f"{kind}:{scenario or '-'}"
        if kind == "paths":
            people, data = by_label.get(labels[0], []), by_label.get(labels[1], [])
            pairs = [(p, d) for p in people[:5] for d in data[:5]]
            for t_idx, template in enumerate(templates):
                for (pa, na), (pb, nb) in pairs:
                    seeds.append(Seed(template.format(a=na, b=nb), kind, None, [na, nb], pa, f"{tag}:{t_idx}", t_idx == len(templates) - 1))
            continue
        nodes = [n for lbl in labels for n in by_label.get(lbl, [])]
        for t_idx, template in enumerate(templates):
            for nid, name in nodes:
                seeds.append(Seed(template.format(a=name), kind, scenario, [name], nid, f"{tag}:{t_idx}", t_idx == len(templates) - 1))
    out: list[Seed] = []
    for seed in seeds:
        if validate_router_output(seed.label(), seed.question) is None:
            continue
        retrieval = retrieve(engine, seed.intent(), index=index, now=now)
        if retrieval.status != "ok" or retrieval.subject != seed.subject:
            continue
        out.append(seed)
    return out


def paraphrase(seed: Seed, teacher: Any, n: int) -> list[Seed]:
    msgs = [
        {"role": "system", "content": PARAPHRASE_PROMPT.format(n=n)},
        {"role": "user", "content": seed.question + "\nNames: " + ", ".join(f'"{m}"' for m in seed.mentions)},
    ]
    try:
        raw = teacher.chat_json(msgs, PARAPHRASE_SCHEMA, name="jarvis_paraphrase")
    except Exception:  # noqa: BLE001 - a teacher failure only means fewer examples
        return []
    texts = raw.get("paraphrases") if isinstance(raw, dict) else None
    out: list[Seed] = []
    for text in texts or []:
        if not isinstance(text, str) or not text.strip():
            continue
        if validate_router_output(seed.label(), text) is None:
            continue  # an invented or altered mention: the label would no longer be true
        out.append(Seed(text.strip(), seed.kind, seed.scenario, seed.mentions, seed.subject, seed.template, seed.held_template, "paraphrase"))
    return out


def _split_for(seed_subject: str, held_template: bool, pct: int, key: str) -> str:
    if not (held_template or held_out_subject(seed_subject, pct)):
        return "train"
    return "valid" if int(hashlib.sha256(key.encode()).hexdigest(), 16) % 2 == 0 else "test"


def _router_example(question: str, label: dict[str, Any]) -> dict[str, Any]:
    return {
        "messages": [
            {"role": "system", "content": ROUTER_PROMPT},
            {"role": "user", "content": question},
            {"role": "assistant", "content": json.dumps(label, sort_keys=True)},
        ]
    }


def _claims_json(claims: list[dict[str, Any]], gaps: list[str]) -> str:
    return json.dumps({"claims": claims, "gaps_mentioned": gaps}, sort_keys=True)


def _attempt_clean(attempt: dict[str, Any]) -> bool:
    """Every claim deterministically supported and none rejected (or errored) by a judge."""
    claims = attempt.get("claims") or []
    return bool(claims) and all(c.get("status") == "supported" and c.get("judge") not in ("rejected", "error") for c in claims)


def _holdout_case(seed: Seed, engine: QueryEngine, n: int) -> dict[str, Any]:
    label, _ = split_node_id(seed.subject)
    expect: dict[str, Any] = {"kind": seed.kind, "subject_name": engine.name_of(seed.subject), "subject_label": label}
    if seed.scenario:
        expect["scenario"] = seed.scenario
    return {"id": f"holdout-{n}", "question": seed.question, "expect": expect}


def build_dataset(
    role: str,
    engine: QueryEngine,
    *,
    traces: Iterable[dict[str, Any]] = (),
    golden: Iterable[dict[str, Any]] = (),
    teacher: Any = None,
    paraphrases: int = 0,
    holdout_pct: int = 20,
    now: datetime | None = None,
) -> Dataset:
    if role not in DATASET_ROLES:
        raise ValueError(f"dataset role must be one of {', '.join(DATASET_ROLES)}")
    index = LinkIndex.for_engine(engine)
    gold = golden_set(golden)
    ds = Dataset(role, revision=engine.revision())
    seeds = seeds_from_graph(engine, index=index, now=now)
    if teacher is not None and paraphrases > 0:
        seeds = seeds + [p for s in seeds for p in paraphrase(s, teacher, paraphrases)]
    traces = list(traces)

    seen: set[str] = set()
    holdout_n = 0
    for seed in seeds:
        norm = normalize_question(seed.question).casefold()
        if norm in gold:
            ds.golden_excluded += 1
            continue
        if norm in seen:
            continue
        seen.add(norm)
        split = _split_for(seed.subject, seed.held_template, holdout_pct, norm)
        if split != "train":
            holdout_n += 1
            ds.holdout_questions.append(_holdout_case(seed, engine, holdout_n))
        if role == "router":
            ds.splits[split].append(_router_example(seed.question, seed.label()))
            continue
        example = _answer_example(seed, engine, index, teacher, traces, now, ds)
        if example is not None:
            ds.splits[split].append(example)

    if role == "router":
        for tr in traces:
            intent = tr.get("intent") or {}
            q = tr.get("question") or ""
            norm = normalize_question(q).casefold()
            if tr.get("routed_by") != "llm" or (intent.get("options") or {}).get("rules_agree") is not True:
                continue
            if norm in gold:
                ds.golden_excluded += 1
                continue
            if norm in seen:
                continue
            seen.add(norm)
            label = {"kind": intent.get("kind"), "scenario": intent.get("scenario"), "mentions": list(intent.get("mentions") or [])}
            if validate_router_output(label, q) is None:
                _drop(ds, "trace_label_invalid")
                continue
            split = _split_for(tr.get("subject") or q, False, holdout_pct, norm)
            ds.splits[split].append(_router_example(q, label))
    else:
        ds.dpo = _dpo_pairs(traces, gold, holdout_pct, ds)
    return ds


def _answer_example(seed: Seed, engine: QueryEngine, index: LinkIndex, teacher: Any, traces: list[dict[str, Any]], now: datetime | None, ds: Dataset) -> dict[str, Any] | None:
    retrieval = retrieve(engine, seed.intent(), index=index, now=now)
    if retrieval.status != "ok":
        _drop(ds, "unresolved")
        return None
    pack = build_pack(retrieval, engine, question=seed.question, index=index, now=now)
    if not pack.items:
        _drop(ds, "empty_pack")
        return None
    messages = build_messages(pack)
    checker = SupportChecker(pack, index, now=now)
    gaps = [g.id for g in pack.gaps]

    def passes(claims: list[dict[str, Any]]) -> bool:
        try:
            checks = checker.check_all(Claim.from_json(c) for c in claims)
        except ValueError:
            return False
        return bool(checks) and all(c.supported for c in checks)

    target: str | None = None
    source = "template"
    norm = normalize_question(seed.question).casefold()
    for tr in traces:
        if normalize_question(tr.get("question") or "").casefold() != norm or tr.get("revision") != pack.revision:
            continue
        for attempt in tr.get("attempts") or []:
            claims = [c["claim"] for c in attempt.get("claims") or []]
            if _attempt_clean(attempt) and passes(claims):
                target, source = _claims_json(claims, gaps), "trace"
                break
        if target:
            break
    if target is None and teacher is not None:
        from jarvis_oss.rag.ask import ask  # noqa: PLC0415

        try:
            answer = ask(seed.question, engine=engine, chat=teacher, now=now)
        except Exception:  # noqa: BLE001 - teacher failure falls back to the template floor
            answer = None
        if answer is not None and answer.grounding and answer.grounding.status == "grounded" and answer.attempts:
            claims = [c.claim.to_json() for c in answer.attempts[-1]]
            if passes(claims):
                target, source = _claims_json(claims, gaps), "teacher"
    if target is None:
        claims = [c.to_json() for c in template_claims(pack)]
        if not passes(claims):
            _drop(ds, "template_unsupported")
            return None
        target = _claims_json(claims, gaps)
    return {"messages": [*messages, {"role": "assistant", "content": target}], "meta": {"source": source, "subject": seed.subject, "template": seed.template}}


def _dpo_pairs(traces: list[dict[str, Any]], gold: set[str], pct: int, ds: Dataset) -> list[dict[str, Any]]:
    pairs: list[dict[str, Any]] = []
    for tr in traces:
        prompt = tr.get("prompt") or []
        if not prompt or normalize_question(tr.get("question") or "").casefold() in gold:
            continue
        attempts = tr.get("attempts") or []
        chosen = next((a for a in attempts if a.get("raw") and _attempt_clean(a)), None)
        chosen_text = chosen["raw"] if chosen else None
        if chosen_text is None and tr.get("model") == "template":
            final = tr.get("final") or []
            if final and all(c.get("status") == "supported" for c in final):
                chosen_text = _claims_json([c["claim"] for c in final], list(tr.get("gaps") or []))
        if chosen_text is None:
            continue
        for a in attempts:
            failed = sorted({check_name(f) for c in a.get("claims") or [] for f in c.get("failed") or []})
            if not a.get("raw") or not failed or a is chosen:
                continue
            if held_out_subject(tr.get("subject") or tr.get("question") or "", pct):
                _drop(ds, "dpo_held_out")
                continue
            pairs.append({"prompt": prompt, "chosen": chosen_text, "rejected": a["raw"], "failed_checks": failed})
    return pairs


def export(ds: Dataset, root: str | Path) -> Path:
    """Write ``<root>/<role>/<hash12>/``; the same content always lands in the same directory."""
    digest = ds.content_hash()
    out = Path(root) / ds.role / digest[:12]
    out.mkdir(parents=True, exist_ok=True)
    for split, examples in ds.splits.items():
        with (out / f"{split}.jsonl").open("w", encoding="utf-8") as fh:
            for ex in examples:
                fh.write(json.dumps({"messages": ex["messages"]}) + "\n")
    if ds.dpo:
        (out / "dpo").mkdir(exist_ok=True)
        with (out / "dpo" / "train.jsonl").open("w", encoding="utf-8") as fh:
            for pair in ds.dpo:
                fh.write(json.dumps(pair) + "\n")
    (out / "holdout_questions.yaml").write_text(yaml.safe_dump({"cases": ds.holdout_questions}, sort_keys=False), encoding="utf-8")
    manifest = {
        "role": ds.role,
        "dataset_hash": digest,
        "revision": ds.revision,
        "counts": ds.counts(),
        "golden_excluded": ds.golden_excluded,
        "dropped": dict(ds.dropped),
        "split": "subject-hash + held-out template",
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return out


def load_manifest(path: str | Path) -> dict[str, Any]:
    return json.loads((Path(path) / "manifest.json").read_text(encoding="utf-8"))
