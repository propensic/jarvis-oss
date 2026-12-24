"""Question -> Intent. Rules first; an optional LLM router only when no rule matches."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from jarvis_oss.graph.impact import SCENARIOS

KINDS = ("impact", "neighbors", "paths", "footprint", "lookup")


@dataclass
class Intent:
    kind: str
    scenario: str | None = None
    mentions: list[str] = field(default_factory=list)
    options: dict[str, Any] = field(default_factory=dict)
    routed_by: str = "rules"

    def to_json(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "scenario": self.scenario,
            "mentions": list(self.mentions),
            "options": dict(self.options),
            "routed_by": self.routed_by,
        }


def normalize_question(text: str) -> str:
    text = text.replace("\u2019", "'").replace("\u2018", "'").replace("\u201c", '"').replace("\u201d", '"')
    return re.sub(r"\s+", " ", text).strip()


# Order matters: a leaked password mentions "stolen" too.
_SCENARIO_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "account_takeover",
        re.compile(
            r"\b(password|credential|passphrase|login)s?\b.{0,40}\b(leak\w*|stolen|phish\w*|exposed|guessed|reused)\b"
            r"|\bphish(ed|ing)?\b"
            r"|\b(account|login|identity)\b.{0,40}\b(taken over|take ?over|hijack\w*|compromised|hacked|breached)\b"
            r"|\btake ?over\b|\btaken over\b|\bhijack\w*\b",
            re.I,
        ),
    ),
    ("stolen", re.compile(r"\b(stolen|steal\w*|lost|lose|loses|losing|theft|thief|missing|misplaced)\b", re.I)),
    (
        "compromised",
        re.compile(r"\b(hacked|malware|compromised|ransomware|infected|breached|rooted|backdoor\w*|pwned|owned by an attacker)\b", re.I),
    ),
)

_PATHS = (
    re.compile(r"\bhow (?:is|are|does|do) (?P<a>.+?) (?:connected|linked|related|tied) (?:to|with) (?P<b>.+?)\??$", re.I),
    re.compile(r"\bpaths? (?:from|between) (?P<a>.+?) (?:to|and) (?P<b>.+?)\??$", re.I),
    re.compile(r"\b(?:connection|link|relationship) between (?P<a>.+?) and (?P<b>.+?)\??$", re.I),
)
_FOOTPRINT = re.compile(
    r"\b(?:what|which)(?: \w+)? (?:does|do|can|could) (?P<a>.+?) (?:have|own|access|reach|use|sign in to|log in to)\b"
    r"|\b(?:footprint|accounts|devices|access) (?:of|for) (?P<b>.+?)\??$",
    re.I,
)
_NEIGHBORS = re.compile(
    r"\bwhat (?:is|are|else is) (?:connected|linked|related|attached) to (?P<a>.+?)\??$"
    r"|\b(?:neighbou?rs|neighbou?rhood|surroundings) of (?P<b>.+?)\??$"
    r"|\bwhat(?:'s| is) around (?P<c>.+?)\??$",
    re.I,
)


def _first(match: re.Match[str], *names: str) -> str:
    for name in names:
        value = match.groupdict().get(name)
        if value:
            return value.strip(" ?.!\"'")
    return ""


def route_rules(question: str) -> Intent | None:
    text = normalize_question(question)
    for pattern in _PATHS:
        m = pattern.search(text)
        if m:
            return Intent("paths", mentions=[_first(m, "a"), _first(m, "b")])
    for scenario, pattern in _SCENARIO_RULES:
        if pattern.search(text):
            return Intent("impact", scenario=scenario, mentions=[text])
    m = _NEIGHBORS.search(text)
    if m:
        return Intent("neighbors", mentions=[_first(m, "a", "b", "c")])
    m = _FOOTPRINT.search(text)
    if m:
        return Intent("footprint", mentions=[_first(m, "a", "b")])
    return None


ROUTER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["kind", "scenario", "mentions"],
    "properties": {
        "kind": {"type": "string", "enum": list(KINDS)},
        "scenario": {"type": ["string", "null"], "enum": [*SCENARIOS, None]},
        "mentions": {"type": "array", "items": {"type": "string"}, "maxItems": 2},
    },
}

ROUTER_PROMPT = (
    "Classify a question about a home's devices, accounts, and data. Reply with JSON only.\n"
    "kind: impact (what if something is stolen / compromised / an account is taken over), "
    "paths (how two things are connected), footprint (what a person has or can access), "
    "neighbors (what is connected to one thing), lookup (anything else).\n"
    "scenario: stolen | compromised | account_takeover for impact, else null.\n"
    "mentions: the entity phrases exactly as written in the question (two for paths)."
)


def validate_router_output(raw: Any, question: str) -> Intent | None:
    """An LLM router reply becomes an Intent only if it fits the enum; otherwise None."""
    if not isinstance(raw, dict):
        return None
    kind, scenario, mentions = raw.get("kind"), raw.get("scenario"), raw.get("mentions")
    if kind not in KINDS or not isinstance(mentions, list) or not all(isinstance(m, str) for m in mentions):
        return None
    if kind == "impact" and scenario not in SCENARIOS:
        return None
    if kind != "impact" and scenario is not None:
        return None
    if kind == "paths" and len(mentions) != 2:
        return None
    text = normalize_question(question).casefold()
    # A mention the question does not contain is an invention, not a routing.
    if any(m.strip().casefold() not in text for m in mentions):
        return None
    if kind == "impact":
        mentions = [normalize_question(question)]
    return Intent(kind, scenario=scenario, mentions=[m.strip() for m in mentions], routed_by="llm")


def route_llm(question: str, chat: Any) -> Intent | None:
    try:
        raw = chat.chat_json(
            [{"role": "system", "content": ROUTER_PROMPT}, {"role": "user", "content": question}],
            ROUTER_SCHEMA,
            name="jarvis_intent",
        )
    except Exception:  # noqa: BLE001 - any router failure degrades
        return None
    return validate_router_output(raw, question)


def route(question: str, *, chat: Any = None, mode: str = "rules+llm") -> Intent:
    """Route a question. Modes:

    - ``rules`` / ``rules+llm``: rule router; the LLM router only when no rule matches (needs ``chat``).
    - ``llm+rules``: the LLM routes first; the rules cross-check it. When a rule matches and disagrees on
      kind or scenario, the rule wins and the disagreement is recorded. LLM failure falls back to rules.
    - ``llm-only``: the LLM alone (evaluation of the model's own language understanding).

    Every mode ends at ``lookup`` when nothing routes.
    """
    lookup = Intent("lookup", mentions=[normalize_question(question)])
    if mode in ("llm+rules", "llm-only") and chat is not None:
        llm = route_llm(question, chat)
        if mode == "llm-only":
            return llm or lookup
        rules = route_rules(question)
        if llm is None:
            return rules or lookup
        if rules is None:
            llm.options["rules_agree"] = None
            return llm
        if (rules.kind, rules.scenario) != (llm.kind, llm.scenario):
            rules.options["router_disagreement"] = llm.to_json()
            return rules
        llm.options["rules_agree"] = True
        return llm
    intent = route_rules(question)
    if intent is not None:
        return intent
    if chat is not None and mode != "rules":
        intent = route_llm(question, chat)
        if intent is not None:
            return intent
    return lookup
