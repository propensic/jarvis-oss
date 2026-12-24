"""Entity linking: question phrases -> graph node ids, over ontology display fields and alias facts.

Matching is exact, then token, then prefix. Possessives ("Rahul's laptop") resolve through the
graph: the owner Person, then that Person's live ``ASSIGNED_TO`` assets or ``HAS_ACCOUNT``
accounts. Ambiguity is never resolved by guessing; the caller gets candidates.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Iterable

from jarvis_oss.graph.ontology import node_type
from jarvis_oss.graph.projection import split_node_id
from jarvis_oss.graph.query import QueryEngine, display_name

ALIAS_FACTS = ("name", "email", "username", "hostname", "model")
CLASS_FACTS = ("manufacturer", "kind", "os")
# Account names are the person's name; aliasing them would make every person ambiguous with their accounts.
_NO_NAME_ALIAS = {"Account"}

STOPWORDS = frozenset(
    """
    a about above after all also an and any are as at be been being but by can could did do does
    doing else for from get gets got had has have having he her his how i if in into is it its
    just me my of on or our out own owns please show so tell that the their them then there these
    they this those to up was we were what whats when where which while who whom why will with
    would you your happen happens happened if anyone someone somebody else
    stolen steal lost lose missing theft hacked compromised malware ransomware infected breached
    phished phishing leaked leak password passwords credential credentials taken over takeover hijacked
    connected linked related access reach use sign log around neighbors neighbours between path paths
    """.split()
)
_TOKEN_STOP = frozenset({"local", "com", "net", "org", "lan", "arpa", "www"})

DEVICE_CLASSES: dict[str, frozenset[str]] = {
    "laptop": frozenset({"laptop", "notebook", "macbook", "thinkpad", "xps", "latitude", "zenbook", "chromebook", "elitebook", "probook", "surface"}),
    "phone": frozenset({"phone", "iphone", "pixel", "galaxy", "android", "smartphone"}),
    "tablet": frozenset({"tablet", "ipad"}),
    "nas": frozenset({"nas", "synology", "diskstation", "qnap", "truenas", "unraid"}),
    "desktop": frozenset({"desktop", "imac", "workstation", "pc", "tower"}),
    "camera": frozenset({"camera", "cam", "doorbell"}),
    "router": frozenset({"router", "gateway", "firewall", "unifi", "opnsense", "pfsense"}),
}
CLASS_ALIASES = {"notebook": "laptop", "laptops": "laptop", "phones": "phone", "cameras": "camera"}
GENERIC_THINGS = frozenset({"device", "devices", "computer", "machine", "hardware", "asset", "stuff", "things", "gear", "account", "accounts", "login", "logins", "identity", "mac"})


def norm(text: str) -> str:
    return re.sub(r"\s+", " ", str(text).replace("\u2019", "'").casefold()).strip()


def alias_tokens(alias: str) -> set[str]:
    if "@" in alias:
        return set()
    return {t for t in re.split(r"[\s_\-/:,.()+]+", norm(alias)) if len(t) >= 2 and t not in _TOKEN_STOP}


_EDGE_PUNCT = "\"'`.,;:!?()[]{}<>"


def text_tokens(text: str) -> list[str]:
    out = []
    for raw in norm(text).split(" "):
        tok = raw.strip(_EDGE_PUNCT)
        if tok.endswith("'s"):
            tok = tok[:-2]
        if tok:
            out.append(tok)
    return out


@dataclass(frozen=True)
class Candidate:
    id: str
    label: str
    key: str
    name: str
    matched: str
    how: str

    def to_json(self) -> dict[str, Any]:
        return {"id": self.id, "label": self.label, "key": self.key, "name": self.name, "matched": self.matched, "how": self.how}


@dataclass
class LinkResult:
    status: str  # unique | ambiguous | none
    ids: list[str] = field(default_factory=list)
    candidates: list[Candidate] = field(default_factory=list)
    mention: str = ""
    note: str = ""

    @property
    def id(self) -> str | None:
        return self.ids[0] if self.status == "unique" else None

    def to_json(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "ids": list(self.ids),
            "mention": self.mention,
            "note": self.note,
            "candidates": [c.to_json() for c in self.candidates],
        }


@dataclass
class Span:
    start: int
    end: int
    phrase: str
    ids: tuple[str, ...]


class LinkIndex:
    """Lexical index of every non-internal node, cached per graph revision on the engine."""

    def __init__(self, engine: QueryEngine) -> None:
        self.engine = engine
        self.revision = engine.revision()
        self.labels: dict[str, str] = {}
        self.names: dict[str, str] = {}
        self._aliases: dict[str, set[str]] = defaultdict(set)
        self._class_tokens: dict[str, set[str]] = defaultdict(set)
        self.exact: dict[str, set[str]] = defaultdict(set)
        self.tokens: dict[str, set[str]] = defaultdict(set)
        self.max_ngram = 1
        facts = engine.alias_facts((*ALIAS_FACTS, *CLASS_FACTS))
        for nid, props in engine.iter_nodes():
            label, key = split_node_id(nid)
            self.labels[nid] = label
            self.names[nid] = display_name(label, props, key)
            aliases = {key, nid, self.names[nid]}
            for field_name in node_type(label).display:
                value = props.get(field_name)
                if isinstance(value, str) and value and field_name not in ("url", "path", "state", "status", "kind", "provider", "domain", "last_success_at"):
                    aliases.add(value)
            if label == "Account" and props.get("account_id"):
                aliases.add(str(props["account_id"]))
            classes = set()
            for field_name, value in facts.get(nid, []):
                if field_name in ALIAS_FACTS and not (field_name == "name" and label in _NO_NAME_ALIAS):
                    aliases.add(value)
                classes |= alias_tokens(value)
            for prop in ("provider", "kind"):
                if isinstance(props.get(prop), str):
                    classes |= alias_tokens(props[prop])
            for alias in aliases:
                a = norm(alias)
                if not a or a in STOPWORDS:
                    continue
                self._aliases[nid].add(a)
                self.exact[a].add(nid)
                self.max_ngram = max(self.max_ngram, len(a.split(" ")))
                for tok in alias_tokens(a):
                    if tok not in STOPWORDS:
                        self.tokens[tok].add(nid)
                        classes.add(tok)
            self._class_tokens[nid] = classes

    @classmethod
    def for_engine(cls, engine: QueryEngine) -> "LinkIndex":
        cached = getattr(engine, "_rag_link_index", None)
        if cached is not None and cached.revision == engine.revision():
            return cached
        index = cls(engine)
        engine._rag_link_index = index  # type: ignore[attr-defined]
        return index

    # ------------------------------------------------------------------ accessors

    def aliases(self, nid: str) -> tuple[str, ...]:
        return tuple(sorted(self._aliases.get(nid, ())))

    def class_tokens(self, nid: str) -> set[str]:
        return set(self._class_tokens.get(nid, ()))

    def candidate(self, nid: str, matched: str, how: str) -> Candidate:
        label, key = split_node_id(nid)
        return Candidate(nid, label, key, self.names.get(nid) or key, matched, how)

    @staticmethod
    def _filter(ids: Iterable[str], labels: Iterable[str] | None) -> list[str]:
        wanted = set(labels) if labels else None
        return sorted(i for i in ids if wanted is None or split_node_id(i)[0] in wanted)

    # ------------------------------------------------------------------ scanning

    def spans(self, text: str, *, skip_stopwords: bool = True) -> list[Span]:
        """Longest-first exact alias n-grams in ``text``; tokens are consumed once."""
        toks = text_tokens(text)
        used = [False] * len(toks)
        out: list[Span] = []
        for n in range(min(self.max_ngram, len(toks)), 0, -1):
            for i in range(0, len(toks) - n + 1):
                if any(used[i : i + n]):
                    continue
                phrase = " ".join(toks[i : i + n])
                if n == 1 and skip_stopwords and phrase in STOPWORDS:
                    continue
                ids = self.exact.get(phrase)
                if ids:
                    out.append(Span(i, i + n, phrase, tuple(sorted(ids))))
                    for j in range(i, i + n):
                        used[j] = True
        return sorted(out, key=lambda s: s.start)

    def link(self, mention: str, *, labels: Iterable[str] | None = None) -> LinkResult:
        """Resolve a phrase or a whole question to one node of ``labels``."""
        labels = list(labels) if labels else None
        text = norm(mention)
        possessive = self._possessive(text, labels)
        if possessive is not None:
            return possessive
        if text in self.exact:
            ids = self._filter(self.exact[text], labels)
            if ids:
                return self._result(ids, text, "exact", mention)
        hits: dict[str, Candidate] = {}
        for span in self.spans(text):
            for nid in self._filter(span.ids, labels):
                hits.setdefault(nid, self.candidate(nid, span.phrase, "exact"))
        if hits:
            return self._result(sorted(hits), mention, "exact", mention, hits)
        toks = sorted({t for raw in text_tokens(text) if raw not in STOPWORDS for t in alias_tokens(raw) if t not in STOPWORDS and len(t) >= 3})
        for how, lookup in (("token", self._token_hits), ("prefix", self._prefix_hits)):
            per_token = {tok: set(self._filter(lookup(tok), labels)) for tok in toks}
            per_token = {tok: ids for tok, ids in per_token.items() if ids}
            if not per_token:
                continue
            common = set.intersection(*per_token.values())
            chosen = common or set.union(*per_token.values())
            hits = {}
            for tok, ids in per_token.items():
                for nid in sorted(ids & chosen):
                    hits.setdefault(nid, self.candidate(nid, tok, how))
            return self._result(sorted(hits), mention, how, mention, hits)
        return LinkResult("none", mention=mention, note=f"nothing in the graph matches {mention!r}")

    def _token_hits(self, tok: str) -> set[str]:
        return set(self.tokens.get(tok, ()))

    def _prefix_hits(self, tok: str) -> set[str]:
        if len(tok) < 4:
            return set()
        return {nid for t, ids in self.tokens.items() if t.startswith(tok) for nid in ids}

    def _result(self, ids: list[str], matched: str, how: str, mention: str, hits: dict[str, Candidate] | None = None) -> LinkResult:
        cands = [(hits or {}).get(i) or self.candidate(i, matched, how) for i in ids]
        if len(ids) == 1:
            return LinkResult("unique", ids, cands, mention=mention)
        return LinkResult("ambiguous", ids, cands, mention=mention, note=f"{len(ids)} matches for {mention!r}; pick one by key")

    # ------------------------------------------------------------------ possessives

    _POSSESSIVE = re.compile(r"((?:[\w.@:+-]+\s+){0,2}[\w.@:+-]+)'s?\s+([\w.@:+-]+)(?:\s+([\w.@:+-]+))?")

    def _possessive(self, text: str, labels: list[str] | None) -> LinkResult | None:
        m = self._POSSESSIVE.search(text)
        if not m:
            return None
        words = [w for w in m.group(1).split(" ") if w]
        owner: str | None = None
        owner_phrase = ""
        for n in range(min(3, len(words)), 0, -1):
            phrase = " ".join(words[-n:])
            if phrase in STOPWORDS:
                continue
            people = self._filter(self.exact.get(phrase, ()), ["Person"])
            if len(people) == 1:
                owner, owner_phrase = people[0], phrase
                break
            if len(people) > 1:
                return LinkResult(
                    "ambiguous",
                    people,
                    [self.candidate(p, phrase, "possessive_owner") for p in people],
                    mention=text,
                    note=f"{len(people)} people match {phrase!r}",
                )
        if owner is None:
            last = words[-1] if words else ""
            if last and last not in STOPWORDS and not self._filter(self.exact.get(last, ()), None):
                return LinkResult("none", mention=text, note=f"no person matches {last!r}")
            return None
        thing = [w for w in (m.group(2), m.group(3)) if w and w not in STOPWORDS]
        owned = self._owned(owner, labels)
        if not owned:
            return LinkResult("none", mention=text, note=f"{self.names.get(owner, owner)} has no linked device or account")
        matched = [nid for nid in owned if self._thing_matches(nid, thing)]
        phrase = f"{owner_phrase}'s {' '.join(thing)}".strip()
        cands = [self.candidate(nid, phrase, "possessive") for nid in (matched or owned)]
        if len(matched) == 1:
            return LinkResult("unique", matched, cands, mention=text)
        if not matched:
            return LinkResult("none", mention=text, candidates=cands, note=f"none of {self.names.get(owner, owner)}'s linked items match {' '.join(thing)!r}")
        return LinkResult("ambiguous", matched, cands, mention=text, note=f"{len(matched)} of {self.names.get(owner, owner)}'s items match {' '.join(thing)!r}")

    def _owned(self, person: str, labels: list[str] | None) -> list[str]:
        want = set(labels) if labels else {"Asset", "Account"}
        out: set[str] = set()
        for edge in self.engine.incident(person, types=["ASSIGNED_TO", "HAS_ACCOUNT"]):
            other = edge.other(person)
            if split_node_id(other)[0] in want and other in self.labels:
                out.add(other)
        return sorted(out)

    def _thing_matches(self, nid: str, thing: list[str]) -> bool:
        specific = [t for t in thing if t not in GENERIC_THINGS]
        if not specific:
            return True
        tokens = self.class_tokens(nid)
        for word in specific:
            cls = CLASS_ALIASES.get(word, word)
            if cls in DEVICE_CLASSES and tokens & DEVICE_CLASSES[cls]:
                continue
            if word in tokens or (len(word) >= 4 and any(t.startswith(word) for t in tokens)):
                continue
            return False
        return True
