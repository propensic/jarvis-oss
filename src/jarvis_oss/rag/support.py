"""Citation validity vs claim support.

A valid citation only proves the cited item exists. Support asks whether the cited items'
``EvidenceFrame``s entail the claim, checked deterministically against both the claim's declared
fields and its free text:

- entities: declared subject/object resolve inside the cited frames, the text names them, and the
  text names no other graph entity;
- relation: the declared relation and every relation phrase in the text are licensed by a kind or
  rule on the cited proof paths (``lexicon.py``);
- qualifiers: dates, relative times, numbers, counts, encryption, public, MFA, freshness, failure,
  disabled, and stale must match the frame qualifiers;
- negation: a stated absence needs a cited ``negatives`` entry or a gap;
- quantifiers: "all / every / only / none" need an untruncated section;
- composition: several cited items must lie on one path the impact engine produced;
- basis wording: ``enforce_wording`` against the weakest cited basis.

An optional judge may reject a deterministically supported claim; it can never rescue one.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from functools import lru_cache
from typing import Any, Callable, Iterable

from jarvis_oss.graph.impact import (
    BASES,
    FORBIDDEN_PHRASES,
    INFERRED_PHRASES,
    VERIFIED_ONLY_PHRASES,
    WordingError,
    enforce_wording,
)
from jarvis_oss.graph.models import ensure_aware, utcnow
from jarvis_oss.rag.context import SECTION_ORDER, ContextPack, EntityRef, EvidenceItem, GapItem, item_numbers
from jarvis_oss.rag.lexicon import kinds_for, licensed, phrases_in
from jarvis_oss.rag.linker import STOPWORDS, LinkIndex, alias_tokens, norm, text_tokens

CLAIM_KINDS = ("fact", "gap", "guidance")
STATUSES = ("supported", "unsupported", "invalid_citation")
EXTRA_SECTIONS = ("Gaps", "Recommended actions")

_ISO_TS = re.compile(r"\b\d{4}-\d{2}-\d{2}(?:[T ][\d:.]+(?:[+-]\d{2}:?\d{2}|Z)?)?")
_MONTHS = {m: i for i, m in enumerate(("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), 1)}
_NATURAL_DATE = re.compile(r"\b(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.? (\d{1,2})(?:st|nd|rd|th)?(?:,? (\d{4}))?\b", re.I)
_WORD_NUM = {"a": 1, "an": 1, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12}
_RELATIVE = re.compile(r"\b(\d+|a|an|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve) (minute|hour|day|week|month)s? ago\b", re.I)
_DAYWORDS = re.compile(r"\b(today|yesterday)\b", re.I)
_IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b")
_NUMBER = re.compile(r"(?<![\w.:/-])\d+(?:\.\d+)?(?![\w.:/-]|\.\d)")
_COUNT_NOUNS = {
    "account": "Accounts",
    "accounts": "Accounts",
    "dataset": "Data",
    "datasets": "Data",
    "share": "Data",
    "shares": "Data",
    "device": "Devices",
    "devices": "Devices",
    "backup": "Backups",
    "backups": "Backups",
    "app": "Applications",
    "apps": "Applications",
    "application": "Applications",
    "applications": "Applications",
    "automation": "Automations",
    "automations": "Automations",
}
_COUNT = re.compile(r"\b(\d+|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve) (?:(?:[a-z-]+) ){0,2}?(" + "|".join(_COUNT_NOUNS) + r")\b", re.I)

_NEGATION = re.compile(r"\b(no|not|never|without|cannot|none|nothing|lacks?|lacking|missing|unencrypted|unprotected|absent)\b|n't\b", re.I)
_NEG_BACKUP = re.compile(
    r"\b(no|not|never|without|lacks?|missing|none)\b[^.;]{0,40}\b(backup|backups|backed up|recoverable|covered|snapshots?)\b"
    r"|\b(backup|backups|backed up|recoverable)\b[^.;]{0,20}\b(not|never|missing|absent|failed)\b",
    re.I,
)
_NEG_ENCRYPT = re.compile(r"\b(not|never|without|no|isn't|aren't)\b[^.;]{0,20}\bencrypt\w*|\bunencrypted\b", re.I)
_NEG_PATH = re.compile(r"\bno (connection|path|link)\b", re.I)
_NO_LONGER = re.compile(r"\bno longer\b", re.I)
_ONLY_IF = re.compile(r"\bonly if\b", re.I)
_QUANTIFIER = re.compile(r"\b(all|every|each|entire|whole|none|only|complete|completely|everything)\b", re.I)
_ENCRYPT = re.compile(r"\bencrypt\w*", re.I)
_PUBLIC = re.compile(r"\bpublic(?:ly)?\b", re.I)
_MFA = re.compile(r"\b(mfa|2fa|two[- ]factor|multi[- ]factor|totp|otp|hotp|webauthn|passkeys?|u2f|security keys?)\b", re.I)
_MFA_FAMILIES = {
    "otp": {"otp", "totp", "hotp"},
    "webauthn": {"webauthn", "webauthn-passwordless", "passkey", "passkeys", "u2f", "security key", "security keys"},
}
_RECOVERABLE = re.compile(r"\brecoverable\b", re.I)
_FAILED = re.compile(r"\bfail(?:ed|ing|s|ure)?\b", re.I)
_DISABLED = re.compile(r"\b(disabled|inactive|deactivated)\b", re.I)
_STALE = re.compile(r"\bstale\b", re.I)
_TAGS = re.compile(r"\((?:per|via) [^)]*\)|\b(?:derived|inferred):[\w:.-]+", re.I)
# Guidance that opens with an instruction recommends; anything else states a fact about the evidence.
_ADVISORY = re.compile(
    r"\s*(?:enable|add|turn on|set up|require|consider|rotate|revoke|reset|review|check|verify|confirm|restore|run|"
    r"schedule|disable|remove|encrypt|wipe|lock|report|change|update|re-run|rerun|investigate|monitor|sign out|log out)\b",
    re.I,
)
_MITIGATION_PREFIX = re.compile(r"^\s*mitigation:\s*", re.I)
_POSSESSIVE = re.compile(r"((?:[\w.-]+ )?[\w.-]+)'s\b")


@dataclass
class Claim:
    section: str
    kind: str
    text: str
    cites: list[str] = field(default_factory=list)
    subject: str | None = None
    relation: str | None = None
    object: str | None = None
    qualifiers: dict[str, Any] = field(default_factory=dict)
    general: bool = False

    @classmethod
    def from_json(cls, raw: Any) -> "Claim":
        if not isinstance(raw, dict):
            raise ValueError("claim must be an object")
        text = raw.get("text")
        if not isinstance(text, str) or not text.strip():
            raise ValueError("claim.text must be a non-empty string")
        cites = raw.get("cites") or []
        if not isinstance(cites, list):
            raise ValueError("claim.cites must be a list")
        quals = raw.get("qualifiers") or {}
        return cls(
            section=str(raw.get("section") or ""),
            kind=str(raw.get("kind") or "fact"),
            text=text.strip(),
            cites=[str(c).strip().strip("[]") for c in cites],
            subject=(str(raw["subject"]) if raw.get("subject") else None),
            relation=(str(raw["relation"]) if raw.get("relation") else None),
            object=(str(raw["object"]) if raw.get("object") else None),
            qualifiers=dict(quals) if isinstance(quals, dict) else {},
            general=bool(raw.get("general", False)),
        )

    def to_json(self) -> dict[str, Any]:
        return {
            "section": self.section,
            "kind": self.kind,
            "text": self.text,
            "cites": list(self.cites),
            "subject": self.subject,
            "relation": self.relation,
            "object": self.object,
            "qualifiers": dict(self.qualifiers),
            "general": self.general,
        }


JUDGE_CHECKS = ("judge_rejected", "judge_error")
JUDGE_ON_ERROR = ("keep", "reject")


@dataclass
class ClaimCheck:
    claim: Claim
    status: str
    citation_valid: bool
    failed: list[str] = field(default_factory=list)
    judge: str | None = None  # None (not judged) | passed | rejected | error

    @property
    def supported(self) -> bool:
        return self.status == "supported"

    @property
    def deterministic_supported(self) -> bool:
        """Supported by the deterministic checks, whatever the judge said afterwards."""
        if self.supported:
            return True
        return self.citation_valid and bool(self.failed) and all(check_name(f) in JUDGE_CHECKS for f in self.failed)

    def to_json(self) -> dict[str, Any]:
        return {
            "claim": self.claim.to_json(),
            "status": self.status,
            "citation_valid": self.citation_valid,
            "failed": list(self.failed),
            "judge": self.judge,
        }


Judge = Callable[[Claim, list[EvidenceItem]], bool]


@lru_cache(maxsize=1)
def _tool_names() -> frozenset[str]:
    """Source/provider names: a claim naming the tool ("the restic job") is not naming a graph entity."""
    from jarvis_oss.sources.registry import (
        automation_registry,
        data_registry,
        identity_registry,
        source_registry,
        visibility_registry,
    )

    names = set()
    for registry in (source_registry, visibility_registry, identity_registry, automation_registry, data_registry):
        names |= {n.casefold() for n in registry}
    return frozenset(names | {"github", "google", "microsoft", "entra", "okta", "apple", "home"})


def check_name(failure: str) -> str:
    """``qualifier_mismatch:last_success_at`` -> ``qualifier_mismatch``."""
    return failure.split(":", 1)[0]


class SupportChecker:
    def __init__(
        self,
        pack: ContextPack,
        index: LinkIndex,
        *,
        now: datetime | None = None,
        judge: Judge | None = None,
        judge_on_error: str = "keep",
    ) -> None:
        if judge_on_error not in JUDGE_ON_ERROR:
            raise ValueError(f"judge_on_error must be one of {', '.join(JUDGE_ON_ERROR)}")
        self.pack = pack
        self.index = index
        self.now = ensure_aware(now or (datetime.fromisoformat(pack.now) if pack.now else utcnow()))
        self.judge = judge
        self.judge_on_error = judge_on_error

    # ------------------------------------------------------------------ public

    def check_all(self, claims: Iterable[Claim]) -> list[ClaimCheck]:
        return [self.check(c) for c in claims]

    def check(self, claim: Claim) -> ClaimCheck:
        citation = self._citations(claim)
        if citation:
            return ClaimCheck(claim, "invalid_citation", False, citation)
        items = [i for i in (self.pack.item(c) for c in claim.cites) if isinstance(i, EvidenceItem)]
        gaps = [i for i in (self.pack.item(c) for c in claim.cites) if isinstance(i, GapItem)]
        if claim.kind == "fact":
            failed = self._fact(claim, items, gaps)
        elif claim.kind == "gap":
            failed = self._gap(claim, items, gaps)
        else:
            failed = self._guidance(claim, items, gaps)
        failed = list(dict.fromkeys(failed))
        if failed:
            # Deterministic verdict is final: the judge never sees, and so can never rescue, a failed claim.
            return ClaimCheck(claim, "unsupported", True, failed)
        judge_state = None
        if claim.kind == "fact" and self.judge is not None:
            try:
                verdict = self.judge(claim, items)
            except Exception:  # noqa: BLE001 - a broken judge is recorded, not trusted
                judge_state = "error"
                if self.judge_on_error == "reject":
                    failed.append("judge_error")
            else:
                if verdict is False:
                    judge_state = "rejected"
                    failed.append("judge_rejected")
                else:
                    judge_state = "passed"
        return ClaimCheck(claim, "unsupported" if failed else "supported", True, failed, judge_state)

    # ------------------------------------------------------------------ citation validity

    def _citations(self, claim: Claim) -> list[str]:
        out: list[str] = []
        if claim.kind not in CLAIM_KINDS:
            out.append(f"invalid_kind:{claim.kind}")
        for ref in claim.cites:
            if self.pack.item(ref) is not None:
                continue
            out.append(f"truncated_citation:{ref}" if self.pack.dropped_item(ref) else f"unknown_citation:{ref}")
        evidence = [c for c in claim.cites if c.startswith("E")]
        gaps = [c for c in claim.cites if c.startswith("G")]
        if claim.kind == "fact" and not evidence:
            out.append("missing_citation")
        if claim.kind == "gap" and not gaps:
            out.append("missing_citation")
        if claim.kind == "guidance" and not claim.general and not claim.cites:
            out.append("missing_citation")
        return out

    # ------------------------------------------------------------------ entity scan

    def _scan(self, text: str, cited: dict[str, EntityRef]) -> tuple[set[str], list[str], list[str]]:
        """(mentioned cited ids, foreign entity names, masked tokens)."""
        toks = text_tokens(_TAGS.sub(" ", text))
        masked = list(toks)
        mentioned: set[str] = set()
        foreign: list[str] = []
        cited_aliases: dict[str, set[str]] = {}
        for ref in cited.values():
            for alias in ref.aliases:
                cited_aliases.setdefault(alias, set()).add(ref.id)
        joined = " ".join(toks)
        owners = self._possessive_owners(text, cited)
        for span in self.index.spans(joined):
            ids = set(span.ids)
            hit = ids & set(cited)
            if not hit and span.phrase in cited_aliases:
                hit = cited_aliases[span.phrase]
            if hit:
                mentioned |= hit
            elif span.phrase in owners:
                pass
            elif span.phrase not in _tool_names():
                foreign.append(self.index.names.get(sorted(ids)[0], span.phrase))
            for i in range(span.start, span.end):
                masked[i] = "<e>"
        # Cited aliases the global index does not hold (names synthesized for the pack).
        for alias, ids in cited_aliases.items():
            parts = alias.split(" ")
            n = len(parts)
            for i in range(0, len(toks) - n + 1):
                if toks[i : i + n] == parts:
                    mentioned |= ids
                    for j in range(i, i + n):
                        masked[j] = "<e>"
        return mentioned, foreign, masked

    def _possessive_owners(self, text: str, cited: dict[str, EntityRef]) -> set[str]:
        """Owner phrases in "X's ..." where X is a person linked to a cited device or account."""
        out: set[str] = set()
        for m in _POSSESSIVE.finditer(norm(text)):
            words = m.group(1).split(" ")
            for n in (2, 1):
                phrase = " ".join(words[-n:])
                people = [p for p in self.index.exact.get(phrase, ()) if p.startswith("Person|")]
                if any(set(self.index._owned(p, None)) & set(cited) for p in people):
                    out.add(phrase)
                    break
        return out

    def _mentions(self, ref: EntityRef, text: str, mentioned: set[str]) -> bool:
        if ref.id in mentioned:
            return True
        toks = set(text_tokens(text))
        for alias in ref.aliases:
            for tok in alias_tokens(alias):
                if len(tok) >= 4 and tok not in STOPWORDS and tok in toks:
                    return True
        return False

    @staticmethod
    def _resolve_declared(value: str, refs: Iterable[EntityRef]) -> EntityRef | None:
        target = norm(value)
        refs = list(refs)
        for ref in refs:
            if target in ref.aliases or target in (norm(ref.id), norm(ref.key), norm(ref.name)):
                return ref
        want = alias_tokens(target) - STOPWORDS
        if not want:
            return None
        hits = [r for r in refs if want <= set().union(*(alias_tokens(a) for a in r.aliases))]
        return hits[0] if len(hits) == 1 else None

    # ------------------------------------------------------------------ fact claims

    def _fact(self, claim: Claim, items: list[EvidenceItem], gaps: list[GapItem]) -> list[str]:
        failed: list[str] = []
        cited: dict[str, EntityRef] = {}
        for item in items:
            for ref in item.frame.entities():
                cited.setdefault(ref.id, ref)
        mentioned, foreign, masked = self._scan(claim.text, cited)

        # entities
        resolved: dict[str, EntityRef] = {}
        for role, value in (("subject", claim.subject), ("object", claim.object)):
            if value is None:
                if role == "subject":
                    failed.append("missing_subject")
                continue
            ref = self._resolve_declared(value, cited.values())
            if ref is None:
                failed.append(f"entity_not_in_cited:{role}")
                continue
            resolved[role] = ref
            if not self._mentions(ref, claim.text, mentioned):
                failed.append(f"entity_not_in_text:{role}")
        for name in foreign:
            failed.append(f"entity_not_in_cited:{name}")

        # relation
        relations: set[str] = set()
        for item in items:
            relations |= set(item.frame.relations)
        declared = kinds_for(claim.relation)
        if not declared or not (declared & relations):
            failed.append(f"relation_mismatch:{claim.relation or '-'}")
        masked_text = " ".join(masked)
        for phrase, classes in phrases_in(masked_text):
            if not licensed(relations, classes):
                failed.append(f"relation_mismatch:{phrase}")

        failed += self._qualifiers(claim, items, mentioned, masked_text)
        failed += self._negation(claim, items, gaps, mentioned, masked_text)
        failed += self._quantifiers(claim, items, masked_text)
        failed += self._composition(items)
        failed += self._wording(claim.text, items)
        return failed

    # ------------------------------------------------------------------ qualifiers

    @staticmethod
    def _dates_in(items: list[EvidenceItem]) -> dict[str, list[datetime]]:
        out: dict[str, list[datetime]] = {}
        for item in items:
            for key in ("last_success_at", "last_snapshot_at", "observed_at"):
                for value in item.frame.qualifiers.get(key) or []:
                    try:
                        out.setdefault(key, []).append(ensure_aware(datetime.fromisoformat(str(value).replace("Z", "+00:00"))))
                    except ValueError:
                        continue
        return out

    def _date_key(self, dates: dict[str, list[datetime]]) -> str:
        return "last_success_at" if dates.get("last_success_at") else ("last_snapshot_at" if dates.get("last_snapshot_at") else "date")

    def _check_dates(self, text: str, items: list[EvidenceItem]) -> list[str]:
        failed: list[str] = []
        dates = self._dates_in(items)
        allowed_days = {d.date() for values in dates.values() for d in values}
        key = self._date_key(dates)
        for m in _ISO_TS.finditer(text):
            try:
                day = date.fromisoformat(m.group(0)[:10])
            except ValueError:
                continue
            if day not in allowed_days:
                failed.append(f"qualifier_mismatch:{key}")
        for m in _NATURAL_DATE.finditer(text):
            month = _MONTHS[m.group(1)[:3].casefold()]
            day_n = int(m.group(2))
            year = int(m.group(3)) if m.group(3) else None
            if not any(d.month == month and d.day == day_n and (year is None or d.year == year) for d in allowed_days):
                failed.append(f"qualifier_mismatch:{key}")
        stamps = [d for values in dates.values() for d in values]
        for m in _RELATIVE.finditer(text):
            raw = m.group(1)
            n = int(raw) if raw.isdigit() else _WORD_NUM[raw.casefold()]
            unit = m.group(2).casefold()
            delta = {"minute": timedelta(minutes=n), "hour": timedelta(hours=n), "day": timedelta(days=n), "week": timedelta(weeks=n), "month": timedelta(days=30 * n)}[unit]
            tolerance = {"minute": timedelta(minutes=30), "hour": timedelta(hours=1), "day": timedelta(days=1), "week": timedelta(days=4), "month": timedelta(days=15)}[unit]
            claimed = self.now - delta
            if not any(abs(claimed - s) <= tolerance for s in stamps):
                failed.append(f"qualifier_mismatch:{key}")
        for m in _DAYWORDS.finditer(text):
            want = self.now.date() - timedelta(days=0 if m.group(1).casefold() == "today" else 1)
            if want not in allowed_days:
                failed.append(f"qualifier_mismatch:{key}")
        return failed

    def _qualifiers(self, claim: Claim, items: list[EvidenceItem], mentioned: set[str], masked_text: str) -> list[str]:
        failed = self._check_dates(claim.text, items)
        q_items = [i.frame.qualifiers for i in items]

        # numbers and counts
        stripped = _TAGS.sub(" ", claim.text)
        for pattern in (_ISO_TS, _NATURAL_DATE, _RELATIVE, _IP):
            stripped = pattern.sub(" ", stripped)
        stripped_masked = " ".join(t for t in text_tokens(stripped) if t not in self._alias_tokens(items))
        counted_spans: list[str] = []
        for m in _COUNT.finditer(stripped_masked):
            n = _WORD_NUM.get(m.group(1).casefold()) or (int(m.group(1)) if m.group(1).isdigit() else None)
            section = _COUNT_NOUNS[m.group(2).casefold()]
            counted_spans.append(m.group(1))
            if self.pack.truncated.get(section):
                failed.append("incomplete_quantifier")
            elif n is not None and n != len(self.pack.section_items(section)):
                failed.append("qualifier_mismatch:count")
        allowed = item_numbers(items)
        for num in _NUMBER.findall(stripped_masked):
            if num in counted_spans:
                continue
            if num not in allowed:
                failed.append("qualifier_mismatch:number")

        # booleans scoped to the entities the text names
        def scoped(key: str) -> list[bool]:
            values = []
            for q in q_items:
                for k, v in (q.get(key) or {}).items():
                    if k.startswith("id:") and k[3:] in mentioned:
                        values.append(v)
            if values:
                return values
            return [v for q in q_items for k, v in (q.get(key) or {}).items() if k.startswith("id:")]

        neg_encrypt = bool(_NEG_ENCRYPT.search(masked_text))
        if _ENCRYPT.search(masked_text) and not neg_encrypt:
            mitig = any("encrypt" in m.casefold() for i in items for m in i.mitigations)
            if not (True in scoped("encrypted") or mitig):
                failed.append("qualifier_mismatch:encrypted")
        if _PUBLIC.search(masked_text) and not re.search(r"\bnot public|\bnon-public|\bprivate\b", masked_text, re.I):
            if True not in scoped("public"):
                failed.append("qualifier_mismatch:public")
        factors = {str(f).casefold() for q in q_items for f in (q.get("mfa") or [])}
        for m in _MFA.finditer(masked_text):
            word = m.group(1).casefold()
            if not factors:
                failed.append("qualifier_mismatch:mfa")
                break
            family = next((fam for fam, words in _MFA_FAMILIES.items() if word in words), None)
            if family and not (factors & _MFA_FAMILIES[family]):
                failed.append("qualifier_mismatch:mfa")
        negatives = self._negatives(items)
        if _RECOVERABLE.search(masked_text) and not _NEG_BACKUP.search(masked_text):
            if True not in [q.get("fresh") for q in q_items]:
                failed.append("qualifier_mismatch:fresh")
        if _FAILED.search(masked_text):
            if not any(s == "failed" for q in q_items for s in (q.get("status") or [])) and not any(n.startswith("backup_failed") for n in negatives):
                failed.append("qualifier_mismatch:status")
        if _DISABLED.search(masked_text) and not any(n.startswith("inactive") for n in negatives):
            failed.append("qualifier_mismatch:enabled")
        if (_STALE.search(masked_text) or _NO_LONGER.search(masked_text)) and not ({"stale_evidence"} & negatives or any(n.startswith("inactive") for n in negatives)):
            failed.append("qualifier_mismatch:stale")

        failed += self._declared_qualifiers(claim, items, mentioned)
        return failed

    @staticmethod
    def _alias_tokens(items: list[EvidenceItem]) -> set[str]:
        out: set[str] = set()
        for item in items:
            for ref in item.frame.entities():
                for alias in ref.aliases:
                    out |= set(alias.split(" "))
        return out

    def _declared_qualifiers(self, claim: Claim, items: list[EvidenceItem], mentioned: set[str]) -> list[str]:
        failed: list[str] = []
        for key, value in claim.qualifiers.items():
            known = [i.frame.qualifiers.get(key) for i in items if key in i.frame.qualifiers]
            if not known:
                failed.append(f"qualifier_mismatch:{key}")
                continue
            if self._qualifier_matches(value, known):
                continue
            failed.append(f"qualifier_mismatch:{key}")
        return failed

    @staticmethod
    def _qualifier_matches(value: Any, known: list[Any]) -> bool:
        def as_day(v: Any) -> date | None:
            if isinstance(v, str) and re.match(r"\d{4}-\d{2}-\d{2}", v):
                try:
                    return date.fromisoformat(v[:10])
                except ValueError:
                    return None
            return None

        for k in known:
            if isinstance(k, list):
                pool = k
            elif isinstance(k, dict):
                pool = list(k.values())
            else:
                pool = [k]
            values = value if isinstance(value, list) else [value]
            ok = True
            for v in values:
                if as_day(v) is not None:
                    if not any(as_day(p) == as_day(v) for p in pool):
                        ok = False
                elif isinstance(v, str):
                    if not any(str(p).casefold() == v.casefold() for p in pool):
                        ok = False
                elif v not in pool:
                    ok = False
            if ok:
                return True
        return False

    # ------------------------------------------------------------------ negation, quantifiers

    @staticmethod
    def _negatives(items: list[EvidenceItem], gaps: list[GapItem] = ()) -> set[str]:
        out: set[str] = set()
        for item in items:
            out |= set(item.frame.negatives)
        for gap in gaps:
            out |= set(gap.negatives)
        return out

    def _negation(self, claim: Claim, items: list[EvidenceItem], gaps: list[GapItem], mentioned: set[str], masked_text: str) -> list[str]:
        text = _NO_LONGER.sub(" ", _ONLY_IF.sub(" ", masked_text))
        if not _NEGATION.search(text):
            return []
        negatives = self._negatives(items, gaps)
        if gaps:
            return []
        if _NEG_BACKUP.search(text):
            if any(n.split(":", 1)[0] in ("no_backup", "partial_backup", "not_recoverable", "backup_failed") for n in negatives):
                return []
            return ["unbacked_negation:backup"]
        if _NEG_ENCRYPT.search(text):
            scoped = [n for n in negatives if n.startswith("not_encrypted:")]
            if mentioned:
                named = [n for n in scoped if n.split(":", 1)[1] in mentioned]
                has_info = any(f"id:{m}" in (i.frame.qualifiers.get("encrypted") or {}) for i in items for m in mentioned)
                if named or (scoped and not has_info):
                    return []
            elif scoped:
                return []
            return ["unbacked_negation:encrypted"]
        if _NEG_PATH.search(text):
            return [] if "no_path" in negatives else ["unbacked_negation:path"]
        return [] if negatives else ["unbacked_negation"]

    def _quantifiers(self, claim: Claim, items: list[EvidenceItem], masked_text: str) -> list[str]:
        text = _ONLY_IF.sub(" ", masked_text)
        stated = {m.casefold() for i in items for m in _QUANTIFIER.findall(i.claim)}
        if not {m.casefold() for m in _QUANTIFIER.findall(text)} - stated:
            return []
        sections = {i.section for i in items}
        if claim.section in SECTION_ORDER:
            sections.add(claim.section)
        if any(self.pack.truncated.get(s) for s in sections):
            return ["incomplete_quantifier"]
        cited = {i.id for i in items}
        if any(i.id not in cited for s in sections for i in self.pack.section_items(s)):
            return ["incomplete_quantifier"]
        return []

    @staticmethod
    def _composition(items: list[EvidenceItem]) -> list[str]:
        if len(items) <= 1:
            return []
        stepped = [i for i in items if i.frame.steps]
        if not stepped:
            return []
        longest = max(stepped, key=lambda i: len(i.frame.steps))
        steps = set(longest.frame.steps)
        ents = longest.frame.entity_ids()
        for item in items:
            if item is longest:
                continue
            if item.frame.steps:
                if not set(item.frame.steps) <= steps:
                    return ["unchained_composition"]
            elif item.frame.subject.id not in ents:
                return ["unchained_composition"]
        return []

    @staticmethod
    def _wording(text: str, items: list[EvidenceItem]) -> list[str]:
        if not items:
            return []
        weakest = max((i.basis for i in items), key=BASES.index)
        lowered = text.casefold()
        if any(p in lowered for p in FORBIDDEN_PHRASES):
            return ["forbidden_wording"]
        try:
            enforce_wording(weakest, text)
        except WordingError:
            stronger = any(p in lowered for p in VERIFIED_ONLY_PHRASES) or (weakest == "inferred" and not any(p in lowered for p in INFERRED_PHRASES))
            return ["basis_upgrade" if stronger else "basis_downgrade"]
        return []

    # ------------------------------------------------------------------ gaps and guidance

    def _gap(self, claim: Claim, items: list[EvidenceItem], gaps: list[GapItem]) -> list[str]:
        cited: dict[str, EntityRef] = {r.id: r for i in items for r in i.frame.entities()}
        _, foreign, _ = self._scan(claim.text, cited)
        failed = [f"entity_not_in_cited:{n}" for n in foreign]
        failed += self._forbidden(claim.text)
        return failed

    def _guidance(self, claim: Claim, items: list[EvidenceItem], gaps: list[GapItem]) -> list[str]:
        cited: dict[str, EntityRef] = {r.id: r for i in items for r in i.frame.entities()}
        mentioned, foreign, masked = self._scan(claim.text, cited)
        failed: list[str] = []
        if claim.general:
            if foreign or any(self.index.spans(claim.text)):
                failed.append("general_guidance_names_entity")
        else:
            grounded = any(i.mitigations or i.section == "Backups" for i in items) or bool(gaps)
            if not grounded:
                failed.append("unsupported_guidance")
            failed += [f"entity_not_in_cited:{n}" for n in foreign]
            failed += self._check_dates(claim.text, items)
            if items and not _ADVISORY.match(_MITIGATION_PREFIX.sub("", claim.text)):
                masked_text = " ".join(masked)
                failed += self._qualifiers(claim, items, mentioned, masked_text)
                failed += self._negation(claim, items, gaps, mentioned, masked_text)
        failed += self._forbidden(claim.text)
        return failed

    @staticmethod
    def _forbidden(text: str) -> list[str]:
        return ["forbidden_wording"] if any(p in text.casefold() for p in FORBIDDEN_PHRASES) else []


@dataclass
class Grounding:
    total: int
    citation_valid: int
    supported: int
    dropped: list[dict[str, Any]]
    status: str  # grounded | partial | fallback | template | no_answer | context_only
    rounds: int = 1
    reasons: list[str] = field(default_factory=list)
    deterministic_supported: int = 0
    judged: int = 0
    judge_rejected: int = 0
    judge_errors: int = 0

    @property
    def citation_validity(self) -> float | None:
        return round(self.citation_valid / self.total, 4) if self.total else None

    @property
    def support_rate(self) -> float | None:
        return round(self.supported / self.total, 4) if self.total else None

    @property
    def support_rate_deterministic(self) -> float | None:
        return round(self.deterministic_supported / self.total, 4) if self.total else None

    @property
    def judge_reject_rate(self) -> float | None:
        return round(self.judge_rejected / self.judged, 4) if self.judged else None

    def to_json(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "citation_validity": self.citation_validity,
            "support_rate": self.support_rate,
            "support_rate_deterministic": self.support_rate_deterministic,
            "judge_reject_rate": self.judge_reject_rate,
            "judge_errors": self.judge_errors,
            "total_claims": self.total,
            "citation_valid_claims": self.citation_valid,
            "supported_claims": self.supported,
            "dropped": list(self.dropped),
            "rounds": self.rounds,
            "reasons": list(self.reasons),
        }


def grounding_of(checks: list[ClaimCheck], *, status: str | None = None, rounds: int = 1, reasons: Iterable[str] = ()) -> Grounding:
    dropped = [c.to_json() for c in checks if not c.supported]
    total = len(checks)
    supported = sum(1 for c in checks if c.supported)
    if status is None:
        status = "grounded" if supported == total else "partial"
    if status == "grounded" and supported != total:
        status = "partial"
    return Grounding(
        total,
        sum(1 for c in checks if c.citation_valid),
        supported,
        dropped,
        status,
        rounds,
        list(reasons),
        deterministic_supported=sum(1 for c in checks if c.deterministic_supported),
        judged=sum(1 for c in checks if c.judge in ("passed", "rejected")),
        judge_rejected=sum(1 for c in checks if c.judge == "rejected"),
        judge_errors=sum(1 for c in checks if c.judge == "error"),
    )
