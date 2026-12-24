"""Prompts and JSON schemas for structured-claim generation, repair, and the optional judge."""

from __future__ import annotations

import json
from typing import Any

from jarvis_oss.rag.context import SECTION_ORDER, ContextPack, EvidenceItem
from jarvis_oss.rag.support import ClaimCheck

ANSWER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["claims", "gaps_mentioned"],
    "properties": {
        "claims": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["section", "kind", "text", "cites", "subject", "relation", "object", "qualifiers", "general"],
                "properties": {
                    "section": {"type": "string", "enum": [*SECTION_ORDER, "Gaps", "Recommended actions"]},
                    "kind": {"type": "string", "enum": ["fact", "gap", "guidance"]},
                    "text": {"type": "string"},
                    "cites": {"type": "array", "items": {"type": "string"}},
                    "subject": {"type": ["string", "null"]},
                    "relation": {"type": ["string", "null"]},
                    "object": {"type": ["string", "null"]},
                    "qualifiers": {"type": "object"},
                    "general": {"type": "boolean"},
                },
            },
        },
        "gaps_mentioned": {"type": "array", "items": {"type": "string"}},
    },
}

SYSTEM_PROMPT = """You explain what a home knowledge graph proves. You are given numbered evidence items (E1, E2, ...) and gaps (G1, G2, ...). The graph is the source of truth; you only phrase what it proves.

Reply with JSON only, matching the schema. Write a list of claims:
- kind "fact": one claim per evidence item. Cite exactly the item it restates in "cites". Set "subject" (and "object" if the text names a second entity) to entity names exactly as listed in that item's entities. Set "relation" to one of that item's relations (an edge kind such as ASSIGNED_TO or a rule id such as owner_session_exposure). Put any date, count, or flag you mention into "qualifiers" using the item's qualifier names.
- kind "gap": name something the graph cannot know; cite the G id.
- kind "guidance": a recommended action; cite the item whose mitigations or backup it draws on, or set "general": true and name no specific device, account, or share.

Rules:
1. Use only the evidence. Restate only the relation and qualifiers the cited item carries. Do not add dates, counts, encryption, MFA, or freshness that the item does not list.
2. Do not combine items into new conclusions. Cite several items only when one item's path already contains the others. Never write "all", "every", "only", or a count across items.
3. Keep the basis wording: "has access" or "is backed up" only for verified items. For inferred items say "potentially exposed", "possibly accessible", or "possibly reachable". Derived items state the join (for example "linked by derived:verified_email" or "covers ... via derived:exact_hostname").
4. Never write "compromised credential".
5. Say something is absent only if the item lists it under "states absence" or a gap says so.
6. Mention every gap once. Draw guidance only from mitigations and backups.
7. Name entities exactly as they appear in the evidence; do not invent new ones."""


def build_messages(pack: ContextPack) -> list[dict[str, str]]:
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": pack.to_prompt()},
    ]


def repair_messages(pack: ContextPack, previous: str, checks: list[ClaimCheck], reasons: list[str]) -> list[dict[str, str]]:
    failures = [
        {"text": c.claim.text, "cites": c.claim.cites, "status": c.status, "failed": c.failed}
        for c in checks
        if not c.supported
    ]
    note = (
        "Your previous answer was checked against the evidence. These claims were rejected:\n"
        + json.dumps(failures, indent=1)
        + "\n\nWhy a repair is needed: "
        + "; ".join(reasons)
        + "\n\nRewrite the whole answer. Keep the supported claims, fix or drop the rejected ones, and follow every rule."
    )
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": pack.to_prompt()},
        {"role": "assistant", "content": previous},
        {"role": "user", "content": note},
    ]


JUDGE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["entailed", "reason"],
    "properties": {"entailed": {"type": "boolean"}, "reason": {"type": "string"}},
}

JUDGE_PROMPT = (
    "Decide whether the evidence entails the claim. Entailed means every part of the claim is stated by the "
    "evidence, with no added facts, certainty, dates, counts, or conclusions. Reply with JSON only."
)


def judge_messages(claim_text: str, items: list[EvidenceItem]) -> list[dict[str, str]]:
    evidence = "\n".join(i.render() for i in items)
    return [
        {"role": "system", "content": JUDGE_PROMPT},
        {"role": "user", "content": f"Evidence:\n{evidence}\n\nClaim: {claim_text}"},
    ]
