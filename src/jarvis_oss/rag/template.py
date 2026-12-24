"""Deterministic answerer and the renderer.

``template_claims`` restates each evidence item's already-enforced claim, so every template claim
passes ``support.py`` by construction. ``render`` builds the visible answer from supported claims
only; headings and connecting text come from here, never from the model.
"""

from __future__ import annotations

from jarvis_oss.graph.impact import BASES
from jarvis_oss.rag.context import SECTION_ORDER, ContextPack, EvidenceItem
from jarvis_oss.rag.support import Claim, ClaimCheck

GAPS_TITLE = "What the graph cannot tell"
ACTIONS_TITLE = "Recommended actions"

_GENERAL_GUIDANCE = {
    "stolen": "Revoke active sessions and rotate passwords for the potentially exposed accounts listed above.",
    "compromised": "Isolate the device from the network, then review the peers, shares, and accounts listed above.",
    "account_takeover": "Reset the password, revoke sessions, and review the apps and shares listed above.",
}


def primary_relation(item: EvidenceItem) -> str:
    if item.rules:
        return item.rules[-1]
    if item.kind == "path":
        return "path"
    for rel in item.frame.relations:
        if rel not in ("inferred", "path"):
            return rel
    return item.frame.relations[0]


def _fact_claim(item: EvidenceItem) -> Claim:
    text = item.claim
    obj = item.frame.object
    named_obj = obj.name if obj is not None and obj.id != item.frame.subject.id and obj.name.casefold() in text.casefold() else None
    return Claim(
        section=item.section,
        kind="fact",
        text=text,
        cites=[item.id],
        subject=item.frame.subject.name,
        relation=primary_relation(item),
        object=named_obj,
    )


def template_claims(pack: ContextPack) -> list[Claim]:
    claims = [_fact_claim(item) for item in pack.items]
    claims += [Claim("Gaps", "gap", gap.text, [gap.id]) for gap in pack.gaps]
    seen: set[str] = set()
    for item in pack.items:
        for mitigation in item.mitigations:
            if mitigation in seen:
                continue
            seen.add(mitigation)
            claims.append(Claim(ACTIONS_TITLE, "guidance", f"Mitigation: {mitigation}.", [item.id]))
    for item in pack.items:
        if item.category != "backup":
            continue
        job = item.frame.subject.name
        if item.frame.qualifiers.get("fresh"):
            claims.append(Claim(ACTIONS_TITLE, "guidance", f"Restore from {job} if the data must be rebuilt.", [item.id]))
        else:
            claims.append(Claim(ACTIONS_TITLE, "guidance", f"Check {job}: it has no successful run inside the freshness window.", [item.id]))
    general = _GENERAL_GUIDANCE.get(pack.scenario or "")
    if general and pack.items:
        claims.append(Claim(ACTIONS_TITLE, "guidance", general, [], general=True))
    return claims


def _section_of(claim: Claim, pack: ContextPack) -> str:
    if claim.kind == "gap":
        return GAPS_TITLE
    if claim.kind == "guidance":
        return ACTIONS_TITLE
    if claim.section in SECTION_ORDER:
        return claim.section
    for ref in claim.cites:
        item = pack.item(ref)
        if isinstance(item, EvidenceItem):
            return item.section
    return "Other"


def render(pack: ContextPack, checks: list[ClaimCheck]) -> str:
    subject = f"{pack.subject.name} ({pack.subject.label})" if pack.subject else "-"
    lines = [f"{pack.topic}: {subject}  graph revision {pack.revision}"]
    if pack.premise:
        lines.append(f"Premise: {pack.premise}")
    by_section: dict[str, list[ClaimCheck]] = {}
    for check in checks:
        if check.supported:
            by_section.setdefault(_section_of(check.claim, pack), []).append(check)
    for section in (*SECTION_ORDER, GAPS_TITLE, ACTIONS_TITLE):
        group = by_section.get(section)
        if not group:
            continue
        lines.append("")
        lines.append(f"## {section}")
        for check in group:
            cites = f" [{', '.join(check.claim.cites)}]" if check.claim.cites else ""
            lines.append(f"- {check.claim.text}{cites}")
    counts = {b: 0 for b in BASES}
    for item in pack.items:
        if item.counted:
            counts[item.basis] += 1
    lines.append("")
    lines.append("Evidence: " + ", ".join(f"{counts[b]} {b}" for b in BASES))
    if pack.truncated:
        lines.append("Omitted for length: " + ", ".join(f"{s} {n}" for s, n in pack.truncated.items()))
    return "\n".join(lines)
