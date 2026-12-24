"""Identity risk scoring — independent of discovery RiskScore and SentinelScore."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from jarvis_oss.graph.models import IdentityScore, ensure_aware, utcnow
from jarvis_oss.graph.store import GraphStore, CypherStore

STALE_AFTER = timedelta(days=14)


def compute_identity(
    store: GraphStore,
    person_key: str,
    *,
    now: datetime | None = None,
) -> IdentityScore:
    now = ensure_aware(now or utcnow())
    mem = store._memory if isinstance(store, CypherStore) else store
    resolved = mem.resolve_person_key(person_key)

    accounts = mem.accounts_for_person(resolved, include_stale=True)
    live_accounts = [a for a in accounts if not a.stale]
    assigned_assets = mem.assets_assigned_to(resolved)

    score = 0
    reasons: list[str] = []

    has_enabled_no_mfa = False
    has_disabled = False
    has_stale = False
    has_hosted_join = False
    has_open_app = False
    directory_keys: set[str] = set()

    for acct in accounts:
        if acct.directory_key:
            directory_keys.add(acct.directory_key)
        if acct.stale or (now - ensure_aware(acct.last_seen)) > STALE_AFTER:
            has_stale = True
        for fed_edge in mem.identity_edges_for(src_key=acct.key, kind="FEDERATED_AS", include_stale=True):
            fed_acct = mem.get_account(fed_edge.dst_key)
            if fed_acct and (fed_acct.stale or (now - ensure_aware(fed_acct.last_seen)) > STALE_AFTER):
                has_stale = True

    for acct in live_accounts:
        acct_assertions = mem.identity_assertions_for(acct.key, include_stale=False)
        enabled_vals = [a.value.casefold() for a in acct_assertions if a.field == "enabled"]
        is_enabled = not enabled_vals or any(v in {"true", "1", "yes", "enabled"} for v in enabled_vals)
        is_disabled = any(v in {"false", "0", "no", "disabled"} for v in enabled_vals)
        if is_disabled:
            has_disabled = True
        mfa_vals = [a.value for a in acct_assertions if a.field == "mfa" and a.value]
        if is_enabled and not mfa_vals:
            has_enabled_no_mfa = True

        for app_edge in mem.identity_edges_for(src_key=acct.key, kind="CAN_ACCESS", include_stale=False):
            if mem.identity_edges_for(src_key=app_edge.dst_key, kind="HOSTED_BY", include_stale=False):
                has_hosted_join = True

    for app in mem.identity_apps.values():
        if app.directory_key in directory_keys and app.enabled and app.access_model == "open":
            has_open_app = True
            if mem.identity_edges_for(src_key=app.key, kind="HOSTED_BY", include_stale=False):
                has_hosted_join = True

    if has_enabled_no_mfa:
        score += 20
        reasons.append("no_mfa")

    if has_disabled and assigned_assets:
        score += 20
        reasons.append("disabled_owner")

    if live_accounts and not assigned_assets and not has_hosted_join:
        score += 15
        reasons.append("unlinked_identity")

    has_conflicts = bool(mem.identity_conflicts_for(resolved)) or any(
        bool(mem.identity_conflicts_for(a.key)) for a in live_accounts
    )
    if has_conflicts:
        score += 15
        reasons.append("conflicting_identity")

    if has_stale:
        score += 20
        reasons.append("stale_identity")

    if has_open_app:
        score += 10
        reasons.append("open_relying_party")

    return IdentityScore(
        person_key=resolved,
        score=min(100, score),
        reasons=reasons,
        computed_at=now,
    )
