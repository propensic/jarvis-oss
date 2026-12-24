"""Identity merge — stable source-native accounts, email assertions, no silent ownership moves."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import replace
from hashlib import sha1
from typing import Iterable
from urllib.parse import urlparse

from jarvis_oss.graph.identity_risk import compute_identity
from jarvis_oss.graph.models import (
    Account,
    Assertion,
    ConflictPair,
    Directory,
    IdentityApp,
    IdentityChangeSet,
    IdentityEdge,
    IdentityGroup,
    IdentityObservation,
    Person,
    ensure_aware,
    normalize_key,
    normalize_value,
    utcnow,
)
from jarvis_oss.graph.store import GraphStore, CypherStore


def _id_assertion_uid(target_kind: str, target_key: str, source: str, field: str, value_key: str = "") -> str:
    raw = f"{target_kind}:{target_key}:{source}:{field}:{value_key}"
    return f"idassert-{sha1(raw.encode()).hexdigest()[:16]}"


def _extract_hostname(url: str | None) -> str | None:
    if not url:
        return None
    text = url.strip()
    if not text:
        return None
    if "://" not in text:
        text = f"https://{text}"
    parsed = urlparse(text)
    host = parsed.hostname
    return host.casefold() if host else None


# HAS_ACCOUNT evidence: how the Person was resolved for the Account.
VERIFIED_EMAIL = "derived:verified_email"  # the IdP reported the shared email as verified
UNVERIFIED_EMAIL = "derived:unverified_email"  # email joined but the IdP does not report verification
ACCOUNT_IDENTITY = "derived:account_identity"  # the Person is the Account itself (no join)
PERSON_RESOLUTION = "derived:person_resolution"  # carried over from an earlier resolution


def _asset_hostname_map(store: GraphStore) -> dict[str, str]:
    """Map exact case-folded asset name assertions to asset uid."""
    mem = store._memory if isinstance(store, CypherStore) else store
    mapping: dict[str, str] = {}
    for asset in mem.list_assets():
        for assertion in mem.assertions_for(asset.uid, include_stale=False):
            if assertion.field == "name":
                norm = normalize_key(assertion.value)
                if norm and norm not in mapping:
                    mapping[norm] = asset.uid
    return mapping


def _live_emails_for_person(
    mem,
    person_key: str,
    pending_assertions: list[tuple[str, Assertion]],
) -> set[str]:
    emails: set[str] = set()
    for a in mem.identity_assertions_for(person_key, include_stale=False):
        if a.field == "email":
            norm = normalize_key(a.value)
            if norm:
                emails.add(norm)
    for kind, a in pending_assertions:
        if kind == "person" and a.asset_uid == person_key and a.field == "email" and not a.stale:
            norm = normalize_key(a.value)
            if norm:
                emails.add(norm)
    return emails


def _reresolved_evidence(mem, obs: IdentityObservation, person_key: str, changeset: IdentityChangeSet) -> str:
    """Evidence for an existing link, re-derived from this observation and the current graph."""
    if person_key == obs.account_key:
        return ACCOUNT_IDENTITY
    email_norm = normalize_key(obs.email)
    if email_norm and obs.email_join == "verified_only":
        holder = _verified_email_holder(mem, email_norm, changeset, exclude_source=obs.source)
        return VERIFIED_EMAIL if holder == person_key else PERSON_RESOLUTION
    if email_norm and person_key == f"email:{email_norm}":
        return VERIFIED_EMAIL if obs.email_verified else UNVERIFIED_EMAIL
    return PERSON_RESOLUTION


def _verified_email_holder(
    mem, email_norm: str, changeset: IdentityChangeSet, *, exclude_source: str | None = None
) -> str | None:
    """The live Person holding ``email_norm`` through a HAS_ACCOUNT resolved by a verified email.

    ``exclude_source`` drops links made by the asking source so a joined account never vouches for itself.
    """
    candidates = [
        e
        for e in list(mem.identity_edges_for(kind="HAS_ACCOUNT", include_stale=False)) + changeset.edges
        if e.kind == "HAS_ACCOUNT"
        and not e.stale
        and e.meta.get("evidence") == VERIFIED_EMAIL
        and e.source != exclude_source
    ]
    holders = set()
    for edge in candidates:
        person = mem.resolve_person_key(edge.src_key)
        if email_norm in _live_emails_for_person(mem, person, changeset.assertions):
            holders.add(person)
    return next(iter(holders)) if len(holders) == 1 else None


def _resolve_person_for_account(
    mem,
    obs: IdentityObservation,
    changeset: IdentityChangeSet,
) -> tuple[str, bool, str]:
    """Return (person_key, had_email_conflict, HAS_ACCOUNT evidence).

    1. Existing live HAS_ACCOUNT for this account key -> keep it (never move on email change);
       evidence is re-derived from the current observation. Exception: a ``verified_only``
       account still on its own placeholder Person moves to a verified-email holder once one exists.
    2. First-seen account with normalized email -> join email:{email} only if no live email conflict.
       ``email_join="verified_only"`` sources (free-text emails, e.g. NAS users) join only an
       existing Person that already holds the email through an IdP-verified account.
    3. Else -> account_key.
    """
    email_norm = normalize_key(obs.email)
    existing_person = mem.person_for_account(obs.account_key, include_stale=False)
    if existing_person:
        if existing_person == obs.account_key and email_norm and obs.email_join == "verified_only":
            holder = _verified_email_holder(mem, email_norm, changeset, exclude_source=obs.source)
            if holder is not None and holder != existing_person:
                for prior in mem.identity_edges_for(dst_key=obs.account_key, kind="HAS_ACCOUNT", include_stale=False):
                    changeset.edges.append(replace(prior, stale=True))
                return holder, False, VERIFIED_EMAIL
        return existing_person, False, _reresolved_evidence(mem, obs, existing_person, changeset)

    for edge in changeset.edges:
        if edge.kind == "HAS_ACCOUNT" and edge.dst_key == obs.account_key and not edge.stale:
            return edge.src_key, False, edge.meta.get("evidence") or PERSON_RESOLUTION

    if email_norm and obs.email_join == "verified_only":
        holder = _verified_email_holder(mem, email_norm, changeset, exclude_source=obs.source)
        if holder is not None:
            return holder, False, VERIFIED_EMAIL
        return obs.account_key, False, ACCOUNT_IDENTITY
    if email_norm:
        email_evidence = VERIFIED_EMAIL if obs.email_verified else UNVERIFIED_EMAIL
        candidate = f"email:{email_norm}"
        existing_candidate = mem.get_person(candidate) or next(
            (p for p in changeset.people if p.key == candidate), None
        )
        if existing_candidate is not None:
            live_emails = _live_emails_for_person(mem, existing_candidate.key, changeset.assertions)
            conflicting = {e for e in live_emails if e != email_norm}
            if conflicting:
                changeset.possible_duplicates.append((existing_candidate.key, obs.account_key))
                return obs.account_key, True, ACCOUNT_IDENTITY
            return existing_candidate.key, False, email_evidence

        # Also check if another Person already holds this email with conflicting live claims
        for p in list(mem.people.values()) + changeset.people:
            if p.merged_into:
                continue
            live_emails = _live_emails_for_person(mem, p.key, changeset.assertions)
            if email_norm in live_emails:
                if len(live_emails) > 1:
                    changeset.possible_duplicates.append((p.key, obs.account_key))
                    return obs.account_key, True, ACCOUNT_IDENTITY
                return p.key, False, email_evidence

        return candidate, False, email_evidence

    return obs.account_key, False, ACCOUNT_IDENTITY


def _upsert_scalar_assertion(
    mem,
    changeset: IdentityChangeSet,
    *,
    target_kind: str,
    target_key: str,
    source: str,
    source_key: str,
    field: str,
    value: str,
    observed_at,
) -> None:
    norm_val = normalize_key(value) or value
    if field == "email":
        # Preserve email history: mark prior live email assertions from this source stale
        for existing in mem.identity_assertions_for(target_key, include_stale=False):
            if existing.source == source and existing.field == "email":
                if (normalize_key(existing.value) or existing.value) != norm_val:
                    changeset.assertions.append(
                        (
                            target_kind,
                            Assertion(
                                uid=existing.uid,
                                field=existing.field,
                                value=existing.value,
                                source=existing.source,
                                asset_uid=existing.asset_uid,
                                asset_source_key=existing.asset_source_key,
                                observed_at=existing.observed_at,
                                stale=True,
                            ),
                        )
                    )
        uid = _id_assertion_uid(target_kind, target_key, source, field, norm_val)
    elif field == "mfa":
        uid = _id_assertion_uid(target_kind, target_key, source, field, norm_val)
    else:
        uid = _id_assertion_uid(target_kind, target_key, source, field)

    changeset.assertions.append(
        (
            target_kind,
            Assertion(
                uid=uid,
                field=field,
                value=value,
                source=source,
                asset_uid=target_key,
                asset_source_key=source_key,
                observed_at=observed_at,
                stale=False,
            ),
        )
    )


def merge_identity_observations(
    store: GraphStore,
    observations: Iterable[IdentityObservation],
    *,
    mark_missing_stale: bool = True,
) -> IdentityChangeSet:
    mem = store._memory if isinstance(store, CypherStore) else store
    mem.hydrate_people_from_edges()
    changeset = IdentityChangeSet()
    obs_list = list(observations)
    if not obs_list:
        return changeset

    host_to_asset = _asset_hostname_map(store)
    seen_accounts_by_dir: dict[str, set[str]] = defaultdict(set)
    seen_dirs: set[str] = set()

    for obs in obs_list:
        observed_at = ensure_aware(obs.observed_at)
        dir_key = obs.directory_key
        acct_key = obs.account_key
        seen_dirs.add(dir_key)
        seen_accounts_by_dir[dir_key].add(acct_key)

        changeset.directories.append(Directory(key=dir_key, source=obs.source, name=obs.directory))

        person_key, _had_conflict, account_evidence = _resolve_person_for_account(mem, obs, changeset)
        changeset.touched_person_keys.add(person_key)
        changeset.touched_account_keys.add(acct_key)

        display_name = normalize_value(obs.display_name) or normalize_value(obs.username)
        if obs.email_join == "verified_only" and person_key != acct_key:
            display_name = None
        changeset.people.append(Person(key=person_key, display_name=display_name))

        changeset.accounts.append(
            Account(
                key=acct_key,
                source=obs.source,
                directory_key=dir_key,
                account_id=obs.account_id,
                is_federated=False,
                provider=obs.source,
                last_seen=observed_at,
                stale=False,
            )
        )

        changeset.edges.append(
            IdentityEdge(
                kind="IN_DIRECTORY",
                src_key=acct_key,
                dst_key=dir_key,
                source=obs.source,
                observed_at=observed_at,
            )
        )
        changeset.edges.append(
            IdentityEdge(
                kind="HAS_ACCOUNT",
                src_key=person_key,
                dst_key=acct_key,
                source=obs.source,
                observed_at=observed_at,
                meta={"evidence": account_evidence},
            )
        )

        # Scalar assertions on Account and Person
        if normalize_value(obs.username):
            _upsert_scalar_assertion(
                mem,
                changeset,
                target_kind="account",
                target_key=acct_key,
                source=obs.source,
                source_key=acct_key,
                field="username",
                value=normalize_value(obs.username),
                observed_at=observed_at,
            )
        if normalize_value(obs.display_name):
            _upsert_scalar_assertion(
                mem,
                changeset,
                target_kind="account",
                target_key=acct_key,
                source=obs.source,
                source_key=acct_key,
                field="name",
                value=normalize_value(obs.display_name),
                observed_at=observed_at,
            )
            _upsert_scalar_assertion(
                mem,
                changeset,
                target_kind="person",
                target_key=person_key,
                source=obs.source,
                source_key=acct_key,
                field="name",
                value=normalize_value(obs.display_name),
                observed_at=observed_at,
            )
        if normalize_value(obs.email):
            _upsert_scalar_assertion(
                mem,
                changeset,
                target_kind="account",
                target_key=acct_key,
                source=obs.source,
                source_key=acct_key,
                field="email",
                value=normalize_value(obs.email),
                observed_at=observed_at,
            )
            _upsert_scalar_assertion(
                mem,
                changeset,
                target_kind="person",
                target_key=person_key,
                source=obs.source,
                source_key=acct_key,
                field="email",
                value=normalize_value(obs.email),
                observed_at=observed_at,
            )
        _upsert_scalar_assertion(
            mem,
            changeset,
            target_kind="account",
            target_key=acct_key,
            source=obs.source,
            source_key=acct_key,
            field="enabled",
            value="true" if obs.enabled else "false",
            observed_at=observed_at,
        )
        for factor in obs.mfa_factors:
            cleaned = normalize_value(factor)
            if cleaned:
                _upsert_scalar_assertion(
                    mem,
                    changeset,
                    target_kind="account",
                    target_key=acct_key,
                    source=obs.source,
                    source_key=acct_key,
                    field="mfa",
                    value=cleaned.casefold(),
                    observed_at=observed_at,
                )

        # Groups
        for grp in obs.groups:
            grp_key = f"{dir_key}:{grp.group_id}"
            changeset.groups.append(
                IdentityGroup(
                    key=grp_key,
                    source=obs.source,
                    directory_key=dir_key,
                    name=grp.name,
                )
            )
            changeset.edges.append(
                IdentityEdge(
                    kind="MEMBER_OF",
                    src_key=acct_key,
                    dst_key=grp_key,
                    source=obs.source,
                    observed_at=observed_at,
                )
            )

        # Federated links -> separate Account nodes linked via FEDERATED_AS
        for fed in obs.federated_links:
            provider = (normalize_key(fed.provider) or fed.provider).strip()
            ext_id = fed.external_id.strip()
            if not provider or not ext_id:
                continue
            fed_key = f"{provider}:{ext_id}"
            changeset.touched_account_keys.add(fed_key)
            changeset.accounts.append(
                Account(
                    key=fed_key,
                    source=obs.source,
                    directory_key=None,
                    account_id=ext_id,
                    is_federated=True,
                    provider=provider,
                    last_seen=observed_at,
                    stale=False,
                )
            )
            if normalize_value(fed.external_username):
                _upsert_scalar_assertion(
                    mem,
                    changeset,
                    target_kind="account",
                    target_key=fed_key,
                    source=obs.source,
                    source_key=acct_key,
                    field="username",
                    value=normalize_value(fed.external_username),
                    observed_at=observed_at,
                )
            changeset.edges.append(
                IdentityEdge(
                    kind="FEDERATED_AS",
                    src_key=acct_key,
                    dst_key=fed_key,
                    source=obs.source,
                    observed_at=observed_at,
                )
            )

        # Apps (granted + directory-level open apps)
        for app_ref in list(obs.granted_apps) + list(obs.directory_apps):
            app_key = f"{dir_key}:{app_ref.app_id}"
            changeset.apps.append(
                IdentityApp(
                    key=app_key,
                    source=obs.source,
                    directory_key=dir_key,
                    name=app_ref.name,
                    url=app_ref.url,
                    access_model=app_ref.access_model,
                    enabled=app_ref.enabled,
                )
            )
            host = _extract_hostname(app_ref.url)
            if host and host in host_to_asset:
                changeset.edges.append(
                    IdentityEdge(
                        kind="HOSTED_BY",
                        src_key=app_key,
                        dst_key=host_to_asset[host],
                        source=obs.source,
                        observed_at=observed_at,
                    )
                )

        for app_ref in obs.granted_apps:
            app_key = f"{dir_key}:{app_ref.app_id}"
            changeset.edges.append(
                IdentityEdge(
                    kind="CAN_ACCESS",
                    src_key=acct_key,
                    dst_key=app_key,
                    source=obs.source,
                    observed_at=observed_at,
                )
            )

    # Mark accounts missing from a re-synced directory as stale (never delete)
    if mark_missing_stale:
        now = utcnow()
        for dir_key in seen_dirs:
            seen_keys = seen_accounts_by_dir[dir_key]
            for acct in mem.accounts.values():
                if acct.directory_key == dir_key and not acct.is_federated and acct.key not in seen_keys and not acct.stale:
                    changeset.accounts.append(
                        Account(
                            key=acct.key,
                            source=acct.source,
                            directory_key=acct.directory_key,
                            account_id=acct.account_id,
                            is_federated=acct.is_federated,
                            provider=acct.provider,
                            last_seen=acct.last_seen,
                            stale=True,
                        )
                    )
                    changeset.touched_account_keys.add(acct.key)
                    owner = mem.person_for_account(acct.key, include_stale=True)
                    if owner:
                        changeset.touched_person_keys.add(owner)
                    for a in mem.identity_assertions_for(acct.key, include_stale=False):
                        if a.source == acct.source:
                            changeset.assertions.append(
                                (
                                    "account",
                                    Assertion(
                                        uid=a.uid,
                                        field=a.field,
                                        value=a.value,
                                        source=a.source,
                                        asset_uid=a.asset_uid,
                                        asset_source_key=a.asset_source_key,
                                        observed_at=a.observed_at,
                                        stale=True,
                                    ),
                                )
                            )
                    for edge in mem.identity_edges_for(src_key=acct.key, include_stale=False):
                        if edge.source == acct.source:
                            changeset.edges.append(
                                IdentityEdge(
                                    kind=edge.kind,
                                    src_key=edge.src_key,
                                    dst_key=edge.dst_key,
                                    source=edge.source,
                                    observed_at=now,
                                    stale=True,
                                    meta=dict(edge.meta),
                                )
                            )

    return changeset


def apply_identity_observations(
    store: GraphStore,
    observations: Iterable[IdentityObservation],
    *,
    mark_missing_stale: bool = True,
    now=None,
) -> IdentityChangeSet:
    changeset = merge_identity_observations(store, observations, mark_missing_stale=mark_missing_stale)
    store.apply_identity(changeset)
    score_cs = IdentityChangeSet()
    for person_key in sorted(changeset.touched_person_keys):
        score = compute_identity(store, person_key, now=now)
        score_cs.scores.append(score)
    if score_cs.scores:
        store.apply_identity(score_cs)
        changeset.scores.extend(score_cs.scores)
    return changeset
