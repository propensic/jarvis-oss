"""Authentik API v3 adapter — users, groups, applications, user source connections."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterator

import httpx

from jarvis_oss.graph.models import (
    FederatedLinkRef,
    IdentityAppRef,
    IdentityGroupRef,
    IdentityObservation,
    parse_event_time,
    utcnow,
)
from jarvis_oss.sources.base import IdentitySource


class AuthentikSource(IdentitySource):
    name = "authentik"

    def identify(self) -> Iterator[IdentityObservation]:
        dump = self.config.options.get("dump")
        if dump is None and self.config.options.get("dump_path"):
            path = Path(self.config.options["dump_path"])
            if not path.is_file():
                raise FileNotFoundError(path)
            dump = json.loads(path.read_text(encoding="utf-8"))
        if dump is not None:
            directory = self.config.options.get("directory") or dump.get("directory") or "default"
            yield from parse_authentik(
                dump.get("users") or [],
                groups=dump.get("groups") or [],
                applications=dump.get("applications") or [],
                user_connections=dump.get("user_connections") or [],
                directory=directory,
                observed_at=parse_event_time(dump["observed_at"]) if dump.get("observed_at") else None,
            )
            return

        url = (self.config.options.get("url") or "").rstrip("/")
        token = self.config.options.get("token")
        if not url or not token:
            raise ValueError("authentik requires dump_path/dump or url + token")

        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        with httpx.Client(base_url=url, headers=headers, timeout=60.0) as client:
            users = list(_paginate(client, "/api/v3/core/users/"))
            groups = list(_paginate(client, "/api/v3/core/groups/"))
            apps = list(_paginate(client, "/api/v3/core/applications/"))
            conns = list(_paginate(client, "/api/v3/sources/user_connections/all/"))
            yield from parse_authentik(
                users,
                groups=groups,
                applications=apps,
                user_connections=conns,
                directory=self.config.options.get("directory") or "default",
            )


def _paginate(client: httpx.Client, path: str) -> Iterator[dict[str, Any]]:
    page = 1
    while True:
        resp = client.get(path, params={"page": page, "page_size": 100})
        resp.raise_for_status()
        body = resp.json()
        for row in body.get("results") or []:
            yield row
        pagination = body.get("pagination") or {}
        if not pagination.get("next"):
            break
        page = int(pagination["next"])


def parse_authentik(
    users: list[dict[str, Any]],
    *,
    groups: list[dict[str, Any]] | None = None,
    applications: list[dict[str, Any]] | None = None,
    user_connections: list[dict[str, Any]] | None = None,
    directory: str = "default",
    observed_at=None,
) -> Iterator[IdentityObservation]:
    ts = observed_at or utcnow()

    group_by_pk: dict[str, IdentityGroupRef] = {}
    for g in groups or []:
        pk = str(g.get("pk") or g.get("uuid") or g.get("name") or "")
        if pk:
            group_by_pk[pk] = IdentityGroupRef(group_id=pk, name=str(g.get("name") or pk))

    app_by_slug: dict[str, IdentityAppRef] = {}
    open_apps: list[IdentityAppRef] = []
    for raw_app in applications or []:
        slug = str(raw_app.get("slug") or raw_app.get("pk") or "")
        if not slug:
            continue
        has_explicit = bool(raw_app.get("assigned_users") or raw_app.get("assigned_groups"))
        ref = IdentityAppRef(
            app_id=slug,
            name=str(raw_app.get("name") or slug),
            url=raw_app.get("meta_launch_url") or raw_app.get("launch_url"),
            access_model="restricted" if has_explicit else "open",
            enabled=True,
        )
        app_by_slug[slug] = ref
        if ref.access_model == "open":
            open_apps.append(ref)

    conns_by_user: dict[str, list[FederatedLinkRef]] = {}
    for conn in user_connections or []:
        user_pk = str(conn.get("user") or "")
        source_obj = conn.get("source")
        provider = (
            source_obj.get("slug") or source_obj.get("name")
            if isinstance(source_obj, dict)
            else str(conn.get("source_slug") or source_obj or "")
        )
        ext_id = str(conn.get("identifier") or conn.get("pk") or "")
        if user_pk and provider and ext_id:
            conns_by_user.setdefault(user_pk, []).append(
                FederatedLinkRef(provider=str(provider), external_id=ext_id)
            )

    for user in users:
        pk = str(user.get("pk") or user.get("uid") or "").strip()
        if not pk:
            continue

        user_groups: list[IdentityGroupRef] = []
        user_group_pks: set[str] = set()
        for g in user.get("groups_obj") or user.get("groups") or []:
            if isinstance(g, dict):
                gpk = str(g.get("pk") or g.get("name") or "")
                if gpk:
                    user_group_pks.add(gpk)
                    user_groups.append(IdentityGroupRef(group_id=gpk, name=str(g.get("name") or gpk)))
            else:
                gpk = str(g)
                user_group_pks.add(gpk)
                user_groups.append(group_by_pk.get(gpk, IdentityGroupRef(group_id=gpk, name=gpk)))

        granted: list[IdentityAppRef] = []
        for raw_app in applications or []:
            slug = str(raw_app.get("slug") or raw_app.get("pk") or "")
            if slug not in app_by_slug:
                continue
            assigned_users = {str(u) for u in (raw_app.get("assigned_users") or [])}
            assigned_groups = {str(g) for g in (raw_app.get("assigned_groups") or [])}
            if pk in assigned_users or (user_group_pks & assigned_groups):
                granted.append(app_by_slug[slug])

        mfa_factors = [str(f).casefold() for f in (user.get("mfa_factors") or []) if f]

        yield IdentityObservation(
            source="authentik",
            directory=directory,
            account_id=pk,
            observed_at=ts,
            username=user.get("username"),
            display_name=user.get("name") or user.get("username"),
            email=user.get("email"),
            enabled=bool(user.get("is_active", True)),
            mfa_factors=mfa_factors,
            groups=user_groups,
            federated_links=conns_by_user.get(pk, []),
            granted_apps=granted,
            directory_apps=open_apps,
        )
