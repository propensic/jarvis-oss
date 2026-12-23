"""Zitadel v2 API adapter — users, IDP links, projects/applications, grants."""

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


class ZitadelSource(IdentitySource):
    name = "zitadel"

    def identify(self) -> Iterator[IdentityObservation]:
        dump = self.config.options.get("dump")
        if dump is None and self.config.options.get("dump_path"):
            path = Path(self.config.options["dump_path"])
            if not path.is_file():
                raise FileNotFoundError(path)
            dump = json.loads(path.read_text(encoding="utf-8"))
        if dump is not None:
            org = self.config.options.get("org") or dump.get("org") or "default"
            yield from parse_zitadel(
                dump.get("users") or [],
                apps=dump.get("apps") or [],
                grants=dump.get("grants") or [],
                org=org,
                observed_at=parse_event_time(dump["observed_at"]) if dump.get("observed_at") else None,
            )
            return

        url = (self.config.options.get("url") or "").rstrip("/")
        token = self.config.options.get("token")
        org = self.config.options.get("org") or "default"
        if not url or not token:
            raise ValueError("zitadel requires dump_path/dump or url + token")

        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        with httpx.Client(base_url=url, headers=headers, timeout=60.0) as client:
            resp = client.post("/v2/users", json={})
            resp.raise_for_status()
            users = resp.json().get("result") or []
            for user in users:
                uid = user.get("userId") or user.get("id")
                if not uid:
                    continue
                links_resp = client.post(f"/v2/users/{uid}/links/_search", json={})
                if links_resp.status_code == 200:
                    user["idpLinks"] = links_resp.json().get("result") or []
            yield from parse_zitadel(users, org=org)


def parse_zitadel(
    users: list[dict[str, Any]],
    *,
    apps: list[dict[str, Any]] | None = None,
    grants: list[dict[str, Any]] | None = None,
    org: str = "default",
    observed_at=None,
) -> Iterator[IdentityObservation]:
    ts = observed_at or utcnow()

    app_by_id: dict[str, IdentityAppRef] = {}
    apps_by_project: dict[str, list[IdentityAppRef]] = {}
    for raw_app in apps or []:
        app_id = str(raw_app.get("id") or raw_app.get("appId") or "")
        if not app_id:
            continue
        ref = IdentityAppRef(
            app_id=app_id,
            name=str(raw_app.get("name") or app_id),
            url=raw_app.get("url") or (raw_app.get("redirectUris") or [None])[0],
            access_model="restricted",
            enabled=raw_app.get("state", "APP_STATE_ACTIVE") != "APP_STATE_INACTIVE",
        )
        app_by_id[app_id] = ref
        proj_id = str(raw_app.get("projectId") or "")
        if proj_id:
            apps_by_project.setdefault(proj_id, []).append(ref)

    grants_by_user: dict[str, list[IdentityAppRef]] = {}
    for grant in grants or []:
        uid = str(grant.get("userId") or "")
        proj_id = str(grant.get("projectId") or "")
        app_id = str(grant.get("appId") or "")
        if not uid:
            continue
        if app_id and app_id in app_by_id:
            grants_by_user.setdefault(uid, []).append(app_by_id[app_id])
        elif proj_id and proj_id in apps_by_project:
            grants_by_user.setdefault(uid, []).extend(apps_by_project[proj_id])

    for user in users:
        uid = str(user.get("userId") or user.get("id") or "").strip()
        if not uid:
            continue
        human = user.get("human") or {}
        profile = human.get("profile") or {}
        email_obj = human.get("email") or {}
        display_name = profile.get("displayName") or user.get("username")
        email = email_obj.get("email") if isinstance(email_obj, dict) else user.get("email")
        email_verified = email_obj.get("isVerified") if isinstance(email_obj, dict) else None
        state = str(user.get("state") or "USER_STATE_ACTIVE")
        enabled = state not in {"USER_STATE_INACTIVE", "USER_STATE_LOCKED", "USER_STATE_DELETED"}

        fed_links: list[FederatedLinkRef] = []
        for link in user.get("idpLinks") or []:
            provider = str(link.get("idpName") or link.get("idpId") or "").strip()
            ext_id = str(link.get("userId") or "").strip()
            if provider and ext_id:
                fed_links.append(
                    FederatedLinkRef(
                        provider=provider,
                        external_id=ext_id,
                        external_username=link.get("userName"),
                    )
                )

        mfa_factors = [str(f).casefold() for f in (user.get("mfaFactors") or []) if f]
        groups = [
            IdentityGroupRef(group_id=str(g), name=str(g))
            for g in (user.get("groups") or [])
            if g
        ]

        yield IdentityObservation(
            source="zitadel",
            directory=org,
            account_id=uid,
            observed_at=ts,
            username=user.get("username"),
            display_name=display_name,
            email=email,
            email_verified=email_verified,
            enabled=enabled,
            mfa_factors=mfa_factors,
            groups=groups,
            federated_links=fed_links,
            granted_apps=grants_by_user.get(uid, []),
        )
