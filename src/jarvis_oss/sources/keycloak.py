"""Keycloak Admin REST adapter — users, groups, federated identities, clients (no secrets)."""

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


class KeycloakSource(IdentitySource):
    name = "keycloak"

    def identify(self) -> Iterator[IdentityObservation]:
        dump = self.config.options.get("dump")
        if dump is None and self.config.options.get("users_path"):
            path = Path(self.config.options["users_path"])
            if not path.is_file():
                raise FileNotFoundError(path)
            dump = json.loads(path.read_text(encoding="utf-8"))
        if dump is not None:
            realm = self.config.options.get("realm") or dump.get("realm") or "default"
            yield from parse_keycloak(
                dump.get("users") or [],
                clients=dump.get("clients") or [],
                realm=realm,
                observed_at=parse_event_time(dump["observed_at"]) if dump.get("observed_at") else None,
            )
            return

        url = (self.config.options.get("url") or "").rstrip("/")
        realm = (self.config.options.get("realm") or "").strip()
        token = self.config.options.get("token")
        client_id = self.config.options.get("client_id")
        client_secret = self.config.options.get("client_secret")
        if not url or not realm or not (token or (client_id and client_secret)):
            raise ValueError("keycloak requires users_path/dump or url + realm + token/client credentials")

        ca_file = self.config.options.get("ca_file")
        verify: bool | str = str(ca_file) if ca_file else bool(self.config.options.get("verify", True))

        with httpx.Client(timeout=60.0, verify=verify) as client:
            if not token:
                token_resp = client.post(
                    f"{url}/realms/{realm}/protocol/openid-connect/token",
                    data={
                        "grant_type": "client_credentials",
                        "client_id": client_id,
                        "client_secret": client_secret,
                    },
                )
                token_resp.raise_for_status()
                token = token_resp.json()["access_token"]
            headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
            users = _paginate_users(client, f"{url}/admin/realms/{realm}/users", headers)
            for user in users:
                uid = user["id"]
                fed_resp = client.get(f"{url}/admin/realms/{realm}/users/{uid}/federated-identity", headers=headers)
                if fed_resp.status_code == 200:
                    user["federatedIdentities"] = fed_resp.json()
                grp_resp = client.get(f"{url}/admin/realms/{realm}/users/{uid}/groups", headers=headers)
                if grp_resp.status_code == 200:
                    user["groups"] = grp_resp.json()
                cred_resp = client.get(f"{url}/admin/realms/{realm}/users/{uid}/credentials", headers=headers)
                if cred_resp.status_code == 200:
                    user["credentials"] = [{"type": c.get("type")} for c in cred_resp.json() if c.get("type")]
                consents_resp = client.get(f"{url}/admin/realms/{realm}/users/{uid}/consents", headers=headers)
                if consents_resp.status_code == 200:
                    user["clientConsents"] = consents_resp.json()
            clients_resp = client.get(f"{url}/admin/realms/{realm}/clients", headers=headers)
            clients = clients_resp.json() if clients_resp.status_code == 200 else []
            yield from parse_keycloak(users, clients=clients, realm=realm)


def _paginate_users(client: httpx.Client, url: str, headers: dict[str, str], page_size: int = 100) -> list[dict[str, Any]]:
    users: list[dict[str, Any]] = []
    first = 0
    while True:
        resp = client.get(url, headers=headers, params={"first": first, "max": page_size})
        resp.raise_for_status()
        batch = resp.json()
        if not batch:
            break
        users.extend(batch)
        if len(batch) < page_size:
            break
        first += page_size
    return users


def _parse_client(raw: dict[str, Any]) -> IdentityAppRef:
    # Deliberately ignore client `secret` and any credential fields.
    app_id = str(raw.get("id") or raw.get("clientId") or "")
    name = str(raw.get("name") or raw.get("clientId") or app_id)
    url = raw.get("rootUrl") or raw.get("baseUrl")
    if not url:
        redirects = raw.get("redirectUris") or []
        if redirects and isinstance(redirects, list):
            url = str(redirects[0]).rstrip("*")
    # Keycloak ClientRepresentation exposes authorizationServicesEnabled and consentRequired.
    # Clients without explicit authorization/consent are treated as open relying parties.
    has_grants = bool(
        raw.get("authorizationServicesEnabled")
        or raw.get("consentRequired")
        or raw.get("restricted")
    )
    return IdentityAppRef(
        app_id=app_id,
        name=name,
        url=str(url) if url else None,
        access_model="restricted" if has_grants else "open",
        enabled=bool(raw.get("enabled", True)),
    )


def parse_keycloak(
    users: list[dict[str, Any]],
    *,
    clients: list[dict[str, Any]] | None = None,
    realm: str = "default",
    observed_at=None,
) -> Iterator[IdentityObservation]:
    ts = observed_at or utcnow()
    client_refs: dict[str, IdentityAppRef] = {}
    open_apps: list[IdentityAppRef] = []
    for raw_client in clients or []:
        ref = _parse_client(raw_client)
        if not ref.app_id:
            continue
        client_refs[ref.app_id] = ref
        if raw_client.get("clientId"):
            client_refs[str(raw_client["clientId"])] = ref
        if ref.access_model == "open":
            open_apps.append(ref)

    for user in users:
        uid = str(user.get("id") or "").strip()
        if not uid:
            continue
        first = (user.get("firstName") or "").strip()
        last = (user.get("lastName") or "").strip()
        display_name = " ".join(p for p in (first, last) if p) or user.get("username")

        groups: list[IdentityGroupRef] = []
        for grp in user.get("groups") or []:
            if isinstance(grp, dict):
                gid = str(grp.get("id") or grp.get("name") or "")
                gname = str(grp.get("name") or gid)
                if gid:
                    groups.append(IdentityGroupRef(group_id=gid, name=gname))
            elif isinstance(grp, str) and grp:
                groups.append(IdentityGroupRef(group_id=grp, name=grp))

        fed_links: list[FederatedLinkRef] = []
        for fed in user.get("federatedIdentities") or []:
            provider = str(fed.get("identityProvider") or "").strip()
            ext_id = str(fed.get("userId") or "").strip()
            if provider and ext_id:
                fed_links.append(
                    FederatedLinkRef(
                        provider=provider,
                        external_id=ext_id,
                        external_username=fed.get("userName"),
                    )
                )

        mfa_factors: list[str] = []
        for cred in user.get("credentials") or []:
            ctype = cred.get("type") if isinstance(cred, dict) else str(cred)
            if ctype and ctype.casefold() in {"otp", "totp", "webauthn", "webauthn-passwordless", "fido2"}:
                if ctype.casefold() not in mfa_factors:
                    mfa_factors.append(ctype.casefold())

        granted_apps: list[IdentityAppRef] = []
        for cid in user.get("clientConsents") or user.get("grantedClients") or []:
            key = cid.get("clientId") if isinstance(cid, dict) else str(cid)
            if key and key in client_refs:
                granted_apps.append(client_refs[key])

        yield IdentityObservation(
            source="keycloak",
            directory=realm,
            account_id=uid,
            observed_at=ts,
            username=user.get("username"),
            display_name=display_name,
            email=user.get("email"),
            email_verified=user.get("emailVerified"),
            enabled=bool(user.get("enabled", True)),
            mfa_factors=mfa_factors,
            groups=groups,
            federated_links=fed_links,
            granted_apps=granted_apps,
            directory_apps=open_apps,
        )
