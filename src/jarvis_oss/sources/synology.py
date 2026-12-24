"""Synology DSM adapter — volumes, shares, share ACLs, NAS users/groups, Hyper Backup tasks.

Read-only by allowlist (``SYNOLOGY_API``): login/logout plus list/get/info calls. The parser
reads named fields only, so passwords, OTP secrets, share encryption keys, backup target
credentials, and file listings in a raw response are never copied into the graph.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from jarvis_oss.graph.models import (
    BackupJobRef,
    DatasetRef,
    DataSnapshot,
    DataStoreRef,
    IdentityGroupRef,
    IdentityObservation,
    Observation,
    PrincipalRef,
    parse_event_time,
    utcnow,
)
from jarvis_oss.sources.base import DataSource
from jarvis_oss.sources.readonly import SYNOLOGY_API, ApiAllowlist

# DSM's built-in guest account: a share granted to it is readable without credentials.
GUEST = "guest"


class SynologyClient:
    """DSM Web API client that checks every call against the read-only allowlist first."""

    def __init__(
        self,
        url: str,
        *,
        verify: bool | str = True,
        timeout: float = 60.0,
        transport: Any = None,
        allowlist: ApiAllowlist = SYNOLOGY_API,
    ) -> None:
        import httpx

        kwargs: dict[str, Any] = {"base_url": url.rstrip("/"), "verify": verify, "timeout": timeout}
        if transport is not None:
            kwargs["transport"] = transport
        self._http = httpx.Client(**kwargs)
        self.allowlist = allowlist
        self._sid: str | None = None

    def call(self, api: str, method: str, version: int = 1, **params: Any) -> dict[str, Any]:
        self.allowlist.check(api, method)
        data = {"api": api, "method": method, "version": version, **params}
        if self._sid:
            data["_sid"] = self._sid
        # POST keeps the login password out of URLs and proxy logs.
        resp = self._http.post("/webapi/entry.cgi", data=data)
        resp.raise_for_status()
        body = resp.json()
        if not body.get("success"):
            raise RuntimeError(f"synology: {api}.{method} failed: {body.get('error')}")
        return body.get("data") or {}

    def login(self, user: str, password: str) -> None:
        data = self.call("SYNO.API.Auth", "login", version=6, account=user, passwd=password, session="jarvis", format="sid")
        self._sid = str(data["sid"])

    def logout(self) -> None:
        if self._sid:
            try:
                self.call("SYNO.API.Auth", "logout", version=6, session="jarvis")
            finally:
                self._sid = None

    def close(self) -> None:
        try:
            self.logout()
        finally:
            self._http.close()


def fetch_dump(client: SynologyClient, *, instance: str) -> dict[str, Any]:
    """Assemble the same shape as the recorded fixture from list/get calls."""
    system = client.call("SYNO.Core.System", "info", version=1)
    interfaces = client.call("SYNO.Core.Network.Interface", "list", version=1)
    volumes = client.call("SYNO.Core.Storage.Volume", "list", version=1, offset=0, limit=-1, location="all")
    users = client.call("SYNO.Core.User", "list", version=1, offset=0, limit=-1, additional='["email","expired"]')
    groups = client.call("SYNO.Core.Group", "list", version=1, offset=0, limit=-1)
    shares = client.call("SYNO.Core.Share", "list", version=1, additional='["encryption","desc"]')
    tasks = client.call("SYNO.Backup.Task", "list", version=1, additional='["last_bkp_time","last_bkp_result","source","target"]')

    group_rows = []
    for group in groups.get("groups") or []:
        members = client.call("SYNO.Core.Group.Member", "list", version=1, group=group.get("name"), offset=0, limit=-1)
        group_rows.append({**group, "members": [m.get("name") for m in members.get("users") or []]})
    share_rows = []
    for share in shares.get("shares") or []:
        perms = client.call(
            "SYNO.Core.Share.Permission", "list", version=1, name=share.get("name"), user_group_type="local_user"
        )
        gperms = client.call(
            "SYNO.Core.Share.Permission", "list", version=1, name=share.get("name"), user_group_type="local_group"
        )
        rows = [{**p, "user_group_type": "local_user"} for p in perms.get("items") or []]
        rows += [{**p, "user_group_type": "local_group"} for p in gperms.get("items") or []]
        share_rows.append({**share, "permissions": rows})
    return {
        "instance": instance,
        "observed_at": utcnow().isoformat(),
        "system": system,
        "network": interfaces if isinstance(interfaces, list) else interfaces.get("interfaces") or [],
        "volumes": volumes.get("volumes") or [],
        "users": users.get("users") or [],
        "groups": group_rows,
        "shares": share_rows,
        "backup_tasks": tasks.get("task_list") or tasks.get("tasks") or [],
    }


def _volume_id(path: str | None) -> str | None:
    if not path:
        return None
    return path.strip("/").replace("/", "_") or None


def _dt(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        return parse_event_time(str(value))
    except (ValueError, TypeError):
        return None


def _enabled(user: dict[str, Any]) -> bool:
    # DSM reports a disabled account as expired == "now".
    return str(user.get("expired") or "normal").casefold() != "now"


def parse_synology(dump: dict[str, Any], *, instance: str | None = None) -> DataSnapshot:
    inst = str(instance or dump.get("instance") or "home")
    observed_at = _dt(dump.get("observed_at")) or utcnow()
    snap = DataSnapshot(source="synology", instance=inst, observed_at=observed_at)

    system = dump.get("system") or {}
    hostname = str(system.get("hostname") or "").strip() or None
    fields = {
        k: str(system[src])
        for k, src in (("serial", "serial"), ("model", "model"), ("os", "firmware_ver"))
        if system.get(src)
    }
    if hostname:
        fields["name"] = hostname
    fields["manufacturer"] = "Synology"
    nics = [n for n in dump.get("network") or [] if isinstance(n, dict)]
    snap.host_observation = Observation(
        source="synology",
        source_id=inst,
        observed_at=observed_at,
        fields=fields,
        ips=[str(n["ip"]) for n in nics if n.get("ip")],
        macs=[str(n["mac"]) for n in nics if n.get("mac")],
    )

    for vol in dump.get("volumes") or []:
        vid = _volume_id(vol.get("volume_path") or vol.get("id"))
        if not vid:
            continue
        snap.stores.append(
            DataStoreRef(
                store_id=vid,
                name=vol.get("display_name") or vid,
                kind="volume",
                encrypted=bool(vol.get("is_encrypted")) if vol.get("is_encrypted") is not None else None,
                local=True,
            )
        )

    users = [u for u in dump.get("users") or [] if isinstance(u, dict) and u.get("name")]
    enabled_users = {str(u["name"]) for u in users if _enabled(u)}
    groups_by_user: dict[str, list[IdentityGroupRef]] = {}
    for group in dump.get("groups") or []:
        gname = str(group.get("name") or "")
        if not gname:
            continue
        for member in group.get("members") or []:
            groups_by_user.setdefault(str(member), []).append(IdentityGroupRef(group_id=gname, name=gname))
    for user in users:
        name = str(user["name"])
        snap.identities.append(
            IdentityObservation(
                source="synology",
                directory=inst,
                account_id=name,
                observed_at=observed_at,
                username=name,
                email=(user.get("email") or None),
                email_verified=None,
                enabled=_enabled(user),
                mfa_factors=["otp"] if user.get("otp_enable") else [],
                groups=groups_by_user.get(name, []),
                email_join="verified_only",
            )
        )

    for share in dump.get("shares") or []:
        sname = str(share.get("name") or "")
        if not sname:
            continue
        readers: list[PrincipalRef] = []
        writers: list[PrincipalRef] = []
        public = False
        for perm in share.get("permissions") or []:
            if perm.get("is_deny"):
                continue
            pname = str(perm.get("name") or "")
            if not pname:
                continue
            kind = "group" if str(perm.get("user_group_type") or "").endswith("group") else "user"
            writable = bool(perm.get("is_writable"))
            readable = writable or bool(perm.get("is_readonly"))
            if not readable:
                continue
            if kind == "user" and pname == GUEST:
                public = public or pname in enabled_users
                continue
            ref = PrincipalRef(kind=kind, principal_id=pname)
            readers.append(ref)
            if writable:
                writers.append(ref)
        snap.datasets.append(
            DatasetRef(
                dataset_id=sname,
                name=sname,
                store_id=_volume_id(share.get("vol_path")),
                path=f"{share.get('vol_path') or ''}/{sname}" if share.get("vol_path") else None,
                public=public,
                encrypted=bool(share.get("encryption")),
                readers=readers,
                writers=writers,
            )
        )

    for task in dump.get("backup_tasks") or []:
        tid = str(task.get("task_id") or "")
        if not tid:
            continue
        target = task.get("target") or {}
        if target.get("type") == "local" and target.get("volume_path"):
            store_id = _volume_id(target["volume_path"])
        else:
            store_id = f"target-{tid}"
            snap.stores.append(
                DataStoreRef(
                    store_id=store_id,
                    name=target.get("name") or store_id,
                    kind="repository",
                    host=target.get("host") or None,
                )
            )
        result = str(task.get("last_bkp_result") or "").casefold()
        shares = [str(s) for s in (task.get("source") or {}).get("shares") or []]
        snap.jobs.append(
            BackupJobRef(
                job_id=tid,
                name=task.get("name") or tid,
                host=hostname,
                paths=shares,
                dataset_ids=shares,
                store_id=store_id,
                status="ok" if result in {"done", "success"} else "failed" if result in {"failed", "error"} else "unknown",
                last_success_at=_dt(task.get("last_bkp_success_time")),
                last_snapshot_at=_dt(task.get("last_bkp_time")),
            )
        )
    return snap


class SynologySource(DataSource):
    name = "synology"

    def snapshot(self) -> DataSnapshot:
        opts = self.config.options
        dump = opts.get("dump")
        if dump is None and opts.get("dump_path"):
            path = Path(opts["dump_path"])
            if not path.is_file():
                raise FileNotFoundError(path)
            dump = json.loads(path.read_text(encoding="utf-8"))
        if dump is not None:
            return parse_synology(dump, instance=opts.get("instance"))

        url, user, password = opts.get("url"), opts.get("user"), opts.get("password")
        if not url or not user or not password:
            raise ValueError("synology requires dump_path or url + user + password")
        ca_file = opts.get("ca_file")
        verify: bool | str = str(ca_file) if ca_file else bool(opts.get("verify", True))
        client = SynologyClient(str(url), verify=verify)
        try:
            client.login(str(user), str(password))
            dump = fetch_dump(client, instance=self.instance)
        finally:
            client.close()
        return parse_synology(dump, instance=self.instance)
