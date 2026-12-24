"""Read-only allowlist guard for automation hubs (HTTP and WebSocket).

Home Assistant has no read-only role and its registry commands need admin, so
JARVIS refuses any call that is not explicitly allowlisted before it leaves the process.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterable


class ReadOnlyViolation(RuntimeError):
    """Raised when an adapter attempts a call outside its read-only allowlist."""


@dataclass(frozen=True)
class HttpRule:
    method: str
    pattern: str

    def matches(self, method: str, path: str) -> bool:
        return method.upper() == self.method.upper() and re.fullmatch(self.pattern, path) is not None


@dataclass
class HttpAllowlist:
    rules: tuple[HttpRule, ...]
    name: str = "hub"

    def check(self, method: str, path: str) -> None:
        clean = path.split("?", 1)[0]
        if not any(rule.matches(method, clean) for rule in self.rules):
            raise ReadOnlyViolation(f"{self.name}: {method.upper()} {clean} is not on the read-only allowlist")


@dataclass
class WsAllowlist:
    types: frozenset[str]
    name: str = "hub"

    def check(self, message: dict[str, Any]) -> None:
        msg_type = str(message.get("type") or "")
        if msg_type not in self.types:
            raise ReadOnlyViolation(f"{self.name}: websocket command {msg_type!r} is not on the read-only allowlist")


HA_WS = WsAllowlist(
    types=frozenset(
        {
            "auth",
            "config/device_registry/list",
            "config/entity_registry/list",
            "config/area_registry/list",
            "get_states",
        }
    ),
    name="homeassistant",
)

HA_HTTP = HttpAllowlist(
    rules=(
        HttpRule("GET", r"/api/config/automation/config/[^/]+"),
        HttpRule("GET", r"/api/config/script/config/[^/]+"),
        HttpRule("GET", r"/api/history/period/[^/]+"),
    ),
    name="homeassistant",
)

OPENHAB_HTTP = HttpAllowlist(
    rules=(
        HttpRule("GET", r"/rest/things"),
        HttpRule("GET", r"/rest/items"),
        HttpRule("GET", r"/rest/links"),
        HttpRule("GET", r"/rest/rules"),
        HttpRule("GET", r"/rest/persistence/items/[^/]+"),
    ),
    name="openhab",
)

NODERED_HTTP = HttpAllowlist(
    rules=(
        HttpRule("GET", r"/flows"),
        HttpRule("POST", r"/auth/token"),
    ),
    name="nodered",
)


@dataclass(frozen=True)
class ApiAllowlist:
    """For RPC-style APIs (Synology DSM) where the operation is ``api`` + ``method``, not the path."""

    calls: frozenset[tuple[str, str]]
    name: str = "api"

    def check(self, api: str, method: str) -> None:
        if (api, method) not in self.calls:
            raise ReadOnlyViolation(f"{self.name}: {api}.{method} is not on the read-only allowlist")


def _list_get(*apis: str) -> set[tuple[str, str]]:
    return {(api, method) for api in apis for method in ("list", "get")}


SYNOLOGY_API = ApiAllowlist(
    calls=frozenset(
        {("SYNO.API.Auth", "login"), ("SYNO.API.Auth", "logout"), ("SYNO.Core.System", "info")}
        | _list_get(
            "SYNO.Core.Share",
            "SYNO.Core.User",
            "SYNO.Core.Group",
            "SYNO.Core.Group.Member",
            "SYNO.Core.Share.Permission",
            "SYNO.Core.Storage.Volume",
            "SYNO.Core.Network.Interface",
            "SYNO.Backup.Task",
        )
    ),
    name="synology",
)


class ReadOnlyHttpClient:
    """httpx wrapper that checks every request against an allowlist before sending."""

    def __init__(
        self,
        base_url: str,
        allowlist: HttpAllowlist,
        *,
        headers: dict[str, str] | None = None,
        verify: bool | str = True,
        timeout: float = 60.0,
        transport: Any = None,
    ) -> None:
        import httpx

        self.allowlist = allowlist
        kwargs: dict[str, Any] = {"base_url": base_url.rstrip("/"), "headers": headers or {}, "verify": verify, "timeout": timeout}
        if transport is not None:
            kwargs["transport"] = transport
        self._client = httpx.Client(**kwargs)

    def request(self, method: str, path: str, **kwargs: Any):
        self.allowlist.check(method, path)
        return self._client.request(method, path, **kwargs)

    def get(self, path: str, **kwargs: Any):
        return self.request("GET", path, **kwargs)

    def post(self, path: str, **kwargs: Any):
        return self.request("POST", path, **kwargs)

    def set_header(self, key: str, value: str) -> None:
        self._client.headers[key] = value

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "ReadOnlyHttpClient":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


@dataclass
class ReadOnlyWebSocket:
    """Wraps a sync websocket connection; refuses non-allowlisted command types."""

    conn: Any
    allowlist: WsAllowlist
    _next_id: int = field(default=1)

    def send(self, message: dict[str, Any]) -> None:
        self.allowlist.check(message)
        self.conn.send(json.dumps(message))

    def recv(self) -> dict[str, Any]:
        return json.loads(self.conn.recv())

    def command(self, msg_type: str, **payload: Any) -> Any:
        msg_id = self._next_id
        self._next_id += 1
        self.send({"id": msg_id, "type": msg_type, **payload})
        while True:
            reply = self.recv()
            if reply.get("id") != msg_id:
                continue
            if not reply.get("success", False):
                raise RuntimeError(f"{self.allowlist.name}: {msg_type} failed: {reply.get('error')}")
            return reply.get("result")


def strip_keys(value: Any, keys: Iterable[str]) -> Any:
    """Recursively drop sensitive keys (e.g. Node-RED `credentials`) from raw payloads."""
    banned = {k.casefold() for k in keys}
    if isinstance(value, dict):
        return {k: strip_keys(v, banned) for k, v in value.items() if str(k).casefold() not in banned}
    if isinstance(value, list):
        return [strip_keys(v, banned) for v in value]
    return value
