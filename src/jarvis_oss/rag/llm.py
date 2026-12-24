"""OpenAI-compatible chat client (Ollama, vLLM, LM Studio) over httpx, local-only by default."""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any
from urllib.parse import urlparse

import httpx

from jarvis_oss.rag.config import LLMSettings

_LAN_SUFFIXES = (".local", ".lan", ".home", ".internal", ".home.arpa", ".localdomain")


class LocalOnlyError(RuntimeError):
    """The endpoint is not on this machine or a private network, and allow_remote is off."""


class LLMError(RuntimeError):
    """The endpoint failed or returned something that is not the requested JSON."""


def is_local_url(url: str) -> bool:
    host = (urlparse(url).hostname or "").casefold()
    if not host:
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host == "localhost" or host.endswith(_LAN_SUFFIXES) or "." not in host
    return ip.is_loopback or ip.is_private or ip.is_link_local


def parse_json_content(content: str) -> Any:
    text = content.strip()
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.S).strip()
    fence = re.match(r"^```(?:json)?\s*(.*?)\s*```$", text, flags=re.S)
    if fence:
        text = fence.group(1)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        start, end = text.find("{"), text.rfind("}")
        if start != -1 and end > start:
            try:
                return json.loads(text[start : end + 1])
            except json.JSONDecodeError:
                pass
    raise LLMError("model reply is not valid JSON")


class ChatClient:
    def __init__(
        self,
        base_url: str,
        model: str,
        *,
        api_key: str | None = None,
        timeout: float = 120.0,
        allow_remote: bool = False,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not allow_remote and not is_local_url(base_url):
            raise LocalOnlyError(
                f"{base_url} is not a local or private-network endpoint; graph context stays on your network "
                "unless rag.llm.allow_remote is true"
            )
        self.base_url = base_url.rstrip("/")
        self.model = model
        headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        self._client = httpx.Client(timeout=timeout, headers=headers, transport=transport)

    @classmethod
    def from_settings(cls, settings: LLMSettings, *, model: str | None = None, transport: httpx.BaseTransport | None = None) -> "ChatClient":
        return cls(
            settings.base_url,
            model or settings.model,
            api_key=settings.api_key,
            timeout=settings.timeout,
            allow_remote=settings.allow_remote,
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()

    def chat(self, messages: list[dict[str, str]], *, schema: dict[str, Any] | None = None, name: str = "jarvis") -> str:
        body: dict[str, Any] = {"model": self.model, "messages": messages, "temperature": 0, "stream": False}
        if schema is not None:
            body["response_format"] = {"type": "json_schema", "json_schema": {"name": name, "schema": schema, "strict": True}}
        try:
            resp = self._client.post(f"{self.base_url}/chat/completions", json=body)
            resp.raise_for_status()
            payload = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise LLMError(f"chat request to {self.base_url} failed: {exc}") from exc
        try:
            return str(payload["choices"][0]["message"]["content"] or "")
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMError("chat response has no choices[0].message.content") from exc

    def chat_json(self, messages: list[dict[str, str]], schema: dict[str, Any], *, name: str = "jarvis") -> Any:
        return parse_json_content(self.chat(messages, schema=schema, name=name))
