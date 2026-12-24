"""Chat clients over httpx, local-only by default.

``ChatClient`` speaks the OpenAI-compatible ``/chat/completions`` API (any runtime). ``OllamaClient``
speaks Ollama's native ``/api/chat`` so it can set ``num_ctx``, ``num_predict``, ``think``,
``keep_alive``, and ``seed``, and it budgets the context window before every call.
"""

from __future__ import annotations

import ipaddress
import json
import re
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

import httpx

from jarvis_oss.rag.config import LLMSettings

if TYPE_CHECKING:
    from jarvis_oss.models.context import ContextBudget, ContextPlan

_LAN_SUFFIXES = (".local", ".lan", ".home", ".internal", ".home.arpa", ".localdomain")


class LocalOnlyError(RuntimeError):
    """The endpoint is not on this machine or a private network, and allow_remote is off."""


class LLMError(RuntimeError):
    """The endpoint failed or returned something that is not the requested JSON."""


class ContextOverflowError(LLMError):
    """The prompt does not fit the context window; it was not sent."""

    def __init__(self, message: str, plan: "ContextPlan | None" = None) -> None:
        super().__init__(message)
        self.plan = plan


class ContextTruncatedError(LLMError):
    """The call came back at the edge of the context window or the reply budget; its output is not trusted."""

    def __init__(self, message: str, plan: "ContextPlan | None" = None) -> None:
        super().__init__(message)
        self.plan = plan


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


@dataclass
class CallStats:
    """One ``/api/chat`` call: Ollama's counters (durations in ns) plus wall-clock latency."""

    model: str
    name: str
    latency_s: float
    prompt_eval_count: int | None = None
    eval_count: int | None = None
    eval_duration: int | None = None
    prompt_eval_duration: int | None = None
    total_duration: int | None = None
    load_duration: int | None = None
    done_reason: str | None = None

    @property
    def tokens_per_s(self) -> float | None:
        if self.eval_count and self.eval_duration:
            return self.eval_count / (self.eval_duration / 1e9)
        return None

    def to_json(self) -> dict[str, Any]:
        return {
            "model": self.model,
            "name": self.name,
            "latency_s": round(self.latency_s, 4),
            "prompt_eval_count": self.prompt_eval_count,
            "eval_count": self.eval_count,
            "eval_duration": self.eval_duration,
            "prompt_eval_duration": self.prompt_eval_duration,
            "total_duration": self.total_duration,
            "load_duration": self.load_duration,
            "done_reason": self.done_reason,
            "tokens_per_s": round(self.tokens_per_s, 2) if self.tokens_per_s else None,
        }


def ollama_root(url: str) -> str:
    """``http://host:11434/v1`` -> ``http://host:11434`` (the native API lives at the root)."""
    url = url.rstrip("/")
    return url[: -len("/v1")] if url.endswith("/v1") else url


class OllamaClient:
    """Native Ollama chat. Every call is budgeted first (``budget.plan``): a prompt that does not fit is
    never sent, and a reply that ends at the edge of the window or the reply budget raises."""

    def __init__(
        self,
        base_url: str,
        model: str,
        *,
        budget: "ContextBudget | None" = None,
        timeout: float = 120.0,
        allow_remote: bool = False,
        keep_alive: str | None = None,
        think: bool | None = None,
        seed: int | None = 0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        base_url = ollama_root(base_url)
        if not allow_remote and not is_local_url(base_url):
            raise LocalOnlyError(
                f"{base_url} is not a local or private-network endpoint; graph context stays on your network "
                "unless models.allow_remote is true"
            )
        self.base_url = base_url
        self.model = model
        self.budget = budget
        self.keep_alive = keep_alive
        self.think = think
        self.seed = seed
        self.calls: list[CallStats] = []
        self.plans: list["ContextPlan"] = []
        self._client = httpx.Client(timeout=timeout, transport=transport)

    def close(self) -> None:
        self._client.close()

    @property
    def last_plan(self) -> "ContextPlan | None":
        return self.plans[-1] if self.plans else None

    def plan(self, messages: list[dict[str, str]]) -> "ContextPlan | None":
        return self.budget.plan(messages) if self.budget is not None else None

    def chat(self, messages: list[dict[str, str]], *, schema: dict[str, Any] | None = None, name: str = "jarvis") -> str:
        plan = self.plan(messages)
        if plan is not None:
            self.plans.append(plan)
            if not plan.fits:
                raise ContextOverflowError(
                    f"prompt needs {plan.required} tokens but {self.model} allows {plan.cap}; not sent", plan
                )
        options: dict[str, Any] = {"temperature": 0}
        if self.seed is not None:
            options["seed"] = self.seed
        if plan is not None:
            options["num_ctx"] = plan.num_ctx
            options["num_predict"] = plan.reply_tokens
        body: dict[str, Any] = {"model": self.model, "messages": messages, "stream": False, "options": options}
        if schema is not None:
            body["format"] = schema
        if self.think is not None:
            body["think"] = self.think
        if self.keep_alive is not None:
            body["keep_alive"] = self.keep_alive
        started = time.perf_counter()
        try:
            resp = self._client.post(f"{self.base_url}/api/chat", json=body)
            resp.raise_for_status()
            payload = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise LLMError(f"chat request to {self.base_url} failed: {exc}") from exc
        stats = CallStats(
            model=self.model,
            name=name,
            latency_s=time.perf_counter() - started,
            prompt_eval_count=payload.get("prompt_eval_count"),
            eval_count=payload.get("eval_count"),
            eval_duration=payload.get("eval_duration"),
            prompt_eval_duration=payload.get("prompt_eval_duration"),
            total_duration=payload.get("total_duration"),
            load_duration=payload.get("load_duration"),
            done_reason=payload.get("done_reason"),
        )
        self.calls.append(stats)
        try:
            content = str(payload["message"]["content"] or "")
        except (KeyError, TypeError) as exc:
            raise LLMError("chat response has no message.content") from exc
        if plan is not None and self.budget is not None:
            reason = self.budget.check_after(plan, stats.prompt_eval_count, stats.eval_count, stats.done_reason)
            if reason:
                raise ContextTruncatedError(f"{self.model}: {reason}", plan)
        return content

    def chat_json(self, messages: list[dict[str, str]], schema: dict[str, Any], *, name: str = "jarvis") -> Any:
        return parse_json_content(self.chat(messages, schema=schema, name=name))
