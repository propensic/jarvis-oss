"""Shared Fragment 7 test helpers: a mocked Ollama server (native API) and a fake subprocess runner."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any, Callable

import httpx

from jarvis_oss.models.config import ModelsConfig
from jarvis_oss.models.context import ContextBudget, HeuristicCounter
from jarvis_oss.models.ollama import OllamaAdmin
from jarvis_oss.rag.intent import normalize_question, route_rules
from jarvis_oss.rag.llm import OllamaClient

BASE = "http://localhost:11434"

DEFAULT_MODELS: dict[str, dict[str, Any]] = {
    "qwen3:8b": {"family": "qwen3", "arch": "qwen3", "ctx": 32768, "params": "8.2B"},
    "qwen3:4b": {"family": "qwen3", "arch": "qwen3", "ctx": 32768, "params": "4.0B"},
    "gemma3:12b": {"family": "gemma3", "arch": "gemma3", "ctx": 131072, "params": "12.2B"},
    "llama3.2:3b": {
        "family": "llama",
        "arch": "llama",
        "ctx": 131072,
        "params": "3.2B",
        "template": "<|start_header_id|>{{ .Role }}<|end_header_id|>\n\n{{ .Content }}<|eot_id|>",
        "parameters": 'stop "<|start_header_id|>"\nstop "<|eot_id|>"',
    },
}


def schema_name(fmt: Any) -> str:
    """Native /api/chat has no schema name; tell the schemas apart by their properties."""
    props = (fmt or {}).get("properties", {}) if isinstance(fmt, dict) else {}
    for key, name in (("claims", "answer"), ("entailed", "judge"), ("kind", "intent"), ("paraphrases", "paraphrase")):
        if key in props:
            return name
    return "text"


class MockOllama:
    """Replies per schema name (answer, judge, intent, paraphrase, text); a reply is a dict/list (JSON
    content), a str (verbatim), an Exception (transport error), a callable of the body, or
    ``{"__payload__": {...}}`` to control counters such as ``prompt_eval_count`` and ``done_reason``."""

    def __init__(self, models: dict[str, dict[str, Any]] | None = None, **replies: list[Any]) -> None:
        self.models = dict(DEFAULT_MODELS if models is None else models)
        self.replies = {name: list(r) for name, r in replies.items()}
        self.requests: list[tuple[str, dict[str, Any]]] = []
        self.loaded: list[dict[str, Any]] = []
        self.deleted: list[str] = []
        self.version = "0.6.5"

    @property
    def chats(self) -> list[dict[str, Any]]:
        return [b for p, b in self.requests if p == "/api/chat"]

    def _handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        body = json.loads(request.content) if request.content else {}
        self.requests.append((path, body))
        if path == "/api/version":
            return httpx.Response(200, json={"version": self.version})
        if path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": n, "size": int(5e9)} for n in self.models]})
        if path == "/api/ps":
            return httpx.Response(200, json={"models": self.loaded})
        if path == "/api/show":
            spec = self.models.get(body.get("model"))
            if spec is None:
                return httpx.Response(404, json={"error": "model not found"})
            return httpx.Response(
                200,
                json={
                    "details": {"family": spec["family"], "families": [spec["family"]], "parameter_size": spec.get("params"), "quantization_level": "Q4_K_M"},
                    "model_info": {"general.architecture": spec["arch"], f"{spec['arch']}.context_length": spec["ctx"]},
                    "template": spec.get("template", "{{ .Prompt }}"),
                    "parameters": spec.get("parameters", ""),
                },
            )
        if path == "/api/delete":
            self.deleted.append(body.get("model"))
            return httpx.Response(200)
        if path == "/api/pull":
            return httpx.Response(200, json={"status": "success"})
        if path == "/api/chat":
            name = schema_name(body.get("format"))
            queue = self.replies.get(name) or []
            reply = queue.pop(0) if len(queue) > 1 else (queue[0] if queue else {})
            if callable(reply):
                reply = reply(body)
            if isinstance(reply, Exception):
                raise httpx.ConnectError(str(reply), request=request)
            payload: dict[str, Any] = {"prompt_eval_count": 100, "eval_count": 50, "eval_duration": int(1e9), "total_duration": int(2e9), "done_reason": "stop"}
            if isinstance(reply, dict) and "__payload__" in reply:
                payload.update(reply["__payload__"])
                reply = reply.get("content", {})
            content = reply if isinstance(reply, str) else json.dumps(reply)
            payload["message"] = {"role": "assistant", "content": content}
            return httpx.Response(200, json=payload)
        return httpx.Response(404)

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self._handle)

    def admin(self, runner: Any = None) -> OllamaAdmin:
        return OllamaAdmin(BASE, transport=self.transport(), runner=runner)

    def client(self, model: str = "qwen3:8b", *, budget: ContextBudget | None = None, cfg: ModelsConfig | None = None, **kw: Any) -> OllamaClient:
        if budget is None:
            cfg = cfg or ModelsConfig(enabled=True)
            budget = ContextBudget(cfg.context, HeuristicCounter(), context_length=self.models.get(model, {}).get("ctx"))
        return OllamaClient(BASE, model, budget=budget, transport=self.transport(), **kw)


class FakeRunner:
    """Records commands; returns a configurable exit code per command prefix (e.g. ``mlx_lm.lora``)."""

    def __init__(self, fail: dict[str, int] | None = None, side_effect: Callable[[list[str]], None] | None = None) -> None:
        self.calls: list[list[str]] = []
        self.fail = fail or {}
        self.side_effect = side_effect

    def __call__(self, cmd: Any, **_: Any) -> subprocess.CompletedProcess:
        cmd = list(cmd)
        self.calls.append(cmd)
        if self.side_effect:
            self.side_effect(cmd)
        joined = " ".join(cmd)
        code = next((c for key, c in self.fail.items() if key in joined), 0)
        return subprocess.CompletedProcess(cmd, code, stdout="", stderr="boom" if code else "")

    def ran(self, needle: str) -> bool:
        return any(needle in " ".join(c) for c in self.calls)


def rules_router(body: dict[str, Any]) -> dict[str, Any]:
    """A router model that labels exactly as the rule router does (so llm-only == rules)."""
    question = body["messages"][-1]["content"]
    intent = route_rules(question)
    if intent is None:
        return {"kind": "lookup", "scenario": None, "mentions": [normalize_question(question)]}
    return {"kind": intent.kind, "scenario": intent.scenario, "mentions": [] if intent.kind == "impact" else intent.mentions}


def models_cfg(tmp_path: Path, **overrides: Any) -> ModelsConfig:
    raw: dict[str, Any] = {"base_url": BASE, "data_dir": str(tmp_path / "models"), "roles": {"router": "qwen3:4b", "answer": "qwen3:8b", "judge": "gemma3:12b"}}
    raw.update(overrides)
    return ModelsConfig.from_dict(raw)
