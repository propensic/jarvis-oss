"""Shared RAG test helpers: the fixture home and a mocked OpenAI-compatible local model."""

from __future__ import annotations

import json
from typing import Any, Callable

import httpx

from graph_fixtures import FIXTURES, build_home
from jarvis_oss.graph.query import engine_for
from jarvis_oss.graph.store import InMemoryStore
from jarvis_oss.rag.llm import ChatClient

RAG_FIXTURES = FIXTURES / "rag"
QUESTIONS = RAG_FIXTURES / "questions.yaml"
ADVERSARIAL = RAG_FIXTURES / "adversarial_answers.yaml"
STOLEN_MACBOOK = "What happens if Rahul's MacBook is stolen?"
LOCAL_URL = "http://localhost:11434/v1"


def home_store() -> InMemoryStore:
    store = InMemoryStore()
    build_home(store)
    return store


def home_engine():
    return engine_for(home_store())


Reply = Callable[[dict[str, Any]], Any]


class MockLLM:
    """httpx.MockTransport for ``/chat/completions``. Replies are taken in order per schema name
    (``jarvis_answer``, ``jarvis_judge``, ``jarvis_intent``); a reply is a dict/list (sent as JSON),
    a str (sent verbatim), an Exception (raised as a transport error), or a callable of the body."""

    def __init__(self, **replies: list[Any]) -> None:
        self.replies = {name: list(r) for name, r in replies.items()}
        self.requests: list[dict[str, Any]] = []

    def names(self) -> list[str]:
        return [r.get("response_format", {}).get("json_schema", {}).get("name", "") for r in self.requests]

    def _handle(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        self.requests.append(body)
        name = body.get("response_format", {}).get("json_schema", {}).get("name", "")
        queue = self.replies.get(name) or []
        reply = queue.pop(0) if len(queue) > 1 else (queue[0] if queue else {})
        if callable(reply):
            reply = reply(body)
        if isinstance(reply, Exception):
            raise httpx.ConnectError(str(reply), request=request)
        content = reply if isinstance(reply, str) else json.dumps(reply)
        return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": content}}]})

    def client(self, *, base_url: str = LOCAL_URL, model: str = "qwen3:8b", allow_remote: bool = False) -> ChatClient:
        return ChatClient(base_url, model, allow_remote=allow_remote, transport=httpx.MockTransport(self._handle))
