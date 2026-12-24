from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from models_helpers import BASE, FakeRunner, MockOllama
from jarvis_oss.models.ollama import OllamaAdmin, OllamaAdminError, parse_version
from jarvis_oss.rag.llm import LocalOnlyError, OllamaClient, ollama_root
from jarvis_oss.rag.prompts import ANSWER_SCHEMA

MSGS = [{"role": "system", "content": "s"}, {"role": "user", "content": "hello"}]
BASE_PATH = Path("/tmp/Modelfile")


def test_chat_body_carries_format_budget_think_seed_and_keep_alive() -> None:
    mock = MockOllama(answer=[{"claims": [], "gaps_mentioned": []}])
    client = mock.client("qwen3:8b", think=False, seed=7, keep_alive="10m")
    assert client.chat_json(MSGS, ANSWER_SCHEMA) == {"claims": [], "gaps_mentioned": []}
    path, body = mock.requests[-1]
    assert path == "/api/chat"
    assert body["format"] == ANSWER_SCHEMA
    assert body["stream"] is False and body["think"] is False and body["keep_alive"] == "10m"
    opts = body["options"]
    assert opts["temperature"] == 0 and opts["seed"] == 7
    assert opts["num_ctx"] == client.last_plan.num_ctx and opts["num_ctx"] % 256 == 0
    assert opts["num_predict"] == client.last_plan.reply_tokens


def test_timings_are_parsed_into_call_stats() -> None:
    mock = MockOllama(text=[{"__payload__": {"prompt_eval_count": 120, "eval_count": 40, "eval_duration": int(2e9), "load_duration": 5}, "content": "hi"}])
    client = mock.client()
    assert client.chat(MSGS) == "hi"
    stats = client.calls[0]
    assert (stats.prompt_eval_count, stats.eval_count, stats.load_duration) == (120, 40, 5)
    assert stats.tokens_per_s == 20.0
    assert stats.to_json()["tokens_per_s"] == 20.0 and stats.latency_s >= 0


def test_v1_suffix_is_stripped_for_the_native_api() -> None:
    assert ollama_root("http://localhost:11434/v1/") == "http://localhost:11434"
    client = OllamaClient("http://localhost:11434/v1", "qwen3:8b", transport=MockOllama().transport())
    assert client.base_url == "http://localhost:11434"


def test_remote_url_is_refused_unless_allowed() -> None:
    with pytest.raises(LocalOnlyError):
        OllamaClient("https://api.example.com", "qwen3:8b")
    with pytest.raises(LocalOnlyError):
        OllamaAdmin("https://api.example.com")
    OllamaClient("https://api.example.com", "qwen3:8b", allow_remote=True).close()


def test_admin_show_parses_family_context_and_size() -> None:
    admin = MockOllama().admin()
    info = admin.show("qwen3:8b")
    assert (info.family, info.architecture, info.context_length) == ("qwen3", "qwen3", 32768)
    assert info.params_b == 8.2
    assert "qwen3:8b" in admin.installed()
    assert admin.version() == "0.6.5" and admin.reachable()
    with pytest.raises(OllamaAdminError):
        admin.show("missing:1b")


def test_admin_create_and_delete() -> None:
    runner = FakeRunner()
    mock = MockOllama()
    admin = mock.admin(runner)
    admin.create("jarvis-answer:1", BASE_PATH, quantize="q4_K_M")
    assert runner.calls[-1] == ["ollama", "create", "jarvis-answer:1", "-f", str(BASE_PATH), "--quantize", "q4_K_M"]
    admin.delete("jarvis-answer:1")
    assert mock.deleted == ["jarvis-answer:1"]
    failing = MockOllama().admin(FakeRunner(fail={"ollama create": 1}))
    with pytest.raises(OllamaAdminError, match="boom"):
        failing.create("jarvis-answer:2", BASE_PATH)


def test_unreachable_admin() -> None:
    admin = OllamaAdmin(BASE, transport=MockOllama().transport())
    assert admin.reachable()

    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    assert not OllamaAdmin(BASE, transport=httpx.MockTransport(down)).reachable()


def test_parse_version() -> None:
    assert parse_version("0.6.5") == (0, 6, 5)
    assert parse_version("0.12") == (0, 12, 0)
