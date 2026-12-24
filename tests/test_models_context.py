from __future__ import annotations

import json
import sys
import types
from pathlib import Path

import pytest

from graph_fixtures import NOW
from models_helpers import MockOllama
from rag_helpers import STOLEN_MACBOOK, home_engine
from jarvis_oss.models.config import ContextSettings, ModelsConfig
from jarvis_oss.models.context import ContextBudget, HeuristicCounter, TokenizerCounter, TokenizerRequiredError, load_counter
from jarvis_oss.models.roles import RoleClients
from jarvis_oss.rag.ask import ask
from jarvis_oss.rag.llm import ContextOverflowError, ContextTruncatedError
from jarvis_oss.rag.prompts import build_messages

SETTINGS = ContextSettings()
CHATML = "{% for m in messages %}<|im_start|>{{ m.role }}\n{{ m.content }}<|im_end|>\n{% endfor %}<|im_start|>assistant\n"


class WordTokenizer:
    def encode(self, text: str) -> list[str]:
        return text.split()


@pytest.fixture(scope="module")
def engine():
    return home_engine()


def _roles(client) -> RoleClients:
    return RoleClients(answer=client, models={"answer": client.model})


def _full_messages(engine) -> list[dict[str, str]]:
    pack = ask(STOLEN_MACBOOK, engine=engine, context_only=True, now=NOW).pack
    return build_messages(pack)


# ---------------------------------------------------------------- budget arithmetic


def test_heuristic_counts_pessimistically_with_template_overhead() -> None:
    msgs = [{"role": "user", "content": "x" * 300}]
    assert HeuristicCounter().count(msgs) > 100
    budget = ContextBudget(SETTINGS, HeuristicCounter())
    plan = budget.plan(msgs)
    assert plan.check == "heuristic" and plan.safety_factor == SETTINGS.heuristic_safety_factor
    assert plan.required == plan.budgeted_prompt + SETTINGS.reply_tokens + SETTINGS.margin
    assert plan.num_ctx % 256 == 0 and plan.num_ctx >= plan.required


def test_tokenizer_count_renders_the_chat_template_and_uses_the_lower_safety_factor() -> None:
    counter = TokenizerCounter(WordTokenizer(), chat_template=CHATML)
    msgs = [{"role": "user", "content": "one two three"}]
    # "<|im_start|>user", "one", "two", "three<|im_end|>", "<|im_start|>assistant"
    assert counter.count(msgs) == 5
    assert TokenizerCounter(WordTokenizer()).count(msgs) > 3  # no template: contents plus overhead
    plan = ContextBudget(SETTINGS, counter).plan(msgs)
    assert plan.check == "tokenizer" and plan.safety_factor == SETTINGS.safety_factor
    assert plan.to_json()["context_check"] == "tokenizer"


def test_num_ctx_is_capped_at_context_length_and_profile_max() -> None:
    budget = ContextBudget(SETTINGS, HeuristicCounter(), context_length=4096, num_ctx_max=2048)
    assert budget.cap == 2048
    small = budget.plan([{"role": "user", "content": "hi"}])
    assert small.fits and small.num_ctx <= 2048
    big = budget.plan([{"role": "user", "content": "word " * 5000}])
    assert not big.fits and big.num_ctx == 2048
    assert ContextBudget(SETTINGS, HeuristicCounter()).cap == SETTINGS.default_context_length


def test_check_after_flags_the_upper_edge_only() -> None:
    budget = ContextBudget(SETTINGS, HeuristicCounter(), context_length=8192)
    plan = budget.plan([{"role": "user", "content": "hi"}])
    assert budget.check_after(plan, 1, 1, "stop") is None  # a low count is not evidence either way
    assert plan.after["truncated"] is None
    assert "num_predict" in budget.check_after(plan, 10, 10, "length")
    assert "num_ctx" in budget.check_after(plan, plan.num_ctx - 10, 5, "stop")


def test_low_prompt_eval_count_never_clears_an_oversized_plan() -> None:
    budget = ContextBudget(SETTINGS, HeuristicCounter(), context_length=2048)
    plan = budget.plan([{"role": "user", "content": "word " * 5000}])
    budget.check_after(plan, 3, 3, "stop")
    assert plan.fits is False


# ---------------------------------------------------------------- tokenizer loading


def test_load_counter_uses_a_cached_tokenizer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "tokenizer.json").write_text("{}", encoding="utf-8")
    (tmp_path / "tokenizer_config.json").write_text(json.dumps({"chat_template": CHATML}), encoding="utf-8")
    fake = types.ModuleType("tokenizers")
    fake.Tokenizer = types.SimpleNamespace(from_file=lambda path: WordTokenizer())
    monkeypatch.setitem(sys.modules, "tokenizers", fake)
    counter = load_counter(str(tmp_path), family="qwen3", settings=SETTINGS)
    assert counter.kind == "tokenizer" and counter.chat_template == CHATML
    assert counter.source == str(tmp_path / "tokenizer.json")


def test_missing_tokenizer_falls_back_to_heuristic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HF_HOME", str(tmp_path / "hf"))
    assert load_counter(None, family=None, settings=SETTINGS).kind == "heuristic"
    assert load_counter("Qwen/Qwen3-8B", family=None, settings=SETTINGS, data_dir=tmp_path).kind == "heuristic"


def test_require_tokenizer_refuses_without_one(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HF_HOME", str(tmp_path / "hf"))
    strict = ContextSettings(require_tokenizer=True)
    with pytest.raises(TokenizerRequiredError, match="no profile tokenizer"):
        load_counter(None, family=None, settings=strict, model="qwen3:8b")
    with pytest.raises(TokenizerRequiredError, match="not cached locally"):
        load_counter("Qwen/Qwen3-8B", family=None, settings=strict, data_dir=tmp_path)


# ---------------------------------------------------------------- client behaviour


def test_oversized_prompt_is_never_sent() -> None:
    mock = MockOllama(text=[{"__payload__": {"prompt_eval_count": 5}, "content": "ok"}])
    budget = ContextBudget(SETTINGS, HeuristicCounter(), context_length=2048)
    client = mock.client(budget=budget)
    with pytest.raises(ContextOverflowError) as exc:
        client.chat([{"role": "user", "content": "word " * 5000}])
    assert exc.value.plan is not None and not exc.value.plan.fits
    assert mock.chats == []


def test_usage_near_num_ctx_raises_truncated() -> None:
    mock = MockOllama(text=[{"__payload__": {"prompt_eval_count": 100000}, "content": "ok"}])
    with pytest.raises(ContextTruncatedError):
        mock.client().chat([{"role": "user", "content": "hi"}])
    mock = MockOllama(text=[{"__payload__": {"done_reason": "length"}, "content": "ok"}])
    with pytest.raises(ContextTruncatedError, match="num_predict"):
        mock.client().chat([{"role": "user", "content": "hi"}])


# ---------------------------------------------------------------- ask integration


def test_ask_shrinks_the_pack_to_fit_and_records_truncation(engine) -> None:
    full = ContextBudget(SETTINGS, HeuristicCounter()).plan(_full_messages(engine))
    cap = full.required - 600
    mock = MockOllama(answer=[{"claims": [], "gaps_mentioned": []}])
    client = mock.client(budget=ContextBudget(SETTINGS, HeuristicCounter(), context_length=cap))
    answer = ask(STOLEN_MACBOOK, engine=engine, roles=_roles(client), now=NOW)
    assert any(n.startswith("context: pack budget") for n in answer.notes)
    assert answer.pack.truncated, "shrinking must go through the pack budget so truncation is reported"
    assert mock.chats and all(b["options"]["num_ctx"] <= cap for b in mock.chats)
    assert answer.context["context_check"] == "heuristic" and answer.context["fits"]


def test_ask_falls_back_to_template_when_nothing_fits(engine) -> None:
    mock = MockOllama(answer=[{"claims": []}])
    client = mock.client(budget=ContextBudget(SETTINGS, HeuristicCounter(), context_length=1024))
    answer = ask(STOLEN_MACBOOK, engine=engine, roles=_roles(client), now=NOW)
    assert mock.chats == []
    assert answer.model == "template" and answer.grounding.status == "fallback"
    assert "context does not fit" in answer.grounding.reasons
    assert answer.context["fits"] is False


def test_truncated_reply_is_retried_on_the_original_prompt(engine) -> None:
    mock = MockOllama(answer=[{"__payload__": {"done_reason": "length"}, "content": {"claims": []}}, {"claims": [], "gaps_mentioned": []}])
    answer = ask(STOLEN_MACBOOK, engine=engine, roles=_roles(mock.client()), now=NOW)
    assert any("num_predict" in n for n in answer.notes)
    assert len(mock.chats) >= 2 and mock.chats[0]["messages"] == mock.chats[1]["messages"]
    assert answer.raw_attempts and answer.raw_attempts[0] == json.dumps({"claims": [], "gaps_mentioned": []})


def test_models_config_profile_feeds_the_budget(tmp_path: Path) -> None:
    cfg = ModelsConfig.from_dict({"data_dir": str(tmp_path), "profiles": {"qwen3:8b": {"num_ctx_max": 4096}}})
    assert cfg.profile("qwen3:8b").num_ctx_max == 4096
