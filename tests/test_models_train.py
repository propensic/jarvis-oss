from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from models_helpers import DEFAULT_MODELS, FakeRunner, MockOllama, models_cfg
from jarvis_oss.models.compat import Env, Preflight, fuse_command, lora_command, modelfile_text, template_parity
from jarvis_oss.models.registry import Registry
from jarvis_oss.models.train import Trainer

LLAMA_BASE = "mlx-community/Llama-3.2-3B-Instruct-4bit"
QWEN_BASE = "Qwen/Qwen3-4B"
LLAMA_JINJA = (
    "{% for m in messages %}<|start_header_id|>{{ m['role'] }}<|end_header_id|>\n\n{{ m['content'] }}<|eot_id|>{% endfor %}"
    "{% if add_generation_prompt %}<|start_header_id|>assistant<|end_header_id|>\n\n{% endif %}"
)
CHATML_JINJA = "{% for m in messages %}<|im_start|>{{ m['role'] }}\n{{ m['content'] }}<|im_end|>\n{% endfor %}{% if add_generation_prompt %}<|im_start|>assistant\n{% endif %}"
METADATA = {
    LLAMA_BASE: {"config": {"model_type": "llama", "architectures": ["LlamaForCausalLM"]}, "chat_template": LLAMA_JINJA},
    QWEN_BASE: {"config": {"model_type": "qwen3", "architectures": ["Qwen3ForCausalLM"]}, "chat_template": CHATML_JINJA},
}
MODELS = {
    **DEFAULT_MODELS,
    "qwen3:4b": {**DEFAULT_MODELS["qwen3:4b"], "template": "<|im_start|>{{ .Role }}\n{{ .Content }}<|im_end|>", "parameters": 'stop "<|im_end|>"'},
}
GOOD_ANSWER = {"claims": [], "gaps_mentioned": []}


class FakeEnv(Env):
    def __init__(self, tmp: Path, *, apple: bool = True, mlx_lm: str | None = "0.21.0", types: tuple[str, ...] = ("llama", "qwen3")) -> None:
        self.apple, self.mlx_lm, self.types = apple, mlx_lm, types
        tmp.mkdir(parents=True, exist_ok=True)
        self.module = tmp / "mlx_model.py"
        self.module.write_text("self.q_proj = x\nself.v_proj = y\n", encoding="utf-8")

    def is_apple_silicon(self) -> bool:
        return self.apple

    def package_version(self, name: str) -> str | None:
        return self.mlx_lm if name == "mlx-lm" else "0.20.0"

    def model_module(self, model_type: str) -> Path | None:
        return self.module if model_type in self.types else None

    def which(self, name: str) -> bool:
        return True

    def free_disk_gb(self, path: Path) -> float:
        return 200.0

    def ram_gb(self) -> float | None:
        return 32.0


def fetcher(overrides: dict[str, Any] | None = None):
    def fetch(base: str, cache: Path) -> dict[str, Any]:
        meta = json.loads(json.dumps(METADATA[base]))
        for key, value in (overrides or {}).items():
            if key == "config":
                meta["config"].update(value)
            else:
                meta[key] = value
        return {"dir": str(cache), "tokenizer_config": {}, "revision": "rev1", **meta}

    return fetch


def answer_reply(body: dict[str, Any]) -> Any:
    return GOOD_ANSWER


def _dataset(tmp: Path, role: str = "answer") -> Path:
    d = tmp / "dataset"
    d.mkdir(exist_ok=True)
    content = json.dumps(GOOD_ANSWER) if role == "answer" else json.dumps({"kind": "lookup", "scenario": None, "mentions": []})
    line = json.dumps({"messages": [{"role": "system", "content": "s"}, {"role": "user", "content": "q"}, {"role": "assistant", "content": content}]})
    for split in ("train", "valid", "test"):
        (d / f"{split}.jsonl").write_text(line + "\n", encoding="utf-8")
    (d / "manifest.json").write_text(json.dumps({"dataset_hash": "h1", "revision": 3}), encoding="utf-8")
    return d


class Rig:
    def __init__(self, tmp: Path, *, train: dict[str, Any] | None = None, meta: dict[str, Any] | None = None, fail: dict[str, int] | None = None,
                 env: FakeEnv | None = None, answer: Any = answer_reply) -> None:
        self.cfg = models_cfg(tmp, train=train or {})
        self.mock = MockOllama(MODELS, answer=[answer], intent=[{"kind": "lookup", "scenario": None, "mentions": []}])
        self.runner = FakeRunner(fail=fail)
        self.registry = Registry(self.cfg.registry_path)
        self.trainer = Trainer(
            self.cfg, admin=self.mock.admin(self.runner), registry=self.registry, runner=self.runner,
            env=env or FakeEnv(tmp), client_factory=lambda m: self.mock.client(m), fetcher=fetcher(meta), python="py",
        )

    def lora_runs(self) -> list[list[str]]:
        return [c for c in self.runner.calls if "mlx_lm.lora" in c]

    def training_ran(self) -> bool:
        return any("--config" in c for c in self.lora_runs())


# ---------------------------------------------------------------- happy path


def test_full_run_trains_fuses_imports_and_smoke_tests(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    run = rig.trainer.train("answer", LLAMA_BASE, _dataset(tmp_path), stamp="S1")
    assert run.status == "ok", run.error
    assert run.model == "jarvis-answer:S1" and run.dataset_hash == "h1" and run.revision == 3
    assert run.preflight.passed and run.preflight.stage_c == "ran"
    steps = [s["step"] for s in run.steps]
    assert steps == ["train", "fuse", "create", "smoke"]
    creates = [c for c in rig.runner.calls if c[:2] == ["ollama", "create"]]
    assert creates[0][2].startswith("jarvis-probe-") and creates[-1][2] == "jarvis-answer:S1"
    modelfile = (run.run_dir / "Modelfile").read_text(encoding="utf-8")
    assert modelfile.startswith(f"FROM {run.run_dir / 'fused'}\n")
    assert '<|start_header_id|>' in modelfile and 'PARAMETER stop "<|eot_id|>"' in modelfile and "PARAMETER num_ctx" in modelfile
    lora = yaml.safe_load((run.run_dir / "lora.yaml").read_text(encoding="utf-8"))["lora_parameters"]
    assert lora["rank"] == rig.cfg.train.rank and lora["keys"] == list(rig.cfg.train.lora_keys)
    for name in ("preflight.json", "versions.json", "manifest.json", "run.json", "train.log", "fuse.log"):
        assert (run.run_dir / name).exists(), name
    recorded = rig.registry.runs("answer")[-1]
    assert recorded["status"] == "ok" and recorded["base_family"] == "llama"
    assert rig.registry.current("answer") is None, "training never promotes"
    assert rig.mock.deleted and rig.mock.deleted[0].startswith("jarvis-probe-")


def test_preflight_only_never_trains(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    run = rig.trainer.train("answer", LLAMA_BASE, _dataset(tmp_path), preflight_only=True)
    assert run.status == "preflight_only" and not rig.training_ran()
    assert rig.registry.runs() == []


# ---------------------------------------------------------------- MLX vs Ollama, reported separately


def test_mlx_failure_blocks_and_is_reported_on_the_mlx_side(tmp_path: Path) -> None:
    rig = Rig(tmp_path, env=FakeEnv(tmp_path, types=()))
    run = rig.trainer.train("answer", LLAMA_BASE, _dataset(tmp_path))
    assert run.status == "preflight_failed"
    assert [c.name for c in run.preflight.failures("mlx")] == ["model_type"]
    assert run.preflight.failures("ollama") == []
    assert rig.runner.calls == [] and rig.registry.runs() == []


def test_ollama_failure_blocks_and_is_reported_on_the_ollama_side(tmp_path: Path) -> None:
    rig = Rig(tmp_path, train={"preflight": "metadata"}, meta={"config": {"architectures": ["FooForCausalLM"]}})
    run = rig.trainer.train("answer", LLAMA_BASE, _dataset(tmp_path))
    assert run.status == "preflight_failed"
    assert [c.name for c in run.preflight.failures("ollama")] == ["architecture"]
    assert run.preflight.failures("mlx") == [] and not rig.training_ran()


def test_both_sides_fail_independently(tmp_path: Path) -> None:
    rig = Rig(tmp_path, train={"preflight": "metadata"}, meta={"config": {"model_type": "foo", "architectures": ["FooForCausalLM"]}})
    report = rig.trainer.preflight(LLAMA_BASE)
    assert report.failures("mlx") and report.failures("ollama")
    text = report.format()
    assert "MLX-LM trainability" in text and "Ollama importability" in text


def test_unknown_serving_template_blocks(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.trainer.preflight_runner.fetcher = lambda base, cache: {**fetcher()(LLAMA_BASE, cache)}
    report = rig.trainer.preflight("someone/custom-llama")
    assert any(c.name == "serving_template" for c in report.failures("ollama"))
    assert report.stage_c == "not_run"


def test_template_parity_mismatch_blocks_unless_allowed(tmp_path: Path) -> None:
    rig = Rig(tmp_path, meta={"chat_template": CHATML_JINJA})
    report = rig.trainer.preflight(LLAMA_BASE)
    assert [c.name for c in report.failures("parity")] == ["template_parity"] and report.stage_c == "not_run"
    allowed = Rig(tmp_path / "b", train={"allow_template_mismatch": True}, meta={"chat_template": CHATML_JINJA})
    assert allowed.trainer.preflight(LLAMA_BASE).passed


def test_template_parity_unit() -> None:
    ollama_tpl = DEFAULT_MODELS["llama3.2:3b"]["template"]
    assert template_parity(LLAMA_JINJA, {}, ollama_tpl).ok
    bad = template_parity(CHATML_JINJA, {}, ollama_tpl)
    assert not bad.ok and "<|im_start|>" in bad.detail
    assert not template_parity(None, {}, ollama_tpl).ok


def test_environment_failure_stops_before_stage_c(tmp_path: Path) -> None:
    rig = Rig(tmp_path, env=FakeEnv(tmp_path, apple=False, mlx_lm=None))
    report = rig.trainer.preflight(LLAMA_BASE)
    assert {c.name for c in report.failures()} == {"apple_silicon", "mlx_lm_installed"}
    assert report.stage_c == "not_run" and rig.runner.calls == []


# ---------------------------------------------------------------- stage C: probe and cache


def test_off_allowlist_architecture_is_settled_by_the_import_probe(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    report = rig.trainer.preflight(QWEN_BASE)
    arch = next(c for c in report.checks if c.name == "architecture")
    assert report.passed and arch.ok and arch.blocking and "verified by the import probe" in arch.detail
    strict = Rig(tmp_path / "m", train={"preflight": "metadata"})
    assert any(c.name == "architecture" for c in strict.trainer.preflight(QWEN_BASE).failures("ollama"))


def test_probe_import_failure_fails_the_architecture(tmp_path: Path) -> None:
    rig = Rig(tmp_path, fail={"ollama create": 1})
    run = rig.trainer.train("answer", QWEN_BASE, _dataset(tmp_path))
    assert run.status == "preflight_failed" and not rig.training_ran()
    names = {c.name for c in run.preflight.failures()}
    assert {"probe_create", "architecture"} <= names


def test_probe_training_failure_blocks(tmp_path: Path) -> None:
    rig = Rig(tmp_path, fail={"mlx_lm.lora": 1})
    run = rig.trainer.train("answer", LLAMA_BASE, _dataset(tmp_path))
    assert run.status == "preflight_failed" and [c.name for c in run.preflight.failures("mlx")] == ["probe_train"]
    assert len(rig.lora_runs()) == 1 and not rig.training_ran()


def test_stage_c_is_cached_per_version_tuple(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    assert rig.trainer.preflight(LLAMA_BASE).stage_c == "ran"
    assert rig.trainer.preflight(LLAMA_BASE).stage_c == "cached"
    assert len(rig.lora_runs()) == 1
    assert rig.trainer.preflight(LLAMA_BASE, recheck=True).stage_c == "ran"
    rig.mock.version = "0.7.0"
    assert rig.trainer.preflight(LLAMA_BASE).stage_c == "ran"
    assert len(rig.lora_runs()) == 3


def test_metadata_mode_skips_stage_c(tmp_path: Path) -> None:
    rig = Rig(tmp_path, train={"preflight": "metadata"})
    report = rig.trainer.preflight(LLAMA_BASE)
    assert report.passed and report.stage_c == "skipped" and rig.runner.calls == []


# ---------------------------------------------------------------- post-import


def test_post_import_smoke_failure_is_import_failed(tmp_path: Path) -> None:
    def reply(body: dict[str, Any]) -> Any:
        return GOOD_ANSWER if body["model"].startswith("jarvis-probe-") else {"nope": 1}

    rig = Rig(tmp_path, answer=reply)
    run = rig.trainer.train("answer", LLAMA_BASE, _dataset(tmp_path), stamp="S2")
    assert run.status == "import_failed" and "schema" in run.error
    assert rig.registry.runs("answer")[-1]["status"] == "import_failed"
    assert rig.registry.current("answer") is None


def test_train_and_fuse_failures(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.trainer.preflight(LLAMA_BASE)  # warm the stage C cache with a passing probe
    rig.runner.fail = {"--config": 1}
    assert rig.trainer.train("answer", LLAMA_BASE, _dataset(tmp_path), stamp="T").status == "train_failed"
    rig.runner.fail = {"--de-quantize": 1}
    run = rig.trainer.train("answer", LLAMA_BASE, _dataset(tmp_path), stamp="F")
    assert run.status == "fuse_failed" and (run.run_dir / "run.json").exists()


def test_router_role_and_insufficient_data(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    assert rig.trainer.train("router", LLAMA_BASE, _dataset(tmp_path, "router"), stamp="R").status == "ok"
    empty = tmp_path / "empty"
    empty.mkdir()
    assert rig.trainer.train("answer", LLAMA_BASE, empty).status == "insufficient_data"
    with pytest.raises(ValueError):
        rig.trainer.train("judge", LLAMA_BASE, empty)


# ---------------------------------------------------------------- command lines


def test_command_lines_and_modelfile(tmp_path: Path) -> None:
    cfg = models_cfg(tmp_path, train={"iters": 300, "batch_size": 2, "num_layers": 8, "learning_rate": 1e-5, "max_seq_length": 4096})
    cmd = lora_command("py", LLAMA_BASE, Path("/d"), Path("/a"), cfg, config_path=Path("/c.yaml"))
    assert cmd[:4] == ["py", "-m", "mlx_lm.lora", "--model"] and "--train" in cmd
    flags = {cmd[i]: cmd[i + 1] for i in range(len(cmd) - 1) if cmd[i].startswith("--") and not cmd[i + 1].startswith("--")}
    assert flags["--iters"] == "300" and flags["--batch-size"] == "2" and flags["--num-layers"] == "8"
    assert flags["--learning-rate"] == "1e-05" and flags["--max-seq-length"] == "4096" and flags["--config"] == "/c.yaml"
    assert fuse_command("py", LLAMA_BASE, Path("/a"), Path("/f")) == [
        "py", "-m", "mlx_lm.fuse", "--model", LLAMA_BASE, "--adapter-path", "/a", "--save-path", "/f", "--de-quantize",
    ]
    text = modelfile_text(Path("/f"), "TPL", 'stop "<|eot_id|>"\ntemperature 0.6', num_ctx=8192)
    assert text == 'FROM /f\nTEMPLATE """TPL"""\nPARAMETER stop "<|eot_id|>"\nPARAMETER num_ctx 8192\n'


def test_preflight_without_a_chat_client_cannot_pass_stage_c(tmp_path: Path) -> None:
    cfg = models_cfg(tmp_path)
    mock = MockOllama(MODELS)
    runner = FakeRunner()
    pre = Preflight(cfg, admin=mock.admin(runner), runner=runner, env=FakeEnv(tmp_path), fetcher=fetcher(), python="py")
    report = pre.run(LLAMA_BASE)
    assert [c.name for c in report.failures()] == ["probe_structured"]
