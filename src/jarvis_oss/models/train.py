"""LoRA training with MLX-LM and import into Ollama.

1. Preflight (``compat.py``); nothing trains unless every blocking check passed.
2. ``python -m mlx_lm.lora --train`` (QLoRA on a 4-bit base), configured from ``models.train``.
3. ``python -m mlx_lm.fuse --de-quantize``, a generated Modelfile (TEMPLATE and stop parameters from
   the serving library model, ``num_ctx`` from its context length), ``ollama create --quantize``.
4. Post-import smoke: one schema-valid reply on a held-out example. Failure -> ``import_failed``.
5. The run directory keeps the adapter, the LoRA config, the dataset manifest, the preflight report,
   the version tuple, and the logs. The run is recorded in the registry (never promoted here).
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import yaml

from jarvis_oss.models.compat import Env, MetadataFetcher, Preflight, PreflightReport, fuse_command, lora_command, modelfile_text
from jarvis_oss.models.config import ModelsConfig
from jarvis_oss.models.dataset import load_manifest
from jarvis_oss.models.ollama import OllamaAdmin, OllamaAdminError
from jarvis_oss.models.registry import FINETUNE_PREFIX, Registry
from jarvis_oss.rag.intent import KINDS, ROUTER_SCHEMA
from jarvis_oss.rag.llm import LLMError
from jarvis_oss.rag.prompts import ANSWER_SCHEMA

TRAIN_ROLES = ("router", "answer")


@dataclass
class TrainRun:
    role: str
    base: str
    status: str  # preflight_failed | preflight_only | insufficient_data | train_failed | fuse_failed | import_failed | ok
    run_dir: Path | None = None
    model: str | None = None
    preflight: PreflightReport | None = None
    dataset_hash: str | None = None
    revision: int | None = None
    steps: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None

    def to_json(self) -> dict[str, Any]:
        return {
            "role": self.role,
            "base": self.base,
            "status": self.status,
            "run_dir": str(self.run_dir) if self.run_dir else None,
            "model": self.model,
            "dataset_hash": self.dataset_hash,
            "revision": self.revision,
            "steps": list(self.steps),
            "error": self.error,
            "preflight": self.preflight.to_json() if self.preflight else None,
        }


def _lines(path: Path) -> list[str]:
    return [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()] if path.exists() else []


def smoke_check(role: str, client: Any, example_line: str | None) -> tuple[bool, str]:
    """One schema-valid reply on a held-out example (the assistant turn is withheld)."""
    if not example_line:
        return False, "no held-out example to smoke-test"
    messages = [m for m in json.loads(example_line)["messages"] if m["role"] != "assistant"]
    schema = ANSWER_SCHEMA if role == "answer" else ROUTER_SCHEMA
    try:
        raw = client.chat_json(messages, schema, name=f"jarvis_smoke_{role}")
    except LLMError as exc:
        return False, str(exc)
    if role == "answer":
        ok = isinstance(raw, dict) and isinstance(raw.get("claims"), list)
    else:
        ok = isinstance(raw, dict) and raw.get("kind") in KINDS and isinstance(raw.get("mentions"), list)
    return ok, "" if ok else f"reply does not match the {role} schema"


class Trainer:
    def __init__(
        self,
        cfg: ModelsConfig,
        *,
        admin: OllamaAdmin,
        registry: Registry,
        runner: Callable[..., Any] | None = None,
        env: Env | None = None,
        client_factory: Callable[[str], Any] | None = None,
        fetcher: MetadataFetcher | None = None,
        python: str = sys.executable,
    ) -> None:
        self.cfg = cfg
        self.admin = admin
        self.registry = registry
        self.runner = runner or admin.runner
        self.client_factory = client_factory
        self.python = python
        self.preflight_runner = Preflight(cfg, admin=admin, runner=self.runner, env=env, client_factory=client_factory, fetcher=fetcher, python=python)

    def preflight(self, base: str, *, recheck: bool = False) -> PreflightReport:
        return self.preflight_runner.run(base, recheck=recheck)

    def train(self, role: str, base: str, dataset_dir: str | Path, *, preflight_only: bool = False, recheck: bool = False, stamp: str | None = None) -> TrainRun:
        if role not in TRAIN_ROLES:
            raise ValueError(f"train role must be one of {', '.join(TRAIN_ROLES)}")
        dataset_dir = Path(dataset_dir)
        manifest = load_manifest(dataset_dir) if (dataset_dir / "manifest.json").exists() else {}
        run = TrainRun(role, base, "preflight_failed", dataset_hash=manifest.get("dataset_hash"), revision=manifest.get("revision"))
        report = self.preflight(base, recheck=recheck)
        run.preflight = report
        if not report.passed:
            run.error = "; ".join(f"{c.side}:{c.name}: {c.detail}" for c in report.failures())
            return run
        if preflight_only:
            run.status = "preflight_only"
            return run
        train_lines, valid_lines = _lines(dataset_dir / "train.jsonl"), _lines(dataset_dir / "valid.jsonl")
        if not train_lines or not valid_lines:
            run.status = "insufficient_data"
            run.error = f"train={len(train_lines)} valid={len(valid_lines)}; both must be non-empty"
            return run

        stamp = stamp or datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        run_dir = self.cfg.data_path / "runs" / f"{role}-{stamp}"
        run_dir.mkdir(parents=True, exist_ok=True)
        run.run_dir = run_dir
        tc = self.cfg.train
        lora_cfg = run_dir / "lora.yaml"
        lora_cfg.write_text(yaml.safe_dump({"lora_parameters": {"rank": tc.rank, "scale": tc.scale, "dropout": tc.dropout, "keys": list(tc.lora_keys)}}), encoding="utf-8")
        (run_dir / "preflight.json").write_text(json.dumps(report.to_json(), indent=2), encoding="utf-8")
        (run_dir / "versions.json").write_text(json.dumps(report.versions, indent=2), encoding="utf-8")
        if manifest:
            (run_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

        adapters, fused = run_dir / "adapters", run_dir / "fused"
        if not self._step(run, "train", lora_command(self.python, base, dataset_dir, adapters, self.cfg, config_path=lora_cfg)):
            run.status = "train_failed"
            return self._finish(run)
        if not self._step(run, "fuse", fuse_command(self.python, base, adapters, fused)):
            run.status = "fuse_failed"
            return self._finish(run)

        num_ctx = None
        if report.serving_model:
            try:
                num_ctx = self.admin.show(report.serving_model).context_length
            except OllamaAdminError:
                num_ctx = None
        if num_ctx:
            num_ctx = min(num_ctx, max(self.cfg.context.default_context_length, tc.max_seq_length))
        modelfile = run_dir / "Modelfile"
        modelfile.write_text(modelfile_text(fused, report.serving_template, report.serving_parameters, num_ctx=num_ctx), encoding="utf-8")
        name = f"{FINETUNE_PREFIX}{role}:{stamp}"
        try:
            self.admin.create(name, modelfile, quantize=tc.quantize)
            run.steps.append({"step": "create", "ok": True, "model": name})
        except OllamaAdminError as exc:
            run.steps.append({"step": "create", "ok": False, "detail": str(exc)})
            run.status, run.error = "import_failed", str(exc)
            return self._finish(run)
        run.model = name

        example = (_lines(dataset_dir / "test.jsonl") or valid_lines or [None])[0]
        if self.client_factory is None:
            ok, detail = False, "no chat client for the post-import smoke test"
        else:
            client = self.client_factory(name)
            try:
                ok, detail = smoke_check(role, client, example)
            finally:
                close = getattr(client, "close", None)
                if close:
                    close()
        run.steps.append({"step": "smoke", "ok": ok, "detail": detail})
        run.status = "ok" if ok else "import_failed"
        if not ok:
            run.error = detail
        return self._finish(run)

    def _step(self, run: TrainRun, name: str, cmd: list[str]) -> bool:
        proc = self.runner(cmd)
        log = run.run_dir / f"{name}.log" if run.run_dir else None
        if log is not None:
            log.write_text(f"$ {' '.join(cmd)}\n\n{getattr(proc, 'stdout', '') or ''}\n{getattr(proc, 'stderr', '') or ''}", encoding="utf-8")
        ok = proc.returncode == 0
        run.steps.append({"step": name, "ok": ok, "cmd": cmd})
        if not ok:
            run.error = f"{name} failed (exit {proc.returncode}); see {log}"
        return ok

    def _finish(self, run: TrainRun) -> TrainRun:
        if run.run_dir is not None:
            (run.run_dir / "run.json").write_text(json.dumps(run.to_json(), indent=2, default=str), encoding="utf-8")
        report = run.preflight
        self.registry.record_run(
            {
                "role": run.role,
                "model": run.model,
                "status": run.status,
                "base": run.base,
                "base_family": report.base_family if report else None,
                "adapter": str(run.run_dir / "adapters") if run.run_dir else None,
                "dataset_hash": run.dataset_hash,
                "revision": run.revision,
                "run_dir": str(run.run_dir) if run.run_dir else None,
            }
        )
        return run
