"""Training preflight. MLX-LM trainability and Ollama importability are separate requirements, checked
separately, cheapest first. Every blocking check must pass before any training iteration runs.

Stage A (environment, free): Apple Silicon, ``mlx_lm`` importable, Ollama reachable, disk and RAM.
Stage B (metadata, a few KB): MLX side (``model_type`` implemented, LoRA targets exist, chat template)
    and Ollama side (architecture importable for this Ollama version, serving TEMPLATE known), plus
    template parity (the training chat template and the Ollama TEMPLATE use the same turn tokens).
Stage C (smoke tests, downloads weights): a 1-iteration LoRA + fuse, then ``ollama create`` of the
    fused output and one structured ``/api/chat`` call. Cached per (base revision, mlx_lm, Ollama).
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import importlib.util
import json
import re
import shutil
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import httpx

from jarvis_oss.models import hardware
from jarvis_oss.models.catalog import IMPORTABLE_ARCHS, importable_archs, serving_template_model
from jarvis_oss.models.config import ModelsConfig
from jarvis_oss.models.ollama import OllamaAdmin, OllamaAdminError, parse_version
from jarvis_oss.models.registry import FINETUNE_PREFIX
from jarvis_oss.rag.llm import LLMError
from jarvis_oss.rag.prompts import ANSWER_SCHEMA

STATIC_ARCHS = frozenset().union(*(a for _, a in IMPORTABLE_ARCHS))
MIN_DISK_GB = 30.0
MIN_RAM_GB = 16.0
TURN_TOKENS = re.compile(r"<\|[A-Za-z0-9_]+\|>|<start_of_turn>|<end_of_turn>|\[/?INST\]|\[/?SYSTEM_PROMPT\]")
SAMPLE_CONVERSATION = [
    {"role": "system", "content": "S0"},
    {"role": "user", "content": "U1"},
    {"role": "assistant", "content": "A1"},
    {"role": "user", "content": "U2"},
]
PROBE_MESSAGES = [
    {"role": "system", "content": "Reply with JSON only, matching the schema."},
    {"role": "user", "content": "Evidence: none. Return an empty claims list."},
]


@dataclass
class Check:
    stage: str  # A | B | C
    side: str  # env | mlx | ollama | parity
    name: str
    ok: bool
    detail: str = ""
    blocking: bool = True

    def to_json(self) -> dict[str, Any]:
        return {"stage": self.stage, "side": self.side, "name": self.name, "ok": self.ok, "detail": self.detail, "blocking": self.blocking}


@dataclass
class PreflightReport:
    base: str
    checks: list[Check] = field(default_factory=list)
    versions: dict[str, str | None] = field(default_factory=dict)
    base_revision: str | None = None
    stage_c: str = "not_run"  # not_run | skipped | cached | ran
    serving_template: str | None = None
    serving_parameters: str | None = None
    serving_model: str | None = None
    base_family: str | None = None
    architecture: str | None = None

    @property
    def passed(self) -> bool:
        return all(c.ok for c in self.checks if c.blocking)

    def failures(self, side: str | None = None) -> list[Check]:
        return [c for c in self.checks if c.blocking and not c.ok and (side is None or c.side == side)]

    def add(self, *checks: Check) -> None:
        self.checks.extend(checks)

    def to_json(self) -> dict[str, Any]:
        return {
            "base": self.base,
            "passed": self.passed,
            "versions": dict(self.versions),
            "base_revision": self.base_revision,
            "stage_c": self.stage_c,
            "serving_model": self.serving_model,
            "base_family": self.base_family,
            "architecture": self.architecture,
            "checks": [c.to_json() for c in self.checks],
        }

    def format(self) -> str:
        lines = [f"preflight {self.base}: {'PASS' if self.passed else 'FAIL'}  (stage C: {self.stage_c})"]
        lines.append("  versions: " + ", ".join(f"{k}={v}" for k, v in self.versions.items()))
        for side, title in (("env", "environment"), ("mlx", "MLX-LM trainability"), ("ollama", "Ollama importability"), ("parity", "template parity")):
            group = [c for c in self.checks if c.side == side]
            if not group:
                continue
            lines.append(f"  {title}:")
            for c in group:
                mark = "ok  " if c.ok else ("FAIL" if c.blocking else "warn")
                lines.append(f"    [{mark}] {c.stage}:{c.name} {c.detail}".rstrip())
        return "\n".join(lines)


class Env:
    """Host probes, overridable in tests."""

    def is_apple_silicon(self) -> bool:
        return hardware.is_apple_silicon()

    def package_version(self, name: str) -> str | None:
        try:
            return importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            return None

    def model_module(self, model_type: str) -> Path | None:
        try:
            spec = importlib.util.find_spec(f"mlx_lm.models.{model_type}")
        except (ImportError, ValueError):
            return None
        return Path(spec.origin) if spec and spec.origin else None

    def which(self, name: str) -> bool:
        return shutil.which(name) is not None

    def free_disk_gb(self, path: Path) -> float:
        return hardware.free_disk_gb(path)

    def ram_gb(self) -> float | None:
        return hardware.ram_gb()


def _token_text(value: Any) -> str:
    if isinstance(value, dict):
        return str(value.get("content") or "")
    return str(value or "")


def render_chat_template(template: str, tokenizer_config: dict[str, Any]) -> str | None:
    try:
        import jinja2  # noqa: PLC0415 - ships with mlx-lm / transformers
    except ImportError:
        return None

    def _raise(msg: str) -> None:
        raise ValueError(msg)

    env = jinja2.Environment(trim_blocks=True, lstrip_blocks=True)
    env.globals["raise_exception"] = _raise
    try:
        return env.from_string(template).render(
            messages=SAMPLE_CONVERSATION,
            add_generation_prompt=True,
            bos_token=_token_text(tokenizer_config.get("bos_token")),
            eos_token=_token_text(tokenizer_config.get("eos_token")),
        )
    except Exception:  # noqa: BLE001
        return None


def turn_markers(text: str) -> set[str]:
    return set(TURN_TOKENS.findall(text or ""))


def template_parity(chat_template: str | None, tokenizer_config: dict[str, Any], ollama_template: str | None) -> Check:
    if not chat_template or not ollama_template:
        return Check("B", "parity", "template_parity", False, "missing chat template or Ollama TEMPLATE")
    rendered = render_chat_template(chat_template, tokenizer_config)
    if rendered is None:
        return Check("B", "parity", "template_parity", False, "cannot render the tokenizer chat template (jinja2 missing or template error)")
    hf, ol = turn_markers(rendered), turn_markers(ollama_template)
    if not hf:
        return Check("B", "parity", "template_parity", False, "rendered chat template has no recognizable turn tokens")
    missing = sorted(hf - ol)
    if missing:
        return Check("B", "parity", "template_parity", False, f"turn tokens used in training but absent from the Ollama TEMPLATE: {', '.join(missing)}")
    return Check("B", "parity", "template_parity", True, f"same turn tokens: {', '.join(sorted(hf))}")


MetadataFetcher = Callable[[str, Path], dict[str, Any]]


def fetch_metadata(base: str, cache_dir: Path, *, hf_endpoint: str = "https://huggingface.co", transport: httpx.BaseTransport | None = None) -> dict[str, Any]:
    """config.json, tokenizer_config.json, tokenizer.json (and chat_template.jinja) from a local dir or the
    HF hub. Only these small files are fetched; they are cached under ``cache_dir`` for token counting."""
    local = Path(base).expanduser()
    names = ("config.json", "tokenizer_config.json", "tokenizer.json", "chat_template.jinja")
    if local.is_dir():
        src = local
    else:
        src = cache_dir / base.replace("/", "--")
        src.mkdir(parents=True, exist_ok=True)
        with httpx.Client(timeout=60.0, transport=transport, follow_redirects=True) as client:
            for name in names:
                if (src / name).exists():
                    continue
                resp = client.get(f"{hf_endpoint}/{base}/resolve/main/{name}")
                if resp.status_code == 200:
                    (src / name).write_bytes(resp.content)
                elif name in ("config.json", "tokenizer_config.json"):
                    raise OllamaAdminError(f"cannot fetch {name} for {base}: HTTP {resp.status_code}")
    config = json.loads((src / "config.json").read_text(encoding="utf-8"))
    tok_cfg_path = src / "tokenizer_config.json"
    tok_cfg = json.loads(tok_cfg_path.read_text(encoding="utf-8")) if tok_cfg_path.exists() else {}
    chat_template = tok_cfg.get("chat_template")
    if isinstance(chat_template, list):
        chat_template = next((t.get("template") for t in chat_template if t.get("name") == "default"), None)
    if not chat_template and (src / "chat_template.jinja").exists():
        chat_template = (src / "chat_template.jinja").read_text(encoding="utf-8")
    digest = hashlib.sha256()
    for name in ("config.json", "tokenizer_config.json"):
        if (src / name).exists():
            digest.update((src / name).read_bytes())
    return {"dir": str(src), "config": config, "tokenizer_config": tok_cfg, "chat_template": chat_template, "revision": digest.hexdigest()[:12]}


class CompatCache:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}

    @staticmethod
    def key(base: str, revision: str | None, mlx_lm: str | None, ollama: str | None) -> str:
        return f"{base}@{revision}|mlx_lm={mlx_lm}|ollama={ollama}"

    def get(self, key: str) -> dict[str, Any] | None:
        return self.data.get(key)

    def put(self, key: str, value: dict[str, Any]) -> None:
        self.data[key] = value
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.data, indent=2), encoding="utf-8")


class Preflight:
    def __init__(
        self,
        cfg: ModelsConfig,
        *,
        admin: OllamaAdmin,
        runner: Callable[..., Any] | None = None,
        env: Env | None = None,
        client_factory: Callable[[str], Any] | None = None,
        fetcher: MetadataFetcher | None = None,
        python: str = sys.executable,
    ) -> None:
        self.cfg = cfg
        self.admin = admin
        self.runner = runner or admin.runner
        self.env = env or Env()
        self.client_factory = client_factory
        self.fetcher = fetcher or (lambda base, cache: fetch_metadata(base, cache, hf_endpoint=cfg.train.hf_endpoint))
        self.python = python
        self.cache = CompatCache(cfg.data_path / "compat_cache.json")

    # ------------------------------------------------------------------ stages

    def stage_a(self, report: PreflightReport) -> None:
        env = self.env
        report.add(Check("A", "env", "apple_silicon", env.is_apple_silicon(), "MLX-LM trains on Apple Silicon only"))
        mlx_lm = env.package_version("mlx-lm")
        report.versions["mlx_lm"] = mlx_lm
        report.versions["mlx"] = env.package_version("mlx")
        report.add(Check("A", "mlx", "mlx_lm_installed", mlx_lm is not None, "" if mlx_lm else "pip install 'jarvis-oss[train]'"))
        try:
            version = self.admin.version()
            report.versions["ollama"] = version
            report.add(Check("A", "ollama", "ollama_reachable", True, version))
        except OllamaAdminError as exc:
            report.versions["ollama"] = None
            report.add(Check("A", "ollama", "ollama_reachable", False, str(exc)))
        cli = env.which("ollama")
        report.add(Check("A", "ollama", "ollama_cli", cli, "" if cli else "the ollama CLI is needed for ollama create"))
        free = env.free_disk_gb(self.cfg.data_path)
        report.add(Check("A", "env", "disk", free >= MIN_DISK_GB, f"{free:.0f} GB free, need ~{MIN_DISK_GB:.0f} GB (base + de-quantized fuse + import)"))
        ram = env.ram_gb()
        report.add(Check("A", "env", "ram", (ram or 0) >= MIN_RAM_GB, f"{ram} GB" if ram else "unknown RAM"))

    def stage_b(self, report: PreflightReport, meta: dict[str, Any]) -> None:
        tc = self.cfg.train
        config, tok_cfg = meta["config"], meta["tokenizer_config"]
        report.base_revision = meta.get("revision")
        model_type = str(config.get("model_type") or "")
        module = self.env.model_module(model_type) if model_type else None
        report.add(Check("B", "mlx", "model_type", module is not None, f"{model_type or '-'} " + ("implemented" if module else "has no mlx_lm.models implementation")))
        if module is not None:
            source = module.read_text(encoding="utf-8") if module.exists() else ""
            for key in tc.lora_keys:
                attr = key.rsplit(".", 1)[-1]
                found = re.search(rf"\b{re.escape(attr)}\b", source) is not None
                report.add(Check("B", "mlx", f"lora_target:{key}", found, "" if found else f"{attr} not found in {module.name}"))
        report.add(Check("B", "mlx", "chat_template", bool(meta.get("chat_template")), "" if meta.get("chat_template") else "tokenizer has no chat template"))

        archs = config.get("architectures") or []
        arch = str(archs[0]) if archs else ""
        report.architecture = arch
        version = parse_version(report.versions.get("ollama") or "")
        if arch in importable_archs(version):
            report.add(Check("B", "ollama", "architecture", True, f"{arch} importable by Ollama {report.versions.get('ollama')}"))
        elif tc.preflight == "full":
            report.add(Check("B", "ollama", "architecture", False, f"{arch or '-'} not on the static allowlist; requires the stage C import probe", blocking=False))
        else:
            report.add(Check("B", "ollama", "architecture", False, f"{arch or '-'} not on the static allowlist and preflight is metadata-only"))

        serving = tc.template or serving_template_model(report.base)
        template = parameters = None
        if serving and Path(serving).expanduser().is_file():
            template = Path(serving).expanduser().read_text(encoding="utf-8")
            report.add(Check("B", "ollama", "serving_template", True, f"from file {serving}"))
        elif serving:
            try:
                info = self.admin.show(serving)
                template, parameters = info.template, info.parameters
                report.base_family = info.family
                report.serving_model = serving
                report.add(Check("B", "ollama", "serving_template", bool(template), f"from {serving}" if template else f"{serving} has no TEMPLATE"))
            except OllamaAdminError:
                report.add(Check("B", "ollama", "serving_template", False, f"{serving} is not installed locally; run: ollama pull {serving}"))
        else:
            report.add(Check("B", "ollama", "serving_template", False, "no known Ollama TEMPLATE for this base; set models.train.template"))
        report.serving_template, report.serving_parameters = template, parameters

        parity = template_parity(meta.get("chat_template"), tok_cfg, template)
        if not parity.ok and tc.allow_template_mismatch:
            parity.blocking = False
            parity.detail += " (allowed by models.train.allow_template_mismatch)"
        report.add(parity)

    def stage_c(self, report: PreflightReport, meta: dict[str, Any], *, recheck: bool) -> None:
        key = CompatCache.key(report.base, report.base_revision, report.versions.get("mlx_lm"), report.versions.get("ollama"))
        cached = None if recheck else self.cache.get(key)
        if cached is not None:
            report.stage_c = "cached"
            report.add(*(Check(**c) for c in cached["checks"]))
        else:
            report.stage_c = "ran"
            checks = self._probe(report, meta)
            report.add(*checks)
            self.cache.put(key, {"at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "checks": [c.to_json() for c in checks]})
        probe_ok = all(c.ok for c in report.checks if c.stage == "C")
        for c in report.checks:
            if c.name == "architecture" and not c.ok and not c.blocking:
                c.ok, c.blocking = probe_ok, True
                c.detail += "; verified by the import probe" if probe_ok else "; the import probe failed"

    def _probe(self, report: PreflightReport, meta: dict[str, Any]) -> list[Check]:
        out: list[Check] = []
        work = Path(tempfile.mkdtemp(prefix="jarvis-probe-", dir=self._tmp_root()))
        try:
            data = work / "data"
            data.mkdir()
            sample = {"messages": [{"role": "user", "content": "ping"}, {"role": "assistant", "content": "{\"claims\": [], \"gaps_mentioned\": []}"}]}
            for split in ("train", "valid"):
                (data / f"{split}.jsonl").write_text((json.dumps(sample) + "\n") * 2, encoding="utf-8")
            adapters, fused = work / "adapters", work / "fused"
            train = self.runner(lora_command(self.python, report.base, data, adapters, self.cfg, iters=1, batch_size=1, num_layers=1))
            out.append(Check("C", "mlx", "probe_train", train.returncode == 0, _tail(train)))
            if train.returncode != 0:
                return out
            fuse = self.runner(fuse_command(self.python, report.base, adapters, fused))
            out.append(Check("C", "mlx", "probe_fuse", fuse.returncode == 0, _tail(fuse)))
            if fuse.returncode != 0:
                return out
            name = f"{FINETUNE_PREFIX}probe-{hashlib.sha256(work.name.encode()).hexdigest()[:8]}"
            modelfile = work / "Modelfile"
            modelfile.write_text(modelfile_text(fused, report.serving_template, report.serving_parameters, num_ctx=None), encoding="utf-8")
            try:
                self.admin.create(name, modelfile, quantize=self.cfg.train.quantize)
                out.append(Check("C", "ollama", "probe_create", True, name))
            except OllamaAdminError as exc:
                out.append(Check("C", "ollama", "probe_create", False, str(exc)))
                return out
            try:
                out.append(self._structured_smoke(name))
            finally:
                try:
                    self.admin.delete(name)
                except OllamaAdminError:
                    pass
            return out
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def _structured_smoke(self, model: str) -> Check:
        if self.client_factory is None:
            return Check("C", "ollama", "probe_structured", False, "no chat client available")
        client = self.client_factory(model)
        try:
            raw = client.chat_json(PROBE_MESSAGES, ANSWER_SCHEMA, name="jarvis_probe")
            ok = isinstance(raw, dict) and isinstance(raw.get("claims"), list)
            return Check("C", "ollama", "probe_structured", ok, "" if ok else "reply does not match ANSWER_SCHEMA")
        except LLMError as exc:
            return Check("C", "ollama", "probe_structured", False, str(exc))
        finally:
            close = getattr(client, "close", None)
            if close:
                close()

    def _tmp_root(self) -> str:
        root = self.cfg.data_path / "tmp"
        root.mkdir(parents=True, exist_ok=True)
        return str(root)

    # ------------------------------------------------------------------ entry point

    def run(self, base: str, *, recheck: bool = False) -> PreflightReport:
        report = PreflightReport(base)
        self.stage_a(report)
        try:
            meta = self.fetcher(base, self.cfg.data_path / "hf")
        except (OSError, ValueError, httpx.HTTPError, OllamaAdminError) as exc:
            report.add(Check("B", "mlx", "metadata", False, f"cannot read config/tokenizer for {base}: {exc}"))
            return report
        self.stage_b(report, meta)
        if self.cfg.train.preflight == "metadata":
            report.stage_c = "skipped"
            report.add(Check("C", "env", "stage_c_skipped", True, "models.train.preflight is metadata: the import probe did not run", blocking=False))
            return report
        if report.passed:
            self.stage_c(report, meta, recheck=recheck)
        return report


def _tail(proc: Any) -> str:
    text = ((getattr(proc, "stderr", "") or "") + (getattr(proc, "stdout", "") or "")).strip()
    return text[-300:]


def lora_command(python: str, base: str, data: Path, adapters: Path, cfg: ModelsConfig, *, iters: int | None = None, batch_size: int | None = None, num_layers: int | None = None, config_path: Path | None = None) -> list[str]:
    tc = cfg.train
    cmd = [
        python, "-m", "mlx_lm.lora",
        "--model", base,
        "--train",
        "--data", str(data),
        "--adapter-path", str(adapters),
        "--iters", str(iters if iters is not None else tc.iters),
        "--batch-size", str(batch_size if batch_size is not None else tc.batch_size),
        "--num-layers", str(num_layers if num_layers is not None else tc.num_layers),
        "--learning-rate", str(tc.learning_rate),
        "--max-seq-length", str(tc.max_seq_length),
    ]
    if config_path is not None:
        cmd += ["--config", str(config_path)]
    return cmd


def fuse_command(python: str, base: str, adapters: Path, fused: Path) -> list[str]:
    return [python, "-m", "mlx_lm.fuse", "--model", base, "--adapter-path", str(adapters), "--save-path", str(fused), "--de-quantize"]


def modelfile_text(fused: Path, template: str | None, parameters: str | None, *, num_ctx: int | None) -> str:
    lines = [f"FROM {fused}"]
    if template:
        lines.append(f'TEMPLATE """{template}"""')
    for line in (parameters or "").splitlines():
        line = line.strip()
        if line.startswith("stop"):
            lines.append(f"PARAMETER {line}")
    if num_ctx:
        lines.append(f"PARAMETER num_ctx {num_ctx}")
    return "\n".join(lines) + "\n"
