"""``jarvis-oss models ...``: status, recommend, pull, bench, use, dataset, train, promote, rollback, cycle, prune."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Callable

from jarvis_oss.config import models_settings, rag_settings
from jarvis_oss.graph.query import engine_for
from jarvis_oss.graph.store import InMemoryStore
from jarvis_oss.models import hardware
from jarvis_oss.models.bench import BENCH_ROLES, BenchResult, bench_model, format_table, load_result, rank, save_result
from jarvis_oss.models.catalog import recommend, spec_for
from jarvis_oss.models.config import ROLES, ModelsConfig
from jarvis_oss.models.context import TokenizerRequiredError, load_counter
from jarvis_oss.models.cycle import cycle
from jarvis_oss.models.dataset import DATASET_ROLES, build_dataset, export
from jarvis_oss.models.gate import compare
from jarvis_oss.models.ollama import OllamaAdmin, OllamaAdminError
from jarvis_oss.models.registry import Entry, Registry
from jarvis_oss.models.roles import IndependenceError, check_independence, effective_router, family_of, ollama_client, resolve_models
from jarvis_oss.models.traces import read_traces
from jarvis_oss.models.train import TRAIN_ROLES, Trainer
from jarvis_oss.rag.config import RagConfig
from jarvis_oss.rag.eval import load_yaml
from jarvis_oss.rag.llm import LLMError, LocalOnlyError

OpenFn = Callable[[argparse.Namespace], tuple[dict, dict, Any]]


class Ctx:
    """Everything a models command needs, opened once."""

    def __init__(self, args: argparse.Namespace, open_fn: OpenFn, fixture_dir: Path) -> None:
        self.args = args
        self.configs, _, self.store = open_fn(args)
        self.rag = RagConfig.from_dict(rag_settings(self.configs) if self.configs else {})
        raw = models_settings(self.configs) if self.configs else None
        self.models = ModelsConfig.from_dict(raw if raw is not None else {})
        self.models.enabled = True  # the models commands always talk to Ollama
        self.registry = Registry(self.models.registry_path)
        self.admin = OllamaAdmin(self.models.base_url, allow_remote=self.models.allow_remote, timeout=self.models.timeout)
        self.fixture_dir = fixture_dir
        self.now = None
        self._engine = None

    def engine(self):
        if self._engine is None:
            if getattr(self.args, "fixture", False):
                sys.path.insert(0, str(self.fixture_dir))
                from graph_fixtures import NOW, build_home  # noqa: PLC0415

                store = InMemoryStore()
                build_home(store)
                self._engine, self.now = engine_for(store), NOW
            else:
                self._engine = engine_for(self.store, prefer="memory" if getattr(self.args, "engine", "auto") == "memory" else None)
        return self._engine

    def client(self, model: str):
        return ollama_client(model, self.models, admin=self.admin, registry=self.registry)

    def golden(self) -> list[dict[str, Any]]:
        path = Path(getattr(self.args, "questions", None) or self.fixture_dir / "fixtures" / "rag" / "questions.yaml")
        return load_yaml(path) if path.exists() else []

    def adversarial(self) -> list[dict[str, Any]]:
        path = Path(getattr(self.args, "adversarial", None) or self.fixture_dir / "fixtures" / "rag" / "adversarial_answers.yaml")
        return load_yaml(path) if path.exists() else []

    def close(self) -> None:
        self.admin.close()
        self.store.close()


def _print_json(obj: Any) -> None:
    print(json.dumps(obj, indent=2, default=str))


# ---------------------------------------------------------------------- commands


def _status(ctx: Ctx) -> int:
    m = ctx.models
    ram = hardware.ram_gb()
    out: dict[str, Any] = {"base_url": m.base_url, "ram_gb": ram, "apple_silicon": hardware.is_apple_silicon()}
    try:
        out["ollama"] = ctx.admin.version()
        tags = {t.get("name"): t for t in ctx.admin.tags()}
        out["installed"] = sorted(tags)
        out["loaded"] = [p.get("name") for p in ctx.admin.ps()]
    except OllamaAdminError as exc:
        out["ollama"], tags = None, {}
        out["error"] = str(exc)
    models = resolve_models(m, ctx.rag, ctx.registry)
    roles: dict[str, Any] = {}
    for role, model in models.items():
        entry = ctx.registry.current(role)
        source = "registry" if entry else ("models.roles" if role in m.roles else "rag.llm.model")
        info = None
        try:
            info = ctx.admin.show(model) if out.get("ollama") else None
        except OllamaAdminError:
            pass
        try:
            check = load_counter(m.profile(model).tokenizer, family=info.family if info else None, settings=m.context, data_dir=m.data_path, model=model).kind
        except TokenizerRequiredError as exc:
            check = f"refused: {exc}"
        size = (tags.get(model) or {}).get("size")
        spec = spec_for(model)
        size_gb = size / 1024**3 if size else (spec.size_gb if spec else None)
        warn = hardware.fit_warning(model, size_gb, info.params_b if info else (spec.params_b if spec else None), m.profile(model).num_ctx_max or m.context.default_context_length, ram)
        roles[role] = {
            "model": model,
            "source": source,
            "installed": model in tags,
            "family": family_of(model, admin=ctx.admin if out.get("ollama") else None, registry=ctx.registry),
            "context_length": info.context_length if info else None,
            "context_check": check,
            "fit_warning": warn,
        }
    out["roles"] = roles
    mode, note = effective_router(ctx.rag, ctx.registry)
    out["router_mode"] = mode
    if note:
        out["router_note"] = note
    if ctx.rag.support.judge == "llm":
        try:
            warning = check_independence(models["answer"], models["judge"], m.judge.independence, lambda x: roles.get("answer" if x == models["answer"] else "judge", {}).get("family"))
            out["judge_independence"] = warning or f"ok ({m.judge.independence})"
        except IndependenceError as exc:
            out["judge_independence"] = f"REFUSED: {exc}"
    else:
        out["judge_independence"] = "judge off"
    if ctx.args.json:
        _print_json(out)
        return 0
    print(f"ollama: {out.get('ollama') or 'unreachable'}  ({m.base_url})  RAM: {ram} GB  apple silicon: {out['apple_silicon']}")
    if out.get("error"):
        print(f"  {out['error']}")
    for role, r in roles.items():
        flags = "" if r["installed"] else "  NOT INSTALLED (models pull)"
        print(f"  {role:7} {r['model']:28} [{r['source']}] family={r['family']} ctx={r['context_length']} count={r['context_check']}{flags}")
        if r["fit_warning"]:
            print(f"          warning: {r['fit_warning']}")
    print(f"router mode: {mode}" + (f"  ({note})" if note else ""))
    print(f"judge: {out['judge_independence']}")
    if out.get("loaded"):
        print(f"loaded: {', '.join(out['loaded'])}")
    return 0


def _recommend(ctx: Ctx) -> int:
    ram = hardware.ram_gb() or 16
    picks = recommend(ram)
    try:
        installed = ctx.admin.installed()
    except OllamaAdminError:
        installed = set()
    if ctx.args.json:
        _print_json({"ram_gb": ram, "roles": picks, "installed": sorted(installed & set(picks.values()))})
        return 0
    print(f"RAM {ram} GB ->")
    for role, model in picks.items():
        spec = spec_for(model)
        mark = "installed" if model in installed else f"ollama pull {model}"
        print(f"  {role:7} {model:24} ~{spec.size_gb if spec else '?'} GB  ({mark})")
    return 0


def _pull(ctx: Ctx) -> int:
    print(f"pulling {ctx.args.model} from the Ollama library ...")
    ctx.admin.pull(ctx.args.model)
    print("done")
    return 0


def _bench(ctx: Ctx) -> int:
    args, m = ctx.args, ctx.models
    role = args.role
    models = args.models or (m.candidates if role == "answer" and m.candidates else [resolve_models(m, ctx.rag, ctx.registry)[role]])
    engine = ctx.engine()
    questions = ctx.golden()
    if args.holdout:
        questions += load_yaml(Path(args.holdout) / "holdout_questions.yaml")
    adversarial = ctx.adversarial()
    judge_model = resolve_models(m, ctx.rag, ctx.registry)["judge"] if role == "answer" and ctx.rag.support.judge == "llm" else None
    results: list[BenchResult] = []
    for model in models:
        judge_client = None
        try:
            if judge_model:
                fam = lambda x: family_of(x, admin=ctx.admin, registry=ctx.registry)  # noqa: E731
                check_independence(model, judge_model, m.judge.independence, fam)
                judge_client = ctx.client(judge_model)
            res = bench_model(role, model, engine=engine, questions=questions, adversarial=adversarial, rag_cfg=ctx.rag,
                              client_factory=ctx.client, admin=ctx.admin, judge_client=judge_client, on_error=m.judge.on_error, now=ctx.now)
        except (IndependenceError, LLMError, OllamaAdminError, TokenizerRequiredError) as exc:
            res = BenchResult(role, model, {}, {}, revision=engine.revision(), questions=len(questions), error=str(exc))
        finally:
            if judge_client is not None:
                judge_client.close()
        save_result(m.data_path, res)
        results.append(res)
    if m.judge.independence == "off" and judge_model:
        print("warning: judge independence is off; the judge may share the answer model's errors", file=sys.stderr)
    if args.json:
        _print_json([r.to_json() for r in rank(results)])
    else:
        print(f"bench role={role} questions={len(questions)} revision={engine.revision()}")
        print(format_table(results))
    return 0


def _use(ctx: Ctx) -> int:
    entry = ctx.registry.use(ctx.args.role, ctx.args.model)
    print(f"{ctx.args.role} -> {entry.model} (registry: {ctx.registry.path})")
    return 0


def _dataset(ctx: Ctx) -> int:
    role = ctx.args.role
    teacher = ctx.client(ctx.models.train.teacher) if ctx.models.train.teacher and not ctx.args.no_teacher else None
    try:
        ds = build_dataset(role, ctx.engine(), traces=read_traces(ctx.models.traces_path), golden=ctx.golden(), teacher=teacher,
                           paraphrases=ctx.models.train.paraphrases if teacher else 0, holdout_pct=ctx.models.train.holdout_pct, now=ctx.now)
    finally:
        if teacher is not None:
            teacher.close()
    out = export(ds, Path(ctx.args.out) if ctx.args.out else ctx.models.data_path / "datasets")
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    if ctx.args.json:
        _print_json({"path": str(out), **manifest})
    else:
        print(f"{out}")
        print(f"  counts: {manifest['counts']}  golden excluded: {manifest['golden_excluded']}  dropped: {manifest['dropped']}")
    return 0


def _trainer(ctx: Ctx) -> Trainer:
    return Trainer(ctx.models, admin=ctx.admin, registry=ctx.registry, client_factory=ctx.client)


def _train(ctx: Ctx) -> int:
    args = ctx.args
    base = args.base or ctx.models.train.bases.get(args.role)
    if not base:
        print(f"error: pass --base or set models.train.bases.{args.role}", file=sys.stderr)
        return 2
    trainer = _trainer(ctx)
    if args.preflight_only:
        report = trainer.preflight(base, recheck=args.recheck)
        _print_json(report.to_json()) if args.json else print(report.format())
        return 0 if report.passed else 1
    dataset_dir = Path(args.dataset) if args.dataset else None
    if dataset_dir is None:
        ds = build_dataset(args.role, ctx.engine(), traces=read_traces(ctx.models.traces_path), golden=ctx.golden(),
                           holdout_pct=ctx.models.train.holdout_pct, now=ctx.now)
        dataset_dir = export(ds, ctx.models.data_path / "datasets")
    run = trainer.train(args.role, base, dataset_dir, recheck=args.recheck)
    if args.json:
        _print_json(run.to_json())
    else:
        if run.preflight is not None:
            print(run.preflight.format())
        print(f"train {args.role}: {run.status}" + (f"  model={run.model}" if run.model else "") + (f"  ({run.error})" if run.error else ""))
        if run.run_dir:
            print(f"  run dir: {run.run_dir}")
        if run.status == "ok":
            print(f"  next: jarvis-oss models bench --role {args.role} --models {run.model} <current>; then models promote {args.role} {run.model}")
    return 0 if run.status in ("ok", "preflight_only") else 1


def _promote(ctx: Ctx) -> int:
    args, m = ctx.args, ctx.models
    current_model = resolve_models(m, ctx.rag, ctx.registry)[args.role]
    cand = load_result(m.data_path, args.role, args.model)
    cur = load_result(m.data_path, args.role, current_model) if current_model != args.model else None
    if cand is None and not args.force:
        print(f"error: no bench result for {args.model}; run: jarvis-oss models bench --role {args.role} --models {args.model} {current_model}", file=sys.stderr)
        return 1
    if cur is None and current_model != args.model and not args.force:
        print(f"error: no bench result for the current {args.role} model {current_model}; bench both first", file=sys.stderr)
        return 1
    gate = compare(args.role, cand, cur, m.gate) if cand else None
    if gate is not None and not gate.passed and not args.force:
        print(f"gate FAILED for {args.model}:")
        for r in gate.reasons:
            print(f"  - {r}")
        return 1
    known = ctx.registry.find(args.model)
    entry = Entry(
        model=args.model,
        source="forced" if args.force and (gate is None or not gate.passed) else "promote",
        base=known.base if known else None,
        base_family=known.base_family if known else None,
        adapter=known.adapter if known else None,
        dataset_hash=known.dataset_hash if known else None,
        revision=cand.revision if cand else None,
        gate=gate.to_json() if gate else None,
        router_llm_first=bool(gate and gate.passed and gate.llm_first),
    )
    ctx.registry.promote(args.role, entry)
    print(f"{args.role} -> {args.model} ({entry.source})")
    if gate:
        for r in gate.reasons:
            print(f"  note: {r}")
    return 0


def _rollback(ctx: Ctx) -> int:
    entry = ctx.registry.rollback(ctx.args.role)
    if entry is None:
        print(f"no previous {ctx.args.role} model in the registry", file=sys.stderr)
        return 1
    print(f"{ctx.args.role} -> {entry.model} (rolled back)")
    return 0


def _cycle(ctx: Ctx) -> int:
    args = ctx.args
    result = cycle(
        args.role,
        engine=ctx.engine(),
        models_cfg=ctx.models,
        rag_cfg=ctx.rag,
        registry=ctx.registry,
        trainer=_trainer(ctx),
        client_factory=ctx.client,
        golden=ctx.golden(),
        adversarial=ctx.adversarial(),
        base=args.base,
        admin=ctx.admin,
        now=ctx.now,
        force=args.force,
    )
    if args.json:
        _print_json(result.to_json())
    else:
        print(f"cycle {args.role}: {result.status}  dataset={result.dataset_hash[:12] if result.dataset_hash else '-'}")
        for note in result.notes:
            print(f"  {note}")
        if result.gate:
            print(f"  gate: {'passed' if result.gate['passed'] else 'failed'}")
            for r in result.gate["reasons"]:
                print(f"    - {r}")
    return 0 if result.status in ("no_new_data", "promoted", "gate_failed") else 1


def _prune(ctx: Ctx) -> int:
    victims = ctx.registry.prunable(ctx.models.train.keep_models)
    if not victims:
        print("nothing to prune")
        return 0
    for model in victims:
        if ctx.args.yes:
            try:
                ctx.admin.delete(model)
                print(f"deleted {model}")
            except OllamaAdminError as exc:
                print(f"could not delete {model}: {exc}", file=sys.stderr)
        else:
            print(f"would delete {model}")
    if not ctx.args.yes:
        print("re-run with --yes to delete")
    return 0


ACTIONS = {
    "status": _status,
    "recommend": _recommend,
    "pull": _pull,
    "bench": _bench,
    "use": _use,
    "dataset": _dataset,
    "train": _train,
    "promote": _promote,
    "rollback": _rollback,
    "cycle": _cycle,
    "prune": _prune,
}


def add_models_parser(sub: Any, shared: argparse.ArgumentParser, *, open_fn: OpenFn, fixture_dir: Path, engine_help: str) -> None:
    models_cmd = sub.add_parser("models", parents=[shared], help="local models: roles, bench, training, promotion")
    msub = models_cmd.add_subparsers(dest="action", required=True)

    def add(name: str, help_text: str) -> argparse.ArgumentParser:
        p = msub.add_parser(name, parents=[shared], help=help_text)
        p.add_argument("--json", action="store_true")
        return p

    def graph_opts(p: argparse.ArgumentParser) -> None:
        p.add_argument("--fixture", action="store_true", help="use the test fixture home, not your graph")
        p.add_argument("--engine", choices=("auto", "memory"), default="auto", help=engine_help)
        p.add_argument("--questions", help="golden set YAML (default tests/fixtures/rag/questions.yaml)")

    add("status", "Ollama version, installed/loaded models, role map, RAM, fit warnings")
    add("recommend", "models suggested for this machine's RAM tier")
    p = add("pull", "pull a model from the Ollama library (explicit network step)")
    p.add_argument("model")
    p = add("bench", "rag eval per candidate: grounding, routing, latency, tokens/s, memory")
    p.add_argument("--role", choices=BENCH_ROLES, default="answer")
    p.add_argument("--models", nargs="+", help="models to bench (default: models.candidates or the current role model)")
    p.add_argument("--adversarial", help="adversarial answers YAML")
    p.add_argument("--holdout", help="dataset dir whose holdout_questions.yaml is added to the golden set")
    graph_opts(p)
    p = add("use", "set a role's model in the registry (your YAML is not edited)")
    p.add_argument("role", choices=ROLES)
    p.add_argument("model")
    p = add("dataset", "export training data")
    p.add_argument("export", choices=("export",))
    p.add_argument("--role", choices=DATASET_ROLES, default="answer")
    p.add_argument("--out", help="output root (default <models.data_dir>/datasets)")
    p.add_argument("--no-teacher", action="store_true", help="skip teacher paraphrases and teacher answers")
    graph_opts(p)
    p = add("train", "LoRA-train a role model with MLX-LM and import it into Ollama")
    p.add_argument("--role", choices=TRAIN_ROLES, required=True)
    p.add_argument("--base", help="HF repo or local dir (default models.train.bases.<role>)")
    p.add_argument("--dataset", help="exported dataset dir (default: export now)")
    p.add_argument("--preflight-only", action="store_true", help="run every preflight stage, print the report, do not train")
    p.add_argument("--recheck", action="store_true", help="ignore the compatibility cache")
    graph_opts(p)
    p = add("promote", "promote a benched model if it passes the gate against the current one")
    p.add_argument("role", choices=ROLES)
    p.add_argument("model")
    p.add_argument("--force", action="store_true", help="promote even without bench results or a passing gate (recorded as forced)")
    p = add("rollback", "restore the previous model for a role")
    p.add_argument("role", choices=ROLES)
    p = add("cycle", "export, train, bench, gate, and promote only on a pass; no-op when data is unchanged")
    p.add_argument("--role", choices=TRAIN_ROLES, required=True)
    p.add_argument("--base")
    p.add_argument("--force", action="store_true", help="run even if the dataset hash is unchanged")
    p.add_argument("--adversarial", help="adversarial answers YAML")
    graph_opts(p)
    p = add("prune", "delete superseded jarvis-* models beyond models.train.keep_models")
    p.add_argument("--yes", action="store_true")

    def run(args: argparse.Namespace) -> int:
        ctx = Ctx(args, open_fn, fixture_dir)
        try:
            return ACTIONS[args.action](ctx)
        except (LocalOnlyError, LLMError, OllamaAdminError, IndependenceError, TokenizerRequiredError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        finally:
            ctx.close()

    models_cmd.set_defaults(func=run)
