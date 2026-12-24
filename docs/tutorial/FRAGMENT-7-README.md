# Fragment 7 Tutorial: Local Models

Fragment 7 treats the LLM as **one swappable, measurable component**. The knowledge graph remains the system of record and `SupportChecker` remains the grounding gate. This tutorial walks through:

1. Checking your hardware and pulling local models in Ollama
2. Configuring per-role models (`router`, `answer`, `judge`)
3. Verifying context-window budgeting and reject-only judging
4. Benchmarking candidate models on your graph (or the test fixture)
5. Exporting training data, running the MLX-LM + Ollama preflight, fine-tuning a local LoRA, and promoting it only if it passes the gate

---

## Prerequisites

- **Python environment** set up from `oss/`:
  ```bash
  cd oss
  python -m venv .venv
  source .venv/bin/activate
  pip install -e ".[dev]"
  ```
- **Ollama** installed and running locally (`http://localhost:11434`):
  ```bash
  ollama --version
  ```
- **Optional extras:**
  - Exact tokenizer-based context counting (recommended):
    ```bash
    pip install -e ".[tokenizers]"
    ```
  - Local LoRA fine-tuning on Apple Silicon (M-series Mac, 16 GB+ RAM, 30 GB+ free disk):
    ```bash
    pip install -e ".[train]"
    ```

---

## Step 1: Inspect your machine and pull models

Start by checking Ollama connectivity, detected RAM, and recommended models for your hardware:

```bash
jarvis-oss models status
jarvis-oss models recommend
```

`models recommend` suggests a role map sized for your machine's RAM (for example: 16 GB -> `qwen3:4b` router + `qwen3:8b` answer; 24–32 GB -> `qwen3:14b` answer + `gemma3:12b` judge; 48 GB -> Mistral Small 24B; 64 GB -> Llama 3.3 70B). `models status` also warns when a model plus its KV cache would exceed ~70% of RAM.

Pull the models you want to use:

```bash
jarvis-oss models pull qwen3:4b
jarvis-oss models pull qwen3:8b
jarvis-oss models pull gemma3:12b
```

---

## Step 2: Configure `models:` in `config/sources.yaml`

Adding a `models:` block switches every role to Ollama's native `/api/chat` API (enabling `num_ctx`, `num_predict`, `think`, `keep_alive`, and `seed`). Without a `models:` section, Fragment 6 behavior (`rag.llm`, OpenAI-compatible) is unchanged.

```yaml
rag:
  router: rules+llm                 # rules | rules+llm | llm+rules
  support:
    judge: off                      # set to llm in Step 4 to enable the reject-only judge

models:
  base_url: http://localhost:11434
  keep_alive: 10m
  allow_remote: false               # keeps graph context on your local network
  roles:
    router: qwen3:4b                # small and fast
    answer: qwen3:8b                # quality
    judge: gemma3:12b               # different family from answer
  profiles:
    qwen3:8b: { num_ctx_max: 16384, think: false, tokenizer: Qwen/Qwen3-8B }
    qwen3:4b: { think: false }
  context:
    safety_factor: 1.25             # with a local tokenizer
    heuristic_safety_factor: 1.5    # ~3 chars/token estimate when no tokenizer is cached
    reply_tokens: 1024              # num_predict
    margin: 256
    require_tokenizer: false        # true: refuse a role with no local tokenizer
  judge:
    independence: different_family  # different_family | different_model | off
    on_error: keep                  # keep (deterministic verdict stands) | reject
  candidates: [qwen3:8b, qwen3:14b, gemma3:12b]
  traces:
    enabled: false                  # opt-in: writes graded traces to .jarvis/models/traces (0700)
```

Role resolution order is always:
1. CLI override (`ask --role-model answer=qwen3:14b`)
2. Registry (`.jarvis/models/registry.json`, written by `models use` and `models promote`)
3. `models.roles` in YAML
4. `rag.llm.model`

Your YAML file is never modified by CLI commands.

---

## Step 3: Ask a question and inspect the context budget

Run `ask` with `--explain` to see which models ran, how the context window was budgeted, and how every claim was checked:

```bash
jarvis-oss ask "What happens if Rahul's MacBook is stolen?" --explain
```

You can override a role for a single call without changing config or registry:

```bash
jarvis-oss ask "What happens if Rahul's MacBook is stolen?" \
  --role-model answer=gemma3:12b \
  --explain
```

### How context budgeting works

Before every call, `OllamaClient` computes:

```
required = ceil(prompt_tokens * safety_factor) + reply_tokens + margin
num_ctx  = required rounded up to 256, capped at min(context_length from /api/show, num_ctx_max)
```

- If a prompt does not fit, the evidence pack is shrunk through its own priority budget (so dropped items appear under `truncated` and "all/every" claims stay blocked). A prompt that cannot fit is **never sent**; the template answers instead.
- After the call, a reply that stops on `num_predict` (`done_reason: length`) or uses tokens within `margin` of `num_ctx` is treated as truncated (one retry on the original prompt, then template fallback). A low `prompt_eval_count` (due to prefix caching) is never taken as proof that a prompt fit.
- Look for `context: check=tokenizer|heuristic prompt=... required=... num_ctx=...` in `--explain` (or in `--json`).

---

## Step 4: Enable the reject-only judge

Set `rag.support.judge: llm` in `config/sources.yaml` to add an entailment pass on top of `SupportChecker`.

Key invariants:
- **`SupportChecker` is authoritative.** Claims that fail deterministic checks never reach the judge; the judge can only flip a deterministically supported fact claim from `supported` to `unsupported` (`judge_rejected`). It can never rescue a failed claim.
- **Family independence.** With `models.judge.independence: different_family` (the default), the judge and answer models must come from different families as reported by Ollama `/api/show`—or, for a `jarvis-*` fine-tune, from the `base_family` recorded in the registry. A Qwen fine-tune judged by Qwen is refused.
- **Error handling.** If the judge times out or returns malformed JSON, it is recorded as `judge_error`. With `on_error: keep` (default), the deterministic verdict stands; with `on_error: reject`, the claim is rejected.

---

## Step 5: Benchmark candidate models

Use `models bench` to compare candidates per role. Add `--fixture` to run against the built-in home fixture instead of your live graph.

### Answer role
Measures deterministic support rate, citation validity, fallback rate, repair rate, wording violations, latency (p50/p95), throughput (`tok/s`), and memory (`ollama ps`):

```bash
jarvis-oss models bench --role answer --models qwen3:8b gemma3:12b --fixture
```

### Router role
Measures routing and entity-linking accuracy with `router_mode=llm-only` (no rule fallback), alongside the rules router baseline:

```bash
jarvis-oss models bench --role router --models qwen3:4b qwen3:8b --fixture
```

You can also run the same router eval directly through `rag eval`:

```bash
jarvis-oss rag eval --fixture --router llm-only
```

### Judge role
Measures how many adversarial (cited-but-unsupported) claims the judge rejects, and how many supported template claims it falsely rejects:

```bash
jarvis-oss models bench --role judge --models gemma3:12b --fixture
```

Results are saved under `.jarvis/models/bench/<role>/<model>.json` with the graph revision and question count.

---

## Step 6: Switch and roll back models

Pin a model for any role in the registry:

```bash
jarvis-oss models use answer qwen3:8b
jarvis-oss models use router qwen3:4b
jarvis-oss models use judge gemma3:12b
```

Check the active registry state:

```bash
jarvis-oss models status
```

Roll back a role to its previous model at any time:

```bash
jarvis-oss models rollback answer
```

---

## Step 7: Fine-tune locally with MLX-LM and gate promotion

Fragment 7 includes a local LoRA training loop for the `router` and `answer` roles on Apple Silicon. A fine-tune is only promoted if it beats (or matches without regression) the current model in `models bench`.

### 7.1 Export training data

```bash
jarvis-oss models dataset export --role router --fixture
```

This writes a content-addressed directory under `.jarvis/models/datasets/<role>/<hash12>/` containing:
- `train.jsonl`, `valid.jsonl`, `test.jsonl` (MLX-LM chat JSONL)
- `dpo/train.jsonl` (for `answer`, when graded traces with repaired attempts exist)
- `holdout_questions.yaml` (questions from held-out entities and held-out templates)
- `manifest.json` (dataset hash, graph revision, split counts, golden exclusions, drops)

Leak control: splits are partitioned by subject entity hash and by template (the last template of each kind is held out), and golden questions are never included in training.

To collect real traces from `ask` over time, set `models.traces.enabled: true` in `config/sources.yaml` (stored in `.jarvis/models/traces/` with mode `0700` / `0600`).

### 7.2 Run preflight before training

MLX-LM trainability and Ollama importability are **separate requirements**, checked separately in three stages (cheapest first):

- **Stage A (environment, free):** Apple Silicon, `mlx_lm` installed, Ollama server & CLI reachable, disk >= 30 GB, RAM >= 16 GB.
- **Stage B (metadata, a few KB):**
  - *MLX side:* `model_type` implemented in installed `mlx_lm`, LoRA target layers present, chat template present.
  - *Ollama side:* architecture importable by your Ollama version, serving `TEMPLATE` known.
  - *Parity:* training chat template and Ollama `TEMPLATE` share the same turn tokens.
- **Stage C (smoke probe, downloads weights):** 1-iteration LoRA + `--de-quantize` fuse + `ollama create` + one structured `/api/chat` call. Cached per `(base revision, mlx_lm version, Ollama version)`.

Verify compatibility without running training:

```bash
jarvis-oss models train --role router --preflight-only
```

Use `--recheck` to bypass the Stage C compatibility cache after upgrading `mlx-lm` or Ollama.

### 7.3 Train, fuse, and import into Ollama

Configure base repos in `config/sources.yaml` (or pass `--base`):

```yaml
models:
  train:
    bases:
      router: mlx-community/Llama-3.2-3B-Instruct-4bit
      answer: mlx-community/Llama-3.1-8B-Instruct-4bit
    preflight: full
    rank: 8
    iters: 600
    learning_rate: 1.0e-5
    batch_size: 4
    max_seq_length: 4096
    quantize: q4_K_M
```

Run training:

```bash
jarvis-oss models train --role router --fixture
```

This runs `mlx_lm.lora`, fuses with `mlx_lm.fuse --de-quantize`, generates a `Modelfile` using the serving library model's `TEMPLATE` and stop parameters, imports `jarvis-router:<stamp>` via `ollama create --quantize q4_K_M`, and runs a post-import schema smoke test on a held-out example. Training **never** promotes automatically.

### 7.4 Benchmark and promote through the gate

Bench the candidate against the current model on the same graph revision and question set (including the dataset's holdout questions):

```bash
jarvis-oss models bench --role router \
  --models jarvis-router:<stamp> qwen3:4b \
  --holdout .jarvis/models/datasets/router/<hash12> \
  --fixture

jarvis-oss models promote router jarvis-router:<stamp>
```

What the promotion gate enforces:
- **Both bench results** must share the same graph revision and question count.
- **Answer role:** `support_rate_deterministic` and `citation_validity` no lower; `fallback_rate` and `wording_violations` no higher; zero `basis_upgrade` claims; p95 latency within `gate.latency_slack` (default 25%). The judge can block a promotion if `gate.judge_reject_max` is set, but can never make a candidate pass.
- **Router role:** `routing_accuracy` and `linking_accuracy` no lower. If routing accuracy beats the rules baseline by at least `gate.router_min_gain` (default 5%) without losing linking accuracy, `rag.router: llm+rules` is unlocked for that promoted router.

### 7.5 Run the full cycle in one command

`models cycle` chains export -> train -> bench -> gate -> promote:

```bash
jarvis-oss models cycle --role router --fixture
```

If the dataset hash has not changed since the last recorded run for that role, `models cycle` is a no-op (pass `--force` to override).

### 7.6 Prune old fine-tunes

Preview and delete superseded `jarvis-*` models beyond `models.train.keep_models`:

```bash
jarvis-oss models prune          # dry run
jarvis-oss models prune --yes    # deletes from Ollama
```

---

## Optional: Weekly scheduling with `launchd`

Nothing in Fragment 7 runs in the background. To run `models cycle` weekly on macOS, add a `launchd` plist:

```xml
<!-- ~/Library/LaunchAgents/com.jarvis.models-cycle.plist -->
<plist version="1.0"><dict>
  <key>Label</key><string>com.jarvis.models-cycle</string>
  <key>ProgramArguments</key><array>
    <string>/path/to/jarvis/oss/.venv/bin/jarvis-oss</string><string>models</string><string>cycle</string>
    <string>--role</string><string>router</string><string>--config</string><string>/path/to/jarvis/oss/config/sources.yaml</string>
  </array>
  <key>WorkingDirectory</key><string>/path/to/jarvis/oss</string>
  <key>StartCalendarInterval</key><dict><key>Weekday</key><integer>0</integer><key>Hour</key><integer>3</integer></dict>
</dict></plist>
```

---

## Troubleshooting

- **`IndependenceError` on `ask` or `rag eval`:** Your `answer` and `judge` models are from the same family (or a fine-tune's `base_family` matches the judge). Pick a judge from another family (e.g. `gemma3:12b` for a `qwen3` answer model), or change `models.judge.independence`.
- **`TokenizerRequiredError`:** `models.context.require_tokenizer` is `true`, and either the `tokenizers` extra is not installed (`pip install -e ".[tokenizers]"`) or the profile's `tokenizer` is not cached locally.
- **Preflight fails on Stage B (`serving_template`):** Pull the matching Ollama library model (e.g. `ollama pull llama3.2:3b`) or set `models.train.template` to a local template file.
- **Preflight fails on Stage B (`architecture`):** Ollama imports Llama, Mistral, Mixtral, Gemma, Gemma 2, and Phi-3 out of the box (Gemma 3 from Ollama 0.6). Other architectures (including Qwen) require `models.train.preflight: full` so Stage C can verify the actual `ollama create` import for your exact `mlx-lm` and Ollama versions.
- **`rag.router: llm+rules` falls back to `rules+llm`:** `llm+rules` activates only after a router model passes the router gate with at least `gate.router_min_gain` over the rules baseline.
