# Fragment 6 Tutorial: Grounded RAG Layer (`jarvis-oss`)

Fragment 6 answers **"explain it to me."**

In Fragments 1–5 you built a knowledge graph of your assets, network visibility, identities, automations, datasets, and backups, and queried it with structured commands like `jarvis-oss impact`. Fragment 6 sits on top of that graph so you can ask plain-language questions — such as _"What happens if Rahul's MacBook is stolen?"_ — and get an explanation where **the graph decides what is affected** and **a local model only explains the evidence**, with every claim cited and checked before it is shown.

---

## How it works

```
question
   │
   ▼
intent router (rules; optional LLM JSON router)
   │  impact: stolen | compromised | account_takeover
   │  footprint | neighbors | paths | lookup
   ▼
entity linker (exact → token → prefix; possessives through the graph)
   │  ambiguous → lists candidates, never guesses
   ▼
retrieve (Fragment 5 impact() / neighbors / paths / footprint)
   │  read-only; graph revision never changes
   ▼
context pack
   │  [E1..En] evidence items: basis (verified / derived / inferred),
   │           proof path, and structured evidence frame
   │  [G1..Gn] gaps: what the graph cannot tell
   ▼
local model (OpenAI-compatible; Ollama by default) → JSON claims with cites
   │
   ▼
citation validity  ──►  claim support  ──►  drop / 1 repair / template fallback
   │
   ▼
answer rendered from supported claims only
```

---

## Prerequisites

From the `oss/` directory:

```bash
cd oss
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

You do **not** need a local LLM to follow Steps 1–4 and Step 6 (`--no-llm` uses a deterministic template answerer). For Step 5 (live model explanations), install [Ollama](https://ollama.com) (or any OpenAI-compatible local server such as vLLM or LM Studio) and pull a model:

```bash
ollama pull qwen3:8b
```

---

## Step 1: Configure `sources.yaml`

Copy the example config if you have not already:

```bash
cp config/sources.example.yaml config/sources.yaml
```

Open `config/sources.yaml` and review the `rag:` section:

```yaml
rag:
  llm:
    base_url: http://localhost:11434/v1   # Ollama; vLLM and LM Studio also work
    model: qwen3:8b
    api_key: ${JARVIS_LLM_API_KEY}        # optional; Ollama ignores it
    timeout: 120                          # seconds
    allow_remote: false                   # refuse non-local/non-private endpoints
  max_context_tokens: 3000                # budget; truncated items are tracked as dropped
  router: rules                           # rules | rules+llm
  backup_fresh_days: 7
  support:
    judge: "off"                          # off | llm (extra pass; can only reject)
    max_drop_ratio: 0.2                   # above this share dropped -> 1 repair -> fallback
```

### The local-only guard

By default, graph context never leaves your machine or LAN. `rag.llm.base_url` must resolve to loopback (`localhost`, `127.0.0.1`, `::1`), a private or link-local IP, a single-label hostname (such as `ollama`), or a `.local` / `.lan` / `.home` / `.internal` / `.home.arpa` / `.localdomain` name. Any public URL (like `https://api.openai.com/v1`) is refused with an error unless you explicitly set `allow_remote: true`.

---

## Step 2: Populate a graph

If you already have a graph in `.jarvis/graph.json` (or Neo4j / Memgraph), skip to Step 3. Otherwise, ingest the bundled fixture sources to build one:

```bash
jarvis-oss discover --config config/sources.yaml --source nmap
jarvis-oss observe --config config/sources.yaml --source zeek
jarvis-oss identify --config config/sources.yaml --source keycloak
jarvis-oss data --config config/sources.yaml --all
```

Verify what is in your graph:

```bash
jarvis-oss graph stats --config config/sources.yaml
jarvis-oss list --config config/sources.yaml
jarvis-oss people --config config/sources.yaml
```

> **Tip:** To experiment against the richer multi-source fixture home (with Rahul's MacBook, Conflict Laptop, NAS, Keycloak, Synology shares, and restic backups) without touching your own graph, use `jarvis-oss rag eval --fixture --no-llm` in Step 6.

---

## Step 3: Ask your first question (no LLM required)

Start with `--no-llm`. This runs the full routing, entity linking, graph retrieval, context packing, and claim-support pipeline, then renders the answer from deterministic template claims:

```bash
jarvis-oss ask "What happens if Rahul's MacBook is stolen?" --no-llm --config config/sources.yaml
```

You will see structured sections (`Devices`, `Accounts`, `Data`, `Backups`), a `What the graph cannot tell` section (`[G1..G5]`), `Recommended actions`, and an evidence summary line (`Evidence: 2 verified, 1 derived, 8 inferred`).

### Ambiguity is never guessed

If Rahul owns two laptops (`macbook-pro.local` and `Conflict Laptop`), asking about "Rahul's laptop" will **not** pick one at random:

```bash
jarvis-oss ask "What happens if Rahul's laptop is stolen?" --no-llm --config config/sources.yaml
```

```text
2 of Rahul Khanna's items match 'laptop'
  - Asset|asset-...  macbook-pro.local  (matched "rahul's laptop" by possessive)
  - Asset|asset-...  Conflict Laptop    (matched "rahul's laptop" by possessive)
Ask again naming one of these, or run: jarvis-oss rag context <key> --scenario <scenario>
```

The command exits with code `1` and never calls the model.

### Other question shapes

The rule router handles five query shapes out of the box:

| Question | Routed as |
| --- | --- |
| `"What happens if Rahul's MacBook is stolen?"` | `impact` (`stolen`) |
| `"What if home-nas is compromised?"` | `impact` (`compromised`) |
| `"What if Rahul's NAS account is taken over?"` | `impact` (`account_takeover`) |
| `"What can Rahul access?"` / `"Which accounts does Rahul have?"` | `footprint` |
| `"Show me what is connected to the finance share"` | `neighbors` |
| `"How is keycloak:home:kc-u-1 connected to finance?"` | `paths` |
| `"Who can access finance?"` | `lookup` |

If you set `rag.router: rules+llm`, questions that miss the rule router are classified by the model into a strict JSON schema (and any entity mention the model invents that isn't in the question is rejected).

---

## Step 4: Inspect the context pack

To see the exact prompt the model receives — without calling a model — pass `--context-only`:

```bash
jarvis-oss ask "What happens if Rahul's MacBook is stolen?" --context-only --config config/sources.yaml
```

Or bypass routing completely for a known node key with `jarvis-oss rag context`:

```bash
jarvis-oss rag context synology:home-nas:rahul --scenario account_takeover --config config/sources.yaml
jarvis-oss rag context email:rahul@example.com --config config/sources.yaml
jarvis-oss rag context synology:home-nas:rahul --scenario account_takeover --json --config config/sources.yaml
```

Each evidence item in the pack has:
- **ID & basis** (`[E1] verified`, `[E3] derived`, `[E4] inferred`): the basis is fixed by Fragment 5 and may not be upgraded.
- **Proof path**: the exact relationship hops, evidence tags, source, and timestamps.
- **Evidence frame**: the entities, relations, qualifiers (dates, encryption, public, MFA factor, backup freshness), and explicit negatives (`not_encrypted`, `no_backup`, `backup_failed`, etc.) used by the support checker.
- **Gaps** (`[G1..Gn]`): explicit statements of what the graph never stores (session tokens, passwords, disk encryption, file contents, uningested sources).

If the pack exceeds `max_context_tokens`, lower-priority items are dropped, their IDs are recorded under `dropped`, and the prompt warns the model not to claim completeness in truncated sections.

---

## Step 5: Run with a local model and inspect claim checking

With Ollama running locally, drop `--no-llm` and add `--explain`:

```bash
jarvis-oss ask "What happens if Rahul's MacBook is stolen?" --explain --config config/sources.yaml
```

You can also override the model or filter evidence classes:

```bash
jarvis-oss ask "What happens if Rahul's MacBook is stolen?" --model qwen3:8b --basis verified --basis derived
jarvis-oss ask "What happens if Rahul's MacBook is stolen?" --include-stale --json
```

### Citation validity vs. claim support

A model can cite a real evidence ID (`[E6]`) and still write something `[E6]` does not support. Fragment 6 therefore checks every claim twice and reports both metrics separately:

1. **Citation validity** — Do all cited IDs exist in the context pack? (Missing, unknown, or budget-truncated IDs fail here with `invalid_citation`.)
2. **Claim support** — Do the cited evidence frames actually entail the claim? Deterministic checks verify:
   - **Entities**: declared subject/object resolve inside the cited frames; no foreign entities appear in the text.
   - **Relations**: relationship phrases in the text ("has access", "is backed up", "hosted on") are licensed by a relationship on the cited path.
   - **Qualifiers**: dates, relative times, counts, `encrypted`, `public`, MFA factor family (e.g. OTP/TOTP vs. passkey/WebAuthn), `recoverable`, `failed`, `disabled`, and `stale` must match the frame.
   - **Negations**: claims like "no backup" or "not encrypted" require an explicit negative in the frame.
   - **Quantifiers**: "all", "every", "only" require an untruncated section with every counted item cited (unless the cited evidence itself uses that word).
   - **Composition**: multi-hop claims must be backed by one cited chain, not stitched from unrelated items.
   - **Basis wording**: wording must match the weakest cited basis — inferred items must say "potentially exposed" / "possibly accessible", "has access" is verified-only, and "compromised credential" is never allowed (`basis_upgrade`, `basis_downgrade`, `forbidden_wording`).
   - **Optional LLM judge** (`support.judge: llm`): an extra entailment pass that can only reject, never rescue.

### Drop, repair, and fallback policy

- Any unsupported or invalid claim is **dropped** and never rendered.
- If a required section loses all claims, more than `max_drop_ratio` (default 20%) of claims are dropped, or any claim triggers `basis_upgrade`, Fragment 6 runs **one repair round** showing the model which checks failed.
- If the repair round still fails — or if the local model is unreachable — Fragment 6 falls back to the deterministic template answer and records `grounding: fallback`.

`--explain` prints the grounding summary and each claim's verdict for every round:

```text
grounding: partial  claims=24  citation_valid=24  supported=23  rounds=1  model=qwen3:8b  revision=0
model round 1:
  [supported] cites=E4 (valid) keycloak:home:kc-u-1 is potentially exposed: ...
  [unsupported] cites=E6 (valid) Rahul has access to finance  failed: basis_upgrade
```

---

## Step 6: Measure grounding with `rag eval`

`jarvis-oss rag eval` runs a golden question set (`tests/fixtures/rag/questions.yaml`) and a suite of adversarial answers (`tests/fixtures/rag/adversarial_answers.yaml`, where every citation is valid but every claim overreaches in one specific way).

Run it against the bundled fixture home with the template answerer:

```bash
jarvis-oss rag eval --fixture --no-llm --config config/sources.yaml
```

Sample output:

```text
questions: 19
routing_accuracy: 1.0
linking_accuracy: 1.0
answers: 15
citation_validity: 1.0
support_rate: 1.0
unsupported_by_check: {}
wording_violations: 0
fallback_rate: 0.0
adversarial caught: 12/12
```

Now drop `--no-llm` to benchmark your local model (this is the measurement hook for Fragment 7 model selection and tuning):

```bash
jarvis-oss rag eval --fixture --model qwen3:8b --config config/sources.yaml
jarvis-oss rag eval --fixture --model qwen3:8b --json --config config/sources.yaml > eval-qwen3.json
```

You can also pass your own YAML files with `--questions path/to/questions.yaml` and `--adversarial path/to/adversarial.yaml`, or omit `--fixture` to evaluate against your live graph.

---

## Step 7: Python API and framework adapters

### Core Python API (no framework dependencies)

```python
from jarvis_oss.graph.persist import FileGraphStore
from jarvis_oss.rag import RagConfig, ask

store = FileGraphStore.open(".jarvis/graph.json")
cfg = RagConfig.from_dict({"llm": {"model": "qwen3:8b"}})

answer = ask("What happens if Rahul's MacBook is stolen?", store, cfg=cfg, no_llm=True)
print(answer.text)
print(answer.grounding.to_json())
```

### Optional framework adapters

Install whichever framework extra you use (or `[rag-all]` for all three):

```bash
pip install 'jarvis-oss[langchain]'
pip install 'jarvis-oss[llamaindex]'
pip install 'jarvis-oss[haystack]'
```

Each adapter returns one document per evidence item or gap, preserving `id`, `basis`, `section`, `category`, and `revision` in the metadata. An ambiguous or unknown subject returns a single `kind: unresolved` document listing the candidates.

**LangChain** (`BaseRetriever`):

```python
from jarvis_oss.rag.adapters.langchain import JarvisGraphRetriever

retriever = JarvisGraphRetriever(store=store)
docs = retriever.invoke("What happens if Rahul's MacBook is stolen?")
for doc in docs:
    print(doc.metadata["id"], doc.metadata["basis"], doc.page_content.splitlines()[0])
```

**LlamaIndex** (`BaseRetriever`):

```python
from jarvis_oss.rag.adapters.llamaindex import JarvisGraphRetriever

retriever = JarvisGraphRetriever(store)
nodes = retriever.retrieve("What can Rahul access?")
for n in nodes:
    print(n.node.node_id, n.node.metadata["basis"])
```

**Haystack 2** (`@component`):

```python
from haystack import Pipeline
from jarvis_oss.rag.adapters.haystack import JarvisGraphRetriever

pipeline = Pipeline()
pipeline.add_component("jarvis", JarvisGraphRetriever(store=store))
result = pipeline.run({"jarvis": {"query": "What happens if Rahul's MacBook is stolen?"}})
docs = result["jarvis"]["documents"]
```

> **Note:** Framework adapters handle retrieval only. Claim support checking and the repair/fallback policy run inside `ask()`.

---

## CLI quick reference

| Command | Purpose |
| --- | --- |
| `jarvis-oss ask "<question>"` | Ask the graph using the configured local model |
| `jarvis-oss ask "<question>" --no-llm` | Deterministic template answer (no model call) |
| `jarvis-oss ask "<question>" --context-only` | Print the context pack that would be sent to the model |
| `jarvis-oss ask "<question>" --explain` | Print the answer plus per-claim citation and support verdicts |
| `jarvis-oss ask "<question>" --json` | Full JSON output: answer, grounding, claims, attempts, pack |
| `jarvis-oss ask "<question>" --basis verified` | Restrict findings to one or more bases (`verified`, `derived`, `inferred`) |
| `jarvis-oss rag context <key> [--scenario S]` | Build a context pack for a known key with no routing |
| `jarvis-oss rag eval [--fixture] [--no-llm]` | Measure routing, linking, citation validity, and claim support |

---

## Running the Fragment 6 tests

```bash
pytest tests/test_rag_intent.py tests/test_rag_linker.py tests/test_rag_context.py tests/test_rag_support.py tests/test_rag_ask.py tests/test_rag_adapters.py
```

All model calls in the test suite are mocked via `httpx.MockTransport`. Adapter tests skip automatically unless the corresponding extra is installed (`pip install -e ".[dev,rag-all]"`).
