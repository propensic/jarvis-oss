# Fragment 5 Tutorial: Knowledge Graph

Fragment 5 unifies JARVIS into a single ontology across five domains, adds the **Data** domain (stores, datasets, share ACLs, and backup jobs), makes the graph database the authoritative system of record across **Neo4j** and **Memgraph**, and adds **impact analysis** with proof paths.

> **Question Fragment 5 answers:** _If this device is stolen, compromised, or this account is taken over, what people, data, backups, and automations are affected — and how do we know?_

---

## 1. Prerequisites and setup

From `jarvis/oss`:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
cp config/sources.example.yaml config/sources.yaml
```

Pick a graph backend in `config/sources.yaml`:

- **Memory (`graph.json`)** — works out of the box with no Docker required. Uses an advisory file lock and revision check so concurrent CLI runs never interleave.
- **Neo4j 5** (Bolt on `localhost:7687`):
  ```bash
  export NEO4J_PASSWORD=jarvis-dev
  docker compose up -d
  ```
  Set `graph.backend: neo4j` in `config/sources.yaml`.
- **Memgraph 2.x** (Bolt on `localhost:7688`):
  ```bash
  docker compose --profile memgraph up -d memgraph
  ```
  Set `graph.backend: memgraph` and `uri: bolt://localhost:7688` (with `user: ""`) in `config/sources.yaml`.

> **Note:** Both Neo4j and Memgraph run through one Cypher dialect layer (`graph/dialect.py`). On Neo4j and Memgraph, JARVIS maintains a validated local cache (`cache_path: .jarvis/cache`) and hydrates only deltas since the last revision.

---

## 2. Build a cross-domain graph from fixtures

`config/sources.example.yaml` ships with recorded fixtures for every domain, including Synology DSM (`tests/fixtures/data/synology_dump.json`) and restic (`tests/fixtures/data/restic_snapshots.json`). No live NAS, IdP, or scanner is required.

Run the ingestion commands in order so identities and devices exist before data joins run:

```bash
jarvis-oss discover --config config/sources.yaml --all
jarvis-oss observe --config config/sources.yaml --source zeek
jarvis-oss identify --config config/sources.yaml --all
jarvis-oss automation --config config/sources.yaml --source homeassistant --history
jarvis-oss data --config config/sources.yaml --all
```

Expected output from `jarvis-oss data --all`:

```text
synology: 3 store(s), 4 dataset(s), 2 backup job(s), 5 account(s)
restic: 1 store(s), 0 dataset(s), 2 backup job(s), 0 account(s)
datasets in graph: 4
```

What just happened:
- **Synology** emitted a host observation for `nas.local` (merged with Nmap by MAC/IP), two local volumes (`Volume 1`, `usbshare1`), one remote target (`Synology C2 Storage`), four shared folders (`photos`, `finance`, `public`, `restic`), five local NAS accounts, and two Hyper Backup tasks.
- **restic** grouped `restic snapshots --json` by `(hostname, paths)` into backup jobs writing to `sftp:nas.local:/volume1/restic`.
- **Joins are conservative:**
  - `sftp:nas.local:/volume1/restic` is linked to `nas.local` by exact hostname (`derived:exact_hostname`).
  - `macbook-pro.local:/Users/rahul` backs up `macbook-pro.local` (`derived:exact_hostname`). The near-miss host `macbook-pro` creates **no** `BACKS_UP` edge.
  - NAS user emails are free text (`email_join: verified_only`), so `synology:home-nas:rahul` joins `email:rahul@example.com` only because Keycloak already verified that email. `priya` and `olduser` stay on their own account-scoped Person nodes.

---

## 3. Inspect datasets, backups, and DataScore

List all datasets and backup jobs:

```bash
jarvis-oss datasets --config config/sources.yaml
jarvis-oss backups --config config/sources.yaml
```

You will see:
- `finance` marked `[encrypted]` with 2 accounts (`rahul` and disabled `olduser`; `priya`'s deny rule grants nothing).
- `public` marked `[public]` (guest grant).
- `photos-to-c2` `[fresh]` vs `finance-to-usb` `status=failed [NOT fresh]`.
- `macbook-pro.local:/Users/rahul` `[fresh] covers=macbook-pro.local` vs `macbook-pro:/etc/homeassistant,...` `[NOT fresh] covers=-`.

Inspect the NAS asset and Rahul's person view:

```bash
NAS=$(jarvis-oss list --config config/sources.yaml | grep -m1 "nas.local" | cut -f1)
jarvis-oss asset "$NAS" --config config/sources.yaml
jarvis-oss person email:rahul@example.com --config config/sources.yaml
```

In the asset tree, look for the **Data** section and **Data Score**:

```text
  Data:
    - Store: sftp:nas.local:/volume1/restic (repository encrypted, restic)
    - Store: Volume 1 (volume, synology)
    - Store: usbshare1 (volume, synology)
    - Datasets:
      - finance [encrypted] accounts_with_access=2
        backup: finance-to-usb (synology) status=failed last_success=... [NOT fresh]
      - photos accounts_with_access=2
        backup: photos-to-c2 (synology) status=ok last_success=... [fresh]
      - public [public] accounts_with_access=0
      - restic accounts_with_access=1
  Data Score: 60 (stale_backup, backup_colocated, public_share, orphan_share_access)
```

`DataScore` is independent of `RiskScore`, `SentinelScore`, `IdentityScore`, and `AutomationScore`:

| Reason | Points | Trigger |
| --- | --- | --- |
| `no_backup` | +25 | Owned endpoint/server with no live backup job covering it |
| `stale_backup` | +20 | Newest job for a covered target has no success within 7 days |
| `backup_colocated` | +15 | A job writes to a store hosted on the same asset (e.g. `finance-to-usb` → `usbshare1`) |
| `public_share` | +15 | A hosted dataset grants guest access |
| `orphan_share_access` | +10 | A disabled or unowned account can read/write a hosted dataset |

In `jarvis-oss person email:rahul@example.com`, the **Share access** section shows both direct grants (`finance (read/write)`) and group grants (`photos (read) ... via group synology:home-nas:family`).

---

## 4. Run impact analysis

`jarvis-oss impact` supports three scenarios:
- `stolen` (asset uid)
- `compromised` (asset uid)
- `account_takeover` (account key)

Every finding is classified by its **weakest link** along the proof path:
1. **Verified relationships** — every hop is `asserted`, live, and through an active account. Only these may say `"has access"` or `"is backed up"`.
2. **Derived links** — at least one hop is `derived:*` (e.g. `derived:verified_email`, `derived:exact_hostname`). The claim names the join.
3. **Inferred exposure** — requires an inference rule, a stale hop, or a disabled account. Claims must hedge (`"potentially exposed"`, `"possibly accessible"`, `"possibly reachable"`) and list the rule, its assumptions, and mitigations (MFA, encryption, disabled). `"compromised credential"` is never emitted.

### Scenario A: Account takeover on a NAS account

```bash
jarvis-oss impact synology:home-nas:rahul --scenario account_takeover --config config/sources.yaml
```

- **Verified:** `synology:home-nas:rahul has access to finance (read/write)` (with mitigation `finance is encrypted at rest`), plus `photos` (direct and via group `family`) and `restic`.
- **Derived:** Rahul's Person node and assigned laptops, linked through `derived:verified_email`.

### Scenario B: Stolen or compromised NAS

```bash
jarvis-oss impact "$NAS" --scenario stolen --config config/sources.yaml
jarvis-oss impact "$NAS" --scenario compromised --config config/sources.yaml
```

- **Verified:** IP address, hosted volumes, active share ACLs, and backup recovery status (`photos` recoverable, `finance` not recoverable within 7 days).
- **Derived:** `Synology DSM` and `sftp:nas.local:/volume1/restic` linked via `derived:exact_hostname`.
- **Inferred:** datasets on `Volume 1` are `possibly accessible` under `hosted_data_on_device` (assuming local/physical storage access; `finance` notes encryption at rest). Disabled `olduser`'s grant on `finance` is classified as `inferred` with flag `[inactive]` and excluded from active counts.

### Filtering, stale evidence, JSON, and engine selection

```bash
# Show only inferred exposure
jarvis-oss impact "$NAS" --scenario compromised --basis inferred --config config/sources.yaml

# Include stale relationships (never classified as verified)
jarvis-oss impact synology:home-nas:rahul --scenario account_takeover --include-stale --config config/sources.yaml

# Machine-readable output with the full proof subgraph
jarvis-oss impact synology:home-nas:rahul --scenario account_takeover --json --config config/sources.yaml

# Force the in-memory query engine instead of Cypher (results are identical)
jarvis-oss impact "$NAS" --scenario stolen --engine memory --config config/sources.yaml
```

---

## 5. Explore neighborhoods and shortest paths

`neighbors` and `paths` walk only ontology-traversable relationships (excluding bookkeeping nodes like `Assertion` and `*Score`).

```bash
# 1-hop neighborhood of the finance dataset
jarvis-oss neighbors synology:home-nas:finance --depth 1 --config config/sources.yaml

# Restrict to specific relationship types
jarvis-oss neighbors synology:home-nas:finance --depth 1 --rels CAN_READ --config config/sources.yaml

# Shortest paths from Rahul's Keycloak account to the finance share (up to 5 hops)
jarvis-oss paths keycloak:home:kc-u-1 synology:home-nas:finance --max-hops 4 --config config/sources.yaml
```

Example path output:

```text
1: Account|keycloak:home:kc-u-1 -[HAS_ACCOUNT derived:verified_email]- Person|email:rahul@example.com -[HAS_ACCOUNT derived:verified_email]- Account|synology:home-nas:rahul -[CAN_READ asserted]- Dataset|synology:home-nas:finance
2: Account|keycloak:home:kc-u-1 -[HAS_ACCOUNT derived:verified_email]- Person|email:rahul@example.com -[HAS_ACCOUNT derived:verified_email]- Account|synology:home-nas:rahul -[CAN_WRITE asserted]- Dataset|synology:home-nas:finance
```

Both commands accept `--json`, `--include-stale`, and `--engine auto|memory`.

---

## 6. System-of-record maintenance (`jarvis-oss graph`)

```bash
# Domain/label counts, current revision, graph_id, load mode (delta vs full), cache status
jarvis-oss graph stats --config config/sources.yaml

# Compare in-memory checksums against the database
jarvis-oss graph verify --config config/sources.yaml

# Force a full reload from the database and rewrite the local cache
jarvis-oss graph verify --repair --config config/sources.yaml

# Export ontology-shaped nodes and edges as JSONL
jarvis-oss graph export --out graph.jsonl --config config/sources.yaml

# Migrate the entire graph to another backend (refuses a non-empty target unless --force)
jarvis-oss graph migrate --to memgraph --config config/sources.yaml
jarvis-oss graph migrate --to memory --path /tmp/backup-graph.json --config config/sources.yaml
```

---

## 7. Connecting live Synology DSM and restic

### Synology DSM (read-only by allowlist)

Create a dedicated DSM user and configure `config/sources.yaml` using environment variables:

```yaml
sources:
  synology:
    enabled: true
    instance: home-nas
    url: ${SYNOLOGY_URL}
    user: ${SYNOLOGY_USER}
    password: ${SYNOLOGY_PASSWORD}
    verify: true
    # ca_file: /path/to/lan-ca.pem
```

Every call to `/webapi/entry.cgi` is checked against `SYNOLOGY_API` (`sources/readonly.py`) before leaving the process:
- **Allowed:** `SYNO.API.Auth` (`login`/`logout`), `SYNO.Core.System` (`info`), and `list`/`get` on `Share`, `User`, `Group`, `Group.Member`, `Share.Permission`, `Storage.Volume`, `Network.Interface`, and `Backup.Task`.
- **Denied (`ReadOnlyViolation`):** File Station, any `set`/`create`/`delete` call, and backup `start`/`stop`.
- **Never stored:** passwords, OTP secrets, share encryption keys, and backup target credentials.

### restic

JARVIS never executes `restic` and never needs your repository password. Export snapshots with `restic snapshots --json > /path/to/restic_snapshots.json` and point `sources.yaml` at the file:

```yaml
sources:
  restic:
    enabled: true
    instance: laptops
    snapshots_path: /path/to/restic_snapshots.json
    repository: sftp:nas.local:/volume1/restic   # URL credentials are redacted to ***@
    repository_host: nas.local
```

---

## 8. Running the Fragment 5 tests

Unit tests (in-memory, no Docker required):

```bash
pytest tests/test_ontology.py tests/test_dialect.py tests/test_data.py tests/test_query.py tests/test_impact_evidence.py tests/test_sync.py
```

Live Neo4j + Memgraph parity, delta hydration, interruption, and concurrency tests (wipes the target databases — **never** run against a graph you care about):

```bash
export NEO4J_PASSWORD=jarvis-dev
docker compose up -d
docker compose --profile memgraph up -d memgraph
JARVIS_TEST_WIPE=1 pytest tests/test_sync.py tests/test_query.py tests/test_neo4j_*.py
```
