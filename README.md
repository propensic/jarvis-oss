# jarvis-oss

Graph-centric AI operating layer fragments.

- **Fragment 1: Asset Discovery** answers _what exists?_
- **Fragment 2: Network Visibility** answers _how do those assets behave on the network?_
- **Fragment 3: Identity Graph** answers _who can act, through which accounts and apps?_
- **Fragment 4: Device Automation** answers _what physical things are in the home, what state are they in, and what automatically controls them?_
- **Fragment 5: Knowledge Graph** answers _if this device is stolen or this account is taken over, what people, data, backups, and automations are affected — and how do we know?_

JARVIS does not replace NetBox, Open-AudIT, Nmap, Zabbix, GLPI, Snipe-IT, Zeek, Suricata, Arkime, Wazuh, Keycloak, Authentik, Zitadel, Authelia, Home Assistant, openHAB, Node-RED, Synology DSM, or restic. It consumes them. Conflicting observations are preserved — never silently reconciled. Individual sessions stay in the sensors; secrets, password hashes, and tokens are never stored. JARVIS never calls a hub service, sends a command, fires an event, or deploys a flow.

## Architecture

```
Nmap / NetBox / Open-AudIT / Zabbix / GLPI / Snipe-IT
                    │
                    ▼
              Observations
                    │
                    ▼
         Identity merge (same asset?)
                    │
                    ▼
     Assertions + edges in the graph
                    │
Zeek / Suricata / Arkime / Wazuh / Zabbix problems
                    │
                    ▼
     Atomic ingest (ledger + aggregates)
                    │
                    ▼
     Time-aware IP attribution
                    │
         ┌──────────┴──────────┐
         ▼                     ▼
   COMM_WITH / QUERIED     RiskSignal + occurrences
         │                     │
         └──────────┬──────────┘
                    ▼
         RiskScore + SentinelScore
                    │
                    ▼
              Asset tree CLI
```

The graph is the system of record. Identity (Fragment 3) and device automation (Fragment 4) extend it; RAG and local models come later.

```
Home Assistant / openHAB / Node-RED   (read-only allowlist)
                    │
       ┌────────────┴────────────┐
       ▼                         ▼
 Device observations      Entities, areas, automations
 (Fragment 1 merge:       (source-native keys, literal
  serial → MAC → radio id) refs only) + bounded history
       │                         │
       └────────────┬────────────┘
                    ▼
            AutomationScore
```

Fragment 5 makes the graph a single ontology over five domains, adds a data domain, and answers impact questions with proof paths:

```
                 ┌──────────── Person domain ────────────┐
                 │  Person                               │
                 └───┬──────────────────────────┬────────┘
              ASSIGNED_TO                   HAS_ACCOUNT {evidence}
                     │                          │
 ┌── Device ─────────┴──┐   ┌── Identity ───────┴───────────────┐
 │ Asset, AssetSource,  │   │ Account, Directory, IdentityGroup, │
 │ Entity, Area, Hub    │   │ IdentityApp (FEDERATED_AS,         │
 └──┬────────────────▲──┘   │ MEMBER_OF, CAN_ACCESS)             │
    │ IN_SEGMENT     │      └──┬─────────────────────────────────┘
 ┌──▼── Network ──┐  │ HOSTED_BY  CAN_READ / CAN_WRITE
 │ Segment        │  │         │
 └────────────────┘  │  ┌──────▼──── Data (Fragment 5) ─────────────┐
                     └──┤ DataStore ◄─STORED_ON─ Dataset             │
                        │ BackupJob ─BACKS_UP→ Dataset | Asset       │
                        │ BackupJob ─WRITES_TO→ DataStore            │
                        └────────────────────────────────────────────┘
```

Labels, keys, domains, relationship types, and which relationships impact queries may traverse are declared once in [`graph/ontology.py`](src/jarvis_oss/graph/ontology.py). Constraints and indexes are generated from it ([`graph/schema.cypher`](src/jarvis_oss/graph/schema.cypher) is a generated reference: `python -m jarvis_oss.graph.dialect`). Every node also carries its domain as a secondary label.

## Quick start

```bash
cd jarvis/oss
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

cp config/sources.example.yaml config/sources.yaml

# Uses tests/fixtures/nmap_sample.xml by default (no nmap binary required)
jarvis-oss discover --config config/sources.yaml --source nmap
jarvis-oss observe --config config/sources.yaml --source zeek
jarvis-oss identify --config config/sources.yaml --source keycloak
jarvis-oss list --config config/sources.yaml
jarvis-oss asset <uid> --config config/sources.yaml
jarvis-oss people --config config/sources.yaml
jarvis-oss person <key> --config config/sources.yaml
jarvis-oss signals --config config/sources.yaml
jarvis-oss automation --config config/sources.yaml --source homeassistant --history
jarvis-oss automations --config config/sources.yaml
jarvis-oss rule homeassistant:home:1001 --config config/sources.yaml
jarvis-oss areas --config config/sources.yaml

# Fragment 5: data domain, impact, and graph queries
jarvis-oss data --config config/sources.yaml --all
jarvis-oss datasets --config config/sources.yaml
jarvis-oss backups --config config/sources.yaml
jarvis-oss impact <asset-uid> --scenario stolen --config config/sources.yaml
jarvis-oss impact synology:home-nas:rahul --scenario account_takeover --basis verified --json
jarvis-oss neighbors synology:home-nas:finance --depth 2
jarvis-oss paths keycloak:home:kc-u-1 synology:home-nas:finance --max-hops 4
jarvis-oss graph stats | verify [--repair] | export --out graph.jsonl | migrate --to memgraph

# Live scan requires nmap on PATH:
# brew install nmap
# jarvis-oss discover --config config/sources.yaml --source nmap --target 192.168.1.0/24
```

Optional Neo4j or Memgraph:

```bash
export NEO4J_PASSWORD=jarvis-dev
docker compose up -d                                  # Neo4j on bolt://localhost:7687
docker compose --profile memgraph up -d memgraph      # Memgraph on bolt://localhost:7688
# set graph.backend: neo4j | memgraph in sources.yaml
```

## Graph backends and system of record

The database is authoritative; the in-process graph is a validated working set. One Cypher dialect layer ([`graph/dialect.py`](src/jarvis_oss/graph/dialect.py)) serves both servers. ArangoDB is deferred.

| Capability | memory (`graph.json`) | Neo4j 5 | Memgraph 2.x |
| --- | --- | --- | --- |
| Authoritative store | file (flock + revision check) | database | database |
| Uniqueness constraints | in-process | `CREATE CONSTRAINT … REQUIRE n.key IS UNIQUE` | `CREATE CONSTRAINT ON (n) ASSERT n.key IS UNIQUE` |
| Property indexes | — | `CREATE INDEX … FOR (n:L) ON (n.p)` | `CREATE INDEX ON :L(p)` |
| Isolation | file lock | read committed + `GraphMeta` write lock | snapshot isolation + `GraphMeta` write lock |
| Impact / neighbors / paths engine | memory | Cypher (default) or `--engine memory` | Cypher (default) or `--engine memory` |
| Cache + delta hydration | — | yes | yes |

Guarantees (all backends):

- **One writer path.** Every command builds its changes in memory, projects them through the ontology, diffs against the last committed projection, and writes the diff in **one** transaction. On failure the working set rolls back to the committed projection.
- **Gap-free revisions, no lost updates.** A commit locks the `GraphMeta` node *before* reading the revision, compares it with the revision its view was built on, and stamps every written node and relationship with `_rev`. A stale view raises `StaleView`; CLI merges run under `run_atomic`, which catches up from the database and recomputes the merge. Concurrent writers (Neo4j or Memgraph) always produce consecutive revisions with no interleaving.
- **Deletes are tombstoned.** Removed nodes and relationships leave a tombstone at the commit revision. Tombstones older than `tombstone_retain` days are pruned and advance a floor revision.
- **Cache correctness.** The cache file (`cache_path`, keyed by backend and `graph_id`) records its revision and a content hash. Startup reads `GraphMeta`, then applies only rows with `_rev` greater than the cache revision plus tombstones, inside a validated read window (falling back to a locked read if a writer committed meanwhile). A checksum gate compares counts and digests; any mismatch, a cache older than the tombstone floor, a different `graph_id`, a corrupt or hand-edited cache, or an interrupted sync forces a full reload. `graph verify` reports drift; `graph verify --repair` forces a full reload and rewrites the cache.
- **Migration.** `graph migrate --to <backend>` writes the full projection to an empty target and verifies it; a non-empty target needs `--force`.

## What each source may assert

| Source         | Asserts                                                                         | Does not assert                                        |
| -------------- | ------------------------------------------------------------------------------- | ------------------------------------------------------ |
| **Nmap**       | hostname, IP, MAC, open services, weak scan CIDR segment                        | owner, serial, installed apps                          |
| **NetBox**     | device, serial, tag, manufacturer/model, site, status, MAC, IP, prefix/VLAN     | software (unless you add it elsewhere)                 |
| **Open-AudIT** | hostname, serial, manufacturer, model, OS, IPs, software                        | every local OS account as owner                        |
| **Zabbix**     | host, inventory, interface IPs                                                  | host groups as network segments                        |
| **GLPI**       | computers/network gear/printers/phones, ports, software, assigned user, network | —                                                      |
| **Snipe-IT**   | asset tag, serial, model, status, location, assignee                            | licenses as applications                               |
| **Zeek**       | conn/dns/ssl/http names, notices, DHCP/known-host sightings                     | packet payloads, HTTP bodies                           |
| **Suricata**   | flow aggregates, alerts, DNS/TLS/HTTP names                                     | PCAPs, payload fields                                  |
| **Arkime**     | session summaries and session ids as evidence                                   | PCAP downloads, Session nodes                          |
| **Wazuh**      | agent sightings, alerts as signal occurrences                                   | FIM file lists, package inventories                    |
| **Zabbix problems** | open/recovery occurrences for a trigger/host signal                        | host inventory (Fragment 1 `discover`)                 |
| **Keycloak**   | users, groups, federated logins, clients, MFA factor types                      | client secrets, tokens, sessions, events               |
| **Authentik**  | users, groups, applications, user source connections                            | tokens, impersonate, recovery, sessions                |
| **Zitadel**    | users, IDP links, projects/applications, user grants                            | PATs, session tokens, machine keys                     |
| **Authelia**   | users, groups, `access_control` domain grants                                   | password hashes, secrets                               |
| **Home Assistant** | devices (name, manufacturer, model, serial, firmware, MAC, radio id), entities + current state, areas, automations/scripts with literal entity refs, person → tracker device | camera images/tokens, `entity_picture`, presence states and GPS (unless `include_presence`), service calls |
| **openHAB**    | things (vendor, model, serial, firmware, MAC, radio id), items + state, links, rules, persistence history | Thing `configuration` (passwords, network keys), item commands |
| **Node-RED**   | flow tabs as automations, Home Assistant node entity refs, MQTT topics, HTTP hosts | node `credentials`, `flows_cred.json`, function bodies, devices |
| **Synology DSM** | NAS device (serial, model, MAC, IP), volumes, shared folders + ACL grants (users and groups), local users (enabled, OTP as MFA, groups), Hyper Backup tasks (status, last success, target) | passwords, OTP secrets, share encryption keys, backup target credentials, file listings or contents |
| **restic**     | backup jobs from `restic snapshots --json` grouped by host + paths, last success, repository (credentials redacted) | repository password, snapshot contents, file trees |

Disabled sources are skipped. A lab can run Nmap alone, then Zeek logs. Nmap never scans without an explicit `target` / `--target`. JARVIS never starts Zeek, Suricata, Arkime, Wazuh, any IdP, or any automation hub.

### Automation hubs are read-only by allowlist

Every live call is checked before it leaves the process ([`sources/readonly.py`](src/jarvis_oss/sources/readonly.py)); anything else raises `ReadOnlyViolation`:

- **Home Assistant** WebSocket: `auth`, `config/device_registry/list`, `config/entity_registry/list`, `config/area_registry/list`, `get_states`. REST: `GET /api/config/automation/config/{id}`, `GET /api/config/script/config/{id}`, `GET /api/history/period/{start}`. Home Assistant has no read-only role and the registry commands need admin, so create a dedicated user for JARVIS and rely on the in-code allowlist.
- **openHAB**: `GET /rest/things`, `/rest/items`, `/rest/links`, `/rest/rules`, `/rest/persistence/items/{item}`.
- **Node-RED**: `GET /flows`, plus `POST /auth/token` for login only.
- **Synology DSM** (`/webapi/entry.cgi`): `SYNO.API.Auth` login/logout, `SYNO.Core.System` info, and `list`/`get` on `SYNO.Core.Share`, `SYNO.Core.User`, `SYNO.Core.Group`, `SYNO.Core.Group.Member`, `SYNO.Core.Share.Permission`, `SYNO.Core.Storage.Volume`, `SYNO.Core.Network.Interface`, `SYNO.Backup.Task`. File Station, `set`/`create`/`delete`, and backup start/stop are denied.
- **restic**: JARVIS never runs restic or opens a repository; it reads the JSON you export with `restic snapshots --json`.

### Data joins

- A Synology volume is `HOSTED_BY` the NAS asset (`asserted`); a restic repository is hosted by `repository_host` only on an **exact hostname** match (`derived:exact_hostname`). A near-miss such as `macbook-pro` vs `macbook-pro.local` creates no edge and the job shows `covers=-`.
- Share ACLs become `CAN_READ` / `CAN_WRITE` from known accounts and groups; deny entries are skipped, and a guest grant marks the share public.
- NAS user emails are free text, so Synology accounts join a Person only when that Person already holds the email through an IdP-**verified** account (`email_join: verified_only`).
- Every relationship carries `evidence`: `asserted`, or `derived:<rule>` (for example `derived:verified_email`, `derived:unverified_email`, `derived:account_identity`, `derived:person_resolution`, `derived:exact_hostname`). Facts missing from a fresh snapshot go stale; they are never deleted silently.

### Radio-id merge rules

Automation devices merge with existing assets on serial, MAC, then a **scope-qualified** radio id: `zigbee:{eui64}`, `matter:{fabric_id}:{node_id}`, or `zwave:{home_id}:{node_id}`. They never merge on name or area (areas are not mapped to `site`).

- A Z-Wave node id without a home id, or a Matter node id without a fabric id, becomes a display-only `radio_local_id` (for example `zwave:node:12`). It is never a merge key and never compared across sources.
- Zigbee short network addresses, placeholder EUI-64s, and coordinator EUI-64s are rejected.
- A radio-id match is accepted only if live manufacturer/model (and the Z-Wave manufacturer/product fingerprint) do not disagree. Re-included Z-Wave nodes and cloned Zigbee EUI-64s become a new Asset plus `POSSIBLE_DUPLICATE`.
- Stale radio-id holders never match. Multiple live holders, or a serial/MAC match that disagrees with the radio id, produce `POSSIBLE_DUPLICATE` rather than a collapse.

For live **Keycloak** mode, set `url`, an explicit `realm` (never defaults to `master`), and a confidential client with service accounts enabled and the `realm-management` roles `view-users`, `query-groups`, `query-clients`, and `view-identity-providers`. For LAN/self-signed certs, set `ca_file: /path/to/ca.pem` or `verify: false`.

## Graph model

- `Asset` — stable JARVIS uid
- `AssetSource` — `{source}:{source_id}` linked with `DESCRIBES`
- `Assertion` — one source's claim for one field (`ASSERTS` / `ABOUT`)
- `CONFLICTS_WITH` — live assertions that disagree after normalization
- Set facts as edges: `HAS_IP`, `IN_SEGMENT`, `ASSIGNED_TO`, `RUNS_APP`, `EXPOSES`
- `HAS_IP` is a time interval (`first_seen`, `last_seen`, optional `closed_at`)
- `COMM_WITH` / `QUERIED` — aggregated traffic and names
- `RiskSignal` + `SignalOccurrence` — recurring condition plus historical firings
- `RiskScore` — discovery coverage
- `SentinelScore` — behavioral risk from **open** signals only
- `AppliedRecord` — ingest ledger keyed by occurrence/flow/state-change id
- `AutomationHub` / `Entity` / `Area` / `Automation` — source-native hub facts (`HAS_ENTITY`, `MANAGED_BY`, `IN_AREA`, `IN_HUB`, `DEFINED_IN`, `RUNS_ON`)
- `TRIGGERED_BY` / `READS` / `ACTS_ON` — automation → entity, literal references only; templates and wildcards are counted as `unresolved_refs`
- `StateChange` — bounded history (`CHANGED`), deduplicated through the ledger and pruned after `history_retain`
- `AutomationScore` — device/automation risk, independent of the other scores

Identity merge links observations to the same asset (serial → MAC → scope-qualified radio id → asset tag → hostname+site/shared IP). IP alone never merges inventory assets. Weak observed-hosts may be keyed by IP until MAC or serial appears. Values are never overwritten by a preferred source.

## Idempotency, DHCP, promotion, signals

- Every flow, DNS row, and alert occurrence has a stable record id. Checkpoints make the next scan cheap; the ledger prevents overlapping windows from double-counting.
- Recording an applied id and updating aggregates happens in one transaction. Memory persistence writes a temp file and renames it. Neo4j uses one write transaction per record.
- Attribution uses the event timestamp. `ip_hold` (default 24h) covers quiet gaps only while ownership is uncontradicted. Overlapping holders return `ambiguous_ip`; JARVIS never picks the most recently observed device.
- Later discovery with MAC/serial promotes a unique observed-host onto the survivor. Sources, traffic, queries, signals, and occurrences move with it. The old uid redirects.
- Signals are never deleted. Zabbix recovery resolves; Wazuh/Suricata/Zeek expire after `signal_open_ttl`. A reopen is a new occurrence of the same signal.

## Discovery risk

Recomputed per touched asset (0–100):

| Reason                         | Points           |
| ------------------------------ | ---------------- |
| `unmanaged` (nmap/zabbix/observed only) | +40       |
| `no_owner`                     | +20              |
| `stale` (>14 days)             | +20              |
| `exposed_services`             | +5 each, max +20 |
| `no_serial`                    | +10              |
| `conflicting_observations`     | +15              |

## Sentinel risk

Independent of discovery `RiskScore` (0–100):

| Reason                 | Points           |
| ---------------------- | ---------------- |
| open high-severity signal | +20 each, max +60 |
| `unmanaged_talker`     | +20              |
| `unusual_egress`       | +10              |
| `unowned_alerted`      | +10              |

## Automation risk

Independent of `RiskScore`, `SentinelScore`, and `IdentityScore` (0–100). Radio-only devices seen only by Home Assistant/openHAB (no MAC, no IP) skip discovery `no_owner` and `no_serial`.

| Reason                        | Points |
| ----------------------------- | ------ |
| `device_unavailable` (>24h)   | +15    |
| `low_battery` (<15% or battery binary_sensor on) | +10 |
| `firmware_update` (`update.*` on) | +15 |
| `automated_security_actuator` (lock / alarm / garage cover / valve targeted by `ACTS_ON`) | +15 |
| `flapping` (>50 binary_sensor changes in 24h) | +10 |
| `camera_egress` (camera with Sentinel `unusual_egress` / `unmanaged_talker`) | +20 |

## Data risk

`DataScore` is independent of the other scores (0–100). "Covered" means the asset itself or a dataset hosted on it.

| Reason | Points |
| --- | --- |
| `no_backup` (owned endpoint/server with no live backup job covering it) | +25 |
| `stale_backup` (newest job for a covered target has no success within 7 days) | +20 |
| `backup_colocated` (a job writes to a store hosted on the same asset) | +15 |
| `public_share` (a hosted dataset grants guest access) | +15 |
| `orphan_share_access` (a disabled or unowned account can read/write a hosted dataset) | +10 |

## Impact analysis

`jarvis-oss impact <key> --scenario stolen | compromised | account_takeover` walks only ontology-traversable relationships (live by default; `--include-stale` follows stale ones) and groups every finding by its **weakest link**:

- **Verified relationships** — every hop is `asserted`, live, and from an active account. Only these may say "has access" or "is backed up".
- **Derived links** — at least one hop is `derived:*` (for example a verified-email or exact-hostname join); the claim names the join.
- **Inferred exposure** — the finding needs an inference rule, or any hop is stale or through a disabled account. Claims must say "potentially exposed", "possibly accessible", or "possibly reachable", and list the rule, its assumptions, and mitigations (MFA, encryption, disabled). "Compromised credential" is never printed.

| Inference rule | Pattern | Mitigations |
| --- | --- | --- |
| `owner_session_exposure` | `(:Asset)-[:ASSIGNED_TO]->(:Person)-[:HAS_ACCOUNT]->(:Account)` | MFA, disabled, federated |
| `federated_propagation` | `(:Account)-[:FEDERATED_AS]->(:Account)` | — |
| `exposed_credential_data_reach` | `(:Account)-[:CAN_READ\|CAN_WRITE]->(:Dataset)`, directly or via a group | MFA |
| `hosted_data_on_device` | `(:Dataset)-[:STORED_ON]->(:DataStore)-[:HOSTED_BY]->(:Asset)` | encrypted |
| `public_share_reach` | public dataset hosted on an asset in the same segment | — |

Example (`account_takeover` on a NAS account): its `CAN_READ`/`CAN_WRITE` shares are **verified**; the owner's laptops are **derived** through the `derived:verified_email` link to the Person. For `stolen` on the NAS, its shares are **inferred** (`hosted_data_on_device`, with "finance is encrypted at rest" as a mitigation), and fresh backups are listed as recovery.

Every finding prints its proof path (`KIND src -> dst [evidence] (source) @ observed_at`); `--json` returns the same findings plus a `subgraph` of nodes and edges. `--basis` filters groups without changing classification. The memory and Cypher engines return identical results.

## Tests

```bash
pytest
```

Unit tests use fixtures and an in-memory store. Cypher integration tests are parameterized over Neo4j and Memgraph and run only when each Bolt endpoint is reachable (`NEO4J_URI`, `MEMGRAPH_URI`). Tests that wipe the database — engine parity, delta vs full hydration, interrupted commits and syncs, concurrent writers — also require an explicit opt-in:

```bash
docker compose up -d && docker compose --profile memgraph up -d memgraph
JARVIS_TEST_WIPE=1 pytest      # never point this at a graph you care about
```

## License

MIT — see [LICENSE](LICENSE).
