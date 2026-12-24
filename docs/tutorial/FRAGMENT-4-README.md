# Fragment 4 Tutorial: Device Automation

Fragment 4 answers: **what physical things are in the home, what state are they in, and what automatically controls them?**

JARVIS does not replace Home Assistant, openHAB, or Node-RED — it consumes their state into the knowledge graph. Every physical automation device becomes a Fragment 1 `Asset`, every hub entity/area/rule is stored with source-native keys, and every live hub call is **read-only by allowlist** (JARVIS never calls a service, sends an item command, fires an event, or deploys a flow).

---

## Prerequisites

Run commands from the `oss/` directory with the project virtual environment activated (or prefix commands with `.venv/bin/`):

```bash
cd oss
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

The tutorial uses the recorded fixtures in `tests/fixtures/automation/` so you can run everything offline without a live hub. You can use either the in-memory JSON backend (`backend: memory`) or Neo4j (`backend: neo4j`).

---

## Step 1: Configure Automation Sources

In `config/sources.yaml`, Fragment 4 defines three sources: `homeassistant`, `openhab`, and `nodered`. Home Assistant is enabled by default using the bundled fixtures:

```yaml
sources:
  homeassistant:
    enabled: true
    instance: home
    dump_path: tests/fixtures/automation/ha_dump.json
    history_path: tests/fixtures/automation/ha_history.json
    include_presence: false
    history_window: 24          # hours on first --history run
    history_retain: 7           # days before StateChange pruning
    history_max_per_entity: 500
    # url: ${HA_URL}
    # token: ${HA_TOKEN}

  openhab:
    enabled: false
    instance: home
    dump_path: tests/fixtures/automation/openhab_dump.json
    # url: ${OPENHAB_URL}
    # token: ${OPENHAB_TOKEN}

  nodered:
    enabled: false
    instance: home
    homeassistant_instance: home
    flows_path: tests/fixtures/automation/nodered_flows.json
    # url: ${NODERED_URL}
    # token: ${NODERED_TOKEN}
```

---

## Step 2: Ingest Home Assistant (Snapshot + History)

Run `jarvis-oss automation` with `--history` to ingest devices, entities, areas, automations/scripts, and bounded state history:

```bash
jarvis-oss automation --config config/sources.yaml --source homeassistant --history
```

What happens during this run:
1. **Devices → Assets**: Physical devices from the Home Assistant device registry merge into Fragment 1 `Asset` nodes using `serial → MAC → scope-qualified radio_id → asset_tag → hostname+site`. Service-only entries (like `Sun`) are skipped as devices; their entities attach to the hub.
2. **Entities & Areas**: Entities are linked to their `Asset` (`HAS_ENTITY`) and `AutomationHub` (`MANAGED_BY`). Devices are linked to `Area` nodes (`IN_AREA`), which are **never** mapped to `site`.
3. **Automations & Scripts**: Literal entity references become `TRIGGERED_BY`, `READS`, and `ACTS_ON` edges. Templates (`{{ ... }}`), wildcards, and area targets are never guessed — they increment `unresolved_refs`.
4. **History**: State changes for default domains (`lock`, `alarm_control_panel`, `cover`, `valve`, `binary_sensor`, `switch`, `light`, `climate`, `update`) are deduplicated through the ingest ledger (`AppliedRecord`), checkpointed, and pruned past `history_retain`.
5. **Presence & Secrets**: `person`, `device_tracker`, and `zone` states/GPS are hidden unless `include_presence: true`. Camera `access_token`, `entity_picture`, and `camera_proxy` URLs are stripped before entering the store.

Re-running the same `--history` command is idempotent — already-applied state changes are skipped via the ledger.

---

## Step 3: Explore Areas, Automations, and Rules

List areas and their devices:

```bash
jarvis-oss areas --config config/sources.yaml
```

List all automations and scripts across hubs:

```bash
jarvis-oss automations --config config/sources.yaml
```

Inspect a specific automation rule — its triggers, reads, targets, resolved assets, owners, and unresolved reference count:

```bash
jarvis-oss rule homeassistant:home:1001 --config config/sources.yaml
```

Try `homeassistant:home:1002` as well to see how disabled automations and templated/area targets are surfaced via `unresolved_refs` rather than guessed.

---

## Step 4: Inspect an Automation Device as an Asset

Find an asset UID from `jarvis-oss assets --config config/sources.yaml` (for example, the **Front Door Lock** or **Living Room Lamp**) and inspect its tree:

```bash
jarvis-oss asset <asset-uid> --config config/sources.yaml
```

The asset tree includes an **Automation** section showing:
- **Hub** and **Area**
- **Entities** with current state
- **Automations** targeting or reading the device
- **Recent changes** (up to 5 latest `StateChange` records)
- **Automation Score** (independent of `RiskScore`, `SentinelScore`, and `IdentityScore`)

---

## Step 5: Add openHAB and Node-RED (Cross-Hub Merging)

Enable `openhab` and `nodered` in `config/sources.yaml` (`enabled: true`), then run:

```bash
jarvis-oss automation --config config/sources.yaml --all --history
```

Inspect the results to see how JARVIS handles multi-hub environments:
- **Zigbee merge**: The Hue lamp seen by both Home Assistant and openHAB shares the same EUI-64 (`zigbee:00:17:88:01:0b:2c:3d:4e`), so both hubs merge onto one `Asset` while keeping their entities source-native (`homeassistant:home:light.living_room_lamp` and `openhab:home:Hue_Lamp`). Name/model disagreements stay visible as `CONFLICTS_WITH`.
- **Z-Wave merge with fingerprint check**: The Front Door Lock merges across Home Assistant and openHAB because both report `zwave:c16d02a3:5` and a matching manufacturer/product fingerprint (`0x003b:0x6341:0x5044`).
- **Missing Z-Wave home ID**: openHAB's `ctrl2:node12` has no `zwave_homeid`. It gets a display-only `radio_local_id` (`zwave:node:12`) and **stays a separate Asset** — it is never merged with Home Assistant's node 12.
- **Cross-hub Node-RED edges**: Node-RED asserts no devices (`asserts_devices=False`), but its flow tab `nodered:home:tab1` creates an `ACTS_ON` edge directly to `homeassistant:home:lock.front_door_lock`. Run `jarvis-oss rule nodered:home:tab1 --config config/sources.yaml` to see it.

---

## Step 6: Radio-ID Collision Rules

Radio identifiers are only used as merge keys when **scope-qualified**:

| Protocol | Valid `radio_id` format | Rejected / Display-only |
| --- | --- | --- |
| **Zigbee** | `zigbee:{eui64}` (16 hex digits) | 16-bit short nwk addresses, all-0/all-F placeholders, coordinator EUI-64s |
| **Z-Wave** | `zwave:{home_id:08x}:{node_id}` | Node ID without home ID → `radio_local_id` (`zwave:node:{id}`), never a merge key |
| **Matter** | `matter:{fabric_id}:{node_id}` | Node ID without fabric ID → `radio_local_id` (`matter:node:{id}`), never a merge key |

Additional safeguards:
- **Fingerprint compatibility**: A `radio_id` match is rejected if live `serial`, `manufacturer`, `model`, or Z-Wave `radio_fingerprint` disagree. Instead of collapsing a re-included node or cloned EUI-64, JARVIS creates a new `Asset` and flags `POSSIBLE_DUPLICATE`.
- **Stale holders**: Stale `radio_id` assertions never match.
- **Priority**: `serial` and `MAC` always win over `radio_id`.

---

## Step 7: Automation Risk Scoring

`AutomationScore` (0–100) is computed independently of `RiskScore`, `SentinelScore`, and `IdentityScore`:

| Reason | Points | Trigger |
| --- | --- | --- |
| `device_unavailable` | +15 | Entity unavailable for > 24h |
| `low_battery` | +10 | Battery level < 15% or battery `binary_sensor` is `on` |
| `firmware_update` | +15 | `update.*` entity state is `on` |
| `automated_security_actuator` | +15 | `lock`, `alarm_control_panel`, `valve`, or garage/gate `cover` with a live `ACTS_ON` edge |
| `flapping` | +10 | `binary_sensor` with > 50 state changes in 24h |
| `camera_egress` | +20 | `camera` asset with Sentinel `unusual_egress` or `unmanaged_talker` |

**Radio-only exemption**: Assets whose only live sources are `homeassistant` / `openhab` and that have no live MAC or IP skip Fragment 1's `no_owner` and `no_serial` discovery risk penalties.

---

## Step 8: Connecting Live Hubs (Read-Only Allowlist)

To switch from fixtures to live hubs, comment out `dump_path` / `history_path` / `flows_path` in `config/sources.yaml` and set `url` and `token` via environment variables:

```bash
export HA_URL="http://homeassistant.local:8123"
export HA_TOKEN="your-long-lived-access-token"
jarvis-oss automation --config config/sources.yaml --source homeassistant --history
```

Every outbound request passes through `jarvis_oss.sources.readonly`; any disallowed method, path, or WebSocket command raises `ReadOnlyViolation`:

- **Home Assistant**:
  - WebSocket allowlist: `auth`, `config/device_registry/list`, `config/entity_registry/list`, `config/area_registry/list`, `get_states`.
  - REST allowlist: `GET /api/config/automation/config/{id}`, `GET /api/config/script/config/{id}`, `GET /api/history/period/{start}`.
  - *Note*: Home Assistant has no built-in read-only role and registry commands require admin, so create a dedicated Home Assistant user for JARVIS and rely on the in-code allowlist.
- **openHAB**: `GET /rest/things`, `/rest/items`, `/rest/links`, `/rest/rules`, `/rest/persistence/items/{item}`. Thing `configuration` (passwords, network keys) is never read.
- **Node-RED**: `GET /flows` (and `POST /auth/token` for login only). Node `credentials`, `flows_cred.json`, and function bodies are stripped or refused.

---

## Running the Fragment 4 Tests

Run the unit and integration tests for Fragment 4:

```bash
pytest tests/test_automation.py
```

If Neo4j is running locally (`NEO4J_URI`, `NEO4J_USER`, `NEO4J_PASSWORD`), you can also run the gated Neo4j hydration round-trip test:

```bash
pytest tests/test_neo4j_automation.py
```
