# jarvis-oss

Graph-centric AI operating layer fragments.

- **Fragment 1: Asset Discovery** answers _what exists?_
- **Fragment 2: Network Visibility** answers _how do those assets behave on the network?_
- **Fragment 3: Identity Graph** answers _who can act, through which accounts and apps?_
- **Fragment 4: Device Automation** answers _what physical things are in the home, what state are they in, and what automatically controls them?_

JARVIS does not replace NetBox, Open-AudIT, Nmap, Zabbix, GLPI, Snipe-IT, Zeek, Suricata, Arkime, Wazuh, Keycloak, Authentik, Zitadel, Authelia, Home Assistant, openHAB, or Node-RED. It consumes them. Conflicting observations are preserved — never silently reconciled. Individual sessions stay in the sensors; secrets, password hashes, and tokens are never stored. JARVIS never calls a hub service, sends a command, fires an event, or deploys a flow.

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

# Live scan requires nmap on PATH:
# brew install nmap
# jarvis-oss discover --config config/sources.yaml --source nmap --target 192.168.1.0/24
```

Optional Neo4j:

```bash
export NEO4J_PASSWORD=jarvis-dev
docker compose up -d
# set graph.backend: neo4j in sources.yaml
```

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

Disabled sources are skipped. A lab can run Nmap alone, then Zeek logs. Nmap never scans without an explicit `target` / `--target`. JARVIS never starts Zeek, Suricata, Arkime, Wazuh, any IdP, or any automation hub.

### Automation hubs are read-only by allowlist

Every live call is checked before it leaves the process ([`sources/readonly.py`](src/jarvis_oss/sources/readonly.py)); anything else raises `ReadOnlyViolation`:

- **Home Assistant** WebSocket: `auth`, `config/device_registry/list`, `config/entity_registry/list`, `config/area_registry/list`, `get_states`. REST: `GET /api/config/automation/config/{id}`, `GET /api/config/script/config/{id}`, `GET /api/history/period/{start}`. Home Assistant has no read-only role and the registry commands need admin, so create a dedicated user for JARVIS and rely on the in-code allowlist.
- **openHAB**: `GET /rest/things`, `/rest/items`, `/rest/links`, `/rest/rules`, `/rest/persistence/items/{item}`.
- **Node-RED**: `GET /flows`, plus `POST /auth/token` for login only.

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

## Tests

```bash
pytest
```

Unit tests use fixtures and an in-memory store. Neo4j integration runs only when Bolt is reachable.

## License

MIT — see [LICENSE](LICENSE).
