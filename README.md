# jarvis-oss

Graph-centric AI operating layer fragments.

- **Fragment 1: Asset Discovery** answers _what exists?_
- **Fragment 2: Network Visibility** answers _how do those assets behave on the network?_
- **Fragment 3: Identity Graph** answers _who can act, through which accounts and apps?_

JARVIS does not replace NetBox, Open-AudIT, Nmap, Zabbix, GLPI, Snipe-IT, Zeek, Suricata, Arkime, Wazuh, Keycloak, Authentik, Zitadel, or Authelia. It consumes them. Conflicting observations are preserved — never silently reconciled. Individual sessions stay in the sensors; secrets, password hashes, and tokens are never stored.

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

The graph is the system of record. Later fragments (identity, automation, RAG, local models) extend it.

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

Disabled sources are skipped. A lab can run Nmap alone, then Zeek logs. Nmap never scans without an explicit `target` / `--target`. JARVIS never starts Zeek, Suricata, Arkime, Wazuh, or any IdP.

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
- `AppliedRecord` — ingest ledger keyed by occurrence/flow id

Identity merge links observations to the same asset (serial → MAC → asset tag → hostname+site/shared IP). IP alone never merges inventory assets. Weak observed-hosts may be keyed by IP until MAC or serial appears. Values are never overwritten by a preferred source.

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

## Tests

```bash
pytest
```

Unit tests use fixtures and an in-memory store. Neo4j integration runs only when Bolt is reachable.

## License

MIT — see [LICENSE](LICENSE).
