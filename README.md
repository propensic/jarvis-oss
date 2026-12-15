# jarvis-oss

Graph-centric AI operating layer fragments. **Fragment 1: Asset Discovery** answers *what exists?* by reading open-source inventory and scan tools into a knowledge graph.

JARVIS does not replace NetBox, Open-AudIT, Nmap, Zabbix, GLPI, or Snipe-IT. It consumes them. Conflicting observations are preserved — never silently reconciled.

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
         ┌──────────┴──────────┐
         ▼                     ▼
   CONFLICTS_WITH         RiskScore
         │                     │
         └──────────┬──────────┘
                    ▼
              Asset tree CLI
```

The graph is the system of record. Later fragments (network visibility, identity, automation, RAG, local models) extend it.

## Quick start

```bash
cd jarvis/oss
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

cp config/sources.example.yaml config/sources.yaml
# set NMAP_TARGET or point nmap.xml_path at a recorded scan

jarvis-oss discover --config config/sources.yaml --source nmap --target 192.168.1.0/24
jarvis-oss list --config config/sources.yaml
jarvis-oss asset <uid> --config config/sources.yaml
```

Optional Neo4j:

```bash
export NEO4J_PASSWORD=jarvis-dev
docker compose up -d
# set graph.backend: neo4j in sources.yaml
```

## What each source may assert

| Source | Asserts | Does not assert |
| --- | --- | --- |
| **Nmap** | hostname, IP, MAC, open services, weak scan CIDR segment | owner, serial, installed apps |
| **NetBox** | device, serial, tag, manufacturer/model, site, status, MAC, IP, prefix/VLAN | software (unless you add it elsewhere) |
| **Open-AudIT** | hostname, serial, manufacturer, model, OS, IPs, software | every local OS account as owner |
| **Zabbix** | host, inventory, interface IPs | host groups as network segments; problems (Fragment 2) |
| **GLPI** | computers/network gear/printers/phones, ports, software, assigned user, network | — |
| **Snipe-IT** | asset tag, serial, model, status, location, assignee | licenses as applications |

Disabled sources are skipped. A lab can run Nmap alone. Nmap never scans without an explicit `target` / `--target`.

## Graph model

- `Asset` — stable JARVIS uid
- `AssetSource` — `{source}:{source_id}` linked with `DESCRIBES`
- `Assertion` — one source's claim for one field (`ASSERTS` / `ABOUT`)
- `CONFLICTS_WITH` — live assertions that disagree after normalization
- Set facts as edges: `HAS_IP`, `IN_SEGMENT`, `ASSIGNED_TO`, `RUNS_APP`, `EXPOSES`
- `RiskScore` — discovery coverage, not Sentinel behavior

Identity merge links observations to the same asset (serial → MAC → asset tag → hostname+site/shared IP). IP alone never merges. Values are never overwritten by a preferred source.

## Discovery risk

Recomputed per touched asset (0–100):

| Reason | Points |
| --- | --- |
| `unmanaged` (nmap/zabbix only) | +40 |
| `no_owner` | +20 |
| `stale` (>14 days) | +20 |
| `exposed_services` | +5 each, max +20 |
| `no_serial` | +10 |
| `conflicting_observations` | +15 |

## Tests

```bash
pytest
```

Unit tests use fixtures and an in-memory store. Neo4j integration runs only when Bolt is reachable.

## License

MIT — see [LICENSE](LICENSE).
