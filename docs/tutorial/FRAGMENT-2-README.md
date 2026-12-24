# Fragment 2 Tutorial: Network Visibility

Fragment 1 (**Asset Discovery**) answers *what exists on the network*.  
Fragment 2 (**Network Visibility**) answers *how those assets behave on the network*.

JARVIS does **not** deploy sensors, sniff packets, or replace Zeek, Suricata, Arkime, Wazuh, or Zabbix. It consumes their logs and APIs in read-only mode, keeps individual sessions in the sensors, and writes **aggregated traffic, queried names, and risk signals** into the asset graph.

---

## 1. Prerequisites

Start from `jarvis/oss` with your virtual environment active:

```bash
cd jarvis/oss
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Create a local config if you don't already have one:

```bash
cp config/sources.example.yaml config/sources.yaml
```

By default, `sources.example.yaml` uses the local JSON graph store (`.jarvis/graph.json`) and recorded fixtures so you can run the entire tutorial without external sensors or Neo4j.

If you prefer Neo4j:

```bash
export NEO4J_PASSWORD=jarvis-dev
docker compose up -d
```

Then set `graph.backend: neo4j` in `config/sources.yaml`.

---

## 2. Step 1 — Seed the Graph with Fragment 1 Discovery

Visibility records attach to assets by time-aware IP ownership, so start by discovering assets (using the recorded Nmap fixture):

```bash
jarvis-oss discover --config config/sources.yaml --source nmap
jarvis-oss list --config config/sources.yaml
```

This creates `Asset` nodes, `Assertion`s, and time-aware `HAS_IP` intervals (`first_seen`, `last_seen`, optional `closed_at`).

---

## 3. Step 2 — Ingest Zeek Logs (`observe`)

`config/sources.example.yaml` enables Zeek against `tests/fixtures/zeek`, which includes `conn.log`, `dns.log`, `ssl.log`, `http.log`, `notice.log`, `weird.log`, `dhcp.log`, and `known_hosts.log`.

Run:

```bash
jarvis-oss observe --config config/sources.yaml --source zeek
```

What happens under the hood:
- **Known local IPs** (from Fragment 1) receive `COMM_WITH` traffic aggregates, `QUERIED` DNS/SNI/Host names, and `RiskSignal` + `SignalOccurrence` records.
- **Unknown local IPs** (within `network.home_cidrs`, e.g., `192.168.1.77` in the fixture) become weak **observed-host** `Asset` nodes so their traffic and alerts are not dropped.
- **Public peers** (e.g., `8.8.8.8`, `1.1.1.1`) remain `IpAddress` nodes rather than becoming managed assets.
- **Atomic ingest**: each record's `AppliedRecord` ledger entry and its aggregate/signal update are committed together.

### Verify Idempotency

Re-run the exact same command:

```bash
jarvis-oss observe --config config/sources.yaml --source zeek
```

You should see `0 applied` and all records skipped. Because every flow, DNS row, and alert occurrence has a stable `record_id` stored in `AppliedRecord`, overlapping log windows never double-count traffic or occurrences.

---

## 4. Step 3 — Inspect Signals and Asset Trees

### List Open Risk Signals

```bash
jarvis-oss signals --config config/sources.yaml
```

Example output:

```text
zeek:notice:Scan::Port_Scan:192.168.1.10:203.0.113.9    asset=asset-...    status=open    occurrences=1    source=zeek    Scan::Port_Scan
zeek:weird:bad_TCP_checksum:192.168.1.10:192.168.1.20   asset=asset-...    status=open    occurrences=1    source=zeek    bad_TCP_checksum
```

- **Signal identity** (`zeek:notice:...`) represents the recurring condition.
- **Occurrences** represent individual firings. Re-opening or re-firing a condition adds a new `SignalOccurrence` under the same `RiskSignal` without erasing history.
- Pass `--all` to include resolved/expired signals and individual occurrence timestamps:

```bash
jarvis-oss signals --config config/sources.yaml --all
```

### Inspect an Asset Tree

Pick an asset UID from `jarvis-oss list` or `jarvis-oss signals` and run:

```bash
jarvis-oss asset <uid> --config config/sources.yaml
```

The asset tree shows:
- Fragment 1 identity, IPs, services, assertions, and **Discovery `RiskScore`** (coverage gaps like `unmanaged`, `no_owner`, `no_serial`).
- Fragment 2 **Traffic (`COMM_WITH`)**, **Queried names (`QUERIED`)**, **Risk signals (`RiskSignal`)**, and **Behavioral `SentinelScore`** (computed independently from **open** signals only).

---

## 5. Step 4 — Try the Other Visibility Sources

All five Fragment 2 adapters include fixtures in `tests/fixtures/` and entries in `config/sources.example.yaml`:

| Source | Fixture config key | What it ingests |
| --- | --- | --- |
| `zeek` | `log_dir: tests/fixtures/zeek` | `conn`, `dns`, `ssl`, `http`, `notice`, `weird`, `dhcp`, `known_hosts` |
| `suricata` | `eve_path: tests/fixtures/suricata_eve.json` | Flow aggregates, IDS alerts, DNS/TLS/HTTP names |
| `arkime` | `sessions_path: tests/fixtures/arkime_sessions.json` | Session summaries and session IDs as evidence (no PCAPs) |
| `wazuh` | `agents_path`, `alerts_path` | Agent host sightings and alert occurrences |
| `zabbix_problems` | `problems_path: tests/fixtures/zabbix_problems.json` | Problem open, recovery (`resolved`), and reopen occurrences |

You can run any single source explicitly (even if `enabled: false` in YAML):

```bash
jarvis-oss observe --config config/sources.yaml --source suricata
jarvis-oss observe --config config/sources.yaml --source arkime
jarvis-oss observe --config config/sources.yaml --source wazuh
jarvis-oss observe --config config/sources.yaml --source zabbix_problems
```

Or enable the sources you want in `config/sources.yaml` and run them all at once:

```bash
jarvis-oss observe --config config/sources.yaml --all
```

---

## 6. Key Concepts to Know

### Time-Aware `HAS_IP` and DHCP Reuse
- Each `HAS_IP` edge stores `first_seen`, `last_seen`, and optional `closed_at` + `mac`.
- Attribution checks which asset held the IP at the **event timestamp**, not "who has it right now."
- `network.ip_hold` (default `24` hours) bridges quiet gaps only while IP ownership is uncontradicted.
- If two assets have overlapping intervals for the same IP, attribution returns `ambiguous_ip` — JARVIS never guesses by recency.

### Observed-Host Promotion
- When traffic arrives for an unknown local IP, JARVIS creates a weak observed-host `Asset`.
- When Fragment 1 discovery later sees that IP with a strong identity (MAC or serial), JARVIS promotes the observed-host onto the real asset: `AssetSource`, `COMM_WITH`, `QUERIED`, `RiskSignal`, and `SignalOccurrence` records move to the survivor, and the old UID redirects via `merged_into`.

### Signal Lifecycle
- Signals are **never deleted**.
- **Zabbix problems** transition `open` → `resolved` on recovery, and reopen as a new `SignalOccurrence` if the trigger fires again.
- **Zeek, Suricata, and Wazuh** signals expire (`status=expired`) after `network.signal_open_ttl` (default `7` days) without new sightings.
- **`SentinelScore`** (0–100) only counts **open** signals, keeping historical incidents intact without permanently inflating current risk.

---

## 7. Moving from Fixtures to Live Sensors

JARVIS never starts or manages sensors. To use live data:

1. **Run your sensors outside JARVIS** where they can see LAN traffic (e.g., SPAN/mirror port, tap, or gateway for Zeek/Suricata/Arkime; Wazuh manager API or `alerts.json`; Zabbix JSON-RPC API).
2. **Update `config/sources.yaml`** to point at live paths or API credentials:

```yaml
network:
  home_cidrs:
    - 10.0.0.0/8
    - 172.16.0.0/12
    - 192.168.0.0/16
    - fc00::/7
  ip_hold: 24          # hours
  lookback: 15         # minutes
  ledger_retain: 7     # days
  signal_open_ttl: 7   # days

sources:
  zeek:
    enabled: true
    log_dir: /path/to/zeek/logs/current

  suricata:
    enabled: false
    eve_path: /var/log/suricata/eve.json

  arkime:
    enabled: false
    url: ${ARKIME_URL}
    user: ${ARKIME_USER}
    password: ${ARKIME_PASSWORD}

  wazuh:
    enabled: false
    url: ${WAZUH_URL}
    user: ${WAZUH_USER}
    password: ${WAZUH_PASSWORD}

  zabbix_problems:
    enabled: false
    url: ${ZABBIX_URL}
    user: ${ZABBIX_USER}
    password: ${ZABBIX_PASSWORD}
```

3. **Schedule `discover` and `observe`** periodically (e.g., cron or systemd timer). Checkpoints (`IngestCheckpoint`) and the `AppliedRecord` ledger keep repeated runs safe and idempotent.

---

## 8. Run the Test Suite

```bash
pytest
```

`tests/test_visibility.py` covers parser fixtures, atomic ingest, idempotency, DHCP overlap (`ambiguous_ip`), observed-host promotion, signal resolve/reopen, and `SentinelScore` vs `RiskScore`. `tests/test_neo4j_visibility.py` runs automatically when Neo4j Bolt is reachable on `localhost:7687`.
