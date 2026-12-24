# Fragment 1 Tutorial: Asset Discovery

Fragment 1 answers one question: **what exists?**

JARVIS reads what your inventory and scan tools already know (Nmap, NetBox, Open-AudIT, Zabbix, GLPI, Snipe-IT) and lands it in a graph. It does not replace those tools, and it never silently decides which one is right. When two sources disagree, both claims stay in the graph and the disagreement is recorded as a conflict.

By the end of this tutorial you will have:

1. Discovered two hosts from a recorded Nmap scan
2. Merged a Snipe-IT record onto one of them by MAC address
3. Added a NetBox record that disagrees about the serial number, and seen the conflict preserved
4. Re-run discovery to confirm it is idempotent
5. Optionally loaded the same graph into Neo4j and queried it with Cypher
6. Pointed JARVIS at your real tools and network

Everything up to step 5 runs offline with no external services.

## How it works

```mermaid
flowchart TD
  nmap[Nmap]
  netbox[NetBox]
  openaudit[OpenAudIT]
  zabbix[Zabbix]
  glpi[GLPI]
  snipe[SnipeIT]
  nmap --> obs[Observations]
  netbox --> obs
  openaudit --> obs
  zabbix --> obs
  glpi --> obs
  snipe --> obs
  obs --> merge["Identity merge: same asset?"]
  merge --> graph[Assertions and edges in the graph]
  graph --> conflicts[CONFLICTS_WITH]
  graph --> risk[Discovery RiskScore]
  conflicts --> tree[jarvis-oss asset]
  risk --> tree
```

Three ideas carry the whole fragment:

- **Observation.** Each adapter turns one source record (an Nmap host, a NetBox device, a Snipe-IT asset) into a normalized observation: fields like `serial` and `model`, plus sets like IPs, MACs, users, applications, and open services. Adapters are read-only and never write to the graph.
- **Identity merge.** JARVIS decides whether an observation describes an asset it already knows. It tries, in order: serial, MAC, asset tag, then hostname plus site (or hostname plus a shared IP). **An IP address alone never merges two records**, because DHCP reassigns IPs. If strong keys point at two different assets, JARVIS links them with `POSSIBLE_DUPLICATE` instead of collapsing them.
- **Assertions, not overwrites.** Every field a source reports becomes an `Assertion` owned by that source. A later source never overwrites an earlier one, and there is no ranking of which tool wins. If two live assertions for the same field disagree, they are linked with `CONFLICTS_WITH`.

## Prerequisites

- Python 3.11 or newer
- Optional: Docker, for the Neo4j step
- Optional: `nmap` (`brew install nmap`), for scanning a live network

## 1. Install

```bash
cd jarvis/oss
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
jarvis-oss --help
```

The tutorial keeps its config and graph under `.jarvis/tutorial/`, which is git-ignored. Your real `config/sources.yaml` and graph are not touched.

```bash
mkdir -p .jarvis/tutorial
```

## 2. Discover hosts from a recorded Nmap scan

The repo ships a small recorded scan, `tests/fixtures/nmap_sample.xml`, with two hosts. Pointing the Nmap source at `xml_path` parses that file instead of running `nmap`.

Create `.jarvis/tutorial/step1.yaml`:

```bash
cat > .jarvis/tutorial/step1.yaml <<'EOF'
graph:
  backend: memory
  path: .jarvis/tutorial/graph.json
sources:
  nmap:
    enabled: true
    xml_path: tests/fixtures/nmap_sample.xml
EOF
```

The `memory` backend keeps the graph in a JSON file (`graph.path`), so it survives between commands without a database.

Run discovery and list what was found:

```bash
jarvis-oss discover --config .jarvis/tutorial/step1.yaml --source nmap
jarvis-oss list --config .jarvis/tutorial/step1.yaml
```

```text
nmap: 2 observation(s)
assets in graph: 2
asset-c22dc766b3b6	macbook-pro.local
asset-0c81f928c5d7	nas.local
```

Asset uids are generated, so yours will differ. Capture the MacBook's uid for the rest of the tutorial:

```bash
uid=$(jarvis-oss list --config .jarvis/tutorial/step1.yaml | awk '/macbook/{print $1}')
jarvis-oss asset "$uid" --config .jarvis/tutorial/step1.yaml
```

```text
macbook-pro.local
  uid: asset-c22dc766b3b6
  kind: device  [nmap]
  mac: AA:BB:CC:DD:EE:01  [nmap]
  name: macbook-pro.local  [nmap]
  IPs:
    - 192.168.1.10  [nmap]
  Services:
    - tcp/22 OpenSSH (nmap)
    - tcp/445 (nmap)
  Risk Signals:
    - none
  Risk Score: 80 (unmanaged, no_owner, exposed_services, no_serial)
  Sources:
    - nmap:192.168.1.10  last_seen=2026-12-24T21:01:27.408503+00:00
  Conflicts:
    - none
```

How to read the tree:

- Each field shows its value and, in brackets, **which sources asserted it**.
- `Sources` lists every source record linked to this asset as `{source}:{source_id}`.
- `Risk Score` is a **discovery coverage** score, not a threat score. At 80, this host is seen only by a scanner (`unmanaged`), has no assigned owner, has open ports, and has no serial. Section 6 explains every reason.
- `Risk Signals` belongs to Fragment 2 (network visibility). It stays at `none` for discovery-only data.

## 3. Merge a Snipe-IT record by MAC

Now tell JARVIS what your asset management system knows. Normally the Snipe-IT adapter calls the Snipe-IT API. For the tutorial, the inventory adapters also accept the API payload inline in YAML (`hardware:` for Snipe-IT), so you can try them without running the service.

This record has a different name ("Rahul MacBook Pro") but the same MAC address as the Nmap host, stored in a Snipe-IT custom field.

```bash
cat > .jarvis/tutorial/step2.yaml <<'EOF'
graph:
  backend: memory
  path: .jarvis/tutorial/graph.json
sources:
  snipeit:
    enabled: true
    mac_custom_field: MAC Address
    hardware:
      - id: 12
        name: Rahul MacBook Pro
        asset_tag: SNIPE-12
        serial: C02SNIPEIT1
        status_label: {name: Deployed}
        model: {name: MacBook Pro, manufacturer: {name: Apple}}
        location: {name: Home Lab}
        assigned_to: {id: 3, name: Rahul, email: rahul@example.com}
        custom_fields:
          MAC Address: {field: MAC Address, value: "AA:BB:CC:DD:EE:01"}
EOF

jarvis-oss discover --config .jarvis/tutorial/step2.yaml --source snipeit
jarvis-oss list --config .jarvis/tutorial/step2.yaml
```

```text
snipeit: 1 observation(s)
assets in graph: 2
asset-c22dc766b3b6	macbook-pro.local
asset-0c81f928c5d7	nas.local
```

Still two assets. The Snipe-IT record merged onto the existing MacBook instead of creating a third. Look at it again:

```bash
jarvis-oss asset "$uid" --config .jarvis/tutorial/step2.yaml
```

```text
macbook-pro.local
  uid: asset-c22dc766b3b6
  asset_tag: SNIPE-12  [snipeit]
  kind:
    - device (nmap)
    - hardware (snipeit)
  mac: AA:BB:CC:DD:EE:01  [nmap, snipeit]
  manufacturer: Apple  [snipeit]
  model: MacBook Pro  [snipeit]
  name:
    - macbook-pro.local (nmap)
    - Rahul MacBook Pro (snipeit)
  serial: C02SNIPEIT1  [snipeit]
  site: Home Lab  [snipeit]
  status: Deployed  [snipeit]
  IPs:
    - 192.168.1.10  [nmap]
  Users:
    - Rahul (snipeit)
  Services:
    - tcp/22 OpenSSH (nmap)
    - tcp/445 (nmap)
  Risk Signals:
    - none
  Risk Score: 25 (exposed_services, conflicting_observations)
  Sources:
    - nmap:192.168.1.10  last_seen=2026-12-24T21:01:27.408503+00:00
    - snipeit:12  last_seen=2026-12-24T21:01:32.739100+00:00
  Conflicts:
    - kind: device (nmap) vs hardware (snipeit)
    - name: macbook-pro.local (nmap) vs Rahul MacBook Pro (snipeit)
```

What changed:

- `mac` now shows `[nmap, snipeit]`: both sources agree, so it prints once.
- The asset gained an owner (`Users: Rahul`), a serial, a model, and a site from Snipe-IT.
- The risk score dropped from 80 to 25. `unmanaged`, `no_owner`, and `no_serial` no longer apply because an inventory system now knows this machine.
- The asset's display title is still `macbook-pro.local`. It comes from the first observation and is a label, not the truth.

Two conflicts appeared, and both are worth understanding:

- **`name`**: Nmap sees the DNS hostname, Snipe-IT holds a human label. Both are correct in their own way, so JARVIS keeps both instead of guessing.
- **`kind`**: the Nmap adapter labels hosts `device` and the Snipe-IT adapter labels them `hardware`. This is a vocabulary difference between adapters, not a real disagreement about the machine. It still adds `conflicting_observations` to the risk score today. Read `kind` conflicts as noise until the adapters share a common vocabulary.

## 4. Add a NetBox record that disagrees

Now add the same laptop as NetBox sees it. NetBox agrees on the MAC, asset tag, model, and site, but it reports a **different serial number**, which is the kind of drift that happens when someone swaps a logic board or mistypes an entry.

```bash
cat > .jarvis/tutorial/step3.yaml <<'EOF'
graph:
  backend: memory
  path: .jarvis/tutorial/graph.json
sources:
  netbox:
    enabled: true
    devices:
      - id: 1
        name: macbook-pro.local
        serial: C02NETBOX1
        asset_tag: SNIPE-12
        status: {value: active, label: Active}
        site: {name: Home Lab}
        device_type: {model: MacBook Pro, manufacturer: {name: Apple}}
        primary_ip4: {address: 192.168.1.10/24}
        interfaces:
          - mac_address: "AA:BB:CC:DD:EE:01"
    prefixes:
      - prefix: 192.168.1.0/24
        site: {name: Home Lab}
EOF

jarvis-oss discover --config .jarvis/tutorial/step3.yaml --source netbox
jarvis-oss asset "$uid" --config .jarvis/tutorial/step3.yaml
```

```text
macbook-pro.local
  uid: asset-c22dc766b3b6
  asset_tag: SNIPE-12  [netbox, snipeit]
  kind:
    - device (nmap)
    - hardware (snipeit)
    - device (netbox)
  mac: AA:BB:CC:DD:EE:01  [netbox, nmap, snipeit]
  manufacturer: Apple  [netbox, snipeit]
  model: MacBook Pro  [netbox, snipeit]
  name:
    - macbook-pro.local (nmap)
    - Rahul MacBook Pro (snipeit)
    - macbook-pro.local (netbox)
  serial:
    - C02SNIPEIT1 (snipeit)
    - C02NETBOX1 (netbox)
  site: Home Lab  [netbox, snipeit]
  status:
    - Deployed (snipeit)
    - Active (netbox)
  IPs:
    - 192.168.1.10  [netbox, nmap]
  Users:
    - Rahul (snipeit)
  Network Segment:
    - 192.168.1.0/24 (netbox)
  Services:
    - tcp/22 OpenSSH (nmap)
    - tcp/445 (nmap)
  Risk Signals:
    - none
  Risk Score: 25 (exposed_services, conflicting_observations)
  Sources:
    - netbox:1  last_seen=2026-12-24T21:01:41.123182+00:00
    - nmap:192.168.1.10  last_seen=2026-12-24T21:01:27.408503+00:00
    - snipeit:12  last_seen=2026-12-24T21:01:32.739100+00:00
  Conflicts:
    - kind: device (nmap) vs hardware (snipeit)
    - kind: hardware (snipeit) vs device (netbox)
    - name: macbook-pro.local (nmap) vs Rahul MacBook Pro (snipeit)
    - name: Rahul MacBook Pro (snipeit) vs macbook-pro.local (netbox)
    - serial: C02SNIPEIT1 (snipeit) vs C02NETBOX1 (netbox)
    - status: Deployed (snipeit) vs Active (netbox)
```

This is the core behavior of Fragment 1:

- **Both serials survive.** JARVIS does not prefer Snipe-IT over NetBox or the other way around. The `serial` conflict is the useful finding here: two systems of record disagree about this laptop, and a person should look.
- **Agreement is collapsed, disagreement is expanded.** Fields where every source agrees print on one line with all their sources. Fields that disagree print every claim.
- **The NetBox prefix became a network segment** (`192.168.1.0/24`). If another source placed this asset in a different segment, that would also show up as a conflict.
- **Merge happened on the MAC**, even though NetBox's serial matches nothing already in the graph. Identity resolution and value disagreement are separate questions.

`status` differs too ("Deployed" vs "Active"). Like `kind`, that is mostly two tools using different words for the same state.

## 5. Re-run discovery (idempotency)

Discovery is meant to run on a schedule. Running the same source again updates that source's own claims and its `last_seen`. It does not duplicate anything.

```bash
jarvis-oss discover --config .jarvis/tutorial/step3.yaml --source netbox
jarvis-oss list --config .jarvis/tutorial/step3.yaml
```

You still have 2 assets and the same 6 conflicts. Only `netbox:1 last_seen` moves forward.

Each assertion's id is derived from `{source}:{source_id}` plus the field name, so a re-sync replaces that source's previous value in place. Another source's claim is never touched.

You can inspect the stored graph directly:

```bash
python -c "import json; d=json.load(open('.jarvis/tutorial/graph.json')); print({k: len(v) for k, v in d.items() if v})"
```

```text
{'assets': 2, 'asset_sources': 4, 'assertions': 24, 'edges': 8, 'conflicts': 6, 'risks': 2}
```

## 6. Understand the discovery risk score

`RiskScore` measures **how well you know an asset**, not whether it is under attack. Behavioral risk is Fragment 2's `SentinelScore`. The score is recomputed for every asset a discovery run touches, capped at 100.

| Reason | Points | When it applies |
| --- | --- | --- |
| `unmanaged` | +40 | Seen only by a scanner or monitor (Nmap, Zabbix), not by any inventory system (NetBox, Snipe-IT, GLPI, Open-AudIT) |
| `no_owner` | +20 | No source assigned a person |
| `stale` | +20 | Every source last saw it more than 14 days ago |
| `exposed_services` | +5 each, max +20 | Open ports reported by Nmap |
| `no_serial` | +10 | A hardware-like asset with no serial from any source |
| `conflicting_observations` | +15 | At least one live conflict on the asset |

That explains the scores you saw. The Nmap-only MacBook scored 40 + 20 + 10 (two services) + 10 = 80. After Snipe-IT and NetBox, only the services (+10) and conflicts (+15) remain, so it scored 25.

The `nas.local` host is still Nmap-only. Check it:

```bash
nas=$(jarvis-oss list --config .jarvis/tutorial/step3.yaml | awk '/nas/{print $1}')
jarvis-oss asset "$nas" --config .jarvis/tutorial/step3.yaml
```

It reports `unmanaged`: something on the network that no inventory system claims. Finding those hosts is the main practical payoff of Fragment 1.

## 7. Optional: load the graph into Neo4j

The JSON file is fine for one machine. Neo4j lets you query the graph and is where later fragments build on it.

This step starts a **throwaway** Neo4j container on ports 17474 and 17687. It does not use `docker-compose.yml`, so it cannot collide with a JARVIS Neo4j you already run on 7474/7687, and it does not write tutorial data into your real `oss_neo4j_data` volume.

```bash
export TUTORIAL_NEO4J_PASSWORD=jarvis-tutorial
docker run -d --name jarvis-tutorial-neo4j \
  -p 17474:7474 -p 17687:7687 \
  -e NEO4J_AUTH=neo4j/$TUTORIAL_NEO4J_PASSWORD \
  neo4j:5-community

# Wait until Neo4j accepts connections (usually under 20 seconds)
until docker exec jarvis-tutorial-neo4j cypher-shell -u neo4j -p $TUTORIAL_NEO4J_PASSWORD 'RETURN 1' >/dev/null 2>&1; do sleep 2; done
```

Write a Neo4j config that runs all three tutorial sources at once:

```bash
cat > .jarvis/tutorial/neo4j.yaml <<'EOF'
graph:
  backend: neo4j
  uri: bolt://localhost:17687
  user: neo4j
  password: ${TUTORIAL_NEO4J_PASSWORD}
EOF

# Append the three sources from the earlier steps
sed -n '/^sources:/,$p' .jarvis/tutorial/step1.yaml >> .jarvis/tutorial/neo4j.yaml
sed -n '/^  snipeit:/,$p' .jarvis/tutorial/step2.yaml >> .jarvis/tutorial/neo4j.yaml
sed -n '/^  netbox:/,$p'  .jarvis/tutorial/step3.yaml >> .jarvis/tutorial/neo4j.yaml

jarvis-oss discover --config .jarvis/tutorial/neo4j.yaml --all
jarvis-oss list --config .jarvis/tutorial/neo4j.yaml
```

```text
nmap: 2 observation(s)
netbox: 1 observation(s)
snipeit: 1 observation(s)
assets in graph: 2
asset-528022eb0935	macbook-pro.local
asset-e95c0a0cce96	nas.local
```

`--all` runs every **enabled** inventory source in the config (Nmap, NetBox, and Snipe-IT here). Values like `${TUTORIAL_NEO4J_PASSWORD}` are read from the environment, so secrets stay out of the file.

On an empty database, the first run also prints a Neo4j `warn: relationship type does not exist ... HAS_IP` notification. It is harmless: JARVIS looks for an existing `HAS_IP` edge before the first one has been created.

Open the browser at [http://localhost:17474](http://localhost:17474), connect to `bolt://localhost:17687` (user `neo4j`, password `jarvis-tutorial`), and try these queries. You can also run any of them from the terminal with `docker exec jarvis-tutorial-neo4j cypher-shell -u neo4j -p jarvis-tutorial "<query>"`.

Every conflict, with the sources on each side:

```cypher
MATCH (l:Assertion)-[c:CONFLICTS_WITH]->(r:Assertion)-[:ABOUT]->(a:Asset)
RETURN a.display_name AS asset, c.field AS field,
       l.value AS left_value, l.source AS left_source,
       r.value AS right_value, r.source AS right_source
ORDER BY asset, field
```

```text
asset, field, left_value, left_source, right_value, right_source
"macbook-pro.local", "kind", "device", "nmap", "hardware", "snipeit"
"macbook-pro.local", "kind", "device", "netbox", "hardware", "snipeit"
"macbook-pro.local", "name", "macbook-pro.local", "nmap", "Rahul MacBook Pro", "snipeit"
"macbook-pro.local", "name", "macbook-pro.local", "netbox", "Rahul MacBook Pro", "snipeit"
"macbook-pro.local", "serial", "C02NETBOX1", "netbox", "C02SNIPEIT1", "snipeit"
"macbook-pro.local", "status", "Active", "netbox", "Deployed", "snipeit"
```

Assets that no inventory system knows about:

```cypher
MATCH (a:Asset)<-[:DESCRIBES]-(s:AssetSource)
WITH a, collect(DISTINCT s.source) AS sources
WHERE NONE(x IN sources WHERE x IN ['netbox', 'snipeit', 'glpi', 'openaudit'])
RETURN a.display_name AS asset, sources
```

```text
asset, sources
"nas.local", ["nmap"]
```

The neighborhood of one asset: its owner, IPs, segment, services, and risk. In the browser, return the nodes to see them drawn as a graph:

```cypher
MATCH (a:Asset)
WHERE a.display_name = 'macbook-pro.local'
OPTIONAL MATCH (a)-[r]->(n)
WHERE type(r) IN ['ASSIGNED_TO', 'HAS_IP', 'IN_SEGMENT', 'EXPOSES', 'RUNS_APP', 'HAS_RISK']
RETURN a, r, n
```

Or as a table:

```cypher
MATCH (a:Asset {display_name: 'macbook-pro.local'})-[r]->(n)
WHERE type(r) IN ['ASSIGNED_TO', 'HAS_IP', 'IN_SEGMENT', 'EXPOSES', 'RUNS_APP', 'HAS_RISK']
RETURN type(r) AS rel, r.source AS source, labels(n)[0] AS node,
       coalesce(n.value, n.name, n.key, toString(n.score)) AS target
```

`HAS_IP` appears twice for `192.168.1.10`, once from Nmap and once from NetBox. Set-valued facts keep one edge per source, so you can always tell who reported what.

The main node and relationship types:

| Node / relationship | Meaning |
| --- | --- |
| `Asset` | One real-world thing, with a stable JARVIS `uid` |
| `AssetSource` | One source record, keyed `{source}:{source_id}` |
| `(AssetSource)-[:DESCRIBES]->(Asset)` | This source record is about this asset |
| `(AssetSource)-[:ASSERTS]->(Assertion)-[:ABOUT]->(Asset)` | One source's claim about one field |
| `(Assertion)-[:CONFLICTS_WITH]->(Assertion)` | Two live claims disagree after normalization |
| `HAS_IP`, `IN_SEGMENT`, `ASSIGNED_TO`, `RUNS_APP`, `EXPOSES` | Set-valued facts, each tagged with its `source` |
| `POSSIBLE_DUPLICATE` | Strong keys pointed at two different assets; a human should decide |
| `HAS_RISK` to `RiskScore` | Current discovery risk with its reasons |

When you are done, remove the tutorial database and its data:

```bash
docker rm -f -v jarvis-tutorial-neo4j
```

For real use, `docker compose up -d` starts the project's persistent Neo4j on the default ports, and `graph.backend: neo4j` with `uri: bolt://localhost:7687` in `config/sources.yaml` points JARVIS at it.

## 8. Connect your real sources

Copy the example config. It is the starting point for real use:

```bash
cp config/sources.example.yaml config/sources.yaml
```

Enable the tools you run and supply credentials through environment variables. Each source is read-only and only calls the endpoints listed here.

| Source | Config keys | What it calls | What it may assert |
| --- | --- | --- | --- |
| Nmap | `target` or `xml_path` | `nmap -oX - -sV <target>` | hostname, IP, MAC, open services, scan CIDR as a weak segment |
| NetBox | `url`, `token`, optional `owner_custom_field` | `/api/dcim/devices/`, `/api/ipam/ip-addresses/`, `/api/ipam/prefixes/` | serial, asset tag, model, manufacturer, site, status, MAC, IP, prefix and VLAN |
| Open-AudIT | `url`, `username`, `password` | `POST /open-audit/index.php/logon`, then `devices` and `components` | hostname, serial, model, OS, IPs, installed software, explicit owner or contact |
| Zabbix | `url`, `user`, `password` | JSON-RPC `user.login`, `host.get` with inventory and interfaces | host, OS, serial, MAC, asset tag, model, vendor, location, interface IPs |
| GLPI | `url`, `app_token`, `user_token` (or `login`/`password`) | `initSession`, then `Computer`, `NetworkEquipment`, `Printer`, `Phone` | serial, asset tag, model, OS, MAC, IP, installed software, assigned user, network |
| Snipe-IT | `url`, `token`, optional `mac_custom_field`, `ip_custom_field` | `GET /api/v1/hardware` | asset tag, serial, model, status, location, assignee, MAC or IP from custom fields |

For example, to enable NetBox:

```yaml
sources:
  netbox:
    enabled: true
    url: ${NETBOX_URL}
    token: ${NETBOX_TOKEN}
```

```bash
export NETBOX_URL=https://netbox.example.lan
export NETBOX_TOKEN=...
jarvis-oss discover --config config/sources.yaml --source netbox
```

Run each source on its own first and check `jarvis-oss list` after each one. If assets that should merge stay separate, the sources share no strong key (serial, MAC, or asset tag). Adding a MAC custom field in Snipe-IT, or recording serials in NetBox, is usually the fix. Once each source works, schedule:

```bash
jarvis-oss discover --config config/sources.yaml --all
```

Fragment 1 never deletes anything. A source record that disappears from its tool stays in the graph and ages into the `stale` risk reason.

## 9. Scan a live network with Nmap

Nmap never runs without an explicit target, so a misconfigured job cannot scan a network you did not choose. Only scan networks you own or are authorized to test.

```bash
brew install nmap
jarvis-oss discover --config config/sources.yaml --source nmap --target 192.168.1.0/24
```

`--target` forces a live scan even when `xml_path` is set in the config. The target is also recorded as a weak network segment on each host.

A `-sV` scan of a /24 can take several minutes. To scan once and replay it while you iterate, save the XML and point `xml_path` at it:

```bash
nmap -sV -oX .jarvis/my-scan.xml 192.168.1.0/24
```

```yaml
sources:
  nmap:
    enabled: true
    xml_path: .jarvis/my-scan.xml
```

Hosts without a reverse-DNS name show up in `jarvis-oss list` under their IP address. Adding an inventory source that knows their MAC merges a name, owner, and serial onto them.

## Troubleshooting

**`nmap binary not found ('nmap')`**: `nmap` is not on your `PATH`. Install it (`brew install nmap`), or remove `--target` and use `xml_path` with a recorded scan.

**`nmap requires --target, xml_path, or xml`**: the Nmap source has nothing to read. Set one of them; there is deliberately no default network.

**`asset not found: <uid>`**: uids are generated per graph. Run `jarvis-oss list` against the same `--config` (and therefore the same graph file or database) and copy the uid from there.

**Two records for the same machine**: they share no serial, MAC, or asset tag, and their hostnames do not match with a common site or IP. JARVIS will not merge on IP alone. Add a shared key in one of the source systems.

**A `kind` or `status` conflict on almost every asset**: these are vocabulary differences between adapters, not a real disagreement about the machine (see step 3). Focus on `serial`, `asset_tag`, `mac`, and owner conflicts.

**`Bind for 0.0.0.0:7687 failed: port is already allocated`**: another Neo4j (often your own `docker compose` one) already holds the port. The tutorial uses 17474/17687 for this reason; for real use, stop the other container or change the ports.

**`--config` placement**: both `jarvis-oss --config X discover ...` and `jarvis-oss discover --config X ...` work.

**`PytestCacheWarning: cache could not write path .pytest_cache/...`** when running `pytest`: harmless. Tests still pass. Run `rm -rf .pytest_cache` to clear it.

## Clean up

```bash
rm -rf .jarvis/tutorial
docker rm -f -v jarvis-tutorial-neo4j   # only if you ran step 7
```

## Where this goes next

Fragment 1 builds the inventory: what exists, who owns it, and where the sources disagree. Fragment 2 (`jarvis-oss observe`) adds how those assets behave on the network, attributing Zeek, Suricata, Arkime, and Wazuh events to the assets discovered here. See the main [README](../../README.md).
