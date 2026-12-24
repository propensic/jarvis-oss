# Fragment 3 Tutorial: Identity Graph

**Fragment 3: Identity Graph** answers: _who can act, through which accounts, federated logins, groups, and apps?_

JARVIS does not replace Keycloak, Authentik, Zitadel, or Authelia, and it never deploys or starts them. It consumes their directory and access state into the same graph that already holds Fragment 1 assets and Fragment 2 network visibility, while preserving conflicting claims and never storing secrets, password hashes, or tokens.

---

## 1. Prerequisites

From `jarvis/oss`:

```bash
cd jarvis/oss
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

cp config/sources.example.yaml config/sources.yaml
```

By default, `config/sources.example.yaml` uses the local JSON-backed in-memory store (`.jarvis/graph.json`) and enables the recorded Keycloak fixture (`tests/fixtures/identity/keycloak_dump.json`), so you do **not** need a running Keycloak server or Neo4j instance to follow this tutorial.

---

## 2. Quick Start (Fixture-First)

### Step 1: Discover assets (Fragment 1)

Run Nmap discovery first so the graph has assets that apps can join to:

```bash
jarvis-oss discover --config config/sources.yaml --source nmap
```

### Step 2: Ingest Keycloak identities (Fragment 3)

```bash
jarvis-oss identify --config config/sources.yaml --source keycloak
```

Expected output:

```text
keycloak: 2 account(s)
people in graph: 2
```

### Step 3: List people and inspect a person tree

```bash
jarvis-oss people --config config/sources.yaml
```

Inspect Rahul's identity tree:

```bash
jarvis-oss person email:rahul@example.com --config config/sources.yaml
```

You will see:
- **Accounts**: `keycloak:home:kc-u-1`
- **Federated logins** (`FEDERATED_AS`): `github:12345`, `google:g-999`
- **Groups** (`MEMBER_OF`): `admins`
- **Apps** (`CAN_ACCESS`): `Synology DSM`
- **Devices** (`ASSIGNED_TO`): any Fragment 1 assets assigned to `email:rahul@example.com`
- **Identity Score**: behavioral/hygiene score for this person
- **Assertions & Conflicts**: every source's claims, including stale email history

---

## 3. Running All Four Identity Sources

`config/sources.example.yaml` includes recorded fixtures for all four supported IdPs:

- `keycloak` → `tests/fixtures/identity/keycloak_dump.json`
- `authentik` → `tests/fixtures/identity/authentik_dump.json`
- `zitadel` → `tests/fixtures/identity/zitadel_dump.json`
- `authelia` → `tests/fixtures/identity/authelia_users.yml` + `tests/fixtures/identity/authelia_config.yml`

You can run any source explicitly with `--source` (even if `enabled: false` in YAML), or set `enabled: true` and run `--all`:

```bash
jarvis-oss identify --config config/sources.yaml --source authentik
jarvis-oss identify --config config/sources.yaml --source zitadel
jarvis-oss identify --config config/sources.yaml --source authelia
```

Then re-inspect Rahul:

```bash
jarvis-oss person email:rahul@example.com --config config/sources.yaml
```

Notice what happened:
1. **One `Person`, multiple `Account`s**: Keycloak (`keycloak:home:kc-u-1`), Authentik (`authentik:home:42`), Zitadel (`zitadel:propensic:z-u-1`), and Authelia (`authelia:file:rahul`) all attach to `email:rahul@example.com` via `HAS_ACCOUNT`, without collapsing into a single account.
2. **Federated identities stay distinct**: `github:12345` and `google:g-999` are separate `Account` nodes linked via `FEDERATED_AS`.
3. **Conflicts are preserved**: Keycloak asserts `Rahul Khanna`, Authentik asserts `Rahul K.`, and Authelia asserts `Rahul`. All three assertions remain and are reported under `Conflicts:`.
4. **No fuzzy name merging**: Authelia's `localonly` user (display name `Rahul`, no email) stays at `authelia:file:localonly` and does **not** merge into `email:rahul@example.com` or an email-less GLPI owner named `Rahul`.

---

## 4. Joining Identity to Devices and Apps

Fragment 3 connects to Fragment 1 in two explicit ways:

1. **Device ownership (`ASSIGNED_TO`)**: When a Fragment 1 inventory source (such as Snipe-IT or NetBox) assigns a device to a user with an email, JARVIS creates a `Person` keyed by `email:{addr}`. When an IdP reports an account with that same normalized email (and no conflicting live email claims), `HAS_ACCOUNT` attaches to that `Person`. Running `jarvis-oss asset <uid>` then shows an `Identities:` section listing the owner's accounts, federated logins, and apps.
2. **App hosting (`HOSTED_BY`)**: When an `IdentityApp` has a URL whose hostname matches an asset's live `name` assertion exactly (case-folded, e.g. `https://nas.local` → asset named `nas.local`), JARVIS adds `(:IdentityApp)-[:HOSTED_BY]->(:Asset)`. It never guesses by IP.

---

## 5. Key Design Rules

### Stable Account Identity & Email Changes
- Every `Account` is keyed by its source-native identity: `{source}:{directory}:{account_id}` (or `{provider}:{external_id}` for federated subjects). Email, username, and display name never become the `Account` key.
- If an account's email changes on a later sync:
  - The `Account.key` does **not** change.
  - The previous email assertion from that source is marked `stale` (preserved for history) and the new email is written as a live assertion.
  - Existing `HAS_ACCOUNT` and `ASSIGNED_TO` edges stay where they are — JARVIS never automatically moves device ownership when live email claims conflict.
  - If another source (e.g. Snipe-IT) still asserts the old email, both live claims remain with `CONFLICTS_WITH`.

### Secrets & Hashes Are Never Stored
| Source | Consumed | Never Stored |
| --- | --- | --- |
| **Keycloak** | users, groups, federated logins, clients, MFA factor types, consents | client `secret`, tokens, sessions, events |
| **Authentik** | users, groups, applications, user source connections | tokens, impersonate/recovery endpoints, sessions |
| **Zitadel** | users, IDP links, projects/applications, user grants | PATs, session tokens, machine keys |
| **Authelia** | `users_database.yml` users/groups, `configuration.yml` `access_control` rules | `password` hashes, secrets |

---

## 6. Identity Risk (`IdentityScore`)

`IdentityScore` (0–100) is computed per touched `Person` and is independent of Fragment 1 `RiskScore` and Fragment 2 `SentinelScore`:

| Reason | Points | Meaning |
| --- | --- | --- |
| `no_mfa` | +20 | Enabled account with no MFA factor metadata |
| `disabled_owner` | +20 | Disabled account whose `Person` still has live `ASSIGNED_TO` devices |
| `unlinked_identity` | +15 | IdP `Person` with no `ASSIGNED_TO` device and no `HOSTED_BY` join |
| `conflicting_identity` | +15 | Live identity assertion conflicts on the `Person` or its accounts |
| `stale_identity` | +20 | Local or federated account stale or unseen for > 14 days |
| `open_relying_party` | +10 | `access_model=open` app reachable from the person's directory |

---

## 7. Connecting to Live IdPs

Comment out the fixture path (`users_path` / `dump_path`) and configure live credentials using `${ENV}` variables in `config/sources.yaml`:

### Keycloak (live)
```yaml
  keycloak:
    enabled: true
    url: ${KEYCLOAK_URL}
    realm: ${KEYCLOAK_REALM}          # required in live mode (never defaults to master)
    client_id: ${KEYCLOAK_CLIENT_ID}
    client_secret: ${KEYCLOAK_CLIENT_SECRET}
    # For self-signed / LAN CAs:
    # ca_file: /path/to/lan-ca.pem
    # verify: false
```

Create a confidential client in the target realm with **Service Accounts Enabled** and assign these `realm-management` roles:
- `view-users`
- `query-groups`
- `query-clients`
- `view-identity-providers`

### Authentik (live)
```yaml
  authentik:
    enabled: true
    url: ${AUTHENTIK_URL}
    token: ${AUTHENTIK_TOKEN}
```

### Zitadel (live)
```yaml
  zitadel:
    enabled: true
    url: ${ZITADEL_URL}
    token: ${ZITADEL_TOKEN}
    org: ${ZITADEL_ORG}
```

### Authelia (file-based)
Authelia has no admin directory API; point directly at its YAML files:
```yaml
  authelia:
    enabled: true
    users_database_path: /path/to/users_database.yml
    configuration_path: /path/to/configuration.yml
```

---

## 8. Running with Neo4j & Running Tests

To persist the identity graph in Neo4j instead of `.jarvis/graph.json`:

```bash
export NEO4J_PASSWORD=jarvis-dev
docker compose up -d
```

Set `graph.backend: neo4j` in `config/sources.yaml` and re-run `jarvis-oss identify`.

Run the Fragment 3 test suite (unit tests use fixtures; Neo4j test runs automatically when Bolt is reachable):

```bash
.venv/bin/pytest tests/test_identity.py tests/test_neo4j_identity.py
```
