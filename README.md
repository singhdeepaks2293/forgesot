# ForgeSoT

A lightweight **Network Source of Truth** in Rust: **one binary + one SQLite
file**. Runs **API-only** or **API + GUI** from the same binary. No
PostgreSQL, Redis, Celery, Node, or Python runtime.

ForgeSoT stores *intended state only* — it does not talk to network devices.
Automation tools consume its REST API.

> **Scope wording (honest):** ForgeSoT implements a *selected documented
> compatibility subset* of NetBox + Nautobot concepts — not complete parity
> with either. Model/field concepts are adapted from
> [NetBox](https://github.com/netbox-community/netbox) and
> [Nautobot](https://github.com/nautobot/nautobot) (both Apache-2.0);
> no code was copied. This is a first working release (M0+M1+M2 core plus
> registry catalog for the rest), **not production-ready** — see the scope
> table below.

## Quick start

```sh
cargo build --release          # binary: target/release/forgesot

# 1. Initialize (admin from env — never a default password).
#    `admin` is reserved for Molecule OIDC, so this creates the local
#    break-glass user `breakglass-admin` (log in locally with that name).
FORGESOT_ADMIN_USER=admin FORGESOT_ADMIN_PASSWORD='change-me-please' \
  ./target/release/forgesot init --db forgesot.db

# 2a. API only
./target/release/forgesot serve --api-only --bind 127.0.0.1:8080 --db forgesot.db

# 2b. API + GUI (GUI at http://127.0.0.1:8080/ , API at /api/v1/)
./target/release/forgesot serve --with-gui --bind 127.0.0.1:8080 --db forgesot.db

# 3. Create an API token (shown once)
./target/release/forgesot token create --db forgesot.db --user breakglass-admin --name automation
./target/release/forgesot token create --db forgesot.db --user breakglass-admin --name readonly --read-only
```

Non-loopback binds refuse plain HTTP unless you pass `--insecure-http`
(terminate TLS in a reverse proxy for real deployments). Webhook
deliveries to private/loopback targets are blocked unless you pass
`--allow-private-webhooks` (local testing only).

Other commands: `backup` (VACUUM INTO), `check` (schema-drift + FK +
polymorphic dangling scan), `export` / `import` (JSON, all entities).

## API examples

```sh
TOKEN=fst_...   # from token create
H="Authorization: Token $TOKEN"

curl -s localhost:8080/healthz
curl -s -H "$H" localhost:8080/api/v1/status
curl -s -H "$H" localhost:8080/api/v1/schema | head
curl -s -H "$H" localhost:8080/api/openapi.json | head

# create a site (location_type seeded: region/site/building/floor/room/row)
curl -s -H "$H" 'localhost:8080/api/v1/location-types?slug=site'
curl -s -H "$H" -H 'content-type: application/json' -X POST localhost:8080/api/v1/locations \
  -d '{"name":"Pune DC","slug":"pune-dc","location_type_id":"<site-type-id>"}'

# IPAM: create prefix, preview free IPs (GET never mutates), allocate (POST)
curl -s -H "$H" 'localhost:8080/api/v1/namespaces?name=Global'
curl -s -H "$H" -H 'content-type: application/json' -X POST localhost:8080/api/v1/prefixes \
  -d '{"prefix":"10.0.0.0/24","namespace_id":"<global-ns-id>"}'
curl -s -H "$H" localhost:8080/api/v1/prefixes/<id>/available-ips
curl -s -H "$H" -H 'content-type: application/json' -X POST \
  localhost:8080/api/v1/prefixes/<id>/available-ips -d '{}'
curl -s -H "$H" localhost:8080/api/v1/prefixes/<id>/utilization

# list with search / filter / ordering / pagination
curl -s -H "$H" 'localhost:8080/api/v1/devices?q=sw&ordering=-created&limit=10'
curl -s -H "$H" 'localhost:8080/api/v1/search?q=pune'
```

Conventions: `/api/v1/{plural}`, UUID ids, `limit`/`offset` + `count`,
typed filters (`field`, `field__gte`, `field__contains`, …), `q` search,
`ordering` allowlist, `?brief=1`, `?nested=1`, error envelope
`{"error":{"code","message","fields"}}`, optimistic concurrency via
`version` + `If-Match` (409 on stale), `Idempotency-Key` on POST
(7-day replay window), bulk `POST/PATCH/DELETE /api/v1/{plural}/bulk`
(all-or-nothing), changelog field-diff + per-object journal.

Auth: local users (Argon2id), groups, deny-by-default entity/action
permissions, API tokens (SHA-256 hash stored, shown once, read-only flag
enforced on every route), GUI session cookie + CSRF, login rate limiting.
Secrets are **references only** (`secret_ref`) — secret values are never stored.

### SSO: Molecule OIDC relying party (M6)

Optional; local break-glass login always remains. Configure via env
(secret from env only, never stored/logged):

```sh
MOLECULE_OIDC_ISSUER=https://molecule.example   # discovery at /.well-known/openid-configuration
MOLECULE_OIDC_CLIENT_ID=forgesot                # default if unset
MOLECULE_OIDC_CLIENT_SECRET=...                 # from your vault
MOLECULE_OIDC_REDIRECT_URI=https://forgesot.example/auth/oidc/callback
```

All of issuer+secret+redirect must be set or OIDC stays disabled.
Routes: `GET /auth/oidc/login` (authorization code + PKCE S256,
state+nonce, browser-bound state cookie), `GET /auth/oidc/callback`
(code exchange via `client_secret_post`, id_token verified against
issuer JWKS: ES256 only, kid lookup with one JWKS refresh on unknown
kid, iss/aud=`forgesot`/exp/nbf with 60s skew, nonce), `GET|POST
/auth/oidc/logout` (local session deleted; redirects to the provider
`end_session_endpoint` when advertised — no `id_token_hint`, the
id_token is never stored, so the provider may show its own logout
confirmation). The GUI shows **Login with Molecule** when configured
(`GET /api/v1/auth/config`). OIDC sessions use the existing session
cookie + CSRF mechanism. API calls may also send a Molecule
`Authorization: Bearer <JWT>` (same JWKS/audience/expiry verification)
alongside existing `fst_` API tokens.

Role claim (`role`/`molecule_role` string or `roles` array; username
from `preferred_username`/`username`/`sub`) maps onto existing RBAC:

| Molecule role | ForgeSoT mapping |
|---|---|
| `admin` | shadow user `is_superuser=1` (existing bypass), group `sso-admins` |
| `l3` | group `sso-l3`: view/add/change/delete on non-system entities, view-only on system entities (user/group/permission/api_token/…). ForgeSoT has no non-superuser admin tier, so l3 is data-admin, **not** superuser, and cannot manage users/groups/permissions/tokens |
| `operator` | group `sso-operators`: view everywhere, add/change (no delete) on non-system entities |
| `viewer`/`l1`/`l2` | group `sso-viewers`: view everywhere + read-only identity (mutations rejected on every route) |

Shadow users are provisioned by username with **no local password**,
bound to issuer+subject. Role is re-synced on every login and every
Bearer request: a downgrade replaces superuser/group immediately and
login revokes all prior sessions; unknown/missing role or a disabled
claim (`disabled`/`enabled=false`/`active=false`) deactivates the
shadow and revokes its sessions. An OIDC username colliding with a
local password (break-glass) account or a different subject is
refused, never merged — with one reserved-name exception: `admin`
belongs to the Molecule OIDC shadow superuser. A pre-existing local
password account named `admin` (any case, no OIDC marker) is renamed
in place to `breakglass-admin` on `init`/`serve` migration (and
defensively on OIDC sync), preserving its id, password, groups,
sessions and API tokens; afterwards the same password logs in
locally as `breakglass-admin`, `admin` with that password fails, and
Molecule OIDC `admin` provisions its own separate password-less
shadow superuser. Bootstrap likewise creates `breakglass-admin`
when `FORGESOT_ADMIN_USER=admin`. If `breakglass-admin` already
exists as a different account, startup/OIDC sync fails loudly and
nothing is merged or deleted — resolve the name clash manually.
`sso-*` group permissions are managed and
reset to the mapping on each sync — do not hand-edit them. Verified
against a fake OIDC/JWKS provider in `tests/oidc.rs`; not yet verified
against a live Molecule issuer.

## How it works

Every entity is declared **once** in `src/registry.rs` (name, fields with
type/required/unique/FK/enum/mutability, unique-together sets, polymorphic
allowlists). From the registry we derive SQLite DDL (typed columns, real FK
constraints, unique indexes — no JSON-blob table), REST CRUD + filters,
OpenAPI, `/api/v1/schema`, and the GUI list/detail/form rendering. IPAM
addresses are stored as canonical network-order **bytes BLOB + family +
prefixlen**; the API exposes text only. Allocation runs inside
`BEGIN IMMEDIATE`; GET previews never mutate.

113 entity types are registered: tenancy, locations, DCIM (devices,
interfaces, components, cables, racks, power, modules, templates), IPAM
(namespaces, VRFs, VLANs, prefixes, IPs, FHRP, services), circuits,
virtualization/cloud, VPN, wireless, contacts/teams, custom fields,
relationships, config contexts, dynamic groups, webhooks, data sources
(metadata only), secret refs/groups, software, users/groups/permissions/
tokens, changelog/journal/attachments, field provenance.

## Scope vs plan milestones (honest)

| Area | Status |
|---|---|
| M0 skeleton: registry, migrations, drift check, auth/token/RBAC deny-by-default, generic CRUD, changelog, schema/OpenAPI, api-only vs gui, seed, CLI init/token/backup | ✅ implemented + tested |
| M1 DCIM core: device/interface/rack/cable/components/modules + validators (interface lag/bridge/parent per §9.1, rack overlap, cable cardinality, polymorphic delete-block) | ✅ implemented + tested |
| M2 IPAM core: namespace/VRF/VLAN/prefix/IP allocation + utilization, hierarchy parent/depth + child promotion, address skip rules (/31, /32, ::, /127, /128), NAT duplicate rule | ✅ implemented + tested |
| M3 catalog: circuits/virtualization/cloud/VPN/wireless/FHRP/services/contacts/custom-fields/relationships/config-context resolution/dynamic-group members/software/secret-refs | ⚠️ registry CRUD for all; special validators for many; config-context + dynamic groups implemented; data_source is metadata-only |
| M3 webhook delivery engine | ✅ implemented + tested (see below) |
| M4 GUI: schema-generated list/detail/forms, dashboard, global search, prefix utilization + allocate, journal, rack elevation, cable trace, inventory download, webhook test/retry, CSV export | ✅ implemented (basic, vanilla JS, public API only) |
| M4 rack elevation / cable trace / Ansible+Nornir inventory / CSV import-export / component template instantiation | ✅ implemented + tested (see below) |
| M5 hardening: object-level RBAC constraints, load test (10k devices/100k IPs), backup/restore drill, Dockerfile, release packaging | ✅ implemented + tested (Dockerfile/compose syntax-inspected only — no Docker in authoring env; see below) |
| GUI style + field audit | ✅ VireoNet/Breeze-style minimal UI; every writable field editable via API + GUI form, read-only/computed shown disabled (automated audit test) |
| SSO M6 Molecule OIDC relying party (ES256, PKCE, role sync, Bearer JWT) | ✅ implemented + fake-provider tested (live Molecule issuer unverified) |
| GraphQL, LDAP, jobs/automation, branching, Postgres, HA | ❌ explicitly gated / non-goals |
| UUID storage | ⚠️ deliberate deviation kept: UUIDv7-layout TEXT ids (plan said BLOB(16)); migrating every table/FK/polymorphic ref + API/GUI/import-export was judged unsafe for M5 — revisit with a dedicated migration |
| Component templates | ✅ device creation auto-instantiates components from device-type templates (see below) |

## M3/M4 features

**Webhook delivery engine** (`src/webhooks.rs`). Creating, updating, or
deleting any object (including bulk and IPAM allocation, which share the
same write path) enqueues a `webhook_delivery` row **in the same
transaction** for every enabled webhook whose `content_types` (empty or
`*` = all) and `events` (`created`/`updated`/`deleted`, empty = all)
match. Changelog, journal, webhook, and webhook_delivery events are
never emitted (no loops). Payload: `{event, object_type, object_id,
timestamp, data}` where `data` is a snapshot with any
secret/password/token field stripped — `secret_ref` is never resolved
into a payload. A worker thread in serve mode polls for due deliveries
and POSTs/PUTs/PATCHes JSON (ureq, rustls, TLS verification on unless
the webhook sets `ssl_verify=false`; redirects are not followed).
Headers: the webhook's own `headers` (cannot override `x-forgesot-*`,
`content-type`, or `host`), `X-ForgeSoT-Event`, `X-ForgeSoT-Delivery`.
If the webhook has a `secret_ref`, the signing key is read at delivery
time from the environment variable
`FORGESOT_SECRET_<SECRET_REF_NAME_UPPER_SNAKE>` (e.g. secret_ref named
`Hook Key` → `FORGESOT_SECRET_HOOK_KEY`) and sent as
`X-ForgeSoT-Signature: sha256=<HMAC-SHA256 hex>`; the key is never
stored or logged. SSRF guard, re-checked at delivery time: cloud
metadata (`169.254.169.254`, `metadata.google*`) is always blocked;
loopback/private/link-local/CGNAT literal IPs, `localhost`, and
hostnames resolving to private addresses are blocked unless the server
was started with `--allow-private-webhooks` (local testing only).
Blocked deliveries go straight to `dead`. Other failures retry with
exponential backoff (`attempts² × base`, base from
`FORGESOT_WEBHOOK_RETRY_BASE_SECS`, default 2s, capped at 1h), max 5
attempts then `dead`; 2xx = `delivered` with `response_code` recorded.
Queue cap: 10,000 pending/failed deliveries; beyond that new deliveries
are dropped (logged to stderr) rather than failing the user's write.
`POST /api/v1/webhooks/{id}/test` enqueues a test event (even if the
webhook is disabled; SSRF rules still apply).
`POST /api/v1/webhook-deliveries/{id}/retry` resets a dead/failed
delivery to pending. Both need `change` permission; read-only tokens
are rejected. Known residual: the SSRF hostname check and the HTTP
connect resolve DNS separately (rebinding TOCTOU); literal-IP and
metadata protections are exact.

**Rack elevation** — `GET /api/v1/racks/{id}/elevation` returns
`{rack, u_height, front, rear, reservations, utilization, ...}`.
`position` is the lowest occupied unit; device height is
`ceil(device_type.u_height)`, min 1. GUI rack detail renders front/rear
grids.

**Cable trace** — `GET /api/v1/interfaces/{id}/trace`,
`GET /api/v1/cables/{id}/trace`, or generic
`GET /api/v1/trace?object_type=&object_id=`. Walks component → cable →
other termination, front_port ↔ rear_port, circuit_termination →
circuit → other termination, power_outlet → power_port/feed, wireless
links. Returns ordered `hops` (`object_type`, `object_id`, `label`,
`cable_id`) and `termination_reason` (`end` / `unconnected` / `loop`)
with visited-set loop protection. Breakout cables: the first branch is
followed (documented limitation). GUI interface/cable detail has a
Trace button.

**Inventory export** — `GET /api/v1/inventory/ansible` returns Ansible
dynamic-inventory JSON (`_meta.hostvars`, `all.children`, one
`{hosts:[...]}` per group); `GET /api/v1/inventory/nornir` returns
`{hosts, groups}`. Groups: `loc_<location-slug>`, `role_<role-slug>`,
`platform_<platform>`, `tenant_<tenant-slug>` (sanitized). Platform is
the platform's `napalm_driver` when set, else its slug.
`ansible_host` = primary_ip4/6 address without prefixlen, else OOB IP,
else device name. Hostvars also carry `forgesot_id`, location, role,
platform, status, serial, asset_tag, interface summary (with IPs), and
resolved config context. Unnamed devices are skipped and counted
(`forgesot_skipped_unnamed`); duplicate names are disambiguated with a
`-2`/`-3` suffix. Requires `view` on device.

**CSV import/export** — `GET /api/v1/{plural}/export.csv` (list filters
apply, capped at 10,000 rows) and `POST /api/v1/{plural}/import.csv`
(`text/csv`, header row = field names). Import goes through the same
validation/RBAC/changelog/webhook path as JSON create, is
all-or-nothing, and reports the failing row number. Read-only/computed
columns in an export are ignored on import, and rows whose `id`
already exists are updated (upsert), so export → import round-trips
on the same DB as well as into a fresh one; duplicate unique values
on new rows roll back the whole import.
`changelog` and `api_token` cannot be CSV-imported. GUI lists have an
Export CSV button.

**Component template instantiation** — creating a device (single, bulk,
or CSV import) auto-creates components from its device type's templates
(interface/console/console-server/power/front/rear/device-bay/
module-bay/inventory-item) in the same transaction. `{position}` in a
template name expands to the template's `position` field if present,
else its 1-based index among templates of that kind; `{device}` expands
to the device name. Existing component names on the device are skipped.
Front ports are wired to the instantiated rear port; a front-port
template whose rear port cannot be resolved is skipped rather than
failing device creation. Each instantiated component gets its own
changelog (and webhook event). Opt out with `?instantiate=false`.
The create response reports `_instantiated_components`. CLI JSON import
does not instantiate (exports already contain the components).

Entities without special validators are registry-only CRUD with generic
field/FK/unique/custom-field/status-role/polymorphic validation. That is
still real integrity (typed SQL + FKs), but e.g. IKE/IPSec proposal
semantics are not cross-validated beyond field types.

## Tests

```sh
cargo test    # 26 integration tests: auth deny, read-only token, 409 stale,
              # mass-assignment, custom fields, idempotency, bulk rollback,
              # interface lag/bridge rules, allocation + GET-no-mutate,
              # prefix hierarchy/promotion, polymorphic delete-block,
              # provenance reconcile, rack overlap, cable rules, GUI modes,
              # webhook delivery+HMAC+retry/dead+SSRF (local receiver),
              # rack elevation, cable trace (patch panel + circuit),
              # Ansible/Nornir shape, CSV roundtrip + bad-row rollback,
              # template instantiation, M5 RBAC constraints (tenant scope,
              # bulk/CSV bypass, invalid grammar), field-editable audit
              # (schema/OpenAPI/GUI cover every field of all 113 entities),
              # E2E regressions (JSON scalars, required custom fields,
              # status/OpenAPI auth, cluster-group config context,
              # bulk/CSV superuser guard, cascade-delete message, CSV
              # upsert, dynamic-group filter validation, JSON
              # export/import with circular references),
              # + tests/oidc.rs fake Molecule OIDC/JWKS (roles, expired,
              # wrong aud/nonce/state, unknown kid, downgrade/disable,
              # break-glass, Bearer JWT read-only)
```

## Docs

- `docs/replication-guide.md` — step-by-step, simple language.
- `docs/load-test.md` — 10k devices / 100k IPs measurements (this VM).
- `docs/backup-restore.md` — backup/restore drill + evidence.
- `docs/e2e-report.md` — exhaustive end-to-end verification: every
  entity/field filled + round-tripped, every GUI page, wiring
  scenarios, bugs found/fixed. Re-run: `python3 scripts/e2e_full.py`.
- `AGENTS.md` — canonical design rules (plan §8/§9) for future work.
- Plan: `~/workspace/rust-nsot-plan-v3.md` (3/3 agreed: Muse + Qwen3.8-Max + ChatGPT).

License: Apache-2.0 (proposed in plan; see `LICENSE`).


## M5 features (v0.2.0)

**Object-level RBAC constraints** (`src/rbac.rs`). A permission may carry
`constraints` JSON, e.g. tenant-scoped device access:

```json
{"all":[{"field":"tenant_id","op":"eq","value":"<tenant-id>"},
        {"field":"location_id","op":"in","value":["<loc-1>","<loc-2>"]}]}
```

Ops: `eq`, `ne`, `in`, `not_in`, `is_null`, `not_null`. Field must be a
declared scalar field of the permission's entity, or one FK hop
(`tenant_id.slug`). Anything outside the grammar (unknown field/op, wrong
value type, extra keys, constraints on entity `*`) is rejected at
permission create/update; evaluation errors deny. Enforcement: list, get
(404, no leak), search, inventory, trace (whole trace denied if any hop is
out of scope), rack elevation, CSV export are filtered; create, update
(existing *and* resulting object), delete, bulk, CSV import and IPAM
allocation check the resulting object (403). Multiple grants union (any
grant allowing wins); superusers bypass; read-only tokens stay read-only.
The GUI permission form shows the grammar as a hint.

**GUI**: VireoNet/KDE-Breeze style — light `#fcfcfc` view, blue
`#1a6ea8`/`#3daee9`, slim grouped left nav, top global search + user +
GUI-mode indicator, dense sticky-header tables, status pills, compact
grouped forms, optional dark theme. **Every field editable everywhere**:
GUI forms render *all* fields of every entity (FK pickers, FK multi-select,
enums, dates, JSON/custom-fields editors, tags) — writable enabled,
read-only/computed disabled with reason; the same fields are accepted by
POST/PATCH in both `--api-only` and `--with-gui` modes, and OpenAPI
`components.schemas` lists every field with `x-mutability`. An automated
audit test asserts schema == OpenAPI == GUI generation for all 113
entities plus PATCH round-trips per field type.

**Load test**: `scripts/load-test.sh` — 10k devices / 100k IPs; see
`docs/load-test.md` for p50/p95 and honest limits (single-connection
serialization, LIKE search, in-memory inventory).

**Backup/restore + audit**: `scripts/backup-restore-drill.sh`,
`docs/backup-restore.md`; `forgesot export-audit --db … --out audit.jsonl`
exports the changelog as JSONL (credential material stripped).

**Docker** (⚠️ not build-verified — no Docker in the authoring
environment; syntax inspected only): multi-stage `Dockerfile` (Rust build
→ slim runtime, non-root, `/data` volume, healthcheck, `FORGESOT_GUI=1|0`,
admin bootstrap via `FORGESOT_ADMIN_USER`/`FORGESOT_ADMIN_PASSWORD`) and
`docker-compose.yml` with `gui` (:8080) and `api` (:8081) profiles.
Verify `docker compose --profile gui up --build` on a Docker host before
relying on it. Plain HTTP inside the container needs a TLS reverse proxy
in front beyond a trusted LAN.

**Release**: `scripts/release.sh` builds, strips, tarballs binary +
README/LICENSE/docs/scripts/Dockerfile with sha256. Breakout cable trace
now returns every termination in `branches[]` (main `hops[]` path
unchanged).

## Contributors

- **Deepak Singh** — owner and maintainer
- **Muse** (Anthropic) — contributor
