# AGENTS.md — ForgeSoT

Lightweight Rust Network Source of Truth: one binary + one SQLite file,
API-only or API+GUI. Design authority: `~/workspace/rust-nsot-plan-v3.md`
(3/3 agreed Muse + Qwen3.8-Max + ChatGPT). **Section 8 + Section 9 are
binding and supersede any conflicting v1 text** in that plan.

## Canonical rules (§8/§9 — do not regress)

- **Registry is the single source**: entities/fields declared once in
  `src/registry.rs`; DDL, REST, OpenAPI, `/api/v1/schema`, GUI derive from
  it. Typed SQL columns + real FKs — never a generic JSON-blob table.
  Identifiers only from the registry allowlist (`^[a-z][a-z0-9_]*$`),
  double-quoted in generated SQL; values always parameterized.
- **Polymorphic integrity (§8.1)**: every (type,id) field has a closed
  allowlist, existence check, RESTRICT delete (CASCADE only where declared
  with `~` in the registry spec). One central routine
  (`validate::check_delete` + `check_poly`) for all write paths.
  Changelog/journal/attachment are historical: label snapshot, never block
  deletion. `forgesot check` scans for dangling references.
- **IPAM (§8.2)**: canonical network-order bytes BLOB (4/16) + family +
  prefixlen; API text only; no v4-mapped-v6, no TEXT CIDR storage.
  GET available-* = preview, never mutates. POST allocates in
  `BEGIN IMMEDIATE`. Address rules: v4 ≤/30 skip network+broadcast, /31
  both, /32 single; v6 skip :: except /127 both, /128 single;
  `mark_utilized` affects display only. Duplicate IP allowed only with
  `nat_inside`. NULL-scope uniqueness via normalized scope keys
  (`_vrf_scope`) + validators — never rely on SQLite NULL semantics.
- **Hierarchy (§8.3)**: prefix parent_id/depth materialized, recomputed in
  the same transaction; child promotion on prefix delete. Cycle checks on
  every parent change. Utilization derived at query time, never stored.
- **Generic-CRUD security floor (§8.4)**: fields classified
  writable/read-only/computed/import-only; writes to non-writable rejected
  (mass-assignment). Filters = declared fields + typed operators only;
  LIKE wildcards escaped; ordering allowlist. Startup schema-drift check
  refuses to serve.
- **Authorization in M0 (§8.5)**: deny-by-default entity/action grants;
  unauthenticated = no data; read-only tokens read-only on **every** route
  incl. bulk/import/replay; Argon2id m=19MiB,t=2,p=1 minimum; login rate
  limit; session cookie HttpOnly+SameSite=Lax+CSRF; non-loopback bind
  requires `--insecure-http` acknowledgement. Object-level constraints
  (M5, `src/rbac.rs`): grammar `{"all":[{"field","op","value"}]}` only,
  ops eq/ne/in/not_in/is_null/not_null, field = declared scalar field or
  one FK hop (`tenant_id.slug`); validated at permission write, anything
  else rejected, eval error = deny, entity `*` cannot carry constraints.
  Enforced on list/get/search/inventory/trace/elevation/CSV export
  (filtered) and create/update(existing+resulting)/delete/bulk/import/
  allocation (403); grants union; superuser bypass.
- **Provenance (§8.6/§9.2)**: `source`+`external_ref` unique where set;
  `field_provenance` unique (object_type,object_id,field_name), field
  validated against registry, cascades on object delete. Reconcile writes
  (`x-reconcile: true`) that would overwrite locally-authoritative fields
  return 409 with diff unless `force=true` (audited). Ordinary local edits
  flip authority to local and are never blocked by their own provenance.
- **Interface invariants (§9.1)**: parent/lag/bridge are distinct FKs,
  same device only, never self. Subinterface: one level, cannot be
  lag/bridge member. Lag member: physical only. Bridge member:
  physical/virtual/lag. Never both lag+bridge. Mode/VLAN live on the
  logical interface (lag/bridge/subinterface); **lag/bridge members reject
  VLAN, but a standalone physical switchport CAN carry VLAN**. Delete of
  parent/lag/bridge with dependents RESTRICTs. VM interfaces: parent/
  bridge same VM, no lag.
- **Config context (§8.7/§9.2)**: merge weight asc, tie name asc then id
  asc; deep-merge objects; arrays/scalars/null replace.
- **Idempotency**: 7-day guarantee window; clients must not retry
  allocations beyond it. Retention: changelog indefinite by default.
- **Wording**: "selected documented compatibility subset of
  NetBox+Nautobot" — never claim complete parity. GUI never substitutes
  for API/schema semantics; no integrity test deferred past its milestone.
- **Secrets**: references only (`secret_ref`), never secret values.
- **Webhooks (built, M3)**: enqueue in the mutation transaction from
  insert/update/delete (bulk + allocation included); changelog/journal/
  webhook/webhook_delivery never emit. Payload snapshot strips
  secret/password/token fields; secret_ref never resolved into payload.
  Signing key only from env `FORGESOT_SECRET_<NAME_UPPER_SNAKE>` at
  delivery time, HMAC-SHA256 `X-ForgeSoT-Signature`; never stored/logged.
  SSRF re-checked at delivery: metadata always blocked; private/
  loopback/localhost blocked unless `--allow-private-webhooks`; blocked
  = dead immediately. Max 5 attempts, backoff attempts²×base
  (`FORGESOT_WEBHOOK_RETRY_BASE_SECS`, default 2), queue cap 10,000
  (overflow drops delivery, never fails the write). Test/retry need
  `change`; read-only tokens rejected. Residual: DNS-rebinding TOCTOU
  between SSRF check and connect — do not claim otherwise.
- **Extras (M4, `src/extras.rs`)**: rack elevation (position = lowest
  unit, height = ceil(u_height) min 1); cable trace (first branch on
  breakout cables, visited-set loop protection); Ansible/Nornir
  inventory (named devices only, unnamed counted, duplicate names
  suffixed, view-on-device RBAC); CSV import/export through the same
  validation/changelog/webhook path, all-or-nothing, changelog/api_token
  not importable; device create instantiates device-type templates in
  the same tx (`?instantiate=false` opts out, each component gets its
  own changelog/webhook, unresolvable front-port template skipped, CLI
  JSON import does not instantiate).
- **Backup**: only `VACUUM INTO` / online backup; plain copy only on a
  closed DB. Single-instance lock file per DB.

## Superseded v1 lines (do not reintroduce)

- v1 §2 allocation `POST /prefixes/{id}/available-prefixes` as the only
  form → §8.2: GET = preview, POST = allocate (both endpoints).
- v1 §2 "object-level constraint JSON evaluated in generic layer" (M0) →
  §8.5: grammar defined in M5 (`src/rbac.rs`, see above); unsupported
  shapes still rejected, never permissive.
- v1 §2 clap CLI → hand-rolled arg parsing (keep deps minimal).
- v1 §3 ellipses in component templates → §8.7: templates mirror fields
  fully in registry.
- v1 catalog parity implication → §9.2 selected-subset wording; parity
  cuts (standalone MACAddress, Controller, DeviceRedundancyGroup,
  GitRepository/ExternalIntegration, SavedFilter/Bookmark/CustomLink/
  ExportTemplate, user ComputedField) stay cut/gated.
- v1 §4 M3 "custom fields enforcement" later → §8.7: undeclared-key
  rejection from M0.
- Any v1 text conflicting with §8/§9 loses. When in doubt, §8/§9 win.

## Working rules

- Implement → `cargo test` → live smoke (init/serve/curl) → document.
  Honest scope labels: registry-only CRUD ≠ special validators; say which.
- No hardcoded secrets, no default admin password, never log passwords or
  tokens. Tokens shown once; only hashes stored.
- GUI uses the public API only. API-only mode must 404 GUI routes.
- Additive-only changes within `/api/v1`.
- Known deliberate deviation: UUIDv7-layout ids stored as TEXT (plan §8.7
  said BLOB(16)); M5 kept it — BLOB migration across all tables/FKs/
  polymorphic refs/API/GUI/import-export judged unsafe without a dedicated
  migration milestone.
- Every writable field must stay editable via API (POST/PATCH, both modes)
  and GUI form; read-only/computed shown disabled with reason. GUI forms
  render ALL fields (main + common partition in `assets/gui.html`);
  OpenAPI components list every field. Audit test in `tests/m5.rs` guards
  this — do not add field exclusions.
- E2E: `scripts/e2e_full.py` is the exhaustive verification harness
  (every entity/field fill+round-trip, GUI pages via Node DOM-less
  harness, wiring scenarios, delete-all, API-only mode). Report in
  `docs/e2e-report.md`; regression tests in `tests/e2e.rs`. Status and
  OpenAPI require auth; status counts are view-filtered. CSV import
  upserts by existing id. JSON import is two-phase (deferred optional
  FKs) to survive circular references — do not regress to single-pass.
- GUI style: VireoNet/Breeze tokens (light #fcfcfc, #1a6ea8/#3daee9,
  dense tables, slim grouped nav); vanilla JS, public API only.
  Layout (owner 2026-12-17): app fits screen exactly (100dvh, body
  overflow hidden, no whole-page scroll); nav groups + form sections +
  detail cards collapsible; nav/content/each table panel has its own
  scrollbar; responsive auto-adjust (≤900px narrower nav, ≤640px nav
  becomes ☰ overlay, form/table grids reflow) for widget iframe and
  full browser alike.
