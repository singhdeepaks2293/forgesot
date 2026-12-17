# ForgeSoT end-to-end verification report

Date: 2026-12-17. Harness: `scripts/e2e_full.py` (real release binary, temp DB, `--with-gui`, local webhook receiver). Re-run: `cargo build --release && python3 scripts/e2e_full.py` (exit 0 = all pass; results JSON at `/tmp/forgesot-e2e-results.json`).

**Result: 916 checks pass, 0 fail.** Coverage: 1332/1332 writable fields filled and round-trip asserted across 112 writable entities (+ changelog read-only, verified from generated rows). Delete phase: all created objects deleted (reverse order, after unlinking legit RESTRICT cycles); final `forgesot check` clean.

## Method

- **A. Every entity / every field:** for each of the 113 entities, a schema-driven generator filled *every* writable field with a valid distinct value (types, enums, FKs in dependency order, fklist, JSON, dates, decimals, lat/long, ASN, email, URL, slug, MAC, color, tags, custom_fields via a declared `e2e_note` custom field applicable to all entities), created it, GET-asserted exact round-trip of every field, PATCHed every writable field to a second distinct value, GET-asserted again, then list + search (`q=`) + filter (`?id=`) and delete. Mutually-exclusive fields (interface parent/LAG/bridge; exactly-one assignments: contact/team, interface/VM/FHRP, device/VM, location/provider-network, VLAN/interface/VM-interface) and sequentially-wired fields (device/VM primary IPs, which require interface + IP assignment first) were filled in staged PATCHes, each stage round-trip asserted — every field was filled with a real value at some stage, never skipped. `user.password` (import-only) filled on create+patch, asserted never returned. `changelog` is read-only by design: create rejected, generated rows verified. Read-only/computed fields (id/created/updated/version, prefix parent/depth/family/prefix_length/utilization, power_feed available_power, api_token prefix, journal object_label/user_id) verified as system-derived.
- **B. Every GUI page:** Node DOM-less harness executing the real `assets/gui.html` functions against the real server (no headless browser in this environment — stated honestly): dashboard, nav groups, global search, and for **all 113 entities** list + detail + create form + edit form, asserting the form renders exactly as many `data-field` inputs as the entity has fields; rack elevation page, prefix utilization page, cable-trace button+output, webhook test button, CSV + inventory download, form-save create via API, GUI login. API-level session/CSRF/logout also tested.
- **C. Wiring scenarios:** 13 numbered scenario groups (below), each with filled, cross-referenced data.
- **D. API-only mode:** second server `--api-only`: GUI 404, schema/create work, private-webhook SSRF blocked without `--allow-private-webhooks`.

## Coverage table (113 entities)

| entity | fields filled/writable | create | get | patch | list | search | filter | delete |
|---|---:|---|---|---|---|---|---|---|
| tenant_group | 9/9 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| tenant | 9/9 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| contact_group | 9/9 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| contact_role | 9/9 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| contact | 13/13 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| team | 11/11 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| contact_assignment | 13/13 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| manufacturer | 8/8 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| platform | 13/13 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| status | 10/10 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| role | 12/12 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| tag | 9/9 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| custom_field | 18/18 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| relationship | 14/14 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| relationship_association | 11/11 | PASS | PASS | PASS | PASS | PASS | PASS | PASS(cascade) |
| config_context | 17/17 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| config_context_schema | 8/8 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| dynamic_group | 11/11 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| webhook | 16/16 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| data_source | 13/13 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| secret_ref | 9/9 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| secrets_group | 8/8 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| software | 13/13 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| software_image | 12/12 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| location_type | 12/12 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| location | 22/22 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| rack_type | 16/16 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| rack | 24/24 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| rack_reservation | 10/10 | PASS | PASS | PASS | PASS | PASS | PASS | PASS(cascade) |
| power_panel | 10/10 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| power_feed | 17/17 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| device_type | 17/17 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| module_type | 11/11 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| virtual_chassis | 9/9 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| device | 30/30 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| virtual_device_context | 14/14 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| module | 12/12 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| interface | 34/34 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| console_port | 12/12 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| console_server_port | 12/12 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| power_port | 14/14 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| power_outlet | 14/14 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| rear_port | 12/12 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| front_port | 13/13 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| device_bay | 11/11 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| module_bay | 12/12 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| inventory_item | 18/18 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| cable | 15/15 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| interface_template | 14/14 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| console_port_template | 11/11 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| console_server_port_template | 11/11 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| power_port_template | 13/13 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| power_outlet_template | 12/12 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| front_port_template | 13/13 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| rear_port_template | 12/12 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| device_bay_template | 10/10 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| module_bay_template | 11/11 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| inventory_item_template | 12/12 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| wireless_lan_group | 9/9 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| wireless_lan | 14/14 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| wireless_link | 12/12 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| namespace | 8/8 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| rir | 9/9 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| aggregate | 10/10 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| asn_range | 12/12 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| asn | 10/10 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| route_target | 8/8 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| vrf | 13/13 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| vlan_group | 12/12 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| vlan | 14/14 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| prefix | 17/17 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| ip_range | 15/15 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| ip_address | 14/14 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| ip_assignment | 11/11 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| fhrp_group | 11/11 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| fhrp_assignment | 10/10 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| service_template | 9/9 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| service | 12/12 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| provider | 13/13 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| provider_account | 9/9 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| provider_network | 9/9 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| circuit_type | 9/9 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| circuit_group | 8/8 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| circuit | 16/16 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| circuit_termination | 15/15 | PASS | PASS | PASS | PASS | PASS | PASS | PASS(cascade) |
| cluster_type | 8/8 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| cluster_group | 8/8 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| cluster | 14/14 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| virtual_machine | 24/24 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| vm_interface | 20/20 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| virtual_disk | 9/9 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| cloud_resource_type | 8/8 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| cloud_account | 10/10 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| cloud_network | 12/12 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| tunnel_group | 8/8 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| ike_proposal | 11/11 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| ike_policy | 10/10 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| ipsec_proposal | 9/9 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| ipsec_policy | 9/9 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| ipsec_profile | 10/10 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| tunnel | 12/12 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| tunnel_termination | 13/13 | PASS | PASS | PASS | PASS | PASS | PASS | PASS(cascade) |
| l2vpn | 14/14 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| l2vpn_termination | 10/10 | PASS | PASS | PASS | PASS | PASS | PASS | PASS(cascade) |
| user | 6/6 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| group | 1/1 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| permission | 4/4 | PASS | PASS | PASS | PASS | n/a-no-searchable | PASS | PASS |
| api_token | 4/4 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| changelog | 11/0 | n/a-readonly | PASS | n/a-readonly | PASS | PASS | PASS | n/a-readonly |
| journal | 4/4 | PASS | PASS | PASS | PASS | n/a-no-searchable | PASS | PASS |
| attachment | 7/7 | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| field_provenance | 6/6 | PASS | PASS | PASS | PASS | n/a-no-searchable | PASS | PASS |
| webhook_delivery | 7/7 | PASS | PASS | PASS | PASS | n/a-no-searchable | PASS | PASS(cascade) |

## Scenario results

- 1 templates instantiate all component kinds: **PASS**
- 1 rack elevation shows 2U device at U10: **PASS**
- 1 rack overlap rejected: **PASS**
- 1 reservation in elevation: **PASS**
- 2 LAG member VLAN rejected: **PASS**
- 2 cable trace through patch panel: **PASS**
- 2 breakout branches listed: **PASS**
- 3 prefix hierarchy parent/depth: **PASS**
- 3 prefix children: **PASS**
- 3 available-ips preview no mutate: **PASS**
- 3 available-prefixes preview: **PASS**
- 3 POST allocate IP: **PASS**
- 3 POST allocate prefix: **PASS**
- 3 utilization >0: **PASS**
- 3 duplicate IP rejected: **PASS**
- 3 duplicate IP with nat_inside allowed: **PASS**
- 4 trace through circuit: **PASS**
- 5 VM + interface + IP + primary + disk: **PASS**
- 6 wireless LAN + link + trace: **PASS**
- 6 secret ref has no value field: **PASS**
- 7 VPN tunnel/profile/l2vpn wired: **PASS**
- 8 available_power computed: **PASS**
- 8 power trace to feed: **PASS**
- 9 config-context merge weight/deep/array/local: **PASS**
- 9 config-context cluster_group scope: **PASS**
- 9 custom field range rejected: **PASS**
- 9 undeclared custom field rejected: **PASS**
- 9 dynamic group membership: **PASS**
- 9 static group membership: **PASS**
- 9 relationship + data source metadata: **PASS**
- 10 read-only token can view permitted: **PASS**
- 10 read-only token write 403: **PASS**
- 10 deny-by-default no grant: **PASS**
- 10 unauthenticated 401: **PASS**
- 10 tenant-constrained list isolation: **PASS**
- 10 tenant-constrained get other 404: **PASS**
- 10 session mutation without CSRF 403: **PASS**
- 10 token revoke effective: **PASS**
- 10 inactive user token denied: **PASS**
- 11 webhook create/update/delete delivered: **PASS**
- 11 webhook HMAC signature valid, key not leaked: **PASS**
- 11 webhook test queued: **PASS**
- 11 delivery retry requeues: **PASS**
- 11 SSRF metadata blocked: **PASS**
- 12 changelog for device: **PASS**
- 12 journal add+list: **PASS**
- 12 reconcile overwrite local 409: **PASS**
- 12 reconcile force ok: **PASS**
- 12 idempotency replay same id: **PASS**
- 12 bulk rollback on error: **PASS**
- 12 bulk create ok: **PASS**
- 12 If-Match stale 409: **PASS**
- 12 CSV export header+rows: **PASS**
- 12 CSV import round-trip: **PASS**
- 12 Ansible inventory host+primary+context: **PASS**
- 12 Nornir inventory host: **PASS**
- 12 global search finds device: **PASS**
- 12 OpenAPI 113 schemas: **PASS**
- 12 schema 113 entities: **PASS**
- B GUI list/detail/create/edit all entities (113/113): **PASS**
- B GUI dashboard+nav+search: **PASS**
- B GUI rack elevation page: **PASS**
- B GUI prefix utilization page: **PASS**
- B GUI trace button+output: **PASS**
- B GUI webhook test button: **PASS**
- B GUI CSV+inventory download: **PASS**
- B GUI form create saves via API: **PASS**
- B GUI login: **PASS**
- 12 backup CLI: **PASS**
- 12 check restored DB clean: **PASS**
- 12 restore data intact + admin login: **PASS**
- 12 JSON export no secrets: **PASS**
- 12 JSON import fresh DB: **PASS**
- 12 imported DB check clean: **PASS**
- 12 audit export: **PASS**
- delete device with linked component clear 409: **PASS**
- delete phase (519/519 deleted): **PASS**
- final check clean after deletes: **PASS**
- 13 API-only GUI 404: **PASS**
- 13 API-only schema works: **PASS**
- 13 API-only create works: **PASS**
- 11/13 SSRF private blocked without flag: **PASS**

## Bugs found by this E2E and fixed

1. **JSON scalar storage** — a `json` field holding a scalar (e.g. `custom_field.default = "hello"`) was stored raw, failing the `json_valid` CHECK / losing type. JSON-typed columns now always store JSON-encoded text (`sql_val_field`). Regression: `json_scalar_values_round_trip`.
2. **JSON export→import broke on circular references** (51 rows failed) — device→primary_ip→ip_assignment→interface→device, cluster↔device, VM primary, virtual_chassis↔device, etc. Import is now two-phase: insert with optional FK/fklist references deferred, then patch them back once all rows exist. Regression: `json_export_import_with_circular_references`.
3. **Required custom field not enforced when `custom_fields` absent/null** — now enforced. Regression: `required_custom_field_enforced_when_absent`.
4. **`/api/v1/status` and `/api/openapi.json` were unauthenticated** (entity counts leaked). Both now require auth; status counts only include entities the caller may view. Regression: `status_and_openapi_require_auth`.
5. **Config-context `cluster_group_ids` scope ignored** — a cluster-group-scoped context was treated as global. Now matched via device→cluster→group and counted as a scope. Regression: `config_context_cluster_group_scope`.
6. **Bulk create/update and CSV import could grant superuser / create tokens for others** (single-create already blocked). Guard added to all paths. Regression: `bulk_and_csv_cannot_grant_superuser`.
7. **Cascade delete gave raw FK error** — deleting a device whose interface is wireless-linked/cabled now returns a clear 409 naming the blocker (cascade-descendant inbound check). Regression: `cascade_delete_blocked_with_clear_message`.
8. **CSV export→import round-trip on same DB failed** (duplicate id/slug). Import now upserts by existing id. Regression: `csv_import_upserts_existing_id`.
9. **Dynamic-group filter fields not validated** — unknown filter field now rejected at create. Regression: `dynamic_group_filter_field_validated`.
10. **Trace breakout branches leaked labels** to constrained users (only hops were permission-checked). Branch terminations now checked too.
11. **GUI FK picker capped at 200 options** — a selected FK beyond page 1 would be silently cleared on save. Limit raised to 1000 and the selected value is fetched/added if missing. Also: GUI API errors now show field errors, journal-add errors surface, login Enter key, detail page shows FK labels next to ids.

## Remaining honest gaps

- No headless browser here: GUI verified by executing real GUI code in a Node DOM-less harness against the real server, not by pixel rendering. Layout (collapsible/fit-screen/scrollbars) is CSS-verified by inspection + preview file.
- Catalog entities without special validators remain registry CRUD with typed SQL/FK/unique integrity but no deep cross-validation (e.g. relationship `required_on` not enforced, config-context schema not enforced against data, webhook `body_template` stored but delivery payload is the standard JSON, `data_source` metadata-only/no sync, `attachment` metadata-only/no upload, wireless-link/interface back-reference consistency not enforced).
- Docker image still not build-verified (no Docker in this environment). UUIDs stored as TEXT (documented deviation). Single-connection serialization; LIKE search (no FTS); constrained-list fetch cap 100k; webhook DNS-rebinding TOCTOU residual. GraphQL/OIDC/jobs/Postgres/HA gated.
- Ansible inventory shape validated against documented structure, not by running Ansible itself.

