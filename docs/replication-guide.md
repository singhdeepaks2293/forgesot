# ForgeSoT replication guide (simple steps)

Think of ForgeSoT as a notebook that remembers your network: sites,
devices, cables, IP addresses, VLANs — everything. Other tools read the
notebook through an API. It is one program file plus one database file.

## 1. Build it

You need Rust installed (`rustc --version` should print a version).

```sh
cd ~/workspace/forgesot
export PATH=$HOME/.cargo/bin:$PATH
cargo build --release
```

The program is now at `target/release/forgesot`.

## 2. Create the database and the admin user

Pick your own password. There is no default password — if you do not set
one, no admin is created. Note: `admin` is reserved for Molecule OIDC
SSO, so asking for `admin` creates the local break-glass user
`breakglass-admin` — that is the name you log in with locally.

```sh
FORGESOT_ADMIN_USER=admin FORGESOT_ADMIN_PASSWORD='my-own-password' \
  ./target/release/forgesot init --db forgesot.db
```

This creates `forgesot.db` and fills in starter data: statuses (active,
planned, …), roles (switch, router, …), location types
(region → site → building → floor → room → row), and a "Global" IP namespace.

## 3. Start it — pick ONE way

API only (for automation tools, no web page):

```sh
./target/release/forgesot serve --api-only --bind 127.0.0.1:8080 --db forgesot.db
```

API + web page (open http://127.0.0.1:8080/ in your browser and log in):

```sh
./target/release/forgesot serve --with-gui --bind 127.0.0.1:8080 --db forgesot.db
```

Press Ctrl+C to stop. Only one ForgeSoT can use a database file at a time.

## 4. Make an API token (for scripts)

```sh
./target/release/forgesot token create --db forgesot.db --user breakglass-admin --name my-script
```

It prints a token like `fst_abcd1234_...`. Copy it now — it is shown only
once. Add `--read-only` if the script should only look, never change.

## 5. Try the API with curl

```sh
TOKEN=fst_...paste-yours-here...
curl -s localhost:8080/healthz
curl -s -H "Authorization: Token $TOKEN" localhost:8080/api/v1/devices
```

Create a site. First find the "site" location type id:

```sh
curl -s -H "Authorization: Token $TOKEN" 'localhost:8080/api/v1/location-types?slug=site'
```

Copy the `id` from the answer, then:

```sh
curl -s -H "Authorization: Token $TOKEN" -H 'content-type: application/json' \
  -X POST localhost:8080/api/v1/locations \
  -d '{"name":"Pune DC","slug":"pune-dc","location_type_id":"PASTE-ID-HERE"}'
```

## 6. IP addresses: preview, then allocate

Find the Global namespace id, create a prefix, look at free IPs, take one:

```sh
curl -s -H "Authorization: Token $TOKEN" 'localhost:8080/api/v1/namespaces?name=Global'
curl -s -H "Authorization: Token $TOKEN" -H 'content-type: application/json' \
  -X POST localhost:8080/api/v1/prefixes \
  -d '{"prefix":"10.0.0.0/24","namespace_id":"PASTE-NS-ID"}'
# GET only looks — it never changes anything:
curl -s -H "Authorization: Token $TOKEN" localhost:8080/api/v1/prefixes/PASTE-PREFIX-ID/available-ips
# POST actually takes the next free IP:
curl -s -H "Authorization: Token $TOKEN" -H 'content-type: application/json' \
  -X POST localhost:8080/api/v1/prefixes/PASTE-PREFIX-ID/available-ips -d '{}'
```

The first allocated IP is `10.0.0.1/24` (the `.0` network address is skipped).

## 7. Use the GUI

Start with `--with-gui`, open http://127.0.0.1:8080/, log in as
`breakglass-admin` with the password you picked in step 2.
Left side lists every kind of object. Click one to see the list, click a
row for details, use "+ New" to create. Forms are built automatically
from the same schema the API uses. On a prefix page you can see
utilization and click "Allocate next IP".

## 8. Backup, check, export, import

```sh
./target/release/forgesot backup --db forgesot.db --out backup.db
./target/release/forgesot check  --db forgesot.db
./target/release/forgesot export --db forgesot.db --out export.json
./target/release/forgesot import --db new.db     --in export.json
```

`check` tells you if the database shape drifted or any reference points
at something that no longer exists.

## 9. Webhooks (get told when things change)

1. Start a tiny receiver to see deliveries arrive:

   ```sh
   python3 -m http.server 9000   # or any HTTP listener you like
   ```

2. Start ForgeSoT allowing deliveries to your own machine (without this
   flag, private/localhost targets are blocked for safety):

   ```sh
   FORGESOT_SECRET_HOOK_KEY='pick-a-signing-key' \
   ./target/release/forgesot serve --with-gui --allow-private-webhooks \
       --bind 127.0.0.1:8080 --db forgesot.db
   ```

3. In the GUI create a **secret-ref** named `Hook Key` (provider `env`),
   then a **webhook**: URL `http://127.0.0.1:9000/hook`,
   content_types `["tenant"]`, events `["created"]`, secret_ref = the
   one you just made. The signing key itself lives only in the
   environment variable — never in the database.
4. Create a tenant. Your receiver gets a POST with headers
   `X-ForgeSoT-Event: created`, `X-ForgeSoT-Delivery: <id>`, and
   `X-ForgeSoT-Signature: sha256=<hmac>` so you can prove it came from
   ForgeSoT. The body says what was created; it never contains secrets.
5. On the webhook page, "Send test event" queues a test delivery.
   **Webhook deliveries** (dashboard link) shows every attempt; a
   failed/dead delivery has a Retry button. Deliveries retry 5 times
   with growing waits, then become `dead`.

## 10. Rack picture, cable trace, inventory, CSV

- **Rack picture**: open a rack in the GUI — you see front and rear
  grids, which device sits in which unit, and how full the rack is.
  API: `GET /api/v1/racks/<id>/elevation`.
- **Cable trace**: open an interface (or cable) and click **Trace**.
  ForgeSoT follows the cable, through patch-panel front/rear ports and
  circuits, and lists every hop until the far end.
  API: `GET /api/v1/interfaces/<id>/trace`.
- **Ansible / Nornir inventory**: dashboard buttons download
  `ansible-inventory.json` / `nornir-inventory.json`, grouped by
  location, role, platform, and tenant. Devices without a name are
  skipped (and counted in the file).
  API: `GET /api/v1/inventory/ansible`, `GET /api/v1/inventory/nornir`.
- **CSV**: every list page has "Export CSV". To import:
  `curl -X POST -H "Authorization: Token <token>" -H "Content-Type: text/csv" --data-binary @tenants.csv http://127.0.0.1:8080/api/v1/tenants/import.csv`
  The first row must be field names. If any row is bad, nothing is
  imported and the error tells you the row number.
- **Templates**: add interface/console/power/etc. templates to a device
  type; every new device of that type gets those components created
  automatically (names like `Gi0/{position}` expand). Add
  `?instantiate=false` when creating a device to skip this.

## 11. Run the tests

```sh
cargo test
```

26 integration tests should pass. They check: login/permission denial,
read-only tokens, stale-write conflicts, interface lag/bridge rules,
IP allocation, delete protection, GUI vs API-only modes, webhook
delivery with signature + retry/dead + SSRF blocking, rack elevation,
cable trace through a patch panel and a circuit, Ansible/Nornir
inventory shape, CSV round-trip and bad-row rollback, and template
instantiation, plus E2E regressions (JSON scalar fields, required
custom fields, authenticated status/OpenAPI, cluster-group config
contexts, bulk/CSV superuser guard, clear cascade-delete errors, CSV
upsert, JSON export/import with circular references).

For the exhaustive check (every entity, every field filled and
verified, every GUI page, all wiring scenarios):

```sh
cargo build --release
python3 scripts/e2e_full.py   # prints pass/fail, exit 0 = all pass
```

Full report: `docs/e2e-report.md`.

## 12. Tenant-scoped permissions (M5)

Give a group a permission with constraints so its users only see their
tenant's devices. In the GUI: create a group, create a permission for
entity `device`, actions view/add/change/delete, constraints:

```json
{"all":[{"field":"tenant_id","op":"eq","value":"<tenant id>"}]}
```

Put the user in the group (`group_ids` on the user form). They now see
only that tenant's devices in lists, search, inventory and CSV export,
and cannot create/update/delete another tenant's devices. Wrong
constraint shapes are rejected with an error — never silently allowed.

## 13. Load test, backup drill, Docker, release (M5)

```sh
scripts/load-test.sh              # 10k devices + 100k IPs, prints p50/p95
scripts/backup-restore-drill.sh   # backup -> restore -> verify, prints PASS
scripts/release.sh                # tar.gz + sha256 in target/
docker compose --profile gui up --build   # GUI :8080 (needs Docker host;
                                          # not verified in authoring env)
docker compose --profile api up --build   # API-only :8081
```

Set `FORGESOT_ADMIN_USER` / `FORGESOT_ADMIN_PASSWORD` in the environment
for Docker first boot. See `docs/load-test.md` and
`docs/backup-restore.md` for measured numbers and evidence.

## Honest limits (read this)

- This is a first release, not production-ready. See the scope table in
  `README.md` for what is done vs gated.
- Webhook hostname SSRF check and the actual connection resolve DNS
  separately, so a hostile DNS rebinding attack is not fully excluded;
  literal private/metadata IPs are blocked exactly.
- Cable trace main path follows one branch; all breakout terminations are listed in `branches[]`.
- Secret *values* are never stored — only references to where a secret lives.
- Keep it on localhost or behind a TLS reverse proxy; plain HTTP on a
  network needs the explicit `--insecure-http` flag, and you should not
  use that on an untrusted network.
