# Load test (M5)

Run: `scripts/load-test.sh` (builds release, seeds via bulk API, measures).
Dataset: **10,000 devices, 100,000 IP addresses, 65 prefixes** (10.0.0.0/8
+ 64×/16), seeded through the public bulk API (500/batch). DB file 118 MB.

Environment: this authoring VM (x86_64, 4 vCPU visible, ~8 GB RAM, shared
host — noisy neighbours possible). Numbers are for THIS machine only; they
are not a production-scale claim.

## Results, 2026-12-17 (v0.2.0, after index/cache fixes below)

| Operation | n | p50 | p95 |
|---|---:|---:|---:|
| list devices limit=50 | 30 | 4.8 ms | 5.6 ms |
| list devices limit=1000 | 10 | 50.4 ms | 86.7 ms |
| search q=sw-099 (devices) | 30 | 13.4 ms | 16.8 ms |
| global search q=sw-09999 | 30 | 88.6 ms | 95.9 ms |
| prefix children (10.0.0.0/8) | 30 | 30.5 ms | 32.6 ms |
| prefix utilization (/8, 100k IPs) | 30 | 27.5 ms | 29.2 ms |
| list prefixes (with utilization) | 10 | 54.3 ms | 55.0 ms |
| available-ips preview | 30 | 36.1 ms | 39.5 ms |
| allocate IP (POST) | 30 | 1.0 ms | 1.3 ms |
| inventory ansible (10k hosts) | 5 | 414.8 ms | 604.8 ms |
| concurrent 8 readers×100 + 2 writers×50 | 900 req | read p50 32.7 / p95 47.5 ms; write p50 34.2 / p95 78.4 ms | 251 req/s, 0 errors, 3.6 s wall |

Seed time: 10k devices 3.9 s, 100k IPs 14.6 s (bulk API, incl. validation,
changelog, webhook enqueue checks).

## Fixes made from measurements

First run: global search p50 247 ms, inventory p50 1.59 s, concurrent
89 req/s. Fixes: indexed validator queries (IP/prefix duplicate, rack
overlap, IP assignment — no full-table scans), prefix utilization and
available-IPs via `_bytes` range index, free-address hash set, global
search skips audit entities (changelog/journal/…) and empty tables,
inventory label/IP caches + grouped interfaces (no per-device queries,
no loading all IPs). After: global search 89 ms, inventory 0.41 s,
concurrent 251 req/s.

## Honest limits

- One SQLite connection behind a mutex serializes requests; concurrency
  numbers reflect that design (correctness first). Read scaling / Postgres
  is gated, not done.
- `q` search is LIKE over searchable columns (no FTS index yet).
- Inventory export builds the full 10k-host document in memory.
- Not tested: >10k devices, multi-host, TLS termination overhead,
  sustained write load, constrained-RBAC list filtering at this scale
  (constrained lists fetch-then-filter, capped fetch 100k rows).
