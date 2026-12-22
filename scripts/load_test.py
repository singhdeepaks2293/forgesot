#!/usr/bin/env python3
"""ForgeSoT load test: seed 10k devices + 100k IPs + prefixes via bulk API,
measure p50/p95. Honest numbers for this VM only; see docs/load-test.md."""
import json, os, statistics, subprocess, sys, tempfile, threading, time, urllib.request

BIN = os.environ.get("FORGESOT_BIN", "target/release/forgesot")
PORT = 18741
BASE = f"http://127.0.0.1:{PORT}"

def req(method, path, token, body=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(BASE + path, data=data, method=method,
        headers={"content-type": "application/json", "authorization": f"Token {token}"})
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(r, timeout=120) as resp:
            payload = resp.read()
            return resp.status, json.loads(payload or b"{}"), (time.perf_counter() - t0) * 1000
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}"), (time.perf_counter() - t0) * 1000

def pct(samples, p):
    s = sorted(samples)
    return s[min(len(s) - 1, int(len(s) * p / 100))]

def measure(name, fn, n=30):
    times = []
    for _ in range(n):
        st, _, ms = fn()
        assert st in (200, 201), (name, st)
        times.append(ms)
    print(f"{name:32s} n={n:<4d} p50={pct(times,50):8.1f}ms p95={pct(times,95):8.1f}ms max={max(times):8.1f}ms")
    return times

def main():
    os.makedirs("target/load-tmp", exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="forgesot-load-", dir="target/load-tmp")
    db = os.path.join(tmp, "load.db")
    env = dict(os.environ, FORGESOT_ADMIN_USER="admin", FORGESOT_ADMIN_PASSWORD="loadpass12345")
    subprocess.run([BIN, "init", "--db", db], env=env, check=True, capture_output=True)
    out = subprocess.run([BIN, "token", "create", "--db", db, "--user", "breakglass-admin", "--name", "load"],
                         check=True, capture_output=True, text=True).stdout
    token = out.strip().rsplit(" ", 1)[-1]
    srv = subprocess.Popen([BIN, "serve", "--api-only", "--bind", f"127.0.0.1:{PORT}", "--db", db],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            try:
                st, _, _ = req("GET", "/healthz", token); break
            except Exception:
                time.sleep(0.1)
        def create(plural, body):
            st, v, _ = req("POST", f"/api/v1/{plural}", token, body)
            assert st == 201, (plural, st, v)
            return v
        def find(plural, field, val):
            st, v, _ = req("GET", f"/api/v1/{plural}?{field}={val}", token)
            return v["results"][0]["id"]
        site = find("location-types", "slug", "site")
        loc = create("locations", {"name": "DC1", "slug": "dc1", "location_type_id": site})
        mfr = create("manufacturers", {"name": "Acme", "slug": "acme"})
        dt = create("device-types", {"manufacturer_id": mfr["id"], "model": "SW1", "slug": "sw1"})
        role = find("roles", "slug", "switch")
        ns = find("namespaces", "name", "Global")

        t0 = time.time()
        for base in range(0, 10000, 500):
            objs = [{"name": f"sw-{i:05d}", "device_type_id": dt["id"], "role_id": role,
                     "location_id": loc["id"]} for i in range(base, base + 500)]
            st, v, _ = req("POST", "/api/v1/devices/bulk", token, {"objects": objs})
            assert st == 201, (st, str(v)[:300])
        print(f"seed 10000 devices: {time.time()-t0:.1f}s")

        parent = create("prefixes", {"prefix": "10.0.0.0/8", "namespace_id": ns})
        for i in range(64):
            create("prefixes", {"prefix": f"10.{i}.0.0/16", "namespace_id": ns})
        t0 = time.time()
        for base in range(0, 100000, 500):
            objs = []
            for i in range(base, base + 500):
                addr = 0x0A000000 + i + 1
                objs.append({"address": f"{addr>>24&255}.{addr>>16&255}.{addr>>8&255}.{addr&255}/32",
                             "namespace_id": ns})
            st, v, _ = req("POST", "/api/v1/ip-addresses/bulk", token, {"objects": objs})
            assert st == 201, (st, str(v)[:300])
        print(f"seed 100000 IPs + 65 prefixes: {time.time()-t0:.1f}s")
        print(f"db size: {os.path.getsize(db)/1e6:.1f} MB")

        measure("list devices limit=50", lambda: req("GET", "/api/v1/devices?limit=50", token))
        measure("list devices limit=1000", lambda: req("GET", "/api/v1/devices?limit=1000", token), 10)
        measure("search q=sw-099", lambda: req("GET", "/api/v1/devices?q=sw-099", token))
        measure("global search q=sw-09999", lambda: req("GET", "/api/v1/search?q=sw-09999", token))
        measure("prefix children /8", lambda: req("GET", f"/api/v1/prefixes/{parent['id']}/children", token))
        measure("prefix utilization /8", lambda: req("GET", f"/api/v1/prefixes/{parent['id']}/utilization", token))
        measure("list prefixes (utilization)", lambda: req("GET", "/api/v1/prefixes?limit=65", token), 10)
        measure("available-ips preview", lambda: req("GET", f"/api/v1/prefixes/{parent['id']}/available-ips?count=5", token))
        alloc_prefix = create("prefixes", {"prefix": "192.168.0.0/16", "namespace_id": ns})
        measure("allocate IP (POST)", lambda: req("POST", f"/api/v1/prefixes/{alloc_prefix['id']}/available-ips", token, {}))
        measure("inventory ansible (10k)", lambda: req("GET", "/api/v1/inventory/ansible", token), 5)

        # concurrent: 8 readers x100, 2 writers x50 patches
        st, v, _ = req("GET", "/api/v1/devices?limit=2", token)
        dev_ids = [r["id"] for r in v["results"]]
        errors, read_ms, write_ms = [], [], []
        def reader():
            for _ in range(100):
                st, _, ms = req("GET", "/api/v1/devices?limit=50", token)
                read_ms.append(ms)
                if st != 200: errors.append(st)
        def writer(wid):
            for i in range(50):
                st, _, ms = req("PATCH", f"/api/v1/devices/{dev_ids[wid]}", token,
                                {"description": f"w{wid}-{i}"})
                write_ms.append(ms)
                if st != 200: errors.append(st)
        threads = [threading.Thread(target=reader) for _ in range(8)] + \
                  [threading.Thread(target=writer, args=(i,)) for i in range(2)]
        t0 = time.time()
        [t.start() for t in threads]; [t.join() for t in threads]
        wall = time.time() - t0
        print(f"concurrent 8r x100 + 2w x50: {wall:.1f}s errors={len(errors)} "
              f"read p50={pct(read_ms,50):.1f}ms p95={pct(read_ms,95):.1f}ms "
              f"write p50={pct(write_ms,50):.1f}ms p95={pct(write_ms,95):.1f}ms "
              f"throughput={900/wall:.0f} req/s")
    finally:
        srv.terminate()
        import shutil; shutil.rmtree(tmp, ignore_errors=True)
        try: srv.wait(timeout=5)
        except Exception: srv.kill()

if __name__ == "__main__":
    main()
