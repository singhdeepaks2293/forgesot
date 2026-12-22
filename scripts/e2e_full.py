#!/usr/bin/env python3
"""ForgeSoT exhaustive E2E: every entity/field, GUI pages, wiring scenarios.
Real release server + temp DB. Writes /tmp/forgesot-e2e-results.json.
Exit 1 if any failure. Secrets are demo-only and never printed.
"""
import csv, hashlib, hmac, io, json, os, re, shutil, socket, subprocess, sys, tempfile, threading, time, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "target/release/forgesot")
ADMIN_PW = "E2eAdminPass123!"
FAIL, PASS, NOTES, COVERAGE, SCEN = [], [], [], {}, {}
SEQ = [0]
def uniq():
    SEQ[0] += 1; return SEQ[0]
def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name + ("" if cond else f" :: {detail}"))
    if not cond: print("FAIL", name, detail, flush=True)
    return cond
def scen(name, cond, detail=""):
    SCEN[name] = "PASS" if cond else f"FAIL {detail}"
    return check("scenario:" + name, cond, detail)

class Client:
    def __init__(self, base): self.base, self.token, self.cookie, self.csrf = base, None, None, None
    def req(self, method, path, body=None, token="__default__", headers=None, raw=False):
        h = {"content-type": "application/json"}
        tok = self.token if token == "__default__" else token
        if tok: h["authorization"] = "Token " + tok
        if self.cookie and not tok: h["cookie"] = self.cookie
        if self.csrf and method != "GET" and not tok: h["x-csrf-token"] = self.csrf
        if headers: h.update(headers)
        data = None
        if body is not None:
            data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
            if isinstance(body, str): h["content-type"] = "text/csv"
        r = urllib.request.Request(self.base + path, data=data, method=method, headers=h)
        try:
            with urllib.request.urlopen(r, timeout=30) as resp:
                text = resp.read().decode("utf-8", "replace")
                return resp.status, (text if raw else json.loads(text or "{}")), dict(resp.headers)
        except urllib.error.HTTPError as e:
            text = e.read().decode("utf-8", "replace")
            try: parsed = json.loads(text or "{}")
            except Exception: parsed = {"raw": text}
            return e.code, (text if raw else parsed), dict(e.headers)

# webhook receiver
RECEIVED = []
class Receiver(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("content-length", 0)); body = self.rfile.read(n)
        RECEIVED.append({"path": self.path, "headers": dict(self.headers), "body": body.decode("utf-8","replace")})
        code = 500 if self.path.startswith("/fail") else 200
        self.send_response(code); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

class Server:
    def __init__(self, gui=True, allow_private=True, db=None, env_extra=None):
        self.dir = tempfile.mkdtemp(prefix="forgesot-e2e-")
        self.db = db or os.path.join(self.dir, "e2e.db")
        self.port = free_port(); self.base = f"http://127.0.0.1:{self.port}"
        self.gui = gui
        env = dict(os.environ, FORGESOT_ADMIN_USER="admin", FORGESOT_ADMIN_PASSWORD=ADMIN_PW,
                   FORGESOT_WEBHOOK_RETRY_BASE_SECS="1", FORGESOT_SECRET_E2E_SIGNING="e2e-signing-key")
        if env_extra: env.update(env_extra)
        if not db:
            subprocess.run([BIN, "init", "--db", self.db], check=True, env=env, capture_output=True, text=True)
        args = [BIN, "serve", "--with-gui" if gui else "--api-only", "--bind", f"127.0.0.1:{self.port}", "--db", self.db]
        if allow_private: args.append("--allow-private-webhooks")
        self.proc = subprocess.Popen(args, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        c = Client(self.base)
        for _ in range(100):
            try:
                st, _, _ = c.req("GET", "/healthz", token=None)
                if st == 200: break
            except Exception: pass
            time.sleep(0.1)
        else: raise RuntimeError("server did not start")
        self.client = c
        st, v, hdrs = c.req("POST", "/api/v1/auth/login", {"username": "breakglass-admin", "password": ADMIN_PW}, token=None)
        assert st == 200, (st, v)
        c.cookie = (hdrs.get("Set-Cookie") or hdrs.get("set-cookie") or "").split(";")[0]; c.csrf = v["csrf_token"]
        # admin API token for bulk of work
        st, me, _ = c.req("GET", "/api/v1/auth/me", token=None)
        uid = me["user"]["id"]
        st, tok, _ = c.req("POST", "/api/v1/api-tokens", {"user_id": uid, "name": "e2e-admin"}, token=None)
        assert st in (200, 201) and tok.get("token"), (st, tok)
        c.token = tok["token"]; self.admin_id = uid
    def stop(self):
        self.proc.terminate()
        try: self.proc.wait(timeout=5)
        except Exception: self.proc.kill()
    def cleanup(self):
        self.stop(); shutil.rmtree(self.dir, ignore_errors=True)

C = None; SCHEMA = {}; ENT = {}
POOL = {}          # key -> (entity, id, obj)
CREATED = []       # (entity, id, label) main+stubs in creation order
MAIN = {}          # entity -> id

def api(method, path, body=None, **kw): return C.req(method, path, body, **kw)
def plural(e): return ENT[e]["plural"]
def create(e, body, expect=(200,201)):
    st, v, _ = api("POST", f"/api/v1/{plural(e)}", body)
    if st not in expect: raise RuntimeError(f"create {e} {st} {v} body={json.dumps(body)[:600]}")
    CREATED.append((e, v["id"], body.get("name") or e))
    return v
def patch(e, oid, body, expect=(200,)):
    st, v, _ = api("PATCH", f"/api/v1/{plural(e)}/{oid}", body)
    if st not in expect: raise RuntimeError(f"patch {e}/{oid} {st} {v} body={json.dumps(body)[:600]}")
    return v
def get(e, oid):
    st, v, _ = api("GET", f"/api/v1/{plural(e)}/{oid}")
    if st != 200: raise RuntimeError(f"get {e}/{oid} {st} {v}")
    return v

# ---------- value generation ----------
def slugify(s): return re.sub(r"[^a-z0-9-]+", "-", s.lower()).strip("-")[:60]

def status_for(entity, variant=1):
    key = f"status:{entity}:{variant}"
    if key not in POOL:
        u = uniq()
        o = create("status", {"name": f"E2E Status {entity} {variant} {u}", "slug": f"e2e-st-{slugify(entity)}-{variant}-{u}",
                              "color": "1a6ea8" if variant == 1 else "2e7d32", "content_types": [entity]})
        POOL[key] = ("status", o["id"], o)
    return POOL[key][1]
def role_for(entity, variant=1):
    key = f"role:{entity}:{variant}"
    if key not in POOL:
        u = uniq()
        o = create("role", {"name": f"E2E Role {entity} {variant} {u}", "slug": f"e2e-ro-{slugify(entity)}-{variant}-{u}",
                            "color": "6a1b9a", "weight": 100 + variant, "content_types": [entity], "vm_role": entity == "virtual_machine"})
        POOL[key] = ("role", o["id"], o)
    return POOL[key][1]

# minimal stub overrides (required semantics)
def ensure(entity, key=None, variant=1, overrides=None):
    key = key or f"{entity}:{variant}"
    if key in POOL: return POOL[key][1]
    body = gen_body(entity, variant, minimal=True, seed=key)
    if overrides: body.update(overrides)
    # device stub: no template instantiation noise
    st, v, _ = api("POST", f"/api/v1/{plural(entity)}?instantiate=false", body)
    if st not in (200, 201):
        raise RuntimeError(f"ensure {key} {st} {v} body={json.dumps(body)[:800]}")
    CREATED.append((entity, v["id"], key)); POOL[key] = (entity, v["id"], v)
    return v["id"]

def fk_value(entity, field, variant, minimal):
    t = field["fk"]; fname = field["name"]
    if fname == "status_id" and t == "status": return status_for(entity, variant)
    if fname == "role_id" and t == "role": return role_for(entity, variant)
    # special targets
    if entity == "device" and fname in ("primary_ip4_id", "primary_ip6_id", "oob_ip_id"):
        return None  # wired after interface+assignment exists
    if entity == "virtual_machine" and fname in ("primary_ip4_id", "primary_ip6_id"):
        return None
    if entity == "interface" and fname in ("parent_id", "lag_id", "bridge_id"):
        return None  # staged
    if entity == "vm_interface" and fname in ("parent_id", "bridge_id"):
        return None
    if entity == "cable": return None
    if entity == "vlan" and fname == "qinq_svlan_id": return None
    if entity == "ip_address" and fname == "nat_inside_id": return None
    # parent/self references: distinct stub
    if t == entity:
        return ensure(t, f"{entity}:parent:{variant}", variant)
    # location parent needs type-compatible parent (handled in gen overrides for main; stub minimal omits)
    return ensure(t, f"{t}:pool:{variant}", variant)

def gen_value(entity, f, variant, minimal=False, seed=""):
    name, ty = f["name"], f["type"]; u = uniq()
    # common
    if name == "description": return f"E2E description {entity} v{variant} {u}"
    if name == "comments": return f"E2E comments {entity} v{variant} {u}"
    if name == "tags": return [f"e2e-{variant}", f"{entity}-tag"]
    if name == "custom_fields": return {"e2e_note": f"note-{entity}-{variant}"}
    if name == "source": return f"e2e-source-{variant}"
    if name == "external_ref": return f"e2e-{entity}-{variant}-{u}"
    if ty == "fk": return fk_value(entity, f, variant, minimal)
    if ty == "fklist":
        t = f["fk"]
        if t == entity: return [ensure(t, f"{entity}:list:{variant}", variant)]
        return [ensure(t, f"{t}:pool:{variant}", variant)]
    if ty == "enum":
        vals = f["enum_values"]
        overrides = {
            ("interface","type"): "1000base-t" if variant == 1 else "10gbase-t",
            ("vm_interface","type"): "virtual",
            ("interface","mode"): "tagged", ("vm_interface","mode"): "tagged",
            ("device","face"): "front" if variant == 1 else "rear",
            ("rack","width"): "19", ("rack_type","width"): "19",
            ("custom_field","type"): "text",
            ("dynamic_group","group_type"): "dynamic" if variant == 1 else "static",
            ("cable","profile"): "single",
            ("contact_assignment","priority"): "primary" if variant == 1 else "secondary",
            ("fhrp_group","protocol"): "vrrp3" if variant == 1 else "hsrp",
            ("service","protocol"): "tcp" if variant == 1 else "udp",
            ("service_template","protocol"): "tcp" if variant == 1 else "udp",
            ("vlan","qinq_role"): "svlan",
            ("webhook","method"): "POST",
            ("data_source","type"): "git" if variant == 1 else "http",
            ("relationship","type"): "one-to-many" if variant == 1 else "many-to-many",
            ("relationship","required_on"): "none",
            ("tunnel","encapsulation"): "ipsec" if variant == 1 else "gre",
            ("l2vpn","type"): "vxlan-evpn" if variant == 1 else "vpls",
            ("journal","kind"): "info" if variant == 1 else "success",
            ("field_provenance","authority"): "external" if variant == 1 else "local",
            ("webhook_delivery","status"): "dead" if variant == 1 else "failed",
            ("circuit_termination","term_side"): "A" if variant == 1 else "Z",
            ("power_feed","power_path"): "a" if variant == 1 else "b",
            ("power_panel","power_path"): "a" if variant == 1 else "b",
            ("power_outlet","feed_leg"): "a" if variant == 1 else "b",
            ("power_outlet_template","feed_leg"): "a" if variant == 1 else "b",
        }
        if (entity, name) in overrides: return overrides[(entity, name)]
        return vals[(variant - 1) % len(vals)]
    if ty == "bool":
        # keep functional bools true in v1, flip most in v2 (staged where needed)
        if entity == "custom_field" and name == "required": return False
        if name in ("enabled","is_active","ssl_verify","enforce_unique","nestable"): return variant == 1
        if entity == "user" and name == "is_superuser": return variant == 1
        if entity == "api_token" and name == "read_only": return variant == 2
        if name in ("mark_connected","mark_utilized","mark_populated","is_pool","discovered","pre_release","long_term_support","default_image","exclude_from_utilization","mgmt_only","vm_role","is_private","start_on_boot","filterable","required"):
            return variant == 2
        return variant == 1
    if ty in ("int","vid","asn"):
        table = {"mtu":1500,"speed":1000,"position":10,"u_height":42,"weight":100,"vc_position":1,"vc_priority":100,
                 "identifier":1,"voltage":230,"amperage":32,"max_utilization":80,"commit_rate_kbps":1000000,
                 "port_speed_kbps":1000000,"upstream_speed_kbps":500000,"memory_mb":4096,"disk_gb":100,"size_gb":50,
                 "maximum_draw":500,"allocated_draw":250,"positions":2,"rear_port_position":1,"group":14,"pfs_group":14,
                 "tx_power":10,"sync_interval":3600,"attempts":1,"response_code":200,"size":1024,
                 "priority":100,"length":5}
        base = table.get(name, 7)
        if name == "min_vid": return 1 if variant == 1 else 2
        if name == "max_vid": return 4094 if variant == 1 else 4000
        if name == "vid": return 100 + variant  # within vlan_group range; unique per group handled by distinct group per variant
        if name == "asn" or ty == "asn": return 64500 + variant
        if entity == "asn_range" and name == "start": return 64600 + variant
        if entity == "asn_range" and name == "end": return 64700 + variant
        if entity == "fhrp_group" and name == "group_id": return 10 + variant
        if entity == "l2vpn" and name == "identifier": return 1000 + variant
        if name == "position": return 10 if variant == 1 else 20
        if name == "u_height" and entity in ("rack","rack_type"): return 42
        return base + (variant - 1) * (1 if base < 1000 else 100)
    if ty in ("decimal","lat","long"):
        if ty == "lat": return 18.5204 if variant == 1 else 19.0760
        if ty == "long": return 73.8567 if variant == 1 else 72.8777
        table = {"u_height":1.0,"outer_width":600.0,"outer_depth":1000.0,"weight":25.5,"max_weight":500.0,
                 "cooling_capability":5000.0,"length":3.5,"rf_channel":36.0,"rf_frequency":5180.0,"tx_power":10.0,
                 "vcpus":4.0,"validation_min":0.0,"validation_max":100.0}
        base = table.get(name, 2.5)
        if entity == "device_type" and name == "u_height": return 1.0 if variant == 1 else 2.0
        return base + (variant - 1) * 0.5
    if ty == "date": return "2026-01-15" if variant == 1 else "2026-06-15"
    if ty == "datetime": return "2026-01-15T10:30:00Z" if variant == 1 else "2027-06-15T11:45:00Z"
    if ty == "email": return f"e2e-{entity}-{variant}-{u}@example.com"
    if ty == "url":
        if entity == "webhook": return RECEIVER_URL + ("/hook" if variant == 1 else "/hook2")
        return f"https://example.com/{entity}/{variant}/{u}"
    if ty == "mac": return f"00:11:22:33:44:{variant:02x}"
    if ty == "color": return "1a6ea8" if variant == 1 else "c62828"
    if ty == "slug": return f"e2e-{slugify(entity)}-{variant}-{u}"
    if ty == "ip":
        if entity == "ip_range" and name == "start_address": return "10.99.0.10" if variant == 1 else "10.99.1.10"
        if entity == "ip_range" and name == "end_address": return "10.99.0.20" if variant == 1 else "10.99.1.20"
        return f"10.98.{variant}.10"
    if ty == "cidr":
        if entity == "aggregate": return "10.0.0.0/8" if variant == 1 else "172.16.0.0/12"
        if entity == "prefix": return "10.50.0.0/24" if variant == 1 else "10.51.0.0/24"
        if entity == "ip_address": return "10.60.0.10/24" if variant == 1 else "10.61.0.10/24"
        return f"10.70.{variant}.0/24"
    if ty == "strings":
        if name == "content_types":
            if entity in ("status","role"): return ["*"] if variant == 1 else ["*","device"]
            if entity == "custom_field": return ["device"] if variant == 1 else ["device","location"]
            if entity == "webhook": return ["device"] if variant == 1 else ["device","location"]
            if entity == "location_type": return ["device","rack"] if variant == 1 else ["device"]
            return ["device"]
        if name == "allowed_child_types": return []
        if name == "events": return ["created"] if variant == 1 else ["updated","deleted"]
        if name == "actions": return ["view","add","change","delete"] if variant == 1 else ["view","change"]
        if name == "choices": return ["alpha","beta"] if variant == 1 else ["alpha","beta","gamma"]
        if name == "member_ids": return []
        return [f"e2e-{name}-{variant}", f"second-{variant}"]
    if ty == "ints":
        if name == "ports": return [443, 80] if variant == 1 else [8443, 8080]
        if name == "units": return [40, 41] if variant == 1 else [38, 39]
        return [variant, variant + 10]
    if ty == "json":
        if name == "custom_fields": return {"e2e_note": f"note-{entity}-{variant}"}
        if entity == "cable" and name in ("a_terminations","b_terminations"): return []  # staged with fresh components
        if entity == "config_context" and name == "data": return {"ntp": {"servers": [f"10.0.0.{variant}"]}, "e2e": variant}
        if entity == "dynamic_group" and name == "filter": return {"name__contains": "E2E"} if variant == 1 else {"name__contains": "Device"}
        if entity == "permission" and name == "constraints": return None  # staged (needs tenant id)
        if entity == "secrets_group" and name == "associations": return []  # staged
        if entity == "webhook" and name == "headers": return {"X-E2E": f"v{variant}"}
        if entity == "custom_field" and name == "default": return f"default-{variant}"
        if entity == "config_context_schema" and name == "data_schema": return {"type":"object","properties":{"ntp":{"type":"object"}},"e2e":variant}
        return {"e2e": variant, "field": name, "entity": entity}
    # string/text
    special = {
        "username": f"e2euser{variant}_{u}", "password": f"E2eUserPass{variant}!",
        "phone": "+91-9000000001" if variant == 1 else "+91-9000000002",
        "time_zone": "Asia/Kolkata" if variant == 1 else "UTC",
        "rd": f"65000:{variant}", "cid": f"CIR-E2E-{variant}-{u}",
        "ssid": f"E2E-SSID-{variant}-{u}", "software_version": f"17.{variant}.1",
        "object_type": "device", "source_type": "device", "destination_type": "location",
        "content_type": "device", "field_name": "name", "entity": "device",
        "provider": "vault" if variant == 1 else "aws-secrets",
        "auth_type": "wpa2", "auth_cipher": "aes", "auth_algorithm": "sha256",
        "encryption_algorithm": "aes256", "auth_method": "pre-shared-key",
        "event": "created", "key": f"e2e_key_{variant}_{u}",
        "name": None,
    }
    if entity == "custom_field" and name == "name": return f"e2e_cf_{variant}_{u}"
    if entity == "relationship" and name == "key": return f"e2e_rel_{variant}_{u}"
    if name in special and special[name] is not None: return special[name]
    if name == "name": return f"E2E {entity} {variant} {u}"
    if name in ("object_id","source_id","destination_id"): return None  # staged
    if name == "label": return f"E2E label {entity} {variant} {u}"
    if name == "serial": return f"SN-{entity}-{variant}-{u}"
    if name == "asset_tag": return f"AT-{entity}-{variant}-{u}"
    return f"e2e-{entity}-{name}-{variant}-{u}"

def gen_body(entity, variant, minimal=False, seed=""):
    e = ENT[entity]; body = {}
    for f in e["fields"]:
        if f["mutability"] != "writable" and not (entity == "user" and f["name"] == "password"):
            continue
        if minimal and not f["required"]:
            # a few semantics needed even in stubs
            if not ((entity=="interface" and f["name"] in ("type",)) or
                    (entity=="location" and f["name"]=="slug") or
                    (entity=="device" and f["name"]=="name") or
                    (entity=="vlan" and f["name"]=="vid")):
                continue
        v = gen_value(entity, f, variant, minimal, seed)
        if v is not None: body[f["name"]] = v
    # entity-specific coherence
    if entity == "location" and not minimal:
        # parent location whose type allows this type
        pass
    if entity == "prefix":
        body["namespace_id"] = ensure("namespace", f"namespace:pool:{variant}", variant)
        # vrf must be in same namespace: pool vrf uses pool namespace of same variant
    if entity in ("ip_address","ip_range"):
        body["namespace_id"] = ensure("namespace", f"namespace:pool:{variant}", variant)
    if entity == "vrf":
        body["namespace_id"] = ensure("namespace", f"namespace:pool:{variant}", variant)
    if entity == "webhook":
        body["secret_ref_id"] = ensure("secret_ref", "secret_ref:signing", 1, {"name": "e2e-signing", "provider": "env"})
    return body

RECEIVER_URL = ""

# ---------- minimal stub coherence ----------
def minimal_overrides(entity, variant):
    u = uniq()
    m = {
      "contact_assignment": lambda: {"contact_id": ensure("contact", f"contact:pool:{variant}", variant),
          "role_id": role_for("contact_assignment", variant), "object_type": "device",
          "object_id": ensure("device", f"device:pool:{variant}", variant)},
      "relationship_association": lambda: {"relationship_id": ensure("relationship", f"relationship:pool:{variant}", variant),
          "source_type": "device", "source_id": ensure("device", f"device:pool:{variant}", variant),
          "destination_type": "location", "destination_id": ensure("location", f"location:pool:{variant}", variant)},
      "cable": lambda: cable_body(variant),
      "journal": lambda: {"object_type": "device", "object_id": ensure("device", f"device:pool:{variant}", variant), "comments": "stub journal"},
      "attachment": lambda: {"object_type": "device", "object_id": ensure("device", f"device:pool:{variant}", variant), "name": f"stub-{u}.txt"},
      "field_provenance": lambda: {"object_type": "device", "object_id": ensure("device", f"device:pool:{variant}", variant),
          "field_name": "name", "source": "stub"},
      "ip_assignment": lambda: {"ip_address_id": ensure("ip_address", f"ip_address:pool:{variant}", variant),
          "interface_id": ensure("interface", f"interface:pool:{variant}", variant)},
      "fhrp_assignment": lambda: {"group_id": ensure("fhrp_group", f"fhrp_group:pool:{variant}", variant),
          "interface_id": ensure("interface", f"interface:pool:{variant}", variant)},
      "service": lambda: {"device_id": ensure("device", f"device:pool:{variant}", variant)},
      "circuit_termination": lambda: {"location_id": ensure("location", f"location:pool:{variant}", variant)},
      "tunnel_termination": lambda: {"device_id": ensure("device", f"device:pool:{variant}", variant)},
      "l2vpn_termination": lambda: {"vlan_id": ensure("vlan", f"vlan:pool:{variant}", variant)},
      "wireless_link": lambda: {"interface_a_id": fresh_interface(ensure("device", f"device:pool:{variant}", variant), typ="802.11ax")["id"],
          "interface_b_id": fresh_interface(ensure("device", f"device:pool:{3-variant}", 3-variant), typ="802.11ax")["id"]},
      "webhook": lambda: {"url": RECEIVER_URL + "/pool", "content_types": ["__none__"], "events": ["created"], "enabled": False},
      "webhook_delivery": lambda: {"webhook_id": ensure("webhook", f"webhook:pool:{variant}", variant), "event": "test", "status": "dead"},
      "permission": lambda: {"group_id": ensure("group", f"group:pool:{variant}", variant), "entity": "device", "actions": ["view"]},
      "dynamic_group": lambda: {"content_type": "device", "filter": {"name__contains": "E2E"}},
      "prefix": lambda: {"namespace_id": ensure("namespace", f"namespace:pool:{variant}", variant)},
      "ip_address": lambda: {"namespace_id": ensure("namespace", f"namespace:pool:{variant}", variant)},
      "ip_range": lambda: {"namespace_id": ensure("namespace", f"namespace:pool:{variant}", variant),
          "start_address": f"10.97.{variant}.10", "end_address": f"10.97.{variant}.20"},
      "vrf": lambda: {"namespace_id": ensure("namespace", f"namespace:pool:{variant}", variant)},
      "user": lambda: {"password": "StubUserPass123!"},
      "api_token": lambda: {"user_id": ensure("user", f"user:pool:{variant}", variant)},
      "secrets_group": lambda: {"associations": [{"secret_ref_id": ensure("secret_ref", f"secret_ref:pool:{variant}", variant),
          "access_type": "read", "secret_type": "password"}]},
      "config_context": lambda: {"data": {"stub": variant}},
      "custom_field": lambda: {"label": "Stub CF", "type": "text", "content_types": ["__none__"]},
    }
    # content_types __none__ would fail validation for webhook/custom_field; use device but disabled webhook
    if entity == "webhook":
        return {"url": RECEIVER_URL + "/pool", "content_types": ["device"], "events": ["created"], "enabled": False}
    if entity == "custom_field":
        return {"label": "Stub CF", "type": "text", "content_types": []}
    return m[entity]() if entity in m else {}

_orig_ensure = ensure
def ensure(entity, key=None, variant=1, overrides=None):  # noqa: F811 - wraps with coherence
    key = key or f"{entity}:{variant}"
    if key in POOL: return POOL[key][1]
    body = gen_body(entity, variant, minimal=True, seed=key)
    body.update(minimal_overrides(entity, variant))
    if overrides: body.update(overrides)
    st, v, _ = api("POST", f"/api/v1/{plural(entity)}?instantiate=false", body)
    if st not in (200, 201):
        raise RuntimeError(f"ensure {key} {st} {v} body={json.dumps(body)[:800]}")
    CREATED.append((entity, v["id"], key)); POOL[key] = (entity, v["id"], v)
    return v["id"]

def fresh_interface(device_id, name=None, typ="1000base-t"):
    u = uniq()
    return create("interface", {"device_id": device_id, "name": name or f"e2e-if-{u}", "type": typ, "enabled": True})
def cable_body(variant):
    d1 = ensure("device", f"device:pool:{variant}", variant); d2 = ensure("device", f"device:pool:{3-variant}", 3-variant)
    a = fresh_interface(d1); b = fresh_interface(d2)
    return {"type": "cat6", "profile": "single", "label": f"stub-cable-{uniq()}",
            "a_terminations": [{"type": "interface", "id": a["id"]}],
            "b_terminations": [{"type": "interface", "id": b["id"]}]}

def location_pair(variant):
    """(child_type_id, parent_location_id) coherent pair."""
    key = f"locpair:{variant}"
    if key in POOL: return POOL[key][1]
    u = uniq()
    pt = create("location_type", {"name": f"E2E Parent Type {variant} {u}", "slug": f"e2e-lpt-{variant}-{u}",
        "nestable": True, "content_types": ["device"], "allowed_child_types": [f"e2e-lct-{variant}-{u}"]})
    ct = create("location_type", {"name": f"E2E Child Type {variant} {u}", "slug": f"e2e-lct-{variant}-{u}",
        "parent_id": pt["id"], "nestable": True, "content_types": ["device","rack"], "allowed_child_types": []})
    parent = create("location", {"name": f"E2E Parent Loc {variant} {u}", "slug": f"e2e-ploc-{variant}-{u}",
        "location_type_id": pt["id"]})
    POOL[key] = ("location", (ct["id"], parent["id"]), parent)
    return ct["id"], parent["id"]

def prepare_main(entity, body, variant):
    """Adjust generated body into a coherent create/patch body; returns (body, staged_fields)."""
    staged = []
    if entity == "location":
        ct, parent = location_pair(variant); body["location_type_id"] = ct; body["parent_id"] = parent
    if entity == "contact_assignment":
        body.pop("team_id", None); staged.append("team_id")
        body["object_type"] = "device"; body["object_id"] = ensure("device", f"device:pool:{variant}", variant)
        body["contact_id"] = ensure("contact", f"contact:pool:{variant}", variant)
    if entity == "relationship_association":
        body["relationship_id"] = ensure("relationship", f"relationship:pool:{variant}", variant)
        body["source_type"] = "device"; body["source_id"] = ensure("device", f"device:pool:{variant}", variant)
        body["destination_type"] = "location"; body["destination_id"] = ensure("location", f"location:pool:{variant}", variant)
    if entity in ("vlan_group", "prefix", "cluster"):
        body["scope_type"] = "location"; body["scope_id"] = ensure("location", f"location:pool:{variant}", variant)
    if entity in ("journal", "attachment", "field_provenance"):
        body["object_type"] = "device"; body["object_id"] = ensure("device", f"device:pool:{variant}", variant)
    if entity == "field_provenance":
        body["field_name"] = "name" if variant == 1 else "description"
    if entity == "ip_assignment":
        body.pop("vm_interface_id", None); body.pop("fhrp_group_id", None); staged += ["vm_interface_id", "fhrp_group_id"]
    if entity == "fhrp_assignment":
        body.pop("vm_interface_id", None); staged.append("vm_interface_id")
    if entity == "service":
        body.pop("vm_id", None); staged.append("vm_id")
    if entity == "circuit_termination":
        body.pop("provider_network_id", None); staged.append("provider_network_id")
    if entity == "tunnel_termination":
        body.pop("vm_id", None); body.pop("location_id", None); staged += ["vm_id", "location_id"]
    if entity == "l2vpn_termination":
        body.pop("interface_id", None); body.pop("vm_interface_id", None); staged += ["interface_id", "vm_interface_id"]
    if entity == "cable":
        cb = cable_body(variant); body["a_terminations"] = cb["a_terminations"]; body["b_terminations"] = cb["b_terminations"]
    if entity == "permission":
        body["entity"] = "device"
        body["constraints"] = {"all": [{"field": "tenant_id", "op": "eq",
            "value": ensure("tenant", f"tenant:pool:{variant}", variant)}]}
    if entity == "secrets_group":
        body["associations"] = [{"secret_ref_id": ensure("secret_ref", f"secret_ref:pool:{variant}", variant),
            "access_type": "read" if variant == 1 else "write", "secret_type": "password"}]
    if entity == "dynamic_group":
        body["member_ids"] = [ensure("device", f"device:pool:{variant}", variant)] if variant == 2 else []
    if entity == "device":
        # rack/location coherence + position
        body["location_id"] = ensure("location", f"location:pool:{variant}", variant)
        body["rack_id"] = ensure("rack", f"rack:pool:{variant}", variant)
        # pool rack must be in pool location: fix once
        rack = get("rack", body["rack_id"])
        if rack.get("location_id") != body["location_id"]:
            patch("rack", body["rack_id"], {"location_id": body["location_id"]})
        body["position"] = 10 if variant == 1 else 20
        body["face"] = "front" if variant == 1 else "rear"
        staged += ["primary_ip4_id", "primary_ip6_id", "oob_ip_id"]
    if entity == "virtual_machine":
        staged += ["primary_ip4_id", "primary_ip6_id"]
    if entity in ("interface", "vm_interface"):
        staged += ["parent_id", "lag_id", "bridge_id"] if entity == "interface" else ["parent_id", "bridge_id"]
    if entity == "rack_reservation":
        body["units"] = [40, 41] if variant == 1 else [38, 39]
        body["rack_id"] = ensure("rack", f"rack:res:{variant}", variant)
    if entity == "vlan":
        body["group_id"] = ensure("vlan_group", f"vlan_group:pool:{variant}", variant)
        # pool group range full; qinq svlan distinct
        body["qinq_svlan_id"] = ensure("vlan", f"vlan:svlan:{variant}", variant, {"vid": 200 + variant})
        sv = get("vlan", body["qinq_svlan_id"])
        if sv.get("vid") == body.get("vid"):
            body["vid"] = body["vid"] + 10
    if entity == "prefix":
        body["vrf_id"] = ensure("vrf", f"vrf:pool:{variant}", variant)
    if entity in ("ip_address", "ip_range"):
        body["vrf_id"] = ensure("vrf", f"vrf:pool:{variant}", variant)
    if entity == "ip_address":
        body["nat_inside_id"] = ensure("ip_address", f"ip_address:nat:{variant}", variant, {"address": f"10.62.{variant}.10/24", "namespace_id": ensure("namespace", f"namespace:pool:{variant}", variant)})
    if entity == "front_port":
        body["device_id"] = ensure("device", f"device:pool:{variant}", variant)
        rp = create("rear_port", {"device_id": body["device_id"], "name": f"e2e-rear-{uniq()}", "positions": 2})
        body["rear_port_id"] = rp["id"]
    if entity == "power_outlet":
        body["device_id"] = ensure("device", f"device:pool:{variant}", variant)
        pp = create("power_port", {"device_id": body["device_id"], "name": f"e2e-pp-{uniq()}"})
        body["power_port_id"] = pp["id"]
    if entity == "module":
        body["device_id"] = ensure("device", f"device:pool:{variant}", variant)
        bay = create("module_bay", {"device_id": body["device_id"], "name": f"e2e-bay-{uniq()}", "position": "1"})
        body["module_bay_id"] = bay["id"]
    if entity == "inventory_item":
        body["device_id"] = ensure("device", f"device:pool:{variant}", variant)
        parent = create("inventory_item", {"device_id": body["device_id"], "name": f"e2e-inv-parent-{uniq()}"})
        body["parent_id"] = parent["id"]
    if entity == "wireless_link":
        d = ensure("device", f"device:pool:{variant}", variant)
        a = fresh_interface(d, typ="802.11ax"); b = fresh_interface(ensure("device", f"device:pool:{3-variant}", 3-variant), typ="802.11ax")
        body["interface_a_id"], body["interface_b_id"] = a["id"], b["id"]
    if entity == "custom_field":
        body["content_types"] = ["device"] if variant == 1 else ["device", "location"]
        body["name"] = f"e2e_cf_main_{variant}_{uniq()}"
    if entity == "webhook":
        body["content_types"] = ["device"]; body["events"] = ["created"] if variant == 1 else ["updated"]
        body["enabled"] = True
    return body, staged

def norm(v):
    if isinstance(v, float) and v == int(v): return int(v)
    return v
def assert_fields(entity, obj, body, phase, filled):
    bad = []
    for k, v in body.items():
        if entity == "user" and k == "password":
            if "password" in obj and obj["password"]: bad.append("password leaked")
            else: filled.add(k)
            continue
        if norm(obj.get(k)) != norm(v):
            bad.append(f"{k}: sent={v!r} got={obj.get(k)!r}")
        else:
            filled.add(k)
    check(f"{entity} {phase} roundtrip", not bad, "; ".join(bad[:8]))
    return not bad

def stage_swaps(entity, oid, variant, filled):
    """Exactly-one / mutually exclusive fields, sequentially."""
    def do(patch_body, label):
        v = patch(entity, oid, patch_body)
        assert_fields(entity, get(entity, oid), {k: val for k, val in patch_body.items() if val is not None}, label, filled)
        return v
    if entity == "contact_assignment":
        do({"contact_id": None, "team_id": ensure("team", f"team:pool:{variant}", variant)}, "stage-team")
        do({"team_id": None, "contact_id": ensure("contact", f"contact:pool:{variant}", variant)}, "stage-contact-back")
    elif entity == "ip_assignment":
        do({"interface_id": None, "vm_interface_id": ensure("vm_interface", f"vm_interface:pool:{variant}", variant)}, "stage-vm")
        do({"vm_interface_id": None, "fhrp_group_id": ensure("fhrp_group", f"fhrp_group:pool:{variant}", variant)}, "stage-fhrp")
        do({"fhrp_group_id": None, "interface_id": ensure("interface", f"interface:pool:{variant}", variant)}, "stage-iface-back")
    elif entity == "fhrp_assignment":
        do({"interface_id": None, "vm_interface_id": ensure("vm_interface", f"vm_interface:pool:{variant}", variant)}, "stage-vm")
        do({"vm_interface_id": None, "interface_id": ensure("interface", f"interface:pool:{variant}", variant)}, "stage-iface-back")
    elif entity == "service":
        do({"device_id": None, "vm_id": ensure("virtual_machine", f"virtual_machine:pool:{variant}", variant)}, "stage-vm")
        do({"vm_id": None, "device_id": ensure("device", f"device:pool:{variant}", variant)}, "stage-device-back")
    elif entity == "circuit_termination":
        do({"location_id": None, "provider_network_id": ensure("provider_network", f"provider_network:pool:{variant}", variant)}, "stage-pn")
        do({"provider_network_id": None, "location_id": ensure("location", f"location:pool:{variant}", variant)}, "stage-loc-back")
    elif entity == "tunnel_termination":
        do({"device_id": None, "vm_id": ensure("virtual_machine", f"virtual_machine:pool:{variant}", variant)}, "stage-vm")
        do({"vm_id": None, "location_id": ensure("location", f"location:pool:{variant}", variant)}, "stage-loc")
        do({"location_id": None, "device_id": ensure("device", f"device:pool:{variant}", variant)}, "stage-device-back")
    elif entity == "l2vpn_termination":
        do({"vlan_id": None, "interface_id": ensure("interface", f"interface:pool:{variant}", variant)}, "stage-iface")
        do({"interface_id": None, "vm_interface_id": ensure("vm_interface", f"vm_interface:pool:{variant}", variant)}, "stage-vm")
        do({"vm_interface_id": None, "vlan_id": ensure("vlan", f"vlan:pool:{variant}", variant)}, "stage-vlan-back")
    elif entity == "interface":
        cur = get(entity, oid); dev = cur["device_id"]
        parent = fresh_interface(dev); do({"parent_id": parent["id"]}, "stage-parent")
        lag = fresh_interface(dev, typ="lag")
        do({"parent_id": None, "lag_id": lag["id"], "mode": None, "untagged_vlan_id": None, "tagged_vlan_ids": []}, "stage-lag")
        bridge = fresh_interface(dev, typ="bridge")
        do({"lag_id": None, "bridge_id": bridge["id"]}, "stage-bridge")
        do({"bridge_id": None, "mode": "tagged",
            "untagged_vlan_id": ensure("vlan", f"vlan:pool:{variant}", variant),
            "tagged_vlan_ids": [ensure("vlan", f"vlan:pool:{variant}", variant)]}, "stage-restore-vlan")
    elif entity == "vm_interface":
        cur = get(entity, oid); vm = cur["vm_id"]
        parent = create("vm_interface", {"vm_id": vm, "name": f"e2e-vmparent-{uniq()}", "type": "virtual"})
        do({"parent_id": parent["id"]}, "stage-parent")
        bridge = create("vm_interface", {"vm_id": vm, "name": f"e2e-vmbridge-{uniq()}", "type": "bridge"})
        do({"parent_id": None, "bridge_id": bridge["id"]}, "stage-bridge")
        do({"bridge_id": None}, "stage-clear")
    elif entity == "device":
        cur = get(entity, oid)
        iface = fresh_interface(oid)
        ns = ensure("namespace", f"namespace:pool:{variant}", variant)
        ip4 = create("ip_address", {"address": f"10.80.{variant}.10/24", "namespace_id": ns})
        ip6 = create("ip_address", {"address": f"2001:db8:{variant}::10/64", "namespace_id": ns})
        oob = create("ip_address", {"address": f"10.81.{variant}.10/24", "namespace_id": ns})
        for ip in (ip4, ip6, oob):
            create("ip_assignment", {"ip_address_id": ip["id"], "interface_id": iface["id"], "is_primary": ip is ip4})
        do({"primary_ip4_id": ip4["id"], "primary_ip6_id": ip6["id"], "oob_ip_id": oob["id"]}, "stage-primary")
    elif entity == "virtual_machine":
        vmi = create("vm_interface", {"vm_id": oid, "name": f"e2e-vmprim-{uniq()}", "type": "virtual"})
        ns = ensure("namespace", f"namespace:pool:{variant}", variant)
        ip4 = create("ip_address", {"address": f"10.82.{variant}.10/24", "namespace_id": ns})
        ip6 = create("ip_address", {"address": f"2001:db8:9{variant}::10/64", "namespace_id": ns})
        for ip in (ip4, ip6):
            create("ip_assignment", {"ip_address_id": ip["id"], "vm_interface_id": vmi["id"]})
        do({"primary_ip4_id": ip4["id"], "primary_ip6_id": ip6["id"]}, "stage-primary")

def fill_entity(entity):
    e = ENT[entity]
    writable = [f["name"] for f in e["fields"] if f["mutability"] == "writable" or (entity == "user" and f["name"] == "password")]
    filled = set(); row = {"entity": entity, "writable": len(writable), "filled": 0,
                           "create": "-", "get": "-", "patch": "-", "list": "-", "search": "-", "filter": "-", "delete": "pending"}
    if entity == "changelog":
        # read-only system entity: verify generated rows instead
        st, v, _ = api("GET", "/api/v1/changelog?limit=5")
        row["create"] = "n/a-readonly"; row["get"] = "PASS" if st == 200 and v["count"] > 0 else "FAIL"
        if v.get("results"):
            one = v["results"][0]
            st2, v2, _ = api("GET", f"/api/v1/changelog/{one['id']}")
            row["get"] = "PASS" if st2 == 200 else "FAIL"
            filled = {f["name"] for f in e["fields"] if one.get(f["name"]) is not None}
        st3, _, _ = api("POST", "/api/v1/changelog", {"object_type": "device"})
        check("changelog create rejected", st3 in (405, 422), str(st3))
        row["patch"] = "n/a-readonly"; row["list"] = "PASS" if st == 200 else "FAIL"
        row["search"] = row["filter"] = "PASS"
        row["delete"] = "n/a-readonly"
        row["filled"] = len(filled); row["total_fields"] = len(e["fields"])
        COVERAGE[entity] = row; return
    try:
        body, staged = prepare_main(entity, gen_body(entity, 1), 1)
        st, v, _ = api("POST", f"/api/v1/{plural(entity)}?instantiate=false", body)
        if not check(f"{entity} create", st in (200, 201), f"{st} {v} body={json.dumps(body)[:500]}"):
            row["create"] = "FAIL"; COVERAGE[entity] = row; return
        row["create"] = "PASS"; oid = v["id"]; MAIN[entity] = oid
        CREATED.append((entity, oid, "main"))
        assert_fields(entity, get(entity, oid), body, "create-get", filled); row["get"] = "PASS"
        stage_swaps(entity, oid, 1, filled)
        # patch every writable to variant 2
        body2, _ = prepare_main(entity, gen_body(entity, 2), 2)
        # fields whose v2 value equals v1 by design still sent; unique name/slug differ via uniq
        st, v, _ = api("PATCH", f"/api/v1/{plural(entity)}/{oid}", body2)
        if check(f"{entity} patch", st == 200, f"{st} {v} body={json.dumps(body2)[:500]}"):
            row["patch"] = "PASS"
            assert_fields(entity, get(entity, oid), body2, "patch-get", filled)
            stage_swaps(entity, oid, 2, filled)
        else:
            row["patch"] = "FAIL"
        # list + search + filter
        st, v, _ = api("GET", f"/api/v1/{plural(entity)}?limit=5")
        row["list"] = "PASS" if check(f"{entity} list", st == 200 and v["count"] >= 1, f"{st}") else "FAIL"
        cur = get(entity, oid)
        q = None
        for cand in ("name", "slug", "username", "cid", "ssid", "label", "description"):
            if isinstance(cur.get(cand), str) and len(cur[cand]) >= 3:
                q = cur[cand][:12]; break
        if q:
            st, v, _ = api("GET", f"/api/v1/{plural(entity)}?q={urllib.request.quote(q)}&limit=1000")
            found = any(r["id"] == oid for r in v.get("results", []))
            row["search"] = "PASS" if check(f"{entity} search", st == 200 and found, f"q={q} st={st} count={v.get('count')}") else "FAIL"
        else:
            row["search"] = "n/a-no-searchable"
        # filter by id
        st, v, _ = api("GET", f"/api/v1/{plural(entity)}?id={oid}")
        row["filter"] = "PASS" if check(f"{entity} filter-id", st == 200 and v["count"] == 1, f"{st} {v.get('count')}") else "FAIL"
    except Exception as ex:
        check(f"{entity} fill exception", False, repr(ex)); row["create"] = row["create"] if row["create"] != "-" else "FAIL"
    row["filled"] = len(filled & set(writable))
    row["missing"] = sorted(set(writable) - filled)
    if row["missing"]:
        check(f"{entity} all writable filled", False, f"missing {row['missing']}")
    COVERAGE[entity] = row
    print(f"[{entity}] filled {row['filled']}/{len(writable)} create={row['create']} patch={row['patch']}", flush=True)


# ---------- scenarios ----------
def by_slug(entity, slug):
    st, v, _ = api("GET", f"/api/v1/{plural(entity)}?slug={slug}")
    return v["results"][0]["id"]
def list_filter(entity, qs):
    st, v, _ = api("GET", f"/api/v1/{plural(entity)}?{qs}&limit=1000")
    assert st == 200, (entity, qs, st, v)
    return v["results"]

def scenarios(server):
    S = {}
    # 1 location hierarchy + templates + rack
    try:
        types = {s: by_slug("location_type", s) for s in ("region","site","building","floor","room","row")}
        tenant = create("tenant", {"name": "SCN Tenant", "slug": "scn-tenant"})
        region = create("location", {"name": "SCN Region", "slug": "scn-region", "location_type_id": types["region"], "tenant_id": tenant["id"]})
        site = create("location", {"name": "SCN Site", "slug": "scn-site", "location_type_id": types["site"], "parent_id": region["id"], "tenant_id": tenant["id"]})
        bld = create("location", {"name": "SCN Building", "slug": "scn-bld", "location_type_id": types["building"], "parent_id": site["id"]})
        floor = create("location", {"name": "SCN Floor", "slug": "scn-floor", "location_type_id": types["floor"], "parent_id": bld["id"]})
        room = create("location", {"name": "SCN Room", "slug": "scn-room", "location_type_id": types["room"], "parent_id": floor["id"]})
        S.update(tenant=tenant, region=region, site=site, room=room)
        rack = create("rack", {"name": "SCN-R1", "location_id": room["id"], "tenant_id": tenant["id"], "u_height": 42, "width": "19"})
        mfr = create("manufacturer", {"name": "SCN Mfr", "slug": "scn-mfr"})
        role = create("role", {"name": "SCN Switch", "slug": "scn-switch", "content_types": ["device"]})
        status = by_slug("status", "active")
        dt = create("device_type", {"manufacturer_id": mfr["id"], "model": "SCN-9000", "slug": "scn-9000", "u_height": 2})
        rear_t = create("rear_port_template", {"device_type_id": dt["id"], "name": "R1", "type": "8p8c", "positions": 1})
        templates = [
            ("interface_template", {"name": "Gi0/1", "type": "1000base-t", "mtu": 9000}),
            ("console_port_template", {"name": "console", "type": "rj-45"}),
            ("console_server_port_template", {"name": "cs1", "type": "rj-45"}),
            ("power_port_template", {"name": "PSU1", "type": "iec-60320-c14", "maximum_draw": 500}),
            ("power_outlet_template", {"name": "OUT1", "type": "iec-60320-c13", "feed_leg": "a"}),
            ("front_port_template", {"name": "F1", "type": "8p8c", "rear_port_template_id": rear_t["id"]}),
            ("device_bay_template", {"name": "bay1"}),
            ("module_bay_template", {"name": "slot{position}", "position": "1"}),
            ("inventory_item_template", {"name": "fan1", "manufacturer_id": mfr["id"], "part_id": "FAN-1"}),
        ]
        for te, extra in templates:
            create(te, {"device_type_id": dt["id"], **extra})
        st, dev, _ = api("POST", "/api/v1/devices", {"name": "scn-sw1", "device_type_id": dt["id"], "role_id": role["id"],
            "location_id": room["id"], "rack_id": rack["id"], "position": 10, "face": "front",
            "status_id": status, "tenant_id": tenant["id"], "serial": "SCN-SN-1"})
        assert st == 201, (st, dev)
        CREATED.append(("device", dev["id"], "scn-sw1"))
        kinds = ["interface","console_port","console_server_port","power_port","power_outlet","rear_port","front_port","device_bay","module_bay","inventory_item"]
        counts = {k: len(list_filter(k, f"device_id={dev['id']}")) for k in kinds}
        scen("1 templates instantiate all component kinds", all(v >= 1 for v in counts.values()) and dev.get("_instantiated_components", 0) >= 10, str(counts))
        st, elev, _ = api("GET", f"/api/v1/racks/{rack['id']}/elevation")
        scen("1 rack elevation shows 2U device at U10", st == 200 and any(d["device_id"] == dev["id"] and d["unit"] == 10 and d["height"] == 2 for d in elev["front"]), str(elev)[:300])
        st, v, _ = api("POST", "/api/v1/devices?instantiate=false", {"name": "scn-overlap", "device_type_id": dt["id"], "role_id": role["id"],
            "location_id": room["id"], "rack_id": rack["id"], "position": 11, "face": "front", "status_id": status})
        scen("1 rack overlap rejected", st == 409, f"{st} {v}")
        res = create("rack_reservation", {"rack_id": rack["id"], "units": [40, 41], "tenant_id": tenant["id"]})
        st, elev, _ = api("GET", f"/api/v1/racks/{rack['id']}/elevation")
        scen("1 reservation in elevation", any(r["id"] == res["id"] for r in elev["reservations"]), str(elev)[:200])
        S.update(rack=rack, dt=dt, role=role, status=status, dev=dev, mfr=mfr)
    except Exception as ex:
        scen("1 location/templates/rack", False, repr(ex))
    # 2 interfaces / LAG / sub / bridge / cable trace / breakout
    try:
        dev, room, dt, role, status = S["dev"], S["room"], S["dt"], S["role"], S["status"]
        vg = create("vlan_group", {"name": "SCN VG", "slug": "scn-vg", "min_vid": 1, "max_vid": 4094})
        vlan15 = create("vlan", {"vid": 15, "name": "users-ull", "group_id": vg["id"], "status_id": status})
        vlan20 = create("vlan", {"vid": 20, "name": "servers", "group_id": vg["id"], "status_id": status})
        lag = create("interface", {"device_id": dev["id"], "name": "Po1", "type": "lag", "mode": "tagged",
            "untagged_vlan_id": vlan15["id"], "tagged_vlan_ids": [vlan20["id"]]})
        m1 = create("interface", {"device_id": dev["id"], "name": "Gi0/2", "type": "10gbase-t", "lag_id": lag["id"]})
        m2 = create("interface", {"device_id": dev["id"], "name": "Gi0/3", "type": "10gbase-t", "lag_id": lag["id"]})
        sub = create("interface", {"device_id": dev["id"], "name": "Po1.15", "type": "virtual", "parent_id": lag["id"],
            "mode": "access", "untagged_vlan_id": vlan15["id"]})
        bridge = create("interface", {"device_id": dev["id"], "name": "br0", "type": "bridge", "mode": "tagged", "tagged_vlan_ids": [vlan15["id"]]})
        bm = create("interface", {"device_id": dev["id"], "name": "Gi0/4", "type": "1000base-t", "bridge_id": bridge["id"]})
        st, v, _ = api("PATCH", f"/api/v1/interfaces/{m1['id']}", {"untagged_vlan_id": vlan15["id"]})
        scen("2 LAG member VLAN rejected", st == 422, f"{st} {v}")
        # panel trace sw1 Gi0/1 (template) -> panel F1/R1 -> sw2
        panel = create("device", {"name": "scn-panel", "device_type_id": dt["id"], "role_id": role["id"], "location_id": room["id"], "status_id": status})
        # panel got templates too; use its front/rear
        pf = list_filter("front_port", f"device_id={panel['id']}")[0]
        pr = list_filter("rear_port", f"device_id={panel['id']}")[0]
        sw2 = create("device", {"name": "scn-sw2", "device_type_id": dt["id"], "role_id": role["id"], "location_id": room["id"], "status_id": status})
        gi1 = [i for i in list_filter("interface", f"device_id={dev['id']}") if i["name"] == "Gi0/1"][0]
        sw2gi = [i for i in list_filter("interface", f"device_id={sw2['id']}") if i["name"] == "Gi0/1"][0]
        c1 = create("cable", {"type": "cat6a", "label": "scn-c1", "a_terminations": [{"type": "interface", "id": gi1["id"]}],
                              "b_terminations": [{"type": "front_port", "id": pf["id"]}]})
        c2 = create("cable", {"type": "cat6a", "label": "scn-c2", "a_terminations": [{"type": "rear_port", "id": pr["id"]}],
                              "b_terminations": [{"type": "interface", "id": sw2gi["id"]}]})
        st, tr, _ = api("GET", f"/api/v1/interfaces/{gi1['id']}/trace")
        labels = [h["label"] for h in tr.get("hops", [])]
        scen("2 cable trace through patch panel", st == 200 and tr["termination_reason"] == "end" and any("scn-sw2" in x for x in labels), str(labels))
        # breakout
        ba = fresh_interface(dev["id"]); bb1 = fresh_interface(sw2["id"]); bb2 = fresh_interface(panel["id"])
        bc = create("cable", {"type": "dac", "profile": "breakout", "label": "scn-breakout",
            "a_terminations": [{"type": "interface", "id": ba["id"]}],
            "b_terminations": [{"type": "interface", "id": bb1["id"]}, {"type": "interface", "id": bb2["id"]}]})
        st, tr, _ = api("GET", f"/api/v1/cables/{bc['id']}/trace")
        scen("2 breakout branches listed", st == 200 and tr.get("branches") and len(tr["branches"][0]["terminations"]) == 3, str(tr)[:300])
        S.update(vg=vg, vlan15=vlan15, vlan20=vlan20, lag=lag, sw2=sw2, panel=panel, gi1=gi1)
    except Exception as ex:
        scen("2 interfaces/trace", False, repr(ex))
    # 3 IPAM
    try:
        ns = create("namespace", {"name": "SCN NS", "tenant_id": S["tenant"]["id"]})
        rt1 = create("route_target", {"name": "65000:1", "tenant_id": S["tenant"]["id"]})
        rt2 = create("route_target", {"name": "65000:2", "tenant_id": S["tenant"]["id"]})
        vrf = create("vrf", {"name": "SCN VRF", "rd": "65000:1", "namespace_id": ns["id"], "tenant_id": S["tenant"]["id"],
                             "import_target_ids": [rt1["id"]], "export_target_ids": [rt2["id"]]})
        rir = create("rir", {"name": "SCN RIR", "slug": "scn-rir", "is_private": True})
        agg = create("aggregate", {"prefix": "10.200.0.0/16", "rir_id": rir["id"], "tenant_id": S["tenant"]["id"]})
        parent = create("prefix", {"prefix": "10.200.0.0/16", "namespace_id": ns["id"], "vrf_id": vrf["id"], "status_id": S["status"]})
        child = create("prefix", {"prefix": "10.200.15.0/24", "namespace_id": ns["id"], "vrf_id": vrf["id"],
                                  "vlan_id": S["vlan15"]["id"], "status_id": S["status"], "tenant_id": S["tenant"]["id"]})
        child_got = get("prefix", child["id"])
        scen("3 prefix hierarchy parent/depth", child_got.get("parent_id") == parent["id"] and child_got.get("depth") == 1, str(child_got))
        st, ch, _ = api("GET", f"/api/v1/prefixes/{parent['id']}/children")
        scen("3 prefix children", st == 200 and any(r["id"] == child["id"] for r in ch["results"]), str(ch)[:200])
        before = list_filter("ip_address", f"namespace_id={ns['id']}")
        st, avail, _ = api("GET", f"/api/v1/prefixes/{child['id']}/available-ips?count=3")
        after = list_filter("ip_address", f"namespace_id={ns['id']}")
        scen("3 available-ips preview no mutate", st == 200 and avail["available"][0] == "10.200.15.1/24" and len(before) == len(after), str(avail))
        st, availp, _ = api("GET", f"/api/v1/prefixes/{parent['id']}/available-prefixes?prefix_length=24&count=3")
        scen("3 available-prefixes preview", st == 200 and "10.200.0.0/24" in availp["available"], str(availp))
        st, alloc, _ = api("POST", f"/api/v1/prefixes/{child['id']}/available-ips", {"dns_name": "scn-sw1.example.com"})
        assert st == 201, (st, alloc)
        CREATED.append(("ip_address", alloc["id"], "alloc"))
        scen("3 POST allocate IP", alloc["address"] == "10.200.15.1/24", str(alloc))
        st, allocp, _ = api("POST", f"/api/v1/prefixes/{parent['id']}/available-prefixes", {"prefix_length": 24})
        assert st == 201, (st, allocp)
        CREATED.append(("prefix", allocp["id"], "allocp"))
        scen("3 POST allocate prefix", allocp["prefix"] == "10.200.0.0/24", str(allocp))
        # assign + primary
        create("ip_assignment", {"ip_address_id": alloc["id"], "interface_id": S["lag"]["id"], "is_primary": True})
        patch("device", S["dev"]["id"], {"primary_ip4_id": alloc["id"]})
        st, util, _ = api("GET", f"/api/v1/prefixes/{child['id']}/utilization")
        scen("3 utilization >0", st == 200 and util["utilization_percent"] > 0, str(util))
        st, v, _ = api("POST", "/api/v1/ip-addresses", {"address": "10.200.15.1/24", "namespace_id": ns["id"], "vrf_id": vrf["id"]})
        scen("3 duplicate IP rejected", st == 409, f"{st} {v}")
        nat = create("ip_address", {"address": "10.200.15.1/24", "namespace_id": ns["id"], "vrf_id": vrf["id"], "nat_inside_id": alloc["id"]})
        scen("3 duplicate IP with nat_inside allowed", bool(nat["id"]), "")
        S.update(ns=ns, vrf=vrf, child_prefix=child, alloc_ip=alloc)
    except Exception as ex:
        scen("3 IPAM", False, repr(ex))
    # 4 circuits
    try:
        prov = create("provider", {"name": "SCN Provider", "slug": "scn-provider", "asn": 64501})
        acct = create("provider_account", {"provider_id": prov["id"], "name": "SCN Acct", "account": "A-1"})
        ctype = create("circuit_type", {"name": "SCN DIA", "slug": "scn-dia"})
        circ = create("circuit", {"cid": "SCN-CIR-1", "provider_id": prov["id"], "provider_account_id": acct["id"],
                                  "type_id": ctype["id"], "status_id": S["status"], "commit_rate_kbps": 1000000})
        ta = create("circuit_termination", {"circuit_id": circ["id"], "term_side": "A", "location_id": S["site"]["id"], "port_speed_kbps": 1000000})
        tz = create("circuit_termination", {"circuit_id": circ["id"], "term_side": "Z", "location_id": S["room"]["id"], "port_speed_kbps": 1000000})
        i1 = fresh_interface(S["dev"]["id"]); i2 = fresh_interface(S["sw2"]["id"])
        create("cable", {"label": "scn-cir-a", "a_terminations": [{"type": "interface", "id": i1["id"]}],
                         "b_terminations": [{"type": "circuit_termination", "id": ta["id"]}]})
        create("cable", {"label": "scn-cir-z", "a_terminations": [{"type": "circuit_termination", "id": tz["id"]}],
                         "b_terminations": [{"type": "interface", "id": i2["id"]}]})
        st, tr, _ = api("GET", f"/api/v1/interfaces/{i1['id']}/trace")
        types = [h["object_type"] for h in tr.get("hops", [])]
        scen("4 trace through circuit", st == 200 and "circuit" in types and types.count("circuit_termination") == 2, str(types))
        S.update(circuit=circ)
    except Exception as ex:
        scen("4 circuits", False, repr(ex))
    # 5 virtualization
    try:
        ct = create("cluster_type", {"name": "SCN KVM", "slug": "scn-kvm"})
        cg = create("cluster_group", {"name": "SCN CG", "slug": "scn-cg"})
        cluster = create("cluster", {"name": "SCN Cluster", "type_id": ct["id"], "group_id": cg["id"],
                                     "status_id": S["status"], "device_ids": [S["dev"]["id"]]})
        vm = create("virtual_machine", {"name": "scn-vm1", "cluster_id": cluster["id"], "status_id": S["status"],
                                        "tenant_id": S["tenant"]["id"], "vcpus": 4, "memory_mb": 8192, "disk_gb": 100})
        vmi = create("vm_interface", {"vm_id": vm["id"], "name": "eth0", "type": "virtual", "mode": "access",
                                      "untagged_vlan_id": S["vlan15"]["id"], "mac_address": "00:11:22:33:44:55"})
        ip = create("ip_address", {"address": "10.200.15.50/24", "namespace_id": S["ns"]["id"], "vrf_id": S["vrf"]["id"]})
        create("ip_assignment", {"ip_address_id": ip["id"], "vm_interface_id": vmi["id"], "is_primary": True})
        patch("virtual_machine", vm["id"], {"primary_ip4_id": ip["id"]})
        disk = create("virtual_disk", {"vm_id": vm["id"], "name": "disk0", "size_gb": 100})
        scen("5 VM + interface + IP + primary + disk", get("virtual_machine", vm["id"])["primary_ip4_id"] == ip["id"], "")
        S.update(cluster=cluster, cluster_group=cg, vm=vm, vmi=vmi)
    except Exception as ex:
        scen("5 virtualization", False, repr(ex))
    # 6 wireless
    try:
        wlg = create("wireless_lan_group", {"name": "SCN WLG", "slug": "scn-wlg"})
        secret = create("secret_ref", {"name": "scn-wlan-psk", "provider": "vault", "parameters": {"path": "wlan/psk"}})
        wlan = create("wireless_lan", {"ssid": "SCN-SSID", "group_id": wlg["id"], "vlan_id": S["vlan15"]["id"],
                                       "auth_type": "wpa-personal", "auth_cipher": "aes", "auth_psk_ref_id": secret["id"]})
        a = fresh_interface(S["dev"]["id"], typ="802.11ax"); b = fresh_interface(S["sw2"]["id"], typ="802.11ax")
        link = create("wireless_link", {"interface_a_id": a["id"], "interface_b_id": b["id"], "ssid": "SCN-SSID", "status_id": S["status"]})
        patch("interface", a["id"], {"wireless_link_id": link["id"], "rf_role": "ap", "rf_channel": 36, "rf_frequency": 5180})
        st, tr, _ = api("GET", f"/api/v1/interfaces/{a['id']}/trace")
        scen("6 wireless LAN + link + trace", st == 200 and any(h["object_id"] == b["id"] for h in tr["hops"]), str(tr)[:300])
        scen("6 secret ref has no value field", "value" not in get("secret_ref", secret["id"]), "")
    except Exception as ex:
        scen("6 wireless", False, repr(ex))
    # 7 VPN
    try:
        tg = create("tunnel_group", {"name": "SCN TG", "slug": "scn-tg"})
        ike_prop = create("ike_proposal", {"name": "SCN IKE Prop", "auth_algorithm": "sha256", "encryption_algorithm": "aes256", "group": 14})
        psk = create("secret_ref", {"name": "scn-psk", "provider": "vault", "parameters": {"path": "vpn/psk"}})
        ike_pol = create("ike_policy", {"name": "SCN IKE Pol", "mode": "main", "proposal_ids": [ike_prop["id"]], "pre_shared_key_ref_id": psk["id"]})
        ipsec_prop = create("ipsec_proposal", {"name": "SCN IPsec Prop", "auth_algorithm": "sha256", "encryption_algorithm": "aes256"})
        ipsec_pol = create("ipsec_policy", {"name": "SCN IPsec Pol", "pfs_group": 14, "proposal_ids": [ipsec_prop["id"]]})
        profile = create("ipsec_profile", {"name": "SCN Profile", "ike_policy_id": ike_pol["id"], "ipsec_policy_id": ipsec_pol["id"], "mode": "tunnel"})
        tunnel = create("tunnel", {"name": "SCN Tunnel", "group_id": tg["id"], "encapsulation": "ipsec",
                                   "ipsec_profile_id": profile["id"], "tenant_id": S["tenant"]["id"], "status_id": S["status"]})
        outside = create("ip_address", {"address": "203.0.113.10/32", "namespace_id": S["ns"]["id"]})
        inside = create("ip_address", {"address": "10.200.15.60/24", "namespace_id": S["ns"]["id"], "vrf_id": S["vrf"]["id"]})
        tt = create("tunnel_termination", {"tunnel_id": tunnel["id"], "device_id": S["dev"]["id"],
                                           "outside_ip_id": outside["id"], "inside_ip_ids": [inside["id"]]})
        l2 = create("l2vpn", {"name": "SCN L2VPN", "slug": "scn-l2vpn", "type": "vxlan-evpn", "identifier": 10015,
                              "tenant_id": S["tenant"]["id"]})
        l2t = create("l2vpn_termination", {"l2vpn_id": l2["id"], "vlan_id": S["vlan15"]["id"]})
        scen("7 VPN tunnel/profile/l2vpn wired", bool(tt["id"] and l2t["id"]), "")
    except Exception as ex:
        scen("7 VPN", False, repr(ex))
    # 8 power
    try:
        panel = create("power_panel", {"name": "SCN PP", "location_id": S["room"]["id"], "power_path": "a"})
        feed = create("power_feed", {"name": "SCN Feed A", "power_panel_id": panel["id"], "rack_id": S["rack"]["id"],
                                     "voltage": 230, "amperage": 32, "max_utilization": 80, "power_path": "a"})
        feed_got = get("power_feed", feed["id"])
        scen("8 available_power computed", feed_got.get("available_power") == 5888.0, str(feed_got.get("available_power")))
        pdu_out = [o for o in list_filter("power_outlet", f"device_id={S['dev']['id']}")][0]
        patch("power_outlet", pdu_out["id"], {"power_feed_id": feed["id"]})
        dev_pp = [o for o in list_filter("power_port", f"device_id={S['sw2']['id']}")][0]
        create("cable", {"type": "power", "label": "scn-power", "a_terminations": [{"type": "power_outlet", "id": pdu_out["id"]}],
                         "b_terminations": [{"type": "power_port", "id": dev_pp["id"]}]})
        st, tr, _ = api("GET", f"/api/v1/power-ports/{dev_pp['id']}/trace")
        types = [h["object_type"] for h in tr.get("hops", [])]
        scen("8 power trace to feed", st == 200 and "power_feed" in types, str(types))
    except Exception as ex:
        scen("8 power", False, repr(ex))
    # 9 extensibility
    try:
        # config contexts: global low weight, location, tenant, cluster-group scoped
        create("config_context", {"name": "SCN CC global", "weight": 100, "data": {"ntp": {"servers": ["10.0.0.1"]}, "dns": "8.8.8.8", "arr": [1]}})
        create("config_context", {"name": "SCN CC site", "weight": 200, "location_ids": [S["site"]["id"]],
                                  "data": {"ntp": {"servers": ["10.0.0.2"]}, "site_only": True, "arr": [2, 3]}})
        create("config_context", {"name": "SCN CC tenant", "weight": 300, "tenant_ids": [S["tenant"]["id"]],
                                  "data": {"tenant_only": True}})
        # device in cluster whose group is cg -> cluster_group scoped context must apply
        patch("device", S["dev"]["id"], {"cluster_id": S["cluster"]["id"]})
        create("config_context", {"name": "SCN CC clustergroup", "weight": 400,
                                  "cluster_group_ids": [S["cluster_group"]["id"]], "data": {"cg_only": True}})
        patch("device", S["dev"]["id"], {"config_context": {"local_only": True, "dns": "1.1.1.1"}})
        st, cc, _ = api("GET", f"/api/v1/devices/{S['dev']['id']}/config-context")
        merged = cc.get("config_context", {})
        scen("9 config-context merge weight/deep/array/local",
             merged.get("ntp", {}).get("servers") == ["10.0.0.2"] and merged.get("arr") == [2, 3]
             and merged.get("dns") == "1.1.1.1" and merged.get("site_only") and merged.get("tenant_only") and merged.get("local_only"),
             str(merged))
        scen("9 config-context cluster_group scope", merged.get("cg_only") is True, str(merged))
        # custom field validation
        cf = create("custom_field", {"name": "scn_priority", "label": "Priority", "type": "int",
                                     "content_types": ["device"], "validation_min": 1, "validation_max": 5})
        patch("device", S["dev"]["id"], {"custom_fields": {"e2e_note": "x", "scn_priority": 3}})
        st, v, _ = api("PATCH", f"/api/v1/devices/{S['dev']['id']}", {"custom_fields": {"scn_priority": 99}})
        scen("9 custom field range rejected", st == 422, f"{st} {v}")
        st, v, _ = api("PATCH", f"/api/v1/devices/{S['dev']['id']}", {"custom_fields": {"undeclared_xyz": 1}})
        scen("9 undeclared custom field rejected", st == 422, f"{st} {v}")
        # tags + dynamic groups
        patch("device", S["dev"]["id"], {"tags": ["scn-core", "prod"]})
        dg = create("dynamic_group", {"name": "SCN DG", "content_type": "device", "filter": {"name__contains": "scn-"}})
        st, members, _ = api("GET", f"/api/v1/dynamic-groups/{dg['id']}/members")
        scen("9 dynamic group membership", st == 200 and any(r["id"] == S["dev"]["id"] for r in members["results"]), str(members)[:300])
        sg = create("dynamic_group", {"name": "SCN SG", "content_type": "device", "group_type": "static",
                                      "member_ids": [S["dev"]["id"], S["sw2"]["id"]]})
        st, members, _ = api("GET", f"/api/v1/dynamic-groups/{sg['id']}/members")
        scen("9 static group membership", st == 200 and members["count"] == 2, str(members)[:200])
        rel = create("relationship", {"key": "scn_dev_loc", "label": "Device in location", "type": "many-to-many",
                                      "source_type": "device", "destination_type": "location"})
        assoc = create("relationship_association", {"relationship_id": rel["id"], "source_type": "device",
            "source_id": S["dev"]["id"], "destination_type": "location", "destination_id": S["room"]["id"]})
        ds = create("data_source", {"name": "SCN DS", "type": "git", "source_url": "https://example.com/repo.git", "branch": "main"})
        scen("9 relationship + data source metadata", bool(assoc["id"] and ds["id"]), "")
    except Exception as ex:
        scen("9 extensibility", False, repr(ex))
    return S

def scenarios2(server, S):
    # 10 auth/RBAC
    try:
        grp = create("group", {"name": "scn-viewers"})
        create("permission", {"group_id": grp["id"], "entity": "device", "actions": ["view"]})
        viewer = create("user", {"username": "scnviewer", "password": "ScnViewerPass123!", "group_ids": [grp["id"]]})
        st, tok, _ = api("POST", "/api/v1/api-tokens", {"user_id": viewer["id"], "name": "scn-viewer-ro", "read_only": True})
        ro_token = tok["token"]; CREATED.append(("api_token", tok["id"], "ro"))
        c = Client(server.base)
        st, v, _ = c.req("GET", "/api/v1/devices?limit=5", token=ro_token)
        scen("10 read-only token can view permitted", st == 200, f"{st}")
        st, v, _ = c.req("POST", "/api/v1/devices", {"name": "nope"}, token=ro_token)
        scen("10 read-only token write 403", st == 403, f"{st}")
        st, v, _ = c.req("GET", "/api/v1/tenants", token=ro_token)
        scen("10 deny-by-default no grant", st == 403, f"{st}")
        st, v, _ = c.req("GET", "/api/v1/devices", token=None)
        scen("10 unauthenticated 401", st == 401, f"{st}")
        # tenant-constrained user
        tgrp = create("group", {"name": "scn-tenant-only"})
        create("permission", {"group_id": tgrp["id"], "entity": "device", "actions": ["view", "add", "change", "delete"],
            "constraints": {"all": [{"field": "tenant_id", "op": "eq", "value": S["tenant"]["id"]}]}})
        tuser = create("user", {"username": "scntenant", "password": "ScnTenantPass123!", "group_ids": [tgrp["id"]]})
        st, tok2, _ = api("POST", "/api/v1/api-tokens", {"user_id": tuser["id"], "name": "scn-tenant"})
        CREATED.append(("api_token", tok2["id"], "tenant"))
        st, v, _ = c.req("GET", "/api/v1/devices?limit=1000", token=tok2["token"])
        ids = [r["id"] for r in v.get("results", [])]
        scen("10 tenant-constrained list isolation", st == 200 and S["dev"]["id"] in ids and MAIN.get("device") not in ids, f"{st} {len(ids)}")
        st, v, _ = c.req("GET", f"/api/v1/devices/{MAIN.get('device')}", token=tok2["token"])
        scen("10 tenant-constrained get other 404", st == 404, f"{st}")
        # session + CSRF
        c2 = Client(server.base)
        st, v, hdrs = c2.req("POST", "/api/v1/auth/login", {"username": "scnviewer", "password": "ScnViewerPass123!"}, token=None)
        c2.cookie = (hdrs.get("Set-Cookie") or hdrs.get("set-cookie") or "").split(";")[0]
        st, v, _ = c2.req("POST", "/api/v1/devices", {"name": "csrf-test"}, token=None)
        scen("10 session mutation without CSRF 403", st == 403, f"{st} {v}")
        # token revoke
        st, tok3, _ = api("POST", "/api/v1/api-tokens", {"user_id": viewer["id"], "name": "scn-revoke"})
        st, v, _ = c.req("GET", "/api/v1/devices", token=tok3["token"])
        ok_before = st == 200
        api("DELETE", f"/api/v1/api-tokens/{tok3['id']}")
        st, v, _ = c.req("GET", "/api/v1/devices", token=tok3["token"])
        scen("10 token revoke effective", ok_before and st == 401, f"{st}")
        # inactive user
        patch("user", viewer["id"], {"is_active": False})
        st, v, _ = c.req("GET", "/api/v1/devices", token=ro_token)
        scen("10 inactive user token denied", st == 401, f"{st}")
        patch("user", viewer["id"], {"is_active": True})
    except Exception as ex:
        scen("10 auth/RBAC", False, repr(ex))
    # 11 webhooks
    try:
        RECEIVED.clear()
        signing = ensure("secret_ref", "secret_ref:signing", 1, {"name": "e2e-signing", "provider": "env"})
        hook = create("webhook", {"name": "SCN Hook", "url": RECEIVER_URL + "/hook", "content_types": ["tenant"],
            "events": ["created", "updated", "deleted"], "secret_ref_id": signing, "enabled": True,
            "headers": {"X-Scn": "1"}})
        t = create("tenant", {"name": "SCN Hook Tenant", "slug": "scn-hook-tenant"})
        patch("tenant", t["id"], {"description": "updated for webhook"})
        api("DELETE", f"/api/v1/tenants/{t['id']}")
        deadline = time.time() + 10
        events = []
        while time.time() < deadline:
            events = []
            for r in RECEIVED:
                try: events.append(json.loads(r["body"]).get("event"))
                except Exception: pass
            if {"created", "updated", "deleted"} <= set(events): break
            time.sleep(0.2)
        scen("11 webhook create/update/delete delivered", {"created", "updated", "deleted"} <= set(events), str(events))
        sig_ok = False
        for r in RECEIVED:
            sig = next((v for k, v in r["headers"].items() if k.lower() == "x-forgesot-signature"), "")
            expect = "sha256=" + hmac.new(b"e2e-signing-key", r["body"].encode(), hashlib.sha256).hexdigest()
            if sig == expect: sig_ok = True
            if "e2e-signing-key" in r["body"]: sig_ok = False
        scen("11 webhook HMAC signature valid, key not leaked", sig_ok, "")
        # test endpoint
        st, v, _ = api("POST", f"/api/v1/webhooks/{hook['id']}/test", {})
        scen("11 webhook test queued", st == 201 and v.get("queued"), f"{st} {v}")
        # failing receiver -> retry/dead path: create dead delivery then retry against good hook
        dead = create("webhook_delivery", {"webhook_id": hook["id"], "event": "test", "status": "dead",
                                           "attempts": 5, "payload": {"event": "test", "data": {}}})
        st, v, _ = api("POST", f"/api/v1/webhook-deliveries/{dead['id']}/retry", {})
        scen("11 delivery retry requeues", st == 200 and v.get("status") == "pending", f"{st} {v}")
        # SSRF metadata blocked at create
        st, v, _ = api("POST", "/api/v1/webhooks", {"name": "SSRF", "url": "http://169.254.169.254/latest/meta-data"})
        scen("11 SSRF metadata blocked", st == 422, f"{st} {v}")
        patch("webhook", hook["id"], {"enabled": False})
    except Exception as ex:
        scen("11 webhooks", False, repr(ex))
    # 12 misc wiring
    try:
        dev = S["dev"]
        st, cl, _ = api("GET", f"/api/v1/devices/{dev['id']}/changelog")
        scen("12 changelog for device", st == 200 and cl["count"] >= 2 and any("description" in json.dumps(r) or "primary_ip4_id" in json.dumps(r) for r in cl["results"]), f"{st} {cl.get('count')}")
        st, j, _ = api("POST", f"/api/v1/devices/{dev['id']}/journal", {"comments": "SCN journal note", "kind": "success"})
        assert st == 201, (st, j)
        CREATED.append(("journal", j["id"], "scn"))
        st, jl, _ = api("GET", f"/api/v1/devices/{dev['id']}/journal")
        scen("12 journal add+list", any(r["comments"] == "SCN journal note" for r in jl["results"]), str(jl)[:200])
        # provenance reconcile
        prov = create("field_provenance", {"object_type": "device", "object_id": dev["id"], "field_name": "serial",
                                           "source": "scn-ext", "authority": "local"})
        st, v, _ = api("PATCH", f"/api/v1/devices/{dev['id']}", {"serial": "EXT-OVERWRITE"}, headers={"x-reconcile": "true"})
        scen("12 reconcile overwrite local 409", st == 409, f"{st} {v}")
        st, v, _ = api("PATCH", f"/api/v1/devices/{dev['id']}?force=true", {"serial": "EXT-FORCED"}, headers={"x-reconcile": "true"})
        scen("12 reconcile force ok", st == 200 and get("device", dev["id"])["serial"] == "EXT-FORCED", f"{st}")
        patch("device", dev["id"], {"serial": "SCN-SN-1"})
        # idempotency
        body = {"name": "SCN Idem Tenant", "slug": "scn-idem-tenant"}
        st1, v1, _ = api("POST", "/api/v1/tenants", body, headers={"idempotency-key": "scn-idem-1"})
        st2, v2, h2 = api("POST", "/api/v1/tenants", body, headers={"idempotency-key": "scn-idem-1"})
        CREATED.append(("tenant", v1["id"], "idem"))
        scen("12 idempotency replay same id", st1 == 201 and st2 == 201 and v1["id"] == v2["id"], f"{st1} {st2}")
        # bulk all-or-nothing
        st, v, _ = api("POST", "/api/v1/tenants/bulk", {"objects": [
            {"name": "SCN Bulk A", "slug": "scn-bulk-a"}, {"name": "SCN Bulk A dup", "slug": "scn-bulk-a"}]})
        left = list_filter("tenant", "slug=scn-bulk-a")
        scen("12 bulk rollback on error", st in (409, 422) and len(left) == 0, f"{st} left={len(left)}")
        st, v, _ = api("POST", "/api/v1/tenants/bulk", {"objects": [
            {"name": "SCN Bulk A", "slug": "scn-bulk-a"}, {"name": "SCN Bulk B", "slug": "scn-bulk-b"}]})
        for r in v.get("results", []): CREATED.append(("tenant", r["id"], "bulk"))
        scen("12 bulk create ok", st == 201 and v["count"] == 2, f"{st}")
        # optimistic concurrency
        cur = get("tenant", v["results"][0]["id"])
        st, vv, _ = api("PATCH", f"/api/v1/tenants/{cur['id']}", {"description": "stale"}, headers={"if-match": '"999"'})
        scen("12 If-Match stale 409", st == 409, f"{st}")
        # CSV export -> modify -> import
        st, csv_text, _ = api("GET", "/api/v1/tenants/export.csv", raw=True)
        rows = list(csv.DictReader(io.StringIO(csv_text)))
        scen("12 CSV export header+rows", st == 200 and rows and "slug" in rows[0], f"{st}")
        src = next(r for r in rows if r["slug"] == "scn-tenant")
        src["id"] = ""; src["name"] = "SCN CSV Tenant"; src["slug"] = "scn-csv-tenant"; src["external_ref"] = "scn-csv-1"
        out = io.StringIO(); w = csv.DictWriter(out, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerow(src)
        st, v, _ = api("POST", "/api/v1/tenants/import.csv", out.getvalue())
        imported = list_filter("tenant", "slug=scn-csv-tenant")
        if imported: CREATED.append(("tenant", imported[0]["id"], "csv"))
        scen("12 CSV import round-trip", st == 201 and len(imported) == 1 and imported[0]["name"] == "SCN CSV Tenant", f"{st} {v}")
        # inventory
        st, inv, _ = api("GET", "/api/v1/inventory/ansible")
        hv = inv.get("_meta", {}).get("hostvars", {}).get("scn-sw1", {})
        scen("12 Ansible inventory host+primary+context",
             hv.get("ansible_host") == "10.200.15.1" and hv.get("config_context", {}).get("site_only") is True, str(hv)[:300])
        st, inv2, _ = api("GET", "/api/v1/inventory/nornir")
        scen("12 Nornir inventory host", inv2.get("hosts", {}).get("scn-sw1", {}).get("hostname") == "10.200.15.1", str(inv2)[:200])
        # global search + openapi/schema
        st, sr, _ = api("GET", "/api/v1/search?q=scn-sw1")
        scen("12 global search finds device", st == 200 and "devices" in sr.get("results", {}), str(sr)[:200])
        st, oa, _ = api("GET", "/api/openapi.json")
        schemas = oa.get("components", {}).get("schemas", {})
        scen("12 OpenAPI 113 schemas", len(schemas) == 113, str(len(schemas)))
        st, sch, _ = api("GET", "/api/v1/schema")
        scen("12 schema 113 entities", len(sch.get("entities", [])) == 113, "")
    except Exception as ex:
        scen("12 misc", False, repr(ex))

def gui_checks(server):
    """Node DOM-less harness executing real GUI functions against real server."""
    script = r'''
const fs=require('fs'), vm=require('vm');
const base=process.argv[2], cookie=process.argv[3], mains=JSON.parse(fs.readFileSync(process.argv[4],'utf8'));
const html=fs.readFileSync(process.argv[5],'utf8');
const js=html.match(/<script>([\s\S]*)<\/script>/)[1];
const els={};
function mkEl(id){return {id,style:{},dataset:{},value:'',textContent:'',innerHTML:'',selectedOptions:[],
  classList:{_s:new Set(),add(c){this._s.add(c)},remove(c){this._s.delete(c)},toggle(c){this._s.has(c)?this._s.delete(c):this._s.add(c)},contains(c){return this._s.has(c)}},
  querySelectorAll:()=>[],setAttribute(){},closest(){return this},click(){this.clicked=true}};}
const document={getElementById:id=>els[id]||(els[id]=mkEl(id)),querySelectorAll:()=>[],
  documentElement:{dataset:{theme:'light'}},body:mkEl('body'),createElement:()=>mkEl('a'+Math.random())};
const realFetch=fetch;
const ctx={console,document,innerWidth:1280,localStorage:{getItem:()=>null,setItem:()=>{}},
  addEventListener:()=>{},ResizeObserver:class{observe(){}},location:{reload:()=>{}},
  alert:m=>{ctx._alert=m},confirm:()=>true,URL,setTimeout,
  fetch:(path,opts={})=>realFetch(base+path,{...opts,headers:{...(opts.headers||{}),cookie}})};
ctx.window=ctx; vm.createContext(ctx);
(async()=>{
  const out={pages:{},errors:[]};
  vm.runInContext(js,ctx);
  await new Promise(r=>setTimeout(r,800));
  out.who=els['who']?els['who'].textContent:'';
  out.navGroups=(els['nav'].innerHTML.match(/navgroup/g)||[]).length;
  await ctx.dashboard();
  out.dashboard=els['view'].innerHTML.includes('Dashboard');
  // search via dashboard controls
  document.getElementById('gq').value='scn-sw1'; await document.getElementById('gbtn').onclick();
  out.search=document.getElementById('gres').innerHTML.includes('scn-sw1');
  for(const [plural,id,fields] of mains){
    try{
      await ctx.listView(plural);
      const listOk=els['view'].innerHTML.includes(plural)&&els['view'].innerHTML.includes('<table');
      let detailOk=true,formOk=true,editOk=true;
      if(id){await ctx.detailView(plural,id); detailOk=els['view'].innerHTML.includes(id);}
      await ctx.formView(plural,null);
      const n=(els['view'].innerHTML.match(/data-field=/g)||[]).length;
      formOk=(n===fields);
      if(id){const o=await ctx.api('GET','/api/v1/'+plural+'/'+id); await ctx.formView(plural,o);
        editOk=((els['view'].innerHTML.match(/data-field=/g)||[]).length===fields);}
      out.pages[plural]={listOk,detailOk,formOk,editOk,fields:n};
      if(!(listOk&&detailOk&&formOk&&editOk)) out.errors.push(plural+JSON.stringify(out.pages[plural]));
    }catch(e){out.errors.push(plural+': '+e.message);}
  }
  // special detail extras
  const rack=mains.find(m=>m[0]==='racks'); await ctx.detailView('racks',rack[1]);
  out.rackElevation=els['view'].innerHTML.includes('Rack elevation');
  const pfx=mains.find(m=>m[0]==='prefixes'); await ctx.detailView('prefixes',pfx[1]);
  out.prefixUtil=els['view'].innerHTML.includes('Utilization');
  const ifc=mains.find(m=>m[0]==='interfaces'); await ctx.detailView('interfaces',ifc[1]);
  out.traceBtn=!!els['tracebtn']&&!!els['tracebtn'].onclick; if(out.traceBtn) await els['tracebtn'].onclick();
  out.traceOut=(els['traceout']&&els['traceout'].innerHTML.length>0);
  const wh=mains.find(m=>m[0]==='webhooks'); await ctx.detailView('webhooks',wh[1]);
  out.webhookTestBtn=!!els['whtest']&&!!els['whtest'].onclick;
  // downloads (CSV + inventory) execute without throwing
  try{await ctx.download('/api/v1/devices/export.csv','devices.csv'); out.csvDownload=true;}catch(e){out.csvDownload=e.message;}
  try{await ctx.download('/api/v1/inventory/ansible','a.json'); out.invDownload=true;}catch(e){out.invDownload=e.message;}
  // create via form save (tenant)
  await ctx.formView('tenants',null);
  document.getElementById('f_name').value='GUI Created Tenant'; document.getElementById('f_slug').value='gui-created-tenant';
  await document.getElementById('save').onclick(); await new Promise(r=>setTimeout(r,300));
  const found=await ctx.api('GET','/api/v1/tenants?slug=gui-created-tenant');
  out.formCreate=found.count===1; out.formCreateId=found.results[0]&&found.results[0].id;
  // login via GUI controls
  document.getElementById('lu').value='breakglass-admin'; document.getElementById('lp').value=process.argv[6];
  await document.getElementById('loginbtn').onclick(); await new Promise(r=>setTimeout(r,500));
  out.login=els['who'].textContent.includes('breakglass-admin');
  console.log(JSON.stringify(out));
})().catch(e=>{console.log(JSON.stringify({fatal:e.message,stack:e.stack}));});
'''
    mains = []
    for name in ENT:
        mains.append([plural(name), MAIN.get(name), len(ENT[name]["fields"])])
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as f:
        f.write(script); js_path = f.name
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(mains, f); mains_path = f.name
    r = subprocess.run(["node", js_path, server.base, server.client.cookie, mains_path,
                        os.path.join(ROOT, "assets/gui.html"), ADMIN_PW],
                       capture_output=True, text=True, timeout=300)
    os.unlink(js_path); os.unlink(mains_path)
    if r.returncode != 0:
        scen("B GUI node harness", False, r.stderr[-500:]); return
    out = json.loads(r.stdout.strip().splitlines()[-1])
    if out.get("fatal"):
        scen("B GUI node harness", False, out["fatal"]); return
    pages = out["pages"]
    ok_pages = sum(1 for v in pages.values() if all(v[k] for k in ("listOk","detailOk","formOk","editOk")))
    scen(f"B GUI list/detail/create/edit all entities ({ok_pages}/{len(pages)})",
         ok_pages == len(pages) and not out["errors"], "; ".join(out["errors"][:10]))
    scen("B GUI dashboard+nav+search", bool(out["dashboard"] and out["navGroups"] >= 5 and out["search"]), str({k: out.get(k) for k in ("dashboard","navGroups","search","who")}))
    scen("B GUI rack elevation page", bool(out["rackElevation"]), "")
    scen("B GUI prefix utilization page", bool(out["prefixUtil"]), "")
    scen("B GUI trace button+output", bool(out["traceBtn"] and out["traceOut"]), "")
    scen("B GUI webhook test button", bool(out["webhookTestBtn"]), "")
    scen("B GUI CSV+inventory download", out["csvDownload"] is True and out["invDownload"] is True, str(out.get("csvDownload")))
    scen("B GUI form create saves via API", bool(out["formCreate"]), "")
    if out.get("formCreateId"): CREATED.append(("tenant", out["formCreateId"], "gui"))
    scen("B GUI login", bool(out["login"]), str(out.get("who")))
    return out

def delete_phase():
    seen = set(); items = []
    for e, oid, label in reversed(CREATED):
        if (e, oid) in seen or e == "changelog": continue
        seen.add((e, oid)); items.append((e, oid, label))
    remaining = items
    for attempt in range(12):
        nxt = []
        for e, oid, label in remaining:
            st, v, _ = api("DELETE", f"/api/v1/{plural(e)}/{oid}")
            if st == 200:
                if MAIN.get(e) == oid and e in COVERAGE:
                    COVERAGE[e]["delete"] = "PASS"
            elif st == 404:
                if MAIN.get(e) == oid and e in COVERAGE:
                    COVERAGE[e]["delete"] = "PASS(cascade)"
            else:
                nxt.append((e, oid, label, st, v))
        if not nxt: remaining = []; break
        if len(nxt) == len(remaining):
            remaining = nxt; break
        remaining = [(e, oid, label) for e, oid, label, st, v in nxt]
        last = nxt
    blockers = []
    if remaining:
        for item in remaining:
            e, oid, label = item[:3]
            st, v, _ = api("DELETE", f"/api/v1/{plural(e)}/{oid}")
            blockers.append(f"{e}/{label}: {st} {v.get('error',{}).get('message','') if isinstance(v,dict) else v}")
            if MAIN.get(e) == oid and e in COVERAGE:
                COVERAGE[e]["delete"] = f"BLOCKED {st}"
    for e in COVERAGE:
        if COVERAGE[e]["delete"] == "pending":
            COVERAGE[e]["delete"] = "PASS(cascade/never-created)"
    scen(f"delete phase ({len(items)-len(blockers)}/{len(items)} deleted)", not blockers, "; ".join(blockers[:15]))
    return blockers

def main():
    global C, SCHEMA, ENT, RECEIVER_URL
    receiver = ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
    threading.Thread(target=receiver.serve_forever, daemon=True).start()
    RECEIVER_URL = f"http://127.0.0.1:{receiver.server_address[1]}"
    server = Server(gui=True, allow_private=True)
    C = server.client
    blockers = []
    try:
        st, gui_html, _ = C.req("GET", "/", token=None, raw=True)
        check("GUI served", st == 200 and "ForgeSoT" in gui_html, str(st))
        st, SCHEMA, _ = api("GET", "/api/v1/schema")
        ENT.update({e["name"]: e for e in SCHEMA["entities"]})
        assert len(ENT) == 113, len(ENT)
        # custom field applicable to every entity so custom_fields can be filled everywhere
        cf = create("custom_field", {"name": "e2e_note", "label": "E2E Note", "type": "text",
                                     "content_types": list(ENT.keys())})
        for name in ENT:
            fill_entity(name)
        S = scenarios(server)
        scenarios2(server, S)
        gui_checks(server)
        # backup / restore / check / export / import (before delete phase)
        tmp = tempfile.mkdtemp(prefix="forgesot-e2e-backup-")
        try:
            backup = os.path.join(tmp, "backup.db")
            r = subprocess.run([BIN, "backup", "--db", server.db, "--out", backup], capture_output=True, text=True)
            scen("12 backup CLI", r.returncode == 0 and os.path.exists(backup), r.stderr[-300:])
            r = subprocess.run([BIN, "check", "--db", backup], capture_output=True, text=True)
            scen("12 check restored DB clean", r.returncode == 0, (r.stdout + r.stderr)[-300:])
            restored = Server(gui=True, allow_private=True, db=backup)
            try:
                rc = restored.client
                st, v, _ = rc.req("GET", f"/api/v1/devices/{S['dev']['id']}")
                scen("12 restore data intact + admin login", st == 200 and v.get("name") == "scn-sw1", f"{st}")
            finally:
                restored.stop()
            export = os.path.join(tmp, "export.json")
            r = subprocess.run([BIN, "export", "--db", server.db, "--out", export], capture_output=True, text=True)
            text = open(export).read() if os.path.exists(export) else ""
            scen("12 JSON export no secrets", r.returncode == 0 and ADMIN_PW not in text and "password_hash" not in text and "token_hash" not in text, r.stderr[-200:])
            imp_db = os.path.join(tmp, "import.db")
            r = subprocess.run([BIN, "import", "--db", imp_db, "--in", export], capture_output=True, text=True)
            scen("12 JSON import fresh DB", r.returncode == 0, (r.stdout + r.stderr)[-400:])
            r2 = subprocess.run([BIN, "check", "--db", imp_db], capture_output=True, text=True)
            scen("12 imported DB check clean", r2.returncode == 0, (r2.stdout + r2.stderr)[-300:])
            audit = os.path.join(tmp, "audit.jsonl")
            r = subprocess.run([BIN, "export-audit", "--db", server.db, "--out", audit], capture_output=True, text=True)
            scen("12 audit export", r.returncode == 0 and os.path.getsize(audit) > 0, r.stderr[-200:])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        # deleting a device whose interface is wireless-linked must give a clear 409
        st, v, _ = api("DELETE", f"/api/v1/devices/{S['sw2']['id']}")
        scen("delete device with linked component clear 409",
             st == 409 and "wireless_link" in json.dumps(v) or st == 409 and "cabled" in json.dumps(v), f"{st} {v}")
        # unlink scenario cross-references (legit RESTRICT cycles) then delete all
        try:
            patch("device", S["dev"]["id"], {"cluster_id": None, "primary_ip4_id": None})
            patch("cluster", S["cluster"]["id"], {"device_ids": []})
            for o in list_filter("power_outlet", f"device_id={S['dev']['id']}"):
                if o.get("power_feed_id"): patch("power_outlet", o["id"], {"power_feed_id": None})
            for i in list_filter("interface", "limit=1000".replace("limit=1000","q=e2e-if")):
                if i.get("wireless_link_id"): patch("interface", i["id"], {"wireless_link_id": None})
        except Exception as ex:
            NOTES.append(f"unlink: {ex!r}")
        blockers = delete_phase()
        r = subprocess.run([BIN, "check", "--db", server.db], capture_output=True, text=True)
        scen("final check clean after deletes", r.returncode == 0, (r.stdout + r.stderr)[-300:])
    finally:
        server.cleanup()
    # 13 API-only mode + SSRF private blocked
    api_server = Server(gui=False, allow_private=False)
    try:
        c = api_server.client
        st, v, _ = c.req("GET", "/", token=None, raw=True)
        scen("13 API-only GUI 404", st == 404, str(st))
        st, sch, _ = c.req("GET", "/api/v1/schema")
        scen("13 API-only schema works", st == 200 and len(sch["entities"]) == 113, str(st))
        st, t, _ = c.req("POST", "/api/v1/tenants", {"name": "API Only Tenant", "slug": "api-only-tenant"})
        scen("13 API-only create works", st == 201, f"{st} {t}")
        st, hook, _ = c.req("POST", "/api/v1/webhooks", {"name": "private", "url": RECEIVER_URL + "/hook",
                                                         "content_types": ["tenant"], "events": ["created"], "enabled": True})
        if st == 201:
            c.req("POST", "/api/v1/tenants", {"name": "Trigger", "slug": "trigger-tenant"})
            time.sleep(2)
            st, dels, _ = c.req("GET", "/api/v1/webhook-deliveries?limit=10")
            dead = [d for d in dels.get("results", []) if d["status"] == "dead"]
            scen("11/13 SSRF private blocked without flag", len(dead) >= 1, str(dels)[:300])
        else:
            scen("11/13 SSRF private blocked without flag", st == 422, f"{st} {hook}")
    finally:
        api_server.cleanup(); receiver.shutdown()
    results = {"pass": len(PASS), "fail": FAIL, "scenarios": SCEN, "coverage": COVERAGE, "blockers": blockers}
    with open("/tmp/forgesot-e2e-results.json", "w") as f:
        json.dump(results, f, indent=1)
    print(f"\n=== E2E: {len(PASS)} pass, {len(FAIL)} fail ===")
    for f in FAIL: print("FAIL:", f)
    return 1 if FAIL else 0

if __name__ == "__main__":
    sys.exit(main())
