//! M5: object-level RBAC constraints + field-editable audit.
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(100);

struct Server { port: u16, admin: String }
fn make_token(conn: &rusqlite::Connection, uid: &str) -> String {
    let (full, prefix, hash) = forgesot::auth::make_token();
    conn.execute(
        "INSERT INTO api_token(id,created,updated,version,user_id,name,prefix,token_hash,read_only)
         VALUES(?1,?2,?2,1,?3,'test',?4,?5,0)",
        rusqlite::params![forgesot::util::new_uuid(), forgesot::util::now_iso(), uid, prefix, hash],
    ).unwrap();
    full
}
fn start() -> Server {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = format!("/tmp/forgesot-m5-{}-{}.db", std::process::id(), n);
    let _ = std::fs::remove_file(&path);
    let conn = forgesot::init_db(&path).unwrap();
    forgesot::bootstrap_admin(&conn, "admin", "testpass123").unwrap();
    let admin_id: String = conn.query_row("SELECT id FROM user WHERE username='breakglass-admin'", [], |r| r.get(0)).unwrap();
    let admin = make_token(&conn, &admin_id);
    let app = forgesot::api::router(conn, true);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async move {
            let l = tokio::net::TcpListener::from_std(listener).unwrap();
            let _ = axum::serve(l, app).await;
        });
    });
    std::thread::sleep(std::time::Duration::from_millis(150));
    Server { port, admin }
}
impl Server {
    fn req(&self, method: &str, path: &str, token: &str, body: Option<Value>) -> (u16, Value) {
        self.req_raw(method, path, token, body.map(|b| b.to_string()).unwrap_or_default(), "application/json")
    }
    fn req_raw(&self, method: &str, path: &str, token: &str, payload: String, ct: &str) -> (u16, Value) {
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        let req = format!(
            "{} {} HTTP/1.1\r\nhost: localhost\r\ncontent-type: {}\r\ncontent-length: {}\r\nconnection: close\r\nauthorization: Token {}\r\n\r\n{}",
            method, path, ct, payload.len(), token, payload
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = String::new();
        s.read_to_string(&mut raw).unwrap();
        let status: u16 = raw.split_whitespace().nth(1).and_then(|x| x.parse().ok()).unwrap_or(0);
        let body_text = raw.split("\r\n\r\n").nth(1).unwrap_or("");
        let v: Value = serde_json::from_str(body_text).unwrap_or_else(|_| {
            let start = body_text.find('{').unwrap_or(0);
            let end = body_text.rfind('}').map(|i| i + 1).unwrap_or(body_text.len());
            serde_json::from_str(&body_text[start..end]).unwrap_or(json!({"raw": body_text}))
        });
        (status, v)
    }
    fn create(&self, plural: &str, body: Value) -> Value {
        let (st, v) = self.req("POST", &format!("/api/v1/{}", plural), &self.admin, Some(body));
        assert_eq!(st, 201, "create {}: {}", plural, v);
        v
    }
    fn id_by(&self, plural: &str, field: &str, val: &str) -> String {
        let (st, v) = self.req("GET", &format!("/api/v1/{}?{}={}", plural, field, val), &self.admin, None);
        assert_eq!(st, 200, "{}", v);
        v["results"][0]["id"].as_str().unwrap().to_string()
    }
}

#[test]
fn rbac_constraints_tenant_scoped() {
    let srv = start();
    let site_type = srv.id_by("location-types", "slug", "site");
    let loc = srv.create("locations", json!({"name":"DC1","slug":"dc1","location_type_id":site_type}));
    let mfr = srv.create("manufacturers", json!({"name":"Acme","slug":"acme"}));
    let dt = srv.create("device-types", json!({"manufacturer_id":mfr["id"],"model":"SW1","slug":"sw1"}));
    let role = srv.id_by("roles", "slug", "switch");
    let ta = srv.create("tenants", json!({"name":"Tenant A","slug":"tenant-a"}));
    let tb = srv.create("tenants", json!({"name":"Tenant B","slug":"tenant-b"}));
    let mkdev = |name: &str, tenant: &Value| srv.create("devices", json!({
        "name":name,"device_type_id":dt["id"],"role_id":role,"location_id":loc["id"],"tenant_id":tenant["id"]
    }));
    let dev_a = mkdev("sw-a", &ta);
    let dev_b = mkdev("sw-b", &tb);

    // group + tenant-A-scoped permissions + user
    let grp = srv.create("groups", json!({"name":"tenant-a-ops"}));
    for action in ["view", "add", "change", "delete"] {
        let _ = action;
    }
    let (st, v) = srv.req("POST", "/api/v1/permissions", &srv.admin, Some(json!({
        "group_id": grp["id"], "entity": "device",
        "actions": ["view","add","change","delete"],
        "constraints": {"all":[{"field":"tenant_id","op":"eq","value":ta["id"]}]}
    })));
    assert_eq!(st, 201, "permission create: {}", v);
    // one-hop constraint on location (view only where slug=dc1)
    let (st, v) = srv.req("POST", "/api/v1/permissions", &srv.admin, Some(json!({
        "group_id": grp["id"], "entity": "location", "actions": ["view"],
        "constraints": {"all":[{"field":"location_type_id.slug","op":"eq","value":"site"}]}
    })));
    assert_eq!(st, 201, "one-hop permission: {}", v);
    let user = srv.create("users", json!({
        "username":"alice","password":"alicepass123","group_ids":[grp["id"]]
    }));
    // token for alice via admin-created api_token? api_token create returns token once
    let (st, tok) = srv.req("POST", "/api/v1/api-tokens", &srv.admin, Some(json!({
        "user_id": user["id"], "name": "alice"
    })));
    assert_eq!(st, 201, "token: {}", tok);
    let alice = tok["token"].as_str().unwrap().to_string();

    // list: only tenant A
    let (st, v) = srv.req("GET", "/api/v1/devices", &alice, None);
    assert_eq!(st, 200);
    assert_eq!(v["count"], 1, "scoped list: {}", v);
    assert_eq!(v["results"][0]["name"], "sw-a");
    // get other tenant: 404 (no leak)
    let (st, _) = srv.req("GET", &format!("/api/v1/devices/{}", dev_b["id"].as_str().unwrap()), &alice, None);
    assert_eq!(st, 404);
    let (st, _) = srv.req("GET", &format!("/api/v1/devices/{}", dev_a["id"].as_str().unwrap()), &alice, None);
    assert_eq!(st, 200);
    // search scoped
    let (st, v) = srv.req("GET", "/api/v1/search?q=sw-", &alice, None);
    assert_eq!(st, 200);
    let found = v["results"]["devices"]["count"].as_i64().unwrap_or(0);
    assert_eq!(found, 1, "search scoped: {}", v);
    // update other tenant blocked; move own device to other tenant blocked
    let (st, _) = srv.req("PATCH", &format!("/api/v1/devices/{}", dev_b["id"].as_str().unwrap()), &alice,
        Some(json!({"description":"pwn"})));
    assert_eq!(st, 403);
    let (st, _) = srv.req("PATCH", &format!("/api/v1/devices/{}", dev_a["id"].as_str().unwrap()), &alice,
        Some(json!({"tenant_id": tb["id"]})));
    assert_eq!(st, 403);
    let (st, _) = srv.req("PATCH", &format!("/api/v1/devices/{}", dev_a["id"].as_str().unwrap()), &alice,
        Some(json!({"description":"ok"})));
    assert_eq!(st, 200);
    // create into other tenant blocked, own tenant ok
    let (st, _) = srv.req("POST", "/api/v1/devices", &alice, Some(json!({
        "name":"sw-x","device_type_id":dt["id"],"role_id":role,"location_id":loc["id"],"tenant_id":tb["id"]
    })));
    assert_eq!(st, 403);
    let (st, v) = srv.req("POST", "/api/v1/devices", &alice, Some(json!({
        "name":"sw-a2","device_type_id":dt["id"],"role_id":role,"location_id":loc["id"],"tenant_id":ta["id"]
    })));
    assert_eq!(st, 201, "{}", v);
    // bulk bypass blocked (all-or-nothing)
    let (st, _) = srv.req("POST", "/api/v1/devices/bulk", &alice, Some(json!({"objects":[
        {"name":"sw-a3","device_type_id":dt["id"],"role_id":role,"location_id":loc["id"],"tenant_id":ta["id"]},
        {"name":"sw-b3","device_type_id":dt["id"],"role_id":role,"location_id":loc["id"],"tenant_id":tb["id"]}
    ]})));
    assert_eq!(st, 403);
    let (st, v) = srv.req("GET", "/api/v1/devices?q=sw-a3", &srv.admin, None);
    assert_eq!(st, 200); assert_eq!(v["count"], 0, "bulk rolled back");
    // bulk delete other tenant blocked
    let (st, _) = srv.req("DELETE", "/api/v1/devices/bulk", &alice,
        Some(json!({"ids":[dev_b["id"]]})));
    assert_eq!(st, 403);
    // delete other blocked, own ok
    let (st, _) = srv.req("DELETE", &format!("/api/v1/devices/{}", dev_b["id"].as_str().unwrap()), &alice, None);
    assert_eq!(st, 403);
    // inventory scoped
    let (st, v) = srv.req("GET", "/api/v1/inventory/ansible", &alice, None);
    assert_eq!(st, 200);
    let hosts = v["_meta"]["hostvars"].as_object().unwrap();
    assert!(hosts.contains_key("sw-a") && !hosts.contains_key("sw-b"), "inventory scoped: {:?}", hosts.keys().collect::<Vec<_>>());
    // CSV export scoped
    let (st, v) = srv.req_raw("GET", "/api/v1/devices/export.csv", &alice, String::new(), "text/csv");
    assert_eq!(st, 200);
    let raw = v["raw"].as_str().unwrap_or("");
    assert!(raw.contains("sw-a") && !raw.contains("sw-b"), "csv scoped: {}", raw);
    // CSV import into other tenant blocked
    let csv = format!("name,device_type_id,role_id,location_id,tenant_id\nsw-csv,{},{},{},{}\n",
        dt["id"].as_str().unwrap(), role, loc["id"].as_str().unwrap(), tb["id"].as_str().unwrap());
    let (st, _) = srv.req_raw("POST", "/api/v1/devices/import.csv", &alice, csv, "text/csv");
    assert_eq!(st, 403);
    // invalid constraints rejected at permission create
    for bad in [
        json!({"all":[{"field":"nope","op":"eq","value":"x"}]}),
        json!({"all":[{"field":"tenant_id","op":"like","value":"x"}]}),
        json!({"all":[{"field":"tenant_id","op":"eq","value":123}]}),
        json!({"all":[{"field":"tags","op":"eq","value":"x"}]}),
        json!({"any":[{"field":"tenant_id","op":"eq","value":"x"}]}),
        json!({"all":[{"field":"tenant_id.slug.deep","op":"eq","value":"x"}]}),
        json!({"all":[]}),
    ] {
        let (st, v) = srv.req("POST", "/api/v1/permissions", &srv.admin, Some(json!({
            "group_id": grp["id"], "entity": "rack", "actions": ["view"], "constraints": bad
        })));
        assert_eq!(st, 422, "bad constraint accepted: {} -> {}", bad, v);
    }
    // constraints with entity=* rejected
    let (st, _) = srv.req("POST", "/api/v1/permissions", &srv.admin, Some(json!({
        "group_id": grp["id"], "entity": "*", "actions": ["view"],
        "constraints": {"all":[{"field":"tenant_id","op":"eq","value":ta["id"]}]}
    })));
    assert_eq!(st, 422);
}

#[test]
fn field_editable_audit() {
    let srv = start();
    // schema + openapi expose every field of every entity with mutability
    let (st, schema) = srv.req("GET", "/api/v1/schema", &srv.admin, None);
    assert_eq!(st, 200);
    let (st, openapi) = srv.req("GET", "/api/openapi.json", &srv.admin, None);
    assert_eq!(st, 200);
    let gui = include_str!("../assets/gui.html");
    // GUI form generation iterates ALL fields (no writable-only filter)
    // form partitions e.fields into main+common groups, rendering every
    // field via renderField (detail view also maps e.fields)
    assert!(gui.contains("main.map(renderField)") && gui.contains("extra.map(renderField)"),
        "gui form must render all fields");
    assert!(gui.contains("e.fields.filter"), "gui form partitions all fields");
    assert!(gui.contains("data-field"), "gui inputs must carry data-field");
    assert!(gui.contains("disabled"), "read-only/computed shown disabled");
    let mut total_fields = 0usize;
    let mut writable = 0usize;
    for e in forgesot::registry::registry() {
        let se = schema["entities"].as_array().unwrap().iter()
            .find(|x| x["name"] == e.name).unwrap_or_else(|| panic!("schema missing {}", e.name));
        let props = &openapi["components"]["schemas"][&e.name]["properties"];
        for f in &e.fields {
            total_fields += 1;
            if f.mutability == "writable" { writable += 1; }
            let sf = se["fields"].as_array().unwrap().iter()
                .find(|x| x["name"] == f.name)
                .unwrap_or_else(|| panic!("schema missing {}.{}", e.name, f.name));
            assert_eq!(sf["mutability"], f.mutability, "{}.{}", e.name, f.name);
            assert!(props.get(&f.name).is_some(), "openapi missing {}.{}", e.name, f.name);
            assert_eq!(props[&f.name]["x-mutability"], f.mutability);
        }
    }
    assert_eq!(forgesot::registry::registry().len(), 113);
    assert!(total_fields > 1000 && writable > 700, "fields {} writable {}", total_fields, writable);

    // PATCH round-trip: every writable field type on representative entities
    let site_type = srv.id_by("location-types", "slug", "site");
    let loc = srv.create("locations", json!({"name":"DC1","slug":"dc1","location_type_id":site_type}));
    let tenant = srv.create("tenants", json!({"name":"T1","slug":"t1"}));
    let (st, v) = srv.req("PATCH", &format!("/api/v1/locations/{}", loc["id"].as_str().unwrap()), &srv.admin, Some(json!({
        "name":"DC1 Renamed","facility":"F1","physical_address":"Addr","latitude":18.52,"longitude":73.85,
        "contact_name":"Ops","contact_email":"ops@example.com","asn":65001,"time_zone":"Asia/Kolkata",
        "tenant_id":tenant["id"],"description":"d","comments":"c","tags":["prod","pune"],
        "source":"manual","external_ref":"loc-1"
    })));
    assert_eq!(st, 200, "location patch all types: {}", v);
    assert_eq!(v["latitude"], 18.52);
    assert_eq!(v["tags"], json!(["prod","pune"]));

    let mfr = srv.create("manufacturers", json!({"name":"Acme","slug":"acme"}));
    let dt = srv.create("device-types", json!({"manufacturer_id":mfr["id"],"model":"SW1","slug":"sw1","u_height":2}));
    let role = srv.id_by("roles", "slug", "switch");
    let dev = srv.create("devices", json!({
        "name":"sw1","device_type_id":dt["id"],"role_id":role,"location_id":loc["id"],"tenant_id":tenant["id"]
    }));
    let (st, v) = srv.req("PATCH", &format!("/api/v1/devices/{}", dev["id"].as_str().unwrap()), &srv.admin, Some(json!({
        "serial":"SN123","asset_tag":"AT1","config_context":{"ntp":["10.0.0.1"],"dns":{"domain":"example.com"}},
        "custom_fields":{},"tags":["core"],"description":"core switch"
    })));
    assert_eq!(st, 200, "device patch json/tags: {}", v);
    assert_eq!(v["config_context"]["dns"]["domain"], "example.com");

    // custom_fields editor path: define + set + patch
    let cf = srv.create("custom-fields", json!({
        "name":"owner_team","label":"Owner Team","type":"text","content_types":["device"]
    }));
    let _ = cf;
    let (st, v) = srv.req("PATCH", &format!("/api/v1/devices/{}", dev["id"].as_str().unwrap()), &srv.admin,
        Some(json!({"custom_fields":{"owner_team":"netops"}})));
    assert_eq!(st, 200, "custom_fields patch: {}", v);
    assert_eq!(v["custom_fields"]["owner_team"], "netops");

    // enum/date/bool/ints/fklist round-trip
    let hook = srv.create("webhooks", json!({"name":"h1","url":"https://example.com/hook","content_types":["device"],"events":["created"]}));
    let (st, v) = srv.req("PATCH", &format!("/api/v1/webhooks/{}", hook["id"].as_str().unwrap()), &srv.admin, Some(json!({
        "method":"PUT","enabled":false,"ssl_verify":false,"headers":{"x-a":"b"},
        "content_types":["device","prefix"],"events":["created","updated"]
    })));
    assert_eq!(st, 200, "webhook patch: {}", v);
    assert_eq!(v["method"], "PUT");
    let svc = srv.create("service-templates", json!({"name":"https","protocol":"tcp","ports":[443]}));
    let (st, v) = srv.req("PATCH", &format!("/api/v1/service-templates/{}", svc["id"].as_str().unwrap()), &srv.admin,
        Some(json!({"protocol":"udp","ports":[53,123]})));
    assert_eq!(st, 200, "ints/enum patch: {}", v);
    assert_eq!(v["ports"], json!([53,123]));
    // read-only field write rejected (shown disabled in GUI, enforced in API)
    let (st, _) = srv.req("PATCH", &format!("/api/v1/devices/{}", dev["id"].as_str().unwrap()), &srv.admin,
        Some(json!({"version":99})));
    assert_eq!(st, 422);
}
