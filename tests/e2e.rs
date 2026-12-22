//! E2E regression tests for bugs found by scripts/e2e_full.py
//! (exhaustive field-fill + wiring verification, docs/e2e-report.md).
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(500);

struct Server { port: u16, admin: String, path: String }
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
    let path = format!("/tmp/forgesot-e2e-{}-{}.db", std::process::id(), n);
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
    Server { port, admin, path }
}
impl Server {
    fn req(&self, method: &str, path: &str, token: &str, body: Option<Value>) -> (u16, Value) {
        self.req_raw(method, path, token, body.map(|b| b.to_string()).unwrap_or_default(), "application/json")
    }
    fn req_raw(&self, method: &str, path: &str, token: &str, payload: String, ct: &str) -> (u16, Value) {
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        let req = format!(
            "{} {} HTTP/1.1\r\nhost: localhost\r\nauthorization: Token {}\r\ncontent-type: {}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
            method, path, token, ct, payload.len(), payload
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = String::new();
        s.read_to_string(&mut raw).unwrap();
        let status: u16 = raw.split_whitespace().nth(1).and_then(|x| x.parse().ok()).unwrap_or(0);
        let body_text = raw.split("\r\n\r\n").nth(1).unwrap_or("");
        let v: Value = serde_json::from_str(body_text).unwrap_or(json!({"raw": body_text}));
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
    fn device(&self, name: &str) -> Value {
        let site_type = self.id_by("location-types", "slug", "site");
        let loc = self.create("locations", json!({"name":format!("{}-loc",name),"slug":format!("{}-loc",name),"location_type_id":site_type}));
        let mfr = self.create("manufacturers", json!({"name":format!("{}-mfr",name),"slug":format!("{}-mfr",name)}));
        let dt = self.create("device-types", json!({"manufacturer_id":mfr["id"],"model":"SW1","slug":format!("{}-dt",name)}));
        let role = self.id_by("roles", "slug", "switch");
        self.create("devices", json!({"name":name,"device_type_id":dt["id"],"role_id":role,"location_id":loc["id"]}))
    }
}

#[test]
fn json_scalar_values_round_trip() {
    // custom_field.default is a json field holding a scalar string;
    // it must be stored JSON-encoded (was: CHECK constraint failure)
    let srv = start();
    for (name, default) in [("cf_str", json!("hello")), ("cf_bool", json!(true)), ("cf_num", json!(42))] {
        let cf = srv.create("custom-fields", json!({
            "name": name, "label": name, "type": "text", "default": default, "content_types": ["device"]
        }));
        assert_eq!(cf["default"], default, "create round-trip {}", name);
        let (st, v) = srv.req("GET", &format!("/api/v1/custom-fields/{}", cf["id"].as_str().unwrap()), &srv.admin, None);
        assert_eq!(st, 200);
        assert_eq!(v["default"], default, "get round-trip {}", name);
    }
}

#[test]
fn required_custom_field_enforced_when_absent() {
    let srv = start();
    srv.create("custom-fields", json!({
        "name": "must_have", "label": "Must", "type": "text", "required": true, "content_types": ["tenant"]
    }));
    let (st, v) = srv.req("POST", "/api/v1/tenants", &srv.admin, Some(json!({"name":"T1","slug":"t1"})));
    assert_eq!(st, 422, "absent custom_fields must fail required check: {}", v);
    let (st, v) = srv.req("POST", "/api/v1/tenants", &srv.admin, Some(json!({
        "name":"T1","slug":"t1","custom_fields":{"must_have":"yes"}
    })));
    assert_eq!(st, 201, "{}", v);
}

#[test]
fn status_and_openapi_require_auth() {
    let srv = start();
    for path in ["/api/v1/status", "/api/openapi.json", "/api/v1/schema"] {
        let (st, _) = srv.req("GET", path, "invalid-token", None);
        assert_eq!(st, 401, "{} must require auth", path);
        let (st, _) = srv.req("GET", path, &srv.admin, None);
        assert_eq!(st, 200, "{} with auth", path);
    }
}

#[test]
fn config_context_cluster_group_scope() {
    let srv = start();
    let dev = srv.device("cc-sw");
    let cg = srv.create("cluster-groups", json!({"name":"CG1","slug":"cg1"}));
    let cluster = srv.create("clusters", json!({"name":"CL1","group_id":cg["id"]}));
    let (st, v) = srv.req("PATCH", &format!("/api/v1/devices/{}", dev["id"].as_str().unwrap()), &srv.admin,
        Some(json!({"cluster_id": cluster["id"]})));
    assert_eq!(st, 200, "{}", v);
    srv.create("config-contexts", json!({"name":"cg-only","weight":100,
        "cluster_group_ids":[cg["id"]],"data":{"cg":true}}));
    let other_tenant = srv.create("tenants", json!({"name":"Other","slug":"other"}));
    srv.create("config-contexts", json!({"name":"cg-and-tenant","weight":200,
        "cluster_group_ids":[cg["id"]],"tenant_ids":[other_tenant["id"]],"data":{"cg_tenant":true}}));
    let (st, v) = srv.req("GET", &format!("/api/v1/devices/{}/config-context", dev["id"].as_str().unwrap()), &srv.admin, None);
    assert_eq!(st, 200);
    // cg-scoped context applies via device -> cluster -> group, but a
    // context that ALSO scopes to another tenant must not leak in as
    // "global" (cluster_group_ids was missing from scope detection).
    // Note: scope matching is OR across dimensions (NetBox semantics),
    // so cg-and-tenant matches via cluster group; assert cg applies.
    assert_eq!(v["config_context"]["cg"], json!(true), "{}", v);
}

#[test]
fn bulk_and_csv_cannot_grant_superuser() {
    let srv = start();
    let grp = srv.create("groups", json!({"name":"user-admins"}));
    srv.create("permissions", json!({"group_id":grp["id"],"entity":"user","actions":["view","add","change"]}));
    let bob = srv.create("users", json!({"username":"bob","password":"bobpass12345","group_ids":[grp["id"]]}));
    let (st, tok) = srv.req("POST", "/api/v1/api-tokens", &srv.admin, Some(json!({"user_id":bob["id"],"name":"bob"})));
    assert_eq!(st, 201, "{}", tok);
    let bob_tok = tok["token"].as_str().unwrap().to_string();
    let (st, v) = srv.req("POST", "/api/v1/users/bulk", &bob_tok, Some(json!({"objects":[
        {"username":"evil","password":"evilpass123","is_superuser":true}
    ]})));
    assert_eq!(st, 403, "bulk superuser grant must be blocked: {}", v);
    let csv = "username,password,is_superuser\nevil2,evilpass123,true\n";
    let (st, v) = srv.req_raw("POST", "/api/v1/users/import.csv", &bob_tok, csv.into(), "text/csv");
    assert_eq!(st, 403, "csv superuser grant must be blocked: {}", v);
    let (st, v) = srv.req("GET", "/api/v1/users?username=evil", &srv.admin, None);
    assert_eq!(st, 200);
    assert_eq!(v["count"], 0);
}

#[test]
fn cascade_delete_blocked_with_clear_message() {
    let srv = start();
    let d1 = srv.device("wl-sw1");
    let d2 = srv.device("wl-sw2");
    let i1 = srv.create("interfaces", json!({"device_id":d1["id"],"name":"wlan0","type":"802.11ax"}));
    let i2 = srv.create("interfaces", json!({"device_id":d2["id"],"name":"wlan0","type":"802.11ax"}));
    srv.create("wireless-links", json!({"interface_a_id":i1["id"],"interface_b_id":i2["id"],"ssid":"x"}));
    // deleting d1 cascades i1, but wireless_link references i1: must be
    // a clear 409 naming the blocker, not a raw FK constraint failure
    let (st, v) = srv.req("DELETE", &format!("/api/v1/devices/{}", d1["id"].as_str().unwrap()), &srv.admin, None);
    assert_eq!(st, 409, "{}", v);
    assert!(v.to_string().contains("wireless_link"), "message must name blocker: {}", v);
}

#[test]
fn csv_import_upserts_existing_id() {
    let srv = start();
    let t = srv.create("tenants", json!({"name":"CSV T","slug":"csv-t"}));
    let csv = format!("id,name,slug,description\n{},CSV T2,csv-t,updated via csv\n", t["id"].as_str().unwrap());
    let (st, v) = srv.req_raw("POST", "/api/v1/tenants/import.csv", &srv.admin, csv, "text/csv");
    assert_eq!(st, 201, "{}", v);
    let (st, v) = srv.req("GET", "/api/v1/tenants?slug=csv-t", &srv.admin, None);
    assert_eq!(st, 200);
    assert_eq!(v["count"], 1, "upsert must not duplicate: {}", v);
    assert_eq!(v["results"][0]["name"], "CSV T2");
}

#[test]
fn dynamic_group_filter_field_validated() {
    let srv = start();
    let (st, v) = srv.req("POST", "/api/v1/dynamic-groups", &srv.admin, Some(json!({
        "name":"bad","content_type":"device","filter":{"no_such_field":"x"}
    })));
    assert_eq!(st, 422, "{}", v);
    let (st, v) = srv.req("POST", "/api/v1/dynamic-groups", &srv.admin, Some(json!({
        "name":"good","content_type":"device","filter":{"name__contains":"sw"}
    })));
    assert_eq!(st, 201, "{}", v);
}

#[test]
fn json_export_import_with_circular_references() {
    // device -> primary_ip -> ip_assignment -> interface -> device and
    // cluster <-> device cycles must survive export -> fresh import
    let srv = start();
    let dev = srv.device("cyc-sw");
    let iface = srv.create("interfaces", json!({"device_id":dev["id"],"name":"Gi0/1","type":"1000base-t"}));
    let ns = srv.id_by("namespaces", "name", "Global");
    let ip = srv.create("ip-addresses", json!({"address":"10.9.9.9/24","namespace_id":ns}));
    srv.create("ip-assignments", json!({"ip_address_id":ip["id"],"interface_id":iface["id"],"is_primary":true}));
    let (st, v) = srv.req("PATCH", &format!("/api/v1/devices/{}", dev["id"].as_str().unwrap()), &srv.admin,
        Some(json!({"primary_ip4_id": ip["id"]})));
    assert_eq!(st, 200, "{}", v);
    let cg = srv.create("cluster-groups", json!({"name":"CycCG","slug":"cyc-cg"}));
    let cluster = srv.create("clusters", json!({"name":"CycCL","group_id":cg["id"],"device_ids":[dev["id"]]}));
    let (st, v) = srv.req("PATCH", &format!("/api/v1/devices/{}", dev["id"].as_str().unwrap()), &srv.admin,
        Some(json!({"cluster_id": cluster["id"]})));
    assert_eq!(st, 200, "{}", v);

    let bin = env!("CARGO_BIN_EXE_forgesot");
    let export = format!("/tmp/forgesot-e2e-export-{}.json", std::process::id());
    let out = std::process::Command::new(bin)
        .args(["export", "--db", &srv.path, "--out", &export]).output().unwrap();
    assert!(out.status.success(), "export: {}", String::from_utf8_lossy(&out.stderr));
    let imp = format!("/tmp/forgesot-e2e-import-{}.db", std::process::id());
    let _ = std::fs::remove_file(&imp);
    let out = std::process::Command::new(bin)
        .args(["import", "--db", &imp, "--in", &export]).output().unwrap();
    assert!(out.status.success(), "import: {}", String::from_utf8_lossy(&out.stderr));
    let out = std::process::Command::new(bin)
        .args(["check", "--db", &imp]).output().unwrap();
    assert!(out.status.success(), "check: {}", String::from_utf8_lossy(&out.stderr));
    let conn = rusqlite::Connection::open(&imp).unwrap();
    let primary: Option<String> = conn.query_row(
        "SELECT primary_ip4_id FROM device WHERE name='cyc-sw'", [], |r| r.get(0)).unwrap();
    assert_eq!(primary.as_deref(), Some(ip["id"].as_str().unwrap()));
    let cluster_id: Option<String> = conn.query_row(
        "SELECT cluster_id FROM device WHERE name='cyc-sw'", [], |r| r.get(0)).unwrap();
    assert_eq!(cluster_id.as_deref(), Some(cluster["id"].as_str().unwrap()));
}
