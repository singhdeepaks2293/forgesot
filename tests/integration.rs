use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct Server {
    port: u16,
    admin: String,
    readonly: String,
    plain: String,
}

fn make_token(conn: &rusqlite::Connection, uid: &str, read_only: bool) -> String {
    let (full, prefix, hash) = forgesot::auth::make_token();
    conn.execute(
        "INSERT INTO api_token(id,created,updated,version,user_id,name,prefix,token_hash,read_only)
         VALUES(?1,?2,?2,1,?3,'test',?4,?5,?6)",
        rusqlite::params![
            forgesot::util::new_uuid(),
            forgesot::util::now_iso(),
            uid,
            prefix,
            hash,
            read_only as i64
        ],
    )
    .unwrap();
    full
}

fn start(gui: bool) -> Server {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = format!("/tmp/forgesot-test-{}-{}.db", std::process::id(), n);
    let _ = std::fs::remove_file(&path);
    let conn = forgesot::init_db(&path).unwrap();
    forgesot::bootstrap_admin(&conn, "admin", "testpass123").unwrap();
    let admin_id: String = conn
        .query_row("SELECT id FROM user WHERE username='breakglass-admin'", [], |r| r.get(0))
        .unwrap();
    // plain non-superuser with no grants
    let plain_id = forgesot::util::new_uuid();
    conn.execute(
        "INSERT INTO user(id,created,updated,version,username,password_hash,is_active,is_superuser)
         VALUES(?1,?2,?2,1,'plain',?3,1,0)",
        rusqlite::params![plain_id, forgesot::util::now_iso(), forgesot::util::hash_password("plainpass123")],
    )
    .unwrap();
    let admin = make_token(&conn, &admin_id, false);
    let readonly = make_token(&conn, &admin_id, true);
    let plain = make_token(&conn, &plain_id, false);
    let app = forgesot::api::router(conn, gui);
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
    Server { port, admin, readonly, plain }
}

impl Server {
    fn req(&self, method: &str, path: &str, token: Option<&str>, body: Option<Value>) -> (u16, Value) {
        self.req_h(method, path, token, body, &[])
    }
    fn req_h(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
        extra: &[(&str, &str)],
    ) -> (u16, Value) {
        let payload = body.map(|b| b.to_string()).unwrap_or_default();
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        let mut req = format!(
            "{} {} HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n",
            method,
            path,
            payload.len()
        );
        if let Some(t) = token {
            req.push_str(&format!("authorization: Token {}\r\n", t));
        }
        for (k, v) in extra {
            req.push_str(&format!("{}: {}\r\n", k, v));
        }
        req.push_str("\r\n");
        req.push_str(&payload);
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = String::new();
        s.read_to_string(&mut raw).unwrap();
        let status: u16 = raw
            .split_whitespace()
            .nth(1)
            .and_then(|x| x.parse().ok())
            .unwrap_or(0);
        let body_text = raw.split("\r\n\r\n").nth(1).unwrap_or("");
        // handle chunked encoding crudely
        let v: Value = serde_json::from_str(body_text).unwrap_or_else(|_| {
            let start = body_text.find('{').unwrap_or(0);
            let end = body_text.rfind('}').map(|i| i + 1).unwrap_or(body_text.len());
            serde_json::from_str(&body_text[start..end]).unwrap_or(json!({"raw": body_text}))
        });
        (status, v)
    }
    fn create(&self, plural: &str, body: Value) -> Value {
        let (st, v) = self.req("POST", &format!("/api/v1/{}", plural), Some(&self.admin), Some(body));
        assert_eq!(st, 201, "create {} failed: {}", plural, v);
        v
    }
    fn id_by(&self, plural: &str, field: &str, val: &str) -> String {
        let (st, v) = self.req(
            "GET",
            &format!("/api/v1/{}?{}={}", plural, field, val),
            Some(&self.admin),
            None,
        );
        assert_eq!(st, 200, "{}", v);
        v["results"][0]["id"].as_str().unwrap().to_string()
    }
    fn site(&self) -> String {
        let lt = self.id_by("location-types", "slug", "site");
        self.create("locations", json!({"name":"Pune DC","slug":"pune-dc","location_type_id":lt}))
            ["id"].as_str().unwrap().to_string()
    }
    fn device(&self, site: &str, name: &str) -> String {
        let mfr = self.create("manufacturers", json!({"name":format!("Mfr {}",name),"slug":format!("mfr-{}",name)}));
        let dt = self.create("device-types", json!({"manufacturer_id":mfr["id"],"model":"X1","slug":format!("x1-{}",name),"u_height":1}));
        let role = self.id_by("roles", "slug", "switch");
        let status = self.id_by("statuses", "slug", "active");
        self.create("devices", json!({"name":name,"device_type_id":dt["id"],"role_id":role,
            "location_id":site,"status_id":status}))["id"].as_str().unwrap().to_string()
    }
}

#[test]
fn registry_sanity() {
    let reg = forgesot::registry::registry();
    assert!(reg.len() >= 60, "entity count {}", reg.len());
    let mut names = std::collections::HashSet::new();
    let mut plurals = std::collections::HashSet::new();
    for e in reg {
        assert!(names.insert(&e.name), "dup entity {}", e.name);
        assert!(plurals.insert(&e.plural), "dup plural {}", e.plural);
        let mut fields = std::collections::HashSet::new();
        for f in &e.fields {
            assert!(fields.insert(&f.name), "dup field {}.{}", e.name, f.name);
            assert!(forgesot::registry::valid_ident(&f.name), "bad field name {}", f.name);
            if let Some(fk) = &f.fk {
                assert!(forgesot::registry::entity(fk).is_some(), "{}.{} fk {} unknown", e.name, f.name, fk);
            }
            assert!(
                matches!(f.ty.as_str(), "string"|"text"|"slug"|"int"|"decimal"|"bool"|"date"|"datetime"|"url"|"email"|"json"|"enum"|"fk"|"fklist"|"strings"|"ints"|"mac"|"ip"|"cidr"|"vid"|"asn"|"lat"|"long"|"color"),
                "unknown type {}.{} = {}", e.name, f.name, f.ty
            );
        }
    }
}

#[test]
fn auth_deny_and_readonly_token() {
    let s = start(false);
    // unauthenticated: no data access
    assert_eq!(s.req("GET", "/api/v1/devices", None, None).0, 401);
    assert_eq!(s.req("GET", "/api/v1/schema", None, None).0, 401);
    // plain user, no grants: deny by default
    assert_eq!(s.req("GET", "/api/v1/devices", Some(&s.plain), None).0, 403);
    assert_eq!(s.req("POST", "/api/v1/tenants", Some(&s.plain), Some(json!({"name":"T","slug":"t"}))).0, 403);
    // read-only token reads but cannot mutate on any route incl bulk
    assert_eq!(s.req("GET", "/api/v1/devices", Some(&s.readonly), None).0, 200);
    assert_eq!(s.req("POST", "/api/v1/tenants", Some(&s.readonly), Some(json!({"name":"T","slug":"t"}))).0, 403);
    assert_eq!(s.req("POST", "/api/v1/tenants/bulk", Some(&s.readonly), Some(json!({"objects":[]}))).0, 403);
    assert_eq!(s.req("PATCH", "/api/v1/tenants/x", Some(&s.readonly), Some(json!({"name":"y"}))).0, 403);
    assert_eq!(s.req("DELETE", "/api/v1/tenants/x", Some(&s.readonly), None).0, 403);
    // bad token
    assert_eq!(s.req("GET", "/api/v1/devices", Some("fst_deadbeef_nope"), None).0, 401);
    // grant plain user view on tenants via group+permission
    let g = s.create("groups", json!({"name":"viewers"}));
    s.create("permissions", json!({"group_id":g["id"],"entity":"tenant","actions":["view"]}));
    let plain_id = s.id_by("users", "username", "plain");
    let (st, v) = s.req("PATCH", &format!("/api/v1/users/{}", plain_id), Some(&s.admin),
        Some(json!({"group_ids":[g["id"]]})));
    assert_eq!(st, 200, "{}", v);
    assert_eq!(s.req("GET", "/api/v1/tenants", Some(&s.plain), None).0, 200);
    assert_eq!(s.req("GET", "/api/v1/devices", Some(&s.plain), None).0, 403);
}

#[test]
fn crud_concurrency_mass_assignment_custom_fields_idempotency() {
    let s = start(false);
    let t = s.create("tenants", json!({"name":"Acme","slug":"acme"}));
    let id = t["id"].as_str().unwrap();
    assert_eq!(t["version"], 1);
    // mass assignment: read-only + unknown fields rejected
    assert_eq!(s.req("PATCH", &format!("/api/v1/tenants/{}", id), Some(&s.admin),
        Some(json!({"version":99}))).0, 422);
    assert_eq!(s.req("POST", "/api/v1/tenants", Some(&s.admin),
        Some(json!({"name":"X","slug":"x","is_admin":true}))).0, 422);
    assert_eq!(s.req("POST", "/api/v1/tenants", Some(&s.admin),
        Some(json!({"id":"forged","name":"X","slug":"x"}))).0, 422);
    // optimistic concurrency
    let (st, _) = s.req_h("PATCH", &format!("/api/v1/tenants/{}", id), Some(&s.admin),
        Some(json!({"name":"Acme2"})), &[("if-match", "99")]);
    assert_eq!(st, 409);
    let (st, v) = s.req_h("PATCH", &format!("/api/v1/tenants/{}", id), Some(&s.admin),
        Some(json!({"name":"Acme2"})), &[("if-match", "1")]);
    assert_eq!(st, 200, "{}", v);
    assert_eq!(v["version"], 2);
    // changelog field-diff recorded
    let (st, v) = s.req("GET", &format!("/api/v1/tenants/{}/changelog", id), Some(&s.admin), None);
    assert_eq!(st, 200);
    assert!(v["count"].as_i64().unwrap() >= 2, "{}", v);
    let update = v["results"].as_array().unwrap().iter()
        .find(|r| r["action"] == "update").expect("update changelog");
    assert_eq!(update["postchange"]["name"], "Acme2");
    assert_eq!(update["prechange"]["name"], "Acme");
    // journal
    let (st, _) = s.req("POST", &format!("/api/v1/tenants/{}/journal", id), Some(&s.admin),
        Some(json!({"comments":"hello","kind":"info"})));
    assert_eq!(st, 201);
    let (st, v) = s.req("GET", &format!("/api/v1/tenants/{}/journal", id), Some(&s.admin), None);
    assert_eq!(st, 200);
    assert_eq!(v["count"], 1);
    // custom fields: undeclared rejected, declared accepted, wrong type rejected
    assert_eq!(s.req("POST", "/api/v1/tenants", Some(&s.admin),
        Some(json!({"name":"CF","slug":"cf","custom_fields":{"nope":1}}))).0, 422);
    s.create("custom-fields", json!({"name":"cost_center","label":"Cost Center","type":"int",
        "content_types":["tenant"]}));
    let (st, v) = s.req("POST", "/api/v1/tenants", Some(&s.admin),
        Some(json!({"name":"CF","slug":"cf","custom_fields":{"cost_center":"notint"}})));
    assert_eq!(st, 422, "{}", v);
    let (st, _) = s.req("POST", "/api/v1/tenants", Some(&s.admin),
        Some(json!({"name":"CF","slug":"cf","custom_fields":{"cost_center":42}})));
    assert_eq!(st, 201);
    // idempotency replay: same key returns same object, no duplicate
    let body = json!({"name":"Idem","slug":"idem"});
    let (st1, v1) = s.req_h("POST", "/api/v1/tenants", Some(&s.admin), Some(body.clone()),
        &[("idempotency-key", "key-1")]);
    let (st2, v2) = s.req_h("POST", "/api/v1/tenants", Some(&s.admin), Some(body),
        &[("idempotency-key", "key-1")]);
    assert_eq!((st1, st2), (201, 201));
    assert_eq!(v1["id"], v2["id"]);
    let (_, list) = s.req("GET", "/api/v1/tenants?slug=idem", Some(&s.admin), None);
    assert_eq!(list["count"], 1);
    // q search with LIKE wildcards escaped: % must not match everything
    let (_, list) = s.req("GET", "/api/v1/tenants?q=%25", Some(&s.admin), None);
    assert_eq!(list["count"], 0);
    // bulk all-or-nothing
    let (st, _) = s.req("POST", "/api/v1/tenants/bulk", Some(&s.admin), Some(json!({"objects":[
        {"name":"B1","slug":"b1"},{"name":"B2","slug":"acme"}]})));
    assert!(st >= 400, "bulk dup slug should fail, got {}", st);
    let (_, list) = s.req("GET", "/api/v1/tenants?slug=b1", Some(&s.admin), None);
    assert_eq!(list["count"], 0, "bulk must roll back");
}

#[test]
fn interface_lag_bridge_rules() {
    let s = start(false);
    let site = s.site();
    let dev = s.device(&site, "sw1");
    let dev2 = s.device(&site, "sw2");
    let vlan = s.create("vlans", json!({"vid":15,"name":"users"}));
    let mk = |name: &str, ty: &str, extra: Value| {
        let mut b = json!({"device_id":dev,"name":name,"type":ty});
        b.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        s.req("POST", "/api/v1/interfaces", Some(&s.admin), Some(b))
    };
    // standalone physical switchport CAN carry VLAN
    let (st, v) = mk("Gi0/1", "1000base-t", json!({"mode":"access","untagged_vlan_id":vlan["id"]}));
    assert_eq!(st, 201, "standalone physical VLAN: {}", v);
    let (st, lag) = mk("Po1", "lag", json!({"mode":"tagged","untagged_vlan_id":vlan["id"]}));
    assert_eq!(st, 201, "{}", lag);
    let lag_id = lag["id"].as_str().unwrap().to_string();
    let (st, br) = mk("br0", "bridge", json!({}));
    assert_eq!(st, 201);
    let br_id = br["id"].as_str().unwrap().to_string();
    // lag member with VLAN rejected (9.1)
    let (st, v) = mk("Gi0/2", "1000base-t", json!({"lag_id":lag_id,"untagged_vlan_id":vlan["id"]}));
    assert_eq!(st, 422, "member VLAN must reject: {}", v);
    // clean lag member ok
    let (st, member) = mk("Gi0/2", "1000base-t", json!({"lag_id":lag_id}));
    assert_eq!(st, 201, "{}", member);
    // lag+bridge both set rejected
    assert_eq!(mk("Gi0/3", "1000base-t", json!({"lag_id":lag_id,"bridge_id":br_id})).0, 422);
    // lag-of-lag rejected
    assert_eq!(mk("Po2", "lag", json!({"lag_id":lag_id})).0, 422);
    // bridge-of-bridge rejected
    assert_eq!(mk("br1", "bridge", json!({"bridge_id":br_id})).0, 422);
    // subinterface on lag ok; parent chain rejected; subinterface as lag member rejected
    let (st, sub) = mk("Po1.15", "virtual", json!({"parent_id":lag_id,"mode":"access","untagged_vlan_id":vlan["id"]}));
    assert_eq!(st, 201, "{}", sub);
    assert_eq!(mk("Po1.15.1", "virtual", json!({"parent_id":sub["id"]})).0, 422);
    assert_eq!(mk("Gi0/9", "1000base-t", json!({"parent_id":lag_id,"lag_id":lag_id})).0, 422);
    // cross-device lag target rejected
    let (st, _) = s.req("POST", "/api/v1/interfaces", Some(&s.admin),
        Some(json!({"device_id":dev2,"name":"Gi0/1","type":"1000base-t","lag_id":lag_id})));
    assert_eq!(st, 422);
    // delete RESTRICT: lag with members, parent with subinterface
    assert_eq!(s.req("DELETE", &format!("/api/v1/interfaces/{}", lag_id), Some(&s.admin), None).0, 409);
    // duplicate interface name per device
    assert_eq!(mk("Gi0/1", "1000base-t", json!({})).0, 409);
}

#[test]
fn ipam_allocation_and_hierarchy() {
    let s = start(false);
    let ns = s.id_by("namespaces", "name", "Global");
    let parent = s.create("prefixes", json!({"prefix":"10.0.0.0/24","namespace_id":ns}));
    let pid = parent["id"].as_str().unwrap().to_string();
    // host bits set rejected
    assert_eq!(s.req("POST", "/api/v1/prefixes", Some(&s.admin),
        Some(json!({"prefix":"10.0.1.5/24","namespace_id":ns}))).0, 422);
    // duplicate prefix in scope
    assert_eq!(s.req("POST", "/api/v1/prefixes", Some(&s.admin),
        Some(json!({"prefix":"10.0.0.0/24","namespace_id":ns}))).0, 409);
    // GET available-ips is preview only: no mutation, skips network address
    let (st, v) = s.req("GET", &format!("/api/v1/prefixes/{}/available-ips?count=3", pid), Some(&s.admin), None);
    assert_eq!(st, 200);
    assert_eq!(v["available"][0], "10.0.0.1/24");
    let (_, list) = s.req("GET", "/api/v1/ip-addresses", Some(&s.admin), None);
    assert_eq!(list["count"], 0, "GET preview must not mutate");
    // POST allocate
    let (st, ip1) = s.req("POST", &format!("/api/v1/prefixes/{}/available-ips", pid), Some(&s.admin), Some(json!({})));
    assert_eq!(st, 201, "{}", ip1);
    assert_eq!(ip1["address"], "10.0.0.1/24");
    let (st, ip2) = s.req("POST", &format!("/api/v1/prefixes/{}/available-ips", pid), Some(&s.admin), Some(json!({})));
    assert_eq!(st, 201);
    assert_eq!(ip2["address"], "10.0.0.2/24");
    // duplicate IP rejected; nat_inside allows duplicate
    assert_eq!(s.req("POST", "/api/v1/ip-addresses", Some(&s.admin),
        Some(json!({"address":"10.0.0.1/24","namespace_id":ns}))).0, 409);
    let (st, v) = s.req("POST", "/api/v1/ip-addresses", Some(&s.admin),
        Some(json!({"address":"10.0.0.1/24","namespace_id":ns,"nat_inside_id":ip1["id"]})));
    assert_eq!(st, 201, "nat duplicate: {}", v);
    // child prefix allocation + hierarchy parent/depth
    let (st, child) = s.req("POST", &format!("/api/v1/prefixes/{}/available-prefixes", pid),
        Some(&s.admin), Some(json!({"prefix_length":26})));
    assert_eq!(st, 201, "{}", child);
    assert_eq!(child["prefix"], "10.0.0.0/26");
    assert_eq!(child["parent_id"], pid);
    assert_eq!(child["depth"], 1);
    let (st, v) = s.req("GET", &format!("/api/v1/prefixes/{}/children", pid), Some(&s.admin), None);
    assert_eq!(st, 200);
    assert_eq!(v["count"], 1);
    let (st, v) = s.req("GET", &format!("/api/v1/prefixes/{}/utilization", pid), Some(&s.admin), None);
    assert_eq!(st, 200);
    assert!(v["utilization_percent"].as_f64().unwrap() > 0.0);
    // (child promotion on prefix delete is covered in its own test)
    // /31 both usable, /30 skips network+broadcast
    let p31 = s.create("prefixes", json!({"prefix":"10.1.0.0/31","namespace_id":ns}));
    let (st, v) = s.req("GET", &format!("/api/v1/prefixes/{}/available-ips?count=4", p31["id"].as_str().unwrap()), Some(&s.admin), None);
    assert_eq!(st, 200);
    assert_eq!(v["available"].as_array().unwrap().len(), 2);
    assert_eq!(v["available"][0], "10.1.0.0/31");
    let p30 = s.create("prefixes", json!({"prefix":"10.2.0.0/30","namespace_id":ns}));
    let (_, v) = s.req("GET", &format!("/api/v1/prefixes/{}/available-ips?count=4", p30["id"].as_str().unwrap()), Some(&s.admin), None);
    assert_eq!(v["available"].as_array().unwrap().len(), 2);
    assert_eq!(v["available"][0], "10.2.0.1/30");
    // IPv6 skips :: anycast
    let p6 = s.create("prefixes", json!({"prefix":"2001:db8::/64","namespace_id":ns}));
    let (_, v) = s.req("GET", &format!("/api/v1/prefixes/{}/available-ips?count=2", p6["id"].as_str().unwrap()), Some(&s.admin), None);
    assert_eq!(v["available"][0], "2001:db8::1/64");
    // overlapping space in different namespace allowed
    let ns2 = s.create("namespaces", json!({"name":"CustomerA"}));
    let (st, _) = s.req("POST", "/api/v1/prefixes", Some(&s.admin),
        Some(json!({"prefix":"10.0.0.0/24","namespace_id":ns2["id"]})));
    assert_eq!(st, 201);
}

#[test]
fn polymorphic_delete_block_and_provenance() {
    let s = start(false);
    let site = s.site();
    let dev = s.device(&site, "swp");
    let contact = s.create("contacts", json!({"name":"Ops","email":"ops@example.com"}));
    let role = s.create("contact-roles", json!({"name":"Owner","slug":"owner"}));
    s.create("contact-assignments", json!({"contact_id":contact["id"],"role_id":role["id"],
        "object_type":"device","object_id":dev}));
    // live polymorphic reference blocks delete
    assert_eq!(s.req("DELETE", &format!("/api/v1/devices/{}", dev), Some(&s.admin), None).0, 409);
    // historical journal does not block
    let tenant = s.create("tenants", json!({"name":"Hist","slug":"hist"}));
    let tid = tenant["id"].as_str().unwrap();
    assert_eq!(s.req("POST", &format!("/api/v1/tenants/{}/journal", tid), Some(&s.admin),
        Some(json!({"comments":"note"}))).0, 201);
    assert_eq!(s.req("DELETE", &format!("/api/v1/tenants/{}", tid), Some(&s.admin), None).0, 200);
    // provenance: local-authoritative field, reconcile 409, force ok, local edit flips
    let t2 = s.create("tenants", json!({"name":"Prov","slug":"prov","source":"netbox","external_ref":"nb-1"}));
    let t2id = t2["id"].as_str().unwrap().to_string();
    let prov = s.create("field-provenances", json!({"object_type":"tenant","object_id":t2id,
        "field_name":"name","source":"local","authority":"local"}));
    let (st, v) = s.req_h("PATCH", &format!("/api/v1/tenants/{}", t2id), Some(&s.admin),
        Some(json!({"name":"Overwritten"})), &[("x-reconcile", "true")]);
    assert_eq!(st, 409, "{}", v);
    let (st, v) = s.req("PATCH", &format!("/api/v1/tenants/{}?force=true", t2id), Some(&s.admin),
        Some(json!({"name":"Forced","_reconcile":true})));
    assert_eq!(st, 200, "{}", v);
    // ordinary local edit never blocked; flips authority to local
    let (st, _) = s.req("PATCH", &format!("/api/v1/tenants/{}", t2id), Some(&s.admin),
        Some(json!({"name":"LocalEdit"})));
    assert_eq!(st, 200);
    let (_, pv) = s.req("GET", &format!("/api/v1/field-provenances/{}", prov["id"].as_str().unwrap()), Some(&s.admin), None);
    assert_eq!(pv["authority"], "local");
    // provenance unique (object,field)
    assert_eq!(s.req("POST", "/api/v1/field-provenances", Some(&s.admin),
        Some(json!({"object_type":"tenant","object_id":t2id,"field_name":"name","source":"x"}))).0, 409);
}

#[test]
fn rack_overlap_cable_and_status_applicability() {
    let s = start(false);
    let site = s.site();
    let rack = s.create("racks", json!({"name":"R1","location_id":site,"u_height":42}));
    let dev1 = s.device(&site, "rdev1");
    let dev2 = s.device(&site, "rdev2");
    let (st, v) = s.req("PATCH", &format!("/api/v1/devices/{}", dev1), Some(&s.admin),
        Some(json!({"rack_id":rack["id"],"position":10,"face":"front"})));
    assert_eq!(st, 200, "{}", v);
    let (st, v) = s.req("PATCH", &format!("/api/v1/devices/{}", dev2), Some(&s.admin),
        Some(json!({"rack_id":rack["id"],"position":10,"face":"front"})));
    assert_eq!(st, 409, "rack overlap: {}", v);
    // rear face same unit ok
    let (st, _) = s.req("PATCH", &format!("/api/v1/devices/{}", dev2), Some(&s.admin),
        Some(json!({"rack_id":rack["id"],"position":10,"face":"rear"})));
    assert_eq!(st, 200);
    // cable: one per component, distinct endpoints
    let i1 = s.create("interfaces", json!({"device_id":dev1,"name":"Gi0/1","type":"1000base-t"}));
    let i2 = s.create("interfaces", json!({"device_id":dev2,"name":"Gi0/1","type":"1000base-t"}));
    let i3 = s.create("interfaces", json!({"device_id":dev2,"name":"Gi0/2","type":"1000base-t"}));
    let cable = |a: &Value, b: &Value| json!({"type":"cat6",
        "a_terminations":[{"type":"interface","id":a}],"b_terminations":[{"type":"interface","id":b}]});
    assert_eq!(s.req("POST", "/api/v1/cables", Some(&s.admin), Some(cable(&i1["id"], &i2["id"]))).0, 201);
    assert_eq!(s.req("POST", "/api/v1/cables", Some(&s.admin), Some(cable(&i1["id"], &i3["id"]))).0, 409);
    assert_eq!(s.req("POST", "/api/v1/cables", Some(&s.admin), Some(cable(&i3["id"], &i3["id"]))).0, 422);
    // status applicability: status scoped to tenant only cannot apply to device
    let st_tenant = s.create("statuses", json!({"name":"TenantOnly","slug":"tenant-only","content_types":["tenant"]}));
    assert_eq!(s.req("PATCH", &format!("/api/v1/devices/{}", dev1), Some(&s.admin),
        Some(json!({"status_id":st_tenant["id"]}))).0, 422);
    // location parent type rules: room cannot directly contain site; cycle rejected
    let room_lt = s.id_by("location-types", "slug", "room");
    let site_lt = s.id_by("location-types", "slug", "site");
    let region_lt = s.id_by("location-types", "slug", "region");
    let region = s.create("locations", json!({"name":"IN","slug":"in","location_type_id":region_lt}));
    let (st, v) = s.req("POST", "/api/v1/locations", Some(&s.admin),
        Some(json!({"name":"BadRoom","slug":"bad-room","location_type_id":room_lt,"parent_id":region["id"]})));
    assert_eq!(st, 422, "{}", v);
    let site2 = s.create("locations", json!({"name":"Site2","slug":"site2","location_type_id":site_lt,"parent_id":region["id"]}));
    assert_eq!(s.req("PATCH", &format!("/api/v1/locations/{}", region["id"].as_str().unwrap()), Some(&s.admin),
        Some(json!({"parent_id":site2["id"]}))).0, 422);
}

#[test]
fn gui_mode_vs_api_only() {
    let api_only = start(false);
    assert_eq!(api_only.req("GET", "/", None, None).0, 404);
    assert_eq!(api_only.req("GET", "/healthz", None, None).0, 200);
    let with_gui = start(true);
    let (st, v) = with_gui.req("GET", "/", None, None);
    assert_eq!(st, 200);
    assert!(v["raw"].as_str().unwrap_or("").contains("ForgeSoT"), "{}", v);
    // schema + openapi + status require auth (deny-by-default)
    assert_eq!(with_gui.req("GET", "/api/openapi.json", None, None).0, 401);
    assert_eq!(with_gui.req("GET", "/api/openapi.json", Some(&with_gui.admin), None).0, 200);
    let (st, v) = with_gui.req("GET", "/api/v1/status", Some(&with_gui.admin), None);
    assert_eq!(st, 200);
    assert!(v["entity_count"].as_i64().unwrap() >= 60);
    let (st, v) = with_gui.req("GET", "/api/v1/schema", Some(&with_gui.admin), None);
    assert_eq!(st, 200);
    assert!(v["entities"].as_array().unwrap().len() >= 60);
}

#[test]
fn prefix_child_promotion_config_context_dynamic_group() {
    let s = start(false);
    let ns = s.id_by("namespaces", "name", "Global");
    let a = s.create("prefixes", json!({"prefix":"172.16.0.0/16","namespace_id":ns}));
    let b = s.create("prefixes", json!({"prefix":"172.16.1.0/24","namespace_id":ns}));
    let c = s.create("prefixes", json!({"prefix":"172.16.1.0/26","namespace_id":ns}));
    assert_eq!(c["parent_id"], b["id"]);
    assert_eq!(c["depth"], 2);
    // deleting middle prefix promotes child to grandparent
    assert_eq!(s.req("DELETE", &format!("/api/v1/prefixes/{}", b["id"].as_str().unwrap()), Some(&s.admin), None).0, 200);
    let (_, c2) = s.req("GET", &format!("/api/v1/prefixes/{}", c["id"].as_str().unwrap()), Some(&s.admin), None);
    assert_eq!(c2["parent_id"], a["id"]);
    assert_eq!(c2["depth"], 1);

    // config context merge: weight asc, deep-merge objects, scalar replace
    let site = s.site();
    let dev = s.device(&site, "ccsw");
    s.create("config-contexts", json!({"name":"base","weight":100,
        "data":{"ntp":["a"],"dns":{"servers":["1.1.1.1"],"domain":"x"},"snmp":"v2"}}));
    s.create("config-contexts", json!({"name":"override","weight":200,
        "data":{"dns":{"domain":"y"},"snmp":"v3"}}));
    let (st, v) = s.req("GET", &format!("/api/v1/devices/{}/config-context", dev), Some(&s.admin), None);
    assert_eq!(st, 200, "{}", v);
    assert_eq!(v["config_context"]["snmp"], "v3");
    assert_eq!(v["config_context"]["dns"]["domain"], "y");
    assert_eq!(v["config_context"]["dns"]["servers"][0], "1.1.1.1");
    assert_eq!(v["config_context"]["ntp"][0], "a");

    // dynamic group members via filter grammar
    let dg = s.create("dynamic-groups", json!({"name":"all-devices","content_type":"device","filter":{}}));
    let (st, v) = s.req("GET", &format!("/api/v1/dynamic-groups/{}/members", dg["id"].as_str().unwrap()), Some(&s.admin), None);
    assert_eq!(st, 200, "{}", v);
    assert!(v["count"].as_i64().unwrap() >= 1);

    // device primary IP must be assigned to its interface first
    let ip = s.create("ip-addresses", json!({"address":"192.168.10.5/24","namespace_id":ns}));
    let (st, v) = s.req("PATCH", &format!("/api/v1/devices/{}", dev), Some(&s.admin),
        Some(json!({"primary_ip4_id":ip["id"]})));
    assert_eq!(st, 422, "unassigned primary must reject: {}", v);
    let iface = s.create("interfaces", json!({"device_id":dev,"name":"mgmt0","type":"virtual"}));
    s.create("ip-assignments", json!({"ip_address_id":ip["id"],"interface_id":iface["id"],"is_primary":true}));
    let (st, v) = s.req("PATCH", &format!("/api/v1/devices/{}", dev), Some(&s.admin),
        Some(json!({"primary_ip4_id":ip["id"]})));
    assert_eq!(st, 200, "{}", v);
    // global search finds device
    let (st, v) = s.req("GET", "/api/v1/search?q=ccsw", Some(&s.admin), None);
    assert_eq!(st, 200);
    assert!(v["results"].get("devices").is_some(), "{}", v);
}
