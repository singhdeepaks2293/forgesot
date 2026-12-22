use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

static COUNTER: AtomicUsize = AtomicUsize::new(1000);

struct Server {
    port: u16,
    admin: String,
    readonly: String,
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

fn start(gui: bool, allow_private_webhooks: bool) -> Server {
    std::env::set_var("FORGESOT_WEBHOOK_RETRY_BASE_SECS", "0");
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = format!("/tmp/forgesot-m3m4-{}-{}.db", std::process::id(), n);
    let _ = std::fs::remove_file(&path);
    let conn = forgesot::init_db(&path).unwrap();
    forgesot::bootstrap_admin(&conn, "admin", "testpass123").unwrap();
    let admin_id: String = conn
        .query_row("SELECT id FROM user WHERE username='breakglass-admin'", [], |r| r.get(0))
        .unwrap();
    let admin = make_token(&conn, &admin_id, false);
    let readonly = make_token(&conn, &admin_id, true);
    let app = forgesot::api::router_with_options(conn, gui, allow_private_webhooks);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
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
    Server { port, admin, readonly }
}

impl Server {
    fn raw(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: &str,
        content_type: &str,
    ) -> (u16, String) {
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        let mut req = format!(
            "{} {} HTTP/1.1\r\nhost: localhost\r\ncontent-type: {}\r\ncontent-length: {}\r\nconnection: close\r\n",
            method,
            path,
            content_type,
            body.len()
        );
        if let Some(t) = token {
            req.push_str(&format!("authorization: Token {}\r\n", t));
        }
        req.push_str("\r\n");
        req.push_str(body);
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = String::new();
        s.read_to_string(&mut raw).unwrap();
        let status: u16 = raw
            .split_whitespace()
            .nth(1)
            .and_then(|x| x.parse().ok())
            .unwrap_or(0);
        let mut body_text = raw.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
        // de-chunk if needed
        if raw.to_ascii_lowercase().contains("transfer-encoding: chunked") {
            let mut out = String::new();
            let mut rest = body_text.as_str();
            loop {
                let Some(nl) = rest.find("\r\n") else { break };
                let Ok(size) = usize::from_str_radix(rest[..nl].trim(), 16) else { break };
                if size == 0 {
                    break;
                }
                let start = nl + 2;
                out.push_str(&rest[start..start + size.min(rest.len() - start)]);
                rest = &rest[start + size + 2..];
            }
            body_text = out;
        }
        (status, body_text)
    }
    fn req(&self, method: &str, path: &str, token: Option<&str>, body: Option<Value>) -> (u16, Value) {
        let payload = body.map(|b| b.to_string()).unwrap_or_default();
        let (st, text) = self.raw(method, path, token, &payload, "application/json");
        let v: Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({"raw": text}));
        (st, v)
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
    fn device_type(&self, slug: &str, u_height: f64) -> String {
        let mfr = self.create(
            "manufacturers",
            json!({"name": format!("Mfr {}", slug), "slug": format!("mfr-{}", slug)}),
        );
        self.create(
            "device-types",
            json!({"manufacturer_id": mfr["id"], "model": "X1", "slug": slug, "u_height": u_height}),
        )["id"]
            .as_str()
            .unwrap()
            .to_string()
    }
    fn device(&self, site: &str, name: &str) -> String {
        let dt = self.device_type(&format!("x1-{}", name), 1.0);
        let role = self.id_by("roles", "slug", "switch");
        let status = self.id_by("statuses", "slug", "active");
        self.create(
            "devices",
            json!({"name":name,"device_type_id":dt,"role_id":role,"location_id":site,"status_id":status}),
        )["id"]
            .as_str()
            .unwrap()
            .to_string()
    }
    fn wait_delivery(&self, delivery_id: &str, want: &[&str]) -> Value {
        for _ in 0..60 {
            let (st, v) = self.req(
                "GET",
                &format!("/api/v1/webhook-deliveries/{}", delivery_id),
                Some(&self.admin),
                None,
            );
            assert_eq!(st, 200, "{}", v);
            if want.contains(&v["status"].as_str().unwrap_or("")) {
                return v;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        panic!("delivery {} never reached {:?}", delivery_id, want);
    }
    fn deliveries(&self) -> Vec<Value> {
        let (st, v) = self.req(
            "GET",
            "/api/v1/webhook-deliveries?limit=100&ordering=created",
            Some(&self.admin),
            None,
        );
        assert_eq!(st, 200, "{}", v);
        v["results"].as_array().unwrap().clone()
    }
}

/// Tiny webhook receiver: records raw requests, responds with a
/// configurable status code.
struct Receiver {
    port: u16,
    requests: Arc<Mutex<Vec<String>>>,
    status: Arc<AtomicUsize>,
}

fn receiver(status: usize) -> Receiver {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(vec![]));
    let status = Arc::new(AtomicUsize::new(status));
    let (reqs, st) = (requests.clone(), status.clone());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let (reqs, st) = (reqs.clone(), st.clone());
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                // read headers, then body per content-length
                let mut header_end = None;
                while header_end.is_none() {
                    match s.read(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            header_end = buf
                                .windows(4)
                                .position(|w| w == b"\r\n\r\n")
                                .map(|p| p + 4);
                        }
                        Err(_) => break,
                    }
                }
                if let Some(he) = header_end {
                    let headers = String::from_utf8_lossy(&buf[..he]).to_ascii_lowercase();
                    let clen: usize = headers
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse().ok())
                        .unwrap_or(0);
                    while buf.len() < he + clen {
                        match s.read(&mut tmp) {
                            Ok(0) => break,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                            Err(_) => break,
                        }
                    }
                }
                reqs.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf).to_string());
                let code = st.load(Ordering::SeqCst);
                let resp = format!(
                    "HTTP/1.1 {} X\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                    code
                );
                let _ = s.write_all(resp.as_bytes());
            });
        }
    });
    Receiver { port, requests, status }
}

#[test]
fn webhook_delivery_hmac_retry_dead_and_ssrf() {
    std::env::set_var("FORGESOT_SECRET_HOOK_KEY", "test-signing-key");
    let s = start(false, true); // allow private targets
    let rx = receiver(200);
    let secret_ref = s.create("secret-refs", json!({"name":"Hook Key","provider":"env"}));
    let hook = s.create(
        "webhooks",
        json!({"name":"dev-events","url":format!("http://127.0.0.1:{}/hook", rx.port),
               "content_types":["tenant"],"events":["created","updated"],
               "secret_ref_id":secret_ref["id"],
               "headers":{"x-custom":"yes"}}),
    );
    let hook_id = hook["id"].as_str().unwrap().to_string();
    // mutation enqueues in same tx; worker delivers with HMAC + headers
    let tenant = s.create("tenants", json!({"name":"Hooked","slug":"hooked"}));
    let mut delivery_id = String::new();
    for _ in 0..50 {
        let ds = s.deliveries();
        if let Some(d) = ds.first() {
            delivery_id = d["id"].as_str().unwrap().to_string();
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(!delivery_id.is_empty(), "delivery was not enqueued");
    let delivered = s.wait_delivery(&delivery_id, &["delivered"]);
    assert_eq!(delivered["response_code"], 200);
    assert_eq!(delivered["attempts"], 1);
    // payload: event/object/data, no secret material anywhere
    let payload_text = delivered["payload"].to_string();
    assert!(payload_text.contains("\"created\""), "{}", payload_text);
    assert!(payload_text.contains(tenant["id"].as_str().unwrap()));
    assert!(!payload_text.contains("test-signing-key"));
    assert!(!payload_text.contains("Hook Key"), "secret_ref name leaked: {}", payload_text);
    // receiver saw signature + event + delivery headers, valid HMAC
    std::thread::sleep(std::time::Duration::from_millis(200));
    let reqs = rx.requests.lock().unwrap().clone();
    assert_eq!(reqs.len(), 1, "receiver requests: {:?}", reqs);
    let raw = &reqs[0];
    let lower = raw.to_ascii_lowercase();
    assert!(lower.contains("x-forgesot-event: created"), "{}", raw);
    assert!(lower.contains(&format!("x-forgesot-delivery: {}", delivery_id)), "{}", raw);
    assert!(lower.contains("x-custom: yes"), "{}", raw);
    let body = raw.split("\r\n\r\n").nth(1).unwrap_or("");
    let expected = forgesot::webhooks::hmac_sha256_hex(b"test-signing-key", body.as_bytes());
    assert!(
        lower.contains(&format!("x-forgesot-signature: sha256={}", expected)),
        "bad/missing HMAC in: {}",
        raw
    );
    // update also enqueues; delete does not (not subscribed)
    let tid = tenant["id"].as_str().unwrap();
    assert_eq!(
        s.req("PATCH", &format!("/api/v1/tenants/{}", tid), Some(&s.admin), Some(json!({"name":"Hooked2"}))).0,
        200
    );
    for _ in 0..50 {
        if s.deliveries().len() >= 2 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert_eq!(s.deliveries().len(), 2);
    // read-only token cannot test/retry
    assert_eq!(
        s.req("POST", &format!("/api/v1/webhooks/{}/test", hook_id), Some(&s.readonly), Some(json!({}))).0,
        403
    );
    // test endpoint enqueues and delivers
    let (st, v) = s.req("POST", &format!("/api/v1/webhooks/{}/test", hook_id), Some(&s.admin), Some(json!({})));
    assert_eq!(st, 201, "{}", v);
    s.wait_delivery(v["delivery_id"].as_str().unwrap(), &["delivered"]);

    // failure path: receiver 500 -> retries (backoff base 0) -> dead at 5
    rx.status.store(500, Ordering::SeqCst);
    let (st, v) = s.req("POST", &format!("/api/v1/webhooks/{}/test", hook_id), Some(&s.admin), Some(json!({})));
    assert_eq!(st, 201);
    let dead_id = v["delivery_id"].as_str().unwrap().to_string();
    let dead = s.wait_delivery(&dead_id, &["dead"]);
    assert_eq!(dead["attempts"], 5);
    assert_eq!(dead["response_code"], 500);
    // retry endpoint revives; receiver healthy again -> delivered
    rx.status.store(200, Ordering::SeqCst);
    assert_eq!(
        s.req("POST", &format!("/api/v1/webhook-deliveries/{}/retry", dead_id), Some(&s.readonly), Some(json!({}))).0,
        403
    );
    let (st, v) = s.req(
        "POST",
        &format!("/api/v1/webhook-deliveries/{}/retry", dead_id),
        Some(&s.admin),
        Some(json!({})),
    );
    assert_eq!(st, 200, "{}", v);
    assert_eq!(v["status"], "pending");
    assert_eq!(v["attempts"], 0);
    s.wait_delivery(&dead_id, &["delivered"]);
    // retry of delivered is rejected
    assert_eq!(
        s.req("POST", &format!("/api/v1/webhook-deliveries/{}/retry", dead_id), Some(&s.admin), Some(json!({}))).0,
        422
    );
}

#[test]
fn webhook_ssrf_blocked_without_flag() {
    let s = start(false, false); // private targets NOT allowed
    let rx = receiver(200);
    s.create(
        "webhooks",
        json!({"name":"ssrf","url":format!("http://127.0.0.1:{}/hook", rx.port),
               "content_types":["tenant"],"events":["created"]}),
    );
    s.create("tenants", json!({"name":"Blocked","slug":"blocked"}));
    let mut dead = None;
    for _ in 0..50 {
        if let Some(d) = s.deliveries().first() {
            if d["status"] == "dead" {
                dead = Some(d.clone());
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let dead = dead.expect("SSRF delivery should go dead, not deliver");
    assert_eq!(dead["response_code"], Value::Null);
    assert_eq!(rx.requests.lock().unwrap().len(), 0, "receiver must get nothing");
    // metadata URL rejected at create time
    assert_eq!(
        s.req("POST", "/api/v1/webhooks", Some(&s.admin),
            Some(json!({"name":"meta","url":"http://169.254.169.254/latest/meta-data/"}))).0,
        422
    );
    // unit-level SSRF checks
    assert!(forgesot::webhooks::ssrf_check("http://10.0.0.5/hook", false).is_err());
    assert!(forgesot::webhooks::ssrf_check("http://192.168.1.1/hook", false).is_err());
    assert!(forgesot::webhooks::ssrf_check("http://[::1]/hook", false).is_err());
    assert!(forgesot::webhooks::ssrf_check("http://localhost:9000/hook", false).is_err());
    assert!(forgesot::webhooks::ssrf_check("http://127.0.0.1/hook", true).is_ok());
    assert!(forgesot::webhooks::ssrf_check("http://169.254.169.254/", true).is_err());
    assert!(forgesot::webhooks::ssrf_check("ftp://example.com/", true).is_err());
}

#[test]
fn rack_elevation_and_cable_trace() {
    let s = start(false, false);
    let site = s.site();
    let rack = s.create("racks", json!({"name":"R1","location_id":site,"u_height":42}));
    let rack_id = rack["id"].as_str().unwrap().to_string();
    // 2U device at U10 front, 1U at U10 rear, reservation
    let dt2 = s.device_type("big-2u", 2.0);
    let role = s.id_by("roles", "slug", "switch");
    let status = s.id_by("statuses", "slug", "active");
    let big = s.create(
        "devices",
        json!({"name":"bigsw","device_type_id":dt2,"role_id":role,"location_id":site,
               "status_id":status,"rack_id":rack_id,"position":10,"face":"front"}),
    );
    let small = s.device(&site, "smallsw");
    assert_eq!(
        s.req("PATCH", &format!("/api/v1/devices/{}", small), Some(&s.admin),
            Some(json!({"rack_id":rack_id,"position":10,"face":"rear"}))).0,
        200
    );
    s.create("rack-reservations", json!({"rack_id":rack_id,"units":[20,21],"description":"future"}));
    let (st, el) = s.req("GET", &format!("/api/v1/racks/{}/elevation", rack_id), Some(&s.admin), None);
    assert_eq!(st, 200, "{}", el);
    assert_eq!(el["u_height"], 42);
    assert_eq!(el["front"].as_array().unwrap().len(), 1);
    assert_eq!(el["front"][0]["unit"], 10);
    assert_eq!(el["front"][0]["height"], 2);
    assert_eq!(el["front"][0]["device_id"], big["id"]);
    assert_eq!(el["rear"][0]["name"], "smallsw");
    assert_eq!(el["reservations"].as_array().unwrap().len(), 1);
    assert_eq!(el["front_units_used"], 2);
    assert!((el["utilization"].as_f64().unwrap() - 4.76).abs() < 0.01, "{}", el);

    // cable trace: sw1 Gi0/1 -> patch panel front -> rear -> sw2 Gi0/1
    let sw1 = s.device(&site, "tsw1");
    let sw2 = s.device(&site, "tsw2");
    let panel = s.device(&site, "panel1");
    let i1 = s.create("interfaces", json!({"device_id":sw1,"name":"Gi0/1","type":"1000base-t"}));
    let i2 = s.create("interfaces", json!({"device_id":sw2,"name":"Gi0/1","type":"1000base-t"}));
    let rear = s.create("rear-ports", json!({"device_id":panel,"name":"R1","type":"rj45","positions":1}));
    let front = s.create(
        "front-ports",
        json!({"device_id":panel,"name":"F1","type":"rj45","rear_port_id":rear["id"],"rear_port_position":1}),
    );
    let cable = |a_ty: &str, a: &Value, b_ty: &str, b: &Value| {
        s.create(
            "cables",
            json!({"type":"cat6",
                   "a_terminations":[{"type":a_ty,"id":a}],
                   "b_terminations":[{"type":b_ty,"id":b}]}),
        )
    };
    cable("interface", &i1["id"], "front_port", &front["id"]);
    let c2 = cable("rear_port", &rear["id"], "interface", &i2["id"]);
    let (st, tr) = s.req(
        "GET",
        &format!("/api/v1/interfaces/{}/trace", i1["id"].as_str().unwrap()),
        Some(&s.admin),
        None,
    );
    assert_eq!(st, 200, "{}", tr);
    let types: Vec<&str> = tr["hops"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["object_type"].as_str().unwrap())
        .collect();
    assert_eq!(
        types,
        vec!["interface", "cable", "front_port", "rear_port", "cable", "interface"],
        "{}",
        tr
    );
    assert_eq!(tr["termination_reason"], "end");
    assert_eq!(tr["hops"][0]["label"], "tsw1:Gi0/1");
    assert_eq!(tr["hops"][5]["label"], "tsw2:Gi0/1");
    assert!(tr["hops"][1]["cable_id"].is_string());
    // generic trace + cable trace
    let (st, tr2) = s.req(
        "GET",
        &format!("/api/v1/trace?object_type=interface&object_id={}", i2["id"].as_str().unwrap()),
        Some(&s.admin),
        None,
    );
    assert_eq!(st, 200);
    assert_eq!(tr2["hops"].as_array().unwrap().len(), 6);
    let (st, tr3) = s.req(
        "GET",
        &format!("/api/v1/cables/{}/trace", c2["id"].as_str().unwrap()),
        Some(&s.admin),
        None,
    );
    assert_eq!(st, 200, "{}", tr3);
    assert_eq!(tr3["hops"][0]["object_type"], "rear_port");
    assert_eq!(tr3["hops"][1]["object_type"], "cable");
    // unconnected interface
    let lone = s.create("interfaces", json!({"device_id":sw1,"name":"Gi0/9","type":"1000base-t"}));
    let (st, tr4) = s.req(
        "GET",
        &format!("/api/v1/interfaces/{}/trace", lone["id"].as_str().unwrap()),
        Some(&s.admin),
        None,
    );
    assert_eq!(st, 200);
    assert_eq!(tr4["termination_reason"], "unconnected");

    // circuit trace: interface -> circuit_termination A -> circuit -> Z
    let provider = s.create("providers", json!({"name":"ISP","slug":"isp"}));
    let circuit = s.create(
        "circuits",
        json!({"cid":"CID-1","provider_id":provider["id"]}),
    );
    let cta = s.create(
        "circuit-terminations",
        json!({"circuit_id":circuit["id"],"term_side":"A","location_id":site}),
    );
    let ctz = s.create(
        "circuit-terminations",
        json!({"circuit_id":circuit["id"],"term_side":"Z","location_id":site}),
    );
    let wan = s.create("interfaces", json!({"device_id":sw1,"name":"Gi0/2","type":"1000base-t"}));
    cable("interface", &wan["id"], "circuit_termination", &cta["id"]);
    let (st, tr5) = s.req(
        "GET",
        &format!("/api/v1/interfaces/{}/trace", wan["id"].as_str().unwrap()),
        Some(&s.admin),
        None,
    );
    assert_eq!(st, 200, "{}", tr5);
    let types: Vec<&str> = tr5["hops"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["object_type"].as_str().unwrap())
        .collect();
    assert_eq!(
        types,
        vec!["interface", "cable", "circuit_termination", "circuit", "circuit_termination"],
        "{}",
        tr5
    );
    assert_eq!(tr5["hops"][4]["object_id"], ctz["id"]);
}

#[test]
fn inventory_ansible_nornir_shape() {
    let s = start(false, false);
    let site = s.site();
    let tenant = s.create("tenants", json!({"name":"Acme","slug":"acme"}));
    let mfr = s.create("manufacturers", json!({"name":"Cisco","slug":"cisco"}));
    let platform = s.create(
        "platforms",
        json!({"name":"IOS-XE","slug":"ios-xe","manufacturer_id":mfr["id"],"napalm_driver":"ios"}),
    );
    let dt = s.create(
        "device-types",
        json!({"manufacturer_id":mfr["id"],"model":"C9300","slug":"c9300","u_height":1}),
    );
    let role = s.id_by("roles", "slug", "switch");
    let status = s.id_by("statuses", "slug", "active");
    let dev = s.create(
        "devices",
        json!({"name":"core1","device_type_id":dt["id"],"role_id":role,"location_id":site,
               "status_id":status,"platform_id":platform["id"],"tenant_id":tenant["id"],
               "serial":"SN123","asset_tag":"AT1"}),
    );
    let dev_id = dev["id"].as_str().unwrap().to_string();
    // unnamed device is skipped + counted
    s.create(
        "devices",
        json!({"device_type_id":dt["id"],"role_id":role,"location_id":site,"status_id":status}),
    );
    let ns = s.id_by("namespaces", "name", "Global");
    let ip = s.create("ip-addresses", json!({"address":"10.9.0.5/24","namespace_id":ns}));
    let iface = s.create("interfaces", json!({"device_id":dev_id,"name":"mgmt0","type":"virtual"}));
    s.create(
        "ip-assignments",
        json!({"ip_address_id":ip["id"],"interface_id":iface["id"],"is_primary":true}),
    );
    assert_eq!(
        s.req("PATCH", &format!("/api/v1/devices/{}", dev_id), Some(&s.admin),
            Some(json!({"primary_ip4_id":ip["id"]}))).0,
        200
    );
    s.create("config-contexts", json!({"name":"base","weight":100,"data":{"ntp":["10.0.0.1"]}}));

    let (st, inv) = s.req("GET", "/api/v1/inventory/ansible", Some(&s.admin), None);
    assert_eq!(st, 200, "{}", inv);
    // Ansible dynamic inventory structure: _meta.hostvars + groups with hosts
    let hv = &inv["_meta"]["hostvars"]["core1"];
    assert_eq!(hv["ansible_host"], "10.9.0.5", "{}", inv);
    assert_eq!(hv["forgesot_id"], dev_id);
    assert_eq!(hv["location"], "pune-dc");
    assert_eq!(hv["role"], "switch");
    assert_eq!(hv["serial"], "SN123");
    assert_eq!(hv["interfaces"][0]["name"], "mgmt0");
    assert_eq!(hv["interfaces"][0]["ip_addresses"][0], "10.9.0.5");
    assert_eq!(hv["config_context"]["ntp"][0], "10.0.0.1");
    assert_eq!(inv["_meta"]["forgesot_skipped_unnamed"], 1);
    for g in ["loc_pune_dc", "role_switch", "platform_ios", "tenant_acme"] {
        assert_eq!(inv[g]["hosts"][0], "core1", "group {} in {}", g, inv);
        assert!(
            inv["all"]["children"].as_array().unwrap().iter().any(|c| c == g),
            "all.children missing {}",
            g
        );
    }
    let (st, nor) = s.req("GET", "/api/v1/inventory/nornir", Some(&s.admin), None);
    assert_eq!(st, 200, "{}", nor);
    assert_eq!(nor["hosts"]["core1"]["hostname"], "10.9.0.5");
    assert_eq!(nor["hosts"]["core1"]["platform"], "ios");
    assert!(nor["hosts"]["core1"]["groups"]
        .as_array()
        .unwrap()
        .iter()
        .any(|g| g == "loc_pune_dc"));
    assert_eq!(nor["hosts"]["core1"]["data"]["ansible_host"], "10.9.0.5");
    assert!(nor["groups"].get("role_switch").is_some());
    assert_eq!(nor["forgesot_skipped_unnamed"], 1);
    // RBAC: unauthenticated denied
    assert_eq!(s.req("GET", "/api/v1/inventory/ansible", None, None).0, 401);
}

#[test]
fn csv_roundtrip_and_rollback() {
    let s = start(false, false);
    s.create("tenants", json!({"name":"Acme, Inc","slug":"acme","description":"has \"quotes\""}));
    s.create("tenants", json!({"name":"Beta","slug":"beta"}));
    let (st, csv) = s.raw("GET", "/api/v1/tenants/export.csv", Some(&s.admin), "", "text/csv");
    assert_eq!(st, 200, "{}", csv);
    assert!(csv.starts_with("id,created,updated,version,name,slug"), "{}", csv);
    assert!(csv.contains("\"Acme, Inc\""), "{}", csv);
    // export -> import round-trip on same server: existing ids upsert,
    // no duplicates created
    let (st, body) = s.raw("POST", "/api/v1/tenants/import.csv", Some(&s.admin), &csv, "text/csv");
    assert_eq!(st, 201, "round-trip import: {}", body);
    let (_, list) = s.req("GET", "/api/v1/tenants", Some(&s.admin), None);
    assert_eq!(list["count"], 2);
    // fresh rows import cleanly, types coerced, changelog written
    let csv2 = "name,slug,description\nGamma,gamma,\"line1\nline2\"\nDelta,delta,\n";
    let (st, body) = s.raw("POST", "/api/v1/tenants/import.csv", Some(&s.admin), csv2, "text/csv");
    assert_eq!(st, 201, "{}", body);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["imported"], 2);
    let gamma = s.id_by("tenants", "slug", "gamma");
    let (st, cl) = s.req("GET", &format!("/api/v1/tenants/{}/changelog", gamma), Some(&s.admin), None);
    assert_eq!(st, 200);
    assert!(cl["count"].as_i64().unwrap() >= 1);
    // bad row rolls back everything and reports the row
    let csv3 = "name,slug\nEpsilon,epsilon\nZeta,acme\n";
    let (st, body) = s.raw("POST", "/api/v1/tenants/import.csv", Some(&s.admin), csv3, "text/csv");
    assert!(st >= 400, "{} {}", st, body);
    assert!(body.contains("row 3"), "{}", body);
    let (_, list) = s.req("GET", "/api/v1/tenants?slug=epsilon", Some(&s.admin), None);
    assert_eq!(list["count"], 0, "bad-row import must roll back");
    // unknown column + read-only token
    let (st, _) = s.raw("POST", "/api/v1/tenants/import.csv", Some(&s.admin), "name,nope\nX,y\n", "text/csv");
    assert_eq!(st, 422);
    let (st, _) = s.raw("POST", "/api/v1/tenants/import.csv", Some(&s.readonly), csv2, "text/csv");
    assert_eq!(st, 403);
    // typed coercion: bool/int/json columns (vlan vid int)
    let (st, body) = s.raw(
        "POST",
        "/api/v1/vlans/import.csv",
        Some(&s.admin),
        "vid,name\n100,users\n200,servers\n",
        "text/csv",
    );
    assert_eq!(st, 201, "{}", body);
    let (st, body) = s.raw(
        "POST",
        "/api/v1/vlans/import.csv",
        Some(&s.admin),
        "vid,name\nnotanint,bad\n",
        "text/csv",
    );
    assert_eq!(st, 422, "{}", body);
}

#[test]
fn template_instantiation() {
    let s = start(false, false);
    let site = s.site();
    let dt = s.device_type("tpl-sw", 1.0);
    s.create("interface-templates", json!({"device_type_id":dt,"name":"Gi0/1","type":"1000base-t"}));
    s.create("interface-templates", json!({"device_type_id":dt,"name":"Gi0/2","type":"1000base-t"}));
    s.create("console-port-templates", json!({"device_type_id":dt,"name":"console","type":"rj-45"}));
    let rear_t = s.create("rear-port-templates", json!({"device_type_id":dt,"name":"R{position}","type":"rj45","positions":1}));
    s.create(
        "front-port-templates",
        json!({"device_type_id":dt,"name":"F{position}","type":"rj45",
               "rear_port_template_id":rear_t["id"],"rear_port_position":1}),
    );
    s.create("module-bay-templates", json!({"device_type_id":dt,"name":"bay-{position}","position":"1"}));
    let role = s.id_by("roles", "slug", "switch");
    let status = s.id_by("statuses", "slug", "active");
    let dev = s.create(
        "devices",
        json!({"name":"tpldev","device_type_id":dt,"role_id":role,"location_id":site,"status_id":status}),
    );
    assert_eq!(dev["_instantiated_components"], 6, "{}", dev);
    let dev_id = dev["id"].as_str().unwrap();
    let (_, ifaces) = s.req(
        "GET",
        &format!("/api/v1/interfaces?device_id={}", dev_id),
        Some(&s.admin),
        None,
    );
    assert_eq!(ifaces["count"], 2, "{}", ifaces);
    let (_, fronts) = s.req(
        "GET",
        &format!("/api/v1/front-ports?device_id={}", dev_id),
        Some(&s.admin),
        None,
    );
    assert_eq!(fronts["count"], 1);
    assert_eq!(fronts["results"][0]["name"], "F1");
    // front wired to instantiated rear
    let (_, rears) = s.req(
        "GET",
        &format!("/api/v1/rear-ports?device_id={}", dev_id),
        Some(&s.admin),
        None,
    );
    assert_eq!(rears["results"][0]["name"], "R1");
    assert_eq!(fronts["results"][0]["rear_port_id"], rears["results"][0]["id"]);
    let (_, bays) = s.req(
        "GET",
        &format!("/api/v1/module-bays?device_id={}", dev_id),
        Some(&s.admin),
        None,
    );
    assert_eq!(bays["results"][0]["name"], "bay-1");
    // opt out
    let (st, dev2) = s.req(
        "POST",
        "/api/v1/devices?instantiate=false",
        Some(&s.admin),
        Some(json!({"name":"tpldev2","device_type_id":dt,"role_id":role,"location_id":site,"status_id":status})),
    );
    assert_eq!(st, 201, "{}", dev2);
    assert_eq!(dev2["_instantiated_components"], 0);
    let (_, ifaces2) = s.req(
        "GET",
        &format!("/api/v1/interfaces?device_id={}", dev2["id"].as_str().unwrap()),
        Some(&s.admin),
        None,
    );
    assert_eq!(ifaces2["count"], 0);
}
