//! SSO M6: fake Molecule OIDC provider (discovery + JWKS + token
//! endpoint, ES256) against the real ForgeSoT router. No real secrets:
//! the client secret and signing key here are test-only constants.
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

static COUNTER: AtomicUsize = AtomicUsize::new(0);
const CLIENT_SECRET: &str = "test-only-client-secret";

fn signing_key() -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_bytes(&[0x11u8; 32].into()).unwrap()
}
fn b64(data: &[u8]) -> String {
    forgesot::oidc::b64url_encode(data)
}
fn sign_jwt(kid: &str, claims: &Value) -> String {
    use p256::ecdsa::signature::Signer;
    let header = b64(json!({"alg": "ES256", "typ": "JWT", "kid": kid}).to_string().as_bytes());
    let payload = b64(claims.to_string().as_bytes());
    let input = format!("{}.{}", header, payload);
    let sig: p256::ecdsa::Signature = signing_key().sign(input.as_bytes());
    format!("{}.{}", input, b64(&sig.to_bytes()))
}

#[derive(Clone)]
struct FakeState {
    nonce: String,
    nonce_override: Option<String>,
    challenge: String,
    claims: Value,
    sign_kid: String,
    jwks_kid: String,
}

struct Fake {
    base: String,
    state: Arc<Mutex<FakeState>>,
}

fn read_http(s: &mut TcpStream) -> (String, String, String) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut header_end = None;
    let mut content_len = 0usize;
    loop {
        let n = s.read(&mut tmp).unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if header_end.is_none() {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos + 4);
                let head = String::from_utf8_lossy(&buf[..pos]).to_lowercase();
                for line in head.lines() {
                    if let Some(v) = line.strip_prefix("content-length:") {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
            }
        }
        if let Some(he) = header_end {
            if buf.len() >= he + content_len {
                break;
            }
        }
    }
    let text = String::from_utf8_lossy(&buf).to_string();
    let mut parts = text.splitn(2, "\r\n\r\n");
    let head = parts.next().unwrap_or("").to_string();
    let body = parts.next().unwrap_or("").to_string();
    let mut line = head.split_whitespace();
    let method = line.next().unwrap_or("").to_string();
    let path = line.next().unwrap_or("").to_string();
    (method, path, body)
}

fn respond(s: &mut TcpStream, status: u16, body: &Value) {
    let text = body.to_string();
    let _ = s.write_all(
        format!(
            "HTTP/1.1 {} OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
            status,
            text.len(),
            text
        )
        .as_bytes(),
    );
}

fn start_fake() -> Fake {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let base = format!("http://127.0.0.1:{}", port);
    let state = Arc::new(Mutex::new(FakeState {
        nonce: String::new(),
        nonce_override: None,
        challenge: String::new(),
        claims: json!({}),
        sign_kid: "test-key-1".into(),
        jwks_kid: "test-key-1".into(),
    }));
    let st = state.clone();
    let base2 = base.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let (method, path, body) = read_http(&mut s);
            let state = st.lock().unwrap().clone();
            match (method.as_str(), path.as_str()) {
                ("GET", "/.well-known/openid-configuration") => respond(
                    &mut s,
                    200,
                    &json!({
                        "issuer": base2,
                        "authorization_endpoint": format!("{}/authorize", base2),
                        "token_endpoint": format!("{}/token", base2),
                        "jwks_uri": format!("{}/jwks", base2),
                        "end_session_endpoint": format!("{}/logout", base2),
                    }),
                ),
                ("GET", "/jwks") => {
                    let vk = signing_key().verifying_key().clone();
                    let point = vk.to_encoded_point(false);
                    respond(
                        &mut s,
                        200,
                        &json!({"keys": [{
                            "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256",
                            "kid": state.jwks_kid,
                            "x": b64(point.x().unwrap()),
                            "y": b64(point.y().unwrap()),
                        }]}),
                    );
                }
                ("POST", "/token") => {
                    let form: std::collections::HashMap<String, String> = body
                        .split('&')
                        .filter_map(|p| p.split_once('='))
                        .map(|(k, v)| {
                            (
                                k.to_string(),
                                forgesot::api::url_decode(v),
                            )
                        })
                        .collect();
                    let verifier = form.get("code_verifier").cloned().unwrap_or_default();
                    let ok = form.get("grant_type").map(|s| s.as_str())
                        == Some("authorization_code")
                        && form.get("client_id").map(|s| s.as_str()) == Some("forgesot")
                        && form.get("client_secret").map(|s| s.as_str()) == Some(CLIENT_SECRET)
                        && forgesot::oidc::pkce_challenge(&verifier) == state.challenge;
                    if !ok {
                        respond(&mut s, 400, &json!({"error": "invalid_grant"}));
                        continue;
                    }
                    let mut claims = state.claims.clone();
                    claims["nonce"] = json!(state
                        .nonce_override
                        .clone()
                        .unwrap_or_else(|| state.nonce.clone()));
                    let id_token = sign_jwt(&state.sign_kid, &claims);
                    respond(
                        &mut s,
                        200,
                        &json!({"id_token": id_token, "token_type": "Bearer", "expires_in": 600}),
                    );
                }
                _ => respond(&mut s, 404, &json!({"error": "not_found"})),
            }
        }
    });
    Fake { base, state }
}

struct Server {
    port: u16,
    fake: Fake,
}

fn start() -> Server {
    let fake = start_fake();
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = format!("/tmp/forgesot-oidc-test-{}-{}.db", std::process::id(), n);
    let _ = std::fs::remove_file(&path);
    let conn = forgesot::init_db(&path).unwrap();
    forgesot::bootstrap_admin(&conn, "breakglass", "breakglasspass123").unwrap();
    let oidc = forgesot::oidc::Oidc::new(
        &fake.base,
        "forgesot",
        CLIENT_SECRET,
        "http://127.0.0.1:9/auth/oidc/callback",
    );
    let app = forgesot::api::router_with_oidc(conn, true, false, Some(oidc));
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
    Server { port, fake }
}

impl Server {
    /// Raw request -> (status, headers [(lower-name, value)], body text)
    fn req(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> (u16, Vec<(String, String)>, String) {
        let payload = body.map(|b| b.to_string()).unwrap_or_default();
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        let mut req = format!(
            "{} {} HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n",
            method,
            path,
            payload.len()
        );
        for (k, v) in headers {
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
        let (head, body_text) = raw.split_once("\r\n\r\n").unwrap_or(("", ""));
        let hdrs = head
            .lines()
            .skip(1)
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_lowercase(), v.trim().to_string()))
            .collect();
        (status, hdrs, body_text.to_string())
    }

    fn claims(&self, username: &str, role: &str) -> Value {
        json!({
            "iss": self.fake.base, "aud": "forgesot", "sub": format!("sub-{}", username),
            "preferred_username": username, "email": format!("{}@example.test", username),
            "role": role, "exp": forgesot::util::now_unix() + 600,
            "iat": forgesot::util::now_unix(),
        })
    }

    /// Full login redirect flow. Returns callback (status, headers, body).
    fn login(&self, claims: Value) -> (u16, Vec<(String, String)>, String) {
        let (st, hdrs, _) = self.req("GET", "/auth/oidc/login", &[], None);
        assert_eq!(st, 302, "login must redirect to provider");
        let location = hdrs
            .iter()
            .find(|(k, _)| k == "location")
            .map(|(_, v)| v.clone())
            .expect("location header");
        assert!(location.starts_with(&format!("{}/authorize?", self.fake.base)), "{}", location);
        let query = location.split_once('?').unwrap().1;
        let param = |k: &str| {
            query
                .split('&')
                .filter_map(|p| p.split_once('='))
                .find(|(name, _)| *name == k)
                .map(|(_, v)| forgesot::api::url_decode(v))
                .unwrap_or_default()
        };
        assert_eq!(param("response_type"), "code");
        assert_eq!(param("client_id"), "forgesot");
        assert_eq!(param("code_challenge_method"), "S256");
        assert!(!param("state").is_empty() && !param("nonce").is_empty());
        assert!(!param("code_challenge").is_empty());
        let state_cookie = hdrs
            .iter()
            .filter(|(k, _)| k == "set-cookie")
            .find(|(_, v)| v.starts_with("forgesot_oidc_state="))
            .map(|(_, v)| v.split(';').next().unwrap().to_string())
            .expect("state cookie");
        {
            let mut fs = self.fake.state.lock().unwrap();
            fs.nonce = param("nonce");
            fs.challenge = param("code_challenge");
            fs.claims = claims;
        }
        self.req(
            "GET",
            &format!("/auth/oidc/callback?code=test-code&state={}", param("state")),
            &[("cookie", &state_cookie)],
            None,
        )
    }

    fn session_cookie(hdrs: &[(String, String)]) -> String {
        hdrs.iter()
            .filter(|(k, _)| k == "set-cookie")
            .find(|(_, v)| v.starts_with("forgesot_session=") && !v.starts_with("forgesot_session=;"))
            .map(|(_, v)| v.split(';').next().unwrap().to_string())
            .expect("session cookie")
    }

    fn me(&self, cookie: &str) -> (u16, Value) {
        let (st, _, body) = self.req("GET", "/api/v1/auth/me", &[("cookie", cookie)], None);
        (st, serde_json::from_str(&body).unwrap_or(json!({})))
    }

    fn bearer(&self, claims: Value) -> String {
        sign_jwt("test-key-1", &claims)
    }
}

#[test]
fn oidc_login_roles_and_session() {
    let srv = start();
    // config endpoint advertises OIDC for the GUI button
    let (st, _, body) = srv.req("GET", "/api/v1/auth/config", &[], None);
    assert_eq!(st, 200);
    assert!(body.contains("\"oidc_enabled\":true"), "{}", body);

    // admin -> superuser session
    let (st, hdrs, body) = srv.login(srv.claims("alice", "admin"));
    assert_eq!(st, 302, "callback: {}", body);
    let cookie = Server::session_cookie(&hdrs);
    let (st, me) = srv.me(&cookie);
    assert_eq!(st, 200, "{}", me);
    assert_eq!(me["user"]["username"], "alice");
    assert_eq!(me["user"]["is_superuser"], true);
    assert_eq!(me["user"]["oidc"], true);
    assert_eq!(me["user"]["read_only"], false);
    let csrf = me["csrf_token"].as_str().unwrap().to_string();
    // mutation works with CSRF
    let (st, _, body) = srv.req(
        "POST",
        "/api/v1/tags",
        &[("cookie", &cookie), ("x-csrf-token", &csrf)],
        Some(json!({"name": "AliceTag", "slug": "alice-tag"})),
    );
    assert_eq!(st, 201, "{}", body);

    // l3 -> data admin, not superuser: CRUD incl delete, no user mgmt
    let (st, hdrs, _) = srv.login(srv.claims("larry", "l3"));
    assert_eq!(st, 302);
    let cookie = Server::session_cookie(&hdrs);
    let (_, me) = srv.me(&cookie);
    assert_eq!(me["user"]["is_superuser"], false);
    let csrf = me["csrf_token"].as_str().unwrap().to_string();
    let (st, _, body) = srv.req(
        "POST",
        "/api/v1/tags",
        &[("cookie", &cookie), ("x-csrf-token", &csrf)],
        Some(json!({"name": "LarryTag", "slug": "larry-tag"})),
    );
    assert_eq!(st, 201, "{}", body);
    let tag_id = serde_json::from_str::<Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (st, _, _) = srv.req(
        "DELETE",
        &format!("/api/v1/tags/{}", tag_id),
        &[("cookie", &cookie), ("x-csrf-token", &csrf)],
        None,
    );
    assert_eq!(st, 200, "l3 delete");
    let (st, _, _) = srv.req(
        "POST",
        "/api/v1/users",
        &[("cookie", &cookie), ("x-csrf-token", &csrf)],
        Some(json!({"username": "evil", "password": "evilpass123"})),
    );
    assert_eq!(st, 403, "l3 must not manage users");

    // operator -> add/change, no delete
    let (st, hdrs, _) = srv.login(srv.claims("olga", "operator"));
    assert_eq!(st, 302);
    let cookie = Server::session_cookie(&hdrs);
    let (_, me) = srv.me(&cookie);
    let csrf = me["csrf_token"].as_str().unwrap().to_string();
    let (st, _, body) = srv.req(
        "POST",
        "/api/v1/tags",
        &[("cookie", &cookie), ("x-csrf-token", &csrf)],
        Some(json!({"name": "OlgaTag", "slug": "olga-tag"})),
    );
    assert_eq!(st, 201, "{}", body);
    let tag_id = serde_json::from_str::<Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (st, _, _) = srv.req(
        "DELETE",
        &format!("/api/v1/tags/{}", tag_id),
        &[("cookie", &cookie), ("x-csrf-token", &csrf)],
        None,
    );
    assert_eq!(st, 403, "operator must not delete");

    // viewer/l1/l2 -> read-only session
    for (name, role) in [("vera", "viewer"), ("leo", "l1"), ("lena", "l2")] {
        let (st, hdrs, _) = srv.login(srv.claims(name, role));
        assert_eq!(st, 302, "{}", role);
        let cookie = Server::session_cookie(&hdrs);
        let (st, me) = srv.me(&cookie);
        assert_eq!(st, 200);
        assert_eq!(me["user"]["read_only"], true, "{}", role);
        let csrf = me["csrf_token"].as_str().unwrap().to_string();
        let (st, _, _) = srv.req("GET", "/api/v1/tags", &[("cookie", &cookie)], None);
        assert_eq!(st, 200, "viewer reads");
        let (st, _, _) = srv.req(
            "POST",
            "/api/v1/tags",
            &[("cookie", &cookie), ("x-csrf-token", &csrf)],
            Some(json!({"name": "Nope", "slug": format!("nope-{}", name)})),
        );
        assert_eq!(st, 403, "viewer mutation must be rejected ({})", role);
    }
}

#[test]
fn oidc_rejections() {
    let srv = start();
    // expired id_token
    let mut c = srv.claims("erin", "viewer");
    c["exp"] = json!(forgesot::util::now_unix() - 3600);
    let (st, _, body) = srv.login(c);
    assert_eq!(st, 401, "expired: {}", body);
    // wrong audience
    let mut c = srv.claims("erin", "viewer");
    c["aud"] = json!("some-other-client");
    let (st, _, body) = srv.login(c);
    assert_eq!(st, 401, "wrong aud: {}", body);
    // wrong nonce
    srv.fake.state.lock().unwrap().nonce_override = Some("attacker-nonce".into());
    let (st, _, body) = srv.login(srv.claims("erin", "viewer"));
    assert_eq!(st, 401, "wrong nonce: {}", body);
    srv.fake.state.lock().unwrap().nonce_override = None;
    // unknown/revoked kid (signed with kid not in JWKS, even after refresh)
    srv.fake.state.lock().unwrap().sign_kid = "revoked-key".into();
    let (st, _, body) = srv.login(srv.claims("erin", "viewer"));
    assert_eq!(st, 401, "unknown kid: {}", body);
    srv.fake.state.lock().unwrap().sign_kid = "test-key-1".into();
    // wrong state (cookie/flow mismatch)
    let (st, hdrs, _) = srv.req("GET", "/auth/oidc/login", &[], None);
    assert_eq!(st, 302);
    let state_cookie = hdrs
        .iter()
        .filter(|(k, _)| k == "set-cookie")
        .find(|(_, v)| v.starts_with("forgesot_oidc_state="))
        .map(|(_, v)| v.split(';').next().unwrap().to_string())
        .unwrap();
    let (st, _, _) = srv.req(
        "GET",
        "/auth/oidc/callback?code=x&state=forged-state",
        &[("cookie", &state_cookie)],
        None,
    );
    assert_eq!(st, 401, "wrong state");
    // unknown role denied
    let (st, _, _) = srv.login(srv.claims("erin", "super-duper"));
    assert_eq!(st, 403, "unknown role");
    // OIDC username colliding with local break-glass account refused
    let (st, _, _) = srv.login(srv.claims("breakglass", "admin"));
    assert_eq!(st, 403, "must never merge into break-glass account");
}

#[test]
fn oidc_downgrade_disable_and_break_glass() {
    let srv = start();
    // dana starts admin, then downgraded to viewer: old session revoked
    let (st, hdrs, _) = srv.login(srv.claims("dana", "admin"));
    assert_eq!(st, 302);
    let old_cookie = Server::session_cookie(&hdrs);
    let (_, me) = srv.me(&old_cookie);
    assert_eq!(me["user"]["is_superuser"], true);

    let (st, hdrs, _) = srv.login(srv.claims("dana", "viewer"));
    assert_eq!(st, 302);
    let new_cookie = Server::session_cookie(&hdrs);
    let (st, _) = srv.me(&old_cookie);
    assert_eq!(st, 401, "prior session must be revoked on role sync");
    let (st, me) = srv.me(&new_cookie);
    assert_eq!(st, 200);
    assert_eq!(me["user"]["is_superuser"], false);
    assert_eq!(me["user"]["read_only"], true);

    // disabled in Molecule: login denied, shadow deactivated, sessions gone
    let mut c = srv.claims("dana", "admin");
    c["disabled"] = json!(true);
    let (st, _, _) = srv.login(c);
    assert_eq!(st, 403);
    let (st, _) = srv.me(&new_cookie);
    assert_eq!(st, 401, "disabled sync revokes sessions");

    // shadow user has no local password: local login as dana fails
    let (st, _, _) = srv.req(
        "POST",
        "/api/v1/auth/login",
        &[],
        Some(json!({"username": "dana", "password": "whatever123"})),
    );
    assert_eq!(st, 401);

    // break-glass local login still works throughout
    let (st, hdrs, body) = srv.req(
        "POST",
        "/api/v1/auth/login",
        &[],
        Some(json!({"username": "breakglass", "password": "breakglasspass123"})),
    );
    assert_eq!(st, 200, "{}", body);
    let cookie = Server::session_cookie(&hdrs);
    let (st, me) = srv.me(&cookie);
    assert_eq!(st, 200);
    assert_eq!(me["user"]["is_superuser"], true);
    assert_eq!(me["user"]["oidc"], false);
}

#[test]
fn oidc_bearer_jwt_api() {
    let srv = start();
    // viewer Bearer: read ok, mutation 403 (read-only enforcement)
    let tok = srv.bearer(srv.claims("vic", "viewer"));
    let auth = format!("Bearer {}", tok);
    let (st, _, body) = srv.req("GET", "/api/v1/tags", &[("authorization", &auth)], None);
    assert_eq!(st, 200, "{}", body);
    let (st, _, _) = srv.req(
        "POST",
        "/api/v1/tags",
        &[("authorization", &auth)],
        Some(json!({"name": "VicTag", "slug": "vic-tag"})),
    );
    assert_eq!(st, 403, "viewer Bearer is read-only");

    // operator Bearer can write, cannot delete
    let tok = srv.bearer(srv.claims("otto", "operator"));
    let auth = format!("Bearer {}", tok);
    let (st, _, body) = srv.req(
        "POST",
        "/api/v1/tags",
        &[("authorization", &auth)],
        Some(json!({"name": "OttoTag", "slug": "otto-tag"})),
    );
    assert_eq!(st, 201, "{}", body);
    let tag_id = serde_json::from_str::<Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (st, _, _) = srv.req(
        "DELETE",
        &format!("/api/v1/tags/{}", tag_id),
        &[("authorization", &auth)],
        None,
    );
    assert_eq!(st, 403);

    // expired / wrong-aud / unknown-kid Bearer rejected
    let mut c = srv.claims("vic", "viewer");
    c["exp"] = json!(forgesot::util::now_unix() - 3600);
    let auth = format!("Bearer {}", srv.bearer(c));
    let (st, _, _) = srv.req("GET", "/api/v1/tags", &[("authorization", &auth)], None);
    assert_eq!(st, 401, "expired Bearer");
    let mut c = srv.claims("vic", "viewer");
    c["aud"] = json!("other");
    let auth = format!("Bearer {}", srv.bearer(c));
    let (st, _, _) = srv.req("GET", "/api/v1/tags", &[("authorization", &auth)], None);
    assert_eq!(st, 401, "wrong-aud Bearer");
    let auth = format!("Bearer {}", sign_jwt("revoked-key", &srv.claims("vic", "viewer")));
    let (st, _, _) = srv.req("GET", "/api/v1/tags", &[("authorization", &auth)], None);
    assert_eq!(st, 401, "unknown-kid Bearer");

    // Bearer downgrade applies on next request (vic viewer -> still RO;
    // otto operator -> viewer loses write immediately)
    let tok = srv.bearer(srv.claims("otto", "viewer"));
    let auth = format!("Bearer {}", tok);
    let (st, _, _) = srv.req(
        "POST",
        "/api/v1/tags",
        &[("authorization", &auth)],
        Some(json!({"name": "Otto2", "slug": "otto-2"})),
    );
    assert_eq!(st, 403, "Bearer role downgrade syncs immediately");

    // logout route clears session and redirects to provider end-session
    let (st, hdrs, _) = srv.login(srv.claims("lou", "viewer"));
    assert_eq!(st, 302);
    let cookie = Server::session_cookie(&hdrs);
    let (st, hdrs, _) = srv.req("GET", "/auth/oidc/logout", &[("cookie", &cookie)], None);
    assert_eq!(st, 302);
    let loc = hdrs.iter().find(|(k, _)| k == "location").map(|(_, v)| v.clone()).unwrap();
    assert_eq!(loc, format!("{}/logout", srv.fake.base));
    let (st, _) = srv.me(&cookie);
    assert_eq!(st, 401, "session deleted on OIDC logout");
}
