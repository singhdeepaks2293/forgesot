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
    db_path: String,
}

/// Legacy local password `admin` seeded directly (bootstrap now
/// reserves `admin` for OIDC and creates `breakglass-admin`), with a
/// live session + API token that must survive the rename.
struct LegacyAdmin {
    id: String,
    password_hash: String,
    group_ids: String,
    session_cookie: String,
    api_token: String,
}

fn start() -> Server {
    start_inner(false).0
}

fn start_with_legacy_admin() -> (Server, LegacyAdmin) {
    let (srv, legacy) = start_inner(true);
    (srv, legacy.expect("legacy admin seeded"))
}

fn start_inner(legacy_admin: bool) -> (Server, Option<LegacyAdmin>) {
    let fake = start_fake();
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = format!("/tmp/forgesot-oidc-test-{}-{}.db", std::process::id(), n);
    let _ = std::fs::remove_file(&path);
    let conn = forgesot::init_db(&path).unwrap();
    let legacy = if legacy_admin {
        let admins: String = conn
            .query_row("SELECT id FROM \"group\" WHERE name='admins'", [], |r| r.get(0))
            .unwrap();
        let id = forgesot::util::new_uuid();
        let password_hash = forgesot::util::hash_password("oldadminpass123");
        let group_ids = json!([admins]).to_string();
        conn.execute(
            "INSERT INTO user(id,created,updated,version,username,email,password_hash,\
             is_active,is_superuser,group_ids,oidc_identity) \
             VALUES(?1,?2,?2,1,'admin',NULL,?3,1,1,?4,NULL)",
            rusqlite::params![id, forgesot::util::now_iso(), password_hash, group_ids],
        )
        .unwrap();
        let (session, _csrf) = forgesot::auth::create_session(&conn, &id, false, false);
        let (full, prefix, hash) = forgesot::auth::make_token();
        conn.execute(
            "INSERT INTO api_token(id,created,updated,version,user_id,name,prefix,token_hash,read_only) \
             VALUES(?1,?2,?2,1,?3,'legacy',?4,?5,0)",
            rusqlite::params![
                forgesot::util::new_uuid(),
                forgesot::util::now_iso(),
                id,
                prefix,
                hash
            ],
        )
        .unwrap();
        Some(LegacyAdmin {
            id,
            password_hash,
            group_ids,
            session_cookie: format!("forgesot_session={}", session),
            api_token: full,
        })
    } else {
        forgesot::bootstrap_admin(&conn, "breakglass", "breakglasspass123").unwrap();
        None
    };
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
    (
        Server {
            port,
            fake,
            db_path: path,
        },
        legacy,
    )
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

#[test]
fn oidc_admin_collision_migrates_local_admin_to_breakglass_admin() {
    let (srv, legacy) = start_with_legacy_admin();

    // Before SSO: the legacy local `admin` password login works.
    let (st, _, body) = srv.req(
        "POST",
        "/api/v1/auth/login",
        &[],
        Some(json!({"username": "admin", "password": "oldadminpass123"})),
    );
    assert_eq!(st, 200, "legacy local admin login: {}", body);

    // Molecule OIDC `admin` (role admin) must NOT be refused or merged
    // into the local account: the local account is renamed to
    // `breakglass-admin` and a separate shadow superuser is created.
    let (st, hdrs, body) = srv.login(srv.claims("admin", "admin"));
    assert_eq!(st, 302, "OIDC admin callback: {}", body);
    let cookie = Server::session_cookie(&hdrs);
    let (st, me) = srv.me(&cookie);
    assert_eq!(st, 200, "{}", me);
    assert_eq!(me["user"]["username"], "admin");
    assert_eq!(me["user"]["is_superuser"], true, "admin role maps to superuser");
    assert_eq!(me["user"]["oidc"], true);
    assert_eq!(me["user"]["read_only"], false);
    assert_ne!(
        me["user"]["id"].as_str().unwrap(),
        legacy.id,
        "OIDC shadow must be a separate account from the local break-glass one"
    );

    // Local login now works as breakglass-admin with the SAME password,
    // same account id; local login as `admin` with the old password
    // fails (the shadow has no local password).
    let (st, hdrs, body) = srv.req(
        "POST",
        "/api/v1/auth/login",
        &[],
        Some(json!({"username": "breakglass-admin", "password": "oldadminpass123"})),
    );
    assert_eq!(st, 200, "breakglass-admin local login: {}", body);
    let cookie = Server::session_cookie(&hdrs);
    let (st, me) = srv.me(&cookie);
    assert_eq!(st, 200);
    assert_eq!(me["user"]["username"], "breakglass-admin");
    assert_eq!(me["user"]["id"], legacy.id);
    assert_eq!(me["user"]["is_superuser"], true);
    assert_eq!(me["user"]["oidc"], false);
    let (st, _, _) = srv.req(
        "POST",
        "/api/v1/auth/login",
        &[],
        Some(json!({"username": "admin", "password": "oldadminpass123"})),
    );
    assert_eq!(st, 401, "old password must not log in as OIDC admin");

    // Pre-rename session and API token (keyed by user id) still work
    // and now resolve to breakglass-admin.
    let (st, me) = srv.me(&legacy.session_cookie);
    assert_eq!(st, 200, "pre-rename session preserved: {}", me);
    assert_eq!(me["user"]["username"], "breakglass-admin");
    assert_eq!(me["user"]["id"], legacy.id);
    let auth = format!("Token {}", legacy.api_token);
    let (st, _, body) = srv.req("GET", "/api/v1/auth/me", &[("authorization", &auth)], None);
    assert_eq!(st, 200, "pre-rename API token preserved: {}", body);
    let me: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(me["user"]["username"], "breakglass-admin");
    assert_eq!(me["user"]["id"], legacy.id);

    // DB truth: break-glass row kept id/password_hash/groups and has no
    // OIDC marker; shadow `admin` has no password, is bound to the
    // issuer+subject, superuser, in sso-admins.
    let conn = forgesot::db::open(&srv.db_path).unwrap();
    let (id, hash, groups, marker): (String, Option<String>, Option<String>, Option<String>) =
        conn.query_row(
            "SELECT id, password_hash, group_ids, oidc_identity FROM user \
             WHERE username='breakglass-admin'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(id, legacy.id);
    assert_eq!(hash.as_deref(), Some(legacy.password_hash.as_str()));
    assert_eq!(groups.as_deref(), Some(legacy.group_ids.as_str()));
    assert_eq!(marker, None);
    let (shadow_id, shadow_hash, shadow_marker, shadow_super, shadow_groups): (
        String,
        Option<String>,
        Option<String>,
        i64,
        Option<String>,
    ) = conn
        .query_row(
            "SELECT id, password_hash, oidc_identity, is_superuser, group_ids FROM user \
             WHERE username='admin'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    assert_ne!(shadow_id, legacy.id);
    assert_eq!(shadow_hash, None, "shadow must have no local password");
    assert!(shadow_marker.is_some(), "shadow bound to issuer+subject");
    assert_eq!(shadow_super, 1);
    let sso_admins: String = conn
        .query_row("SELECT id FROM \"group\" WHERE name='sso-admins'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(shadow_groups.as_deref(), Some(json!([sso_admins]).to_string().as_str()));

    // Idempotent: migrating again changes nothing.
    forgesot::db::migrate(&conn).unwrap();
    forgesot::db::migrate(&conn).unwrap();
    let names: Vec<String> = conn
        .prepare("SELECT username FROM user ORDER BY username")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(names, vec!["admin".to_string(), "breakglass-admin".to_string()]);
}

fn temp_db(tag: &str) -> String {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = format!("/tmp/forgesot-oidc-{}-{}-{}.db", tag, std::process::id(), n);
    let _ = std::fs::remove_file(&path);
    path
}

fn seed_local_user(conn: &rusqlite::Connection, username: &str, password: &str) -> String {
    let id = forgesot::util::new_uuid();
    conn.execute(
        "INSERT INTO user(id,created,updated,version,username,password_hash,\
         is_active,is_superuser,oidc_identity) VALUES(?1,?2,?2,1,?3,?4,1,1,NULL)",
        rusqlite::params![
            id,
            forgesot::util::now_iso(),
            username,
            forgesot::util::hash_password(password)
        ],
    )
    .unwrap();
    id
}

#[test]
fn admin_collision_conflict_bootstrap_and_case_insensitive_migration() {
    // Conflict: breakglass-admin already exists as a different account
    // -> migrate and OIDC sync fail loudly, neither account touched.
    let path = temp_db("conflict");
    let conn = forgesot::init_db(&path).unwrap();
    let admin_id = seed_local_user(&conn, "admin", "oldadminpass123");
    let bg_id = seed_local_user(&conn, "breakglass-admin", "otherpass12345");
    let err = forgesot::db::migrate(&conn).unwrap_err();
    assert!(err.contains("breakglass-admin"), "loud conflict: {}", err);
    assert!(err.contains("refusing to merge"), "loud conflict: {}", err);
    let claims = forgesot::oidc::Claims {
        sub: "sub-admin".into(),
        username: "admin".into(),
        email: None,
        role: Some(forgesot::oidc::Role::Admin),
        disabled: false,
    };
    let err = forgesot::oidc::sync_user(&conn, "https://molecule.example", &claims, true)
        .unwrap_err();
    assert!(err.contains("breakglass-admin"), "sync conflict: {}", err);
    let rows: Vec<(String, String)> = conn
        .prepare("SELECT id, username FROM user ORDER BY username")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        rows,
        vec![
            (admin_id.clone(), "admin".to_string()),
            (bg_id, "breakglass-admin".to_string())
        ],
        "conflict must not merge/delete/rename either account"
    );
    // Both local logins still work under their original names.
    assert!(forgesot::auth::login(&conn, "admin", "oldadminpass123").is_some());
    assert!(forgesot::auth::login(&conn, "breakglass-admin", "otherpass12345").is_some());
    drop(conn);

    // Case-insensitive source: local `AdMiN` renames on init_db/migrate
    // (serve path), id preserved, second run is a no-op. An existing
    // OIDC shadow `admin` is never renamed.
    let path = temp_db("case");
    let conn = forgesot::init_db(&path).unwrap();
    let id = seed_local_user(&conn, "AdMiN", "oldadminpass123");
    drop(conn);
    let conn = forgesot::init_db(&path).unwrap();
    let (uid, name): (String, String) = conn
        .query_row("SELECT id, username FROM user", [], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap();
    assert_eq!((uid.as_str(), name.as_str()), (id.as_str(), "breakglass-admin"));
    forgesot::db::migrate(&conn).unwrap();
    assert!(forgesot::auth::login(&conn, "breakglass-admin", "oldadminpass123").is_some());
    assert!(forgesot::auth::login(&conn, "AdMiN", "oldadminpass123").is_none());
    drop(conn);

    let path = temp_db("shadow");
    let conn = forgesot::init_db(&path).unwrap();
    conn.execute(
        "INSERT INTO user(id,created,updated,version,username,password_hash,\
         is_active,is_superuser,oidc_identity) \
         VALUES(?1,?2,?2,1,'admin',NULL,1,1,'https://molecule.example\nsub-admin')",
        rusqlite::params![forgesot::util::new_uuid(), forgesot::util::now_iso()],
    )
    .unwrap();
    forgesot::db::migrate(&conn).unwrap();
    let name: String = conn
        .query_row("SELECT username FROM user", [], |r| r.get(0))
        .unwrap();
    assert_eq!(name, "admin", "OIDC shadow admin must not be renamed");
    drop(conn);

    // Bootstrap reserves `admin`: requesting it (any case) creates
    // breakglass-admin; that name logs in locally, `admin` does not.
    let path = temp_db("bootstrap");
    let conn = forgesot::init_db(&path).unwrap();
    assert!(forgesot::bootstrap_admin(&conn, "Admin", "bootpass12345").unwrap());
    let names: Vec<String> = conn
        .prepare("SELECT username FROM user")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(names, vec!["breakglass-admin".to_string()]);
    assert!(forgesot::auth::login(&conn, "breakglass-admin", "bootpass12345").is_some());
    assert!(forgesot::auth::login(&conn, "admin", "bootpass12345").is_none());
    // Second bootstrap is still a no-op (users exist).
    assert!(!forgesot::bootstrap_admin(&conn, "admin", "bootpass12345").unwrap());
}
