use crate::db;
use crate::registry::entity;
use crate::util;
use axum::http::HeaderMap;
use rusqlite::{params, Connection};
use serde_json::Value;

#[derive(Clone, Debug)]
pub struct AuthUser {
    pub id: String,
    pub username: String,
    pub is_superuser: bool,
    pub read_only: bool,
    pub via: String, // token | session | oidc (Bearer JWT)
    pub csrf: Option<String>,
    pub oidc: bool,
}

fn user_by_id(conn: &Connection, id: &str) -> Option<AuthUser> {
    let e = entity("user")?;
    let row = db::fetch(conn, e, id)?;
    if row.get("is_active").and_then(|v| v.as_bool()) == Some(false) {
        return None;
    }
    Some(AuthUser {
        id: id.to_string(),
        username: row.get("username").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        is_superuser: row.get("is_superuser").and_then(|v| v.as_bool()).unwrap_or(false),
        read_only: false,
        via: String::new(),
        csrf: None,
        oidc: false,
    })
}

pub fn authenticate(conn: &Connection, headers: &HeaderMap) -> Option<AuthUser> {
    // API token: Authorization: Token <t> | Bearer <t>
    if let Some(h) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        let tok = h
            .strip_prefix("Token ")
            .or_else(|| h.strip_prefix("Bearer "))
            .unwrap_or(h)
            .trim();
        if let Some(u) = auth_token(conn, tok) {
            return Some(u);
        }
        return None;
    }
    // GUI session cookie
    if let Some(cookie) = headers.get("cookie").and_then(|v| v.to_str().ok()) {
        for part in cookie.split(';') {
            if let Some(v) = part.trim().strip_prefix("forgesot_session=") {
                let hash = util::sha256_hex(v);
                let row: Option<(String, String, i64, i64, i64)> = conn
                    .query_row(
                        "SELECT user_id, csrf, expires_at, read_only, oidc FROM _sessions WHERE token_hash=?1",
                        params![hash],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                    )
                    .ok();
                if let Some((uid, csrf, exp, read_only, oidc)) = row {
                    if exp > util::now_unix() {
                        if let Some(mut u) = user_by_id(conn, &uid) {
                            u.via = "session".into();
                            u.csrf = Some(csrf);
                            u.read_only = read_only != 0;
                            u.oidc = oidc != 0;
                            return Some(u);
                        }
                    }
                }
            }
        }
    }
    None
}

pub fn auth_token(conn: &Connection, tok: &str) -> Option<AuthUser> {
    // format fst_<prefix>_<secret>
    let parts: Vec<&str> = tok.split('_').collect();
    if parts.len() != 3 || parts[0] != "fst" {
        return None;
    }
    let prefix = format!("fst_{}", parts[1]);
    let hash = util::sha256_hex(tok);
    let row: Option<(String, String, String, i64, Option<String>)> = conn
        .query_row(
            "SELECT id, user_id, token_hash, read_only, expires_at FROM api_token WHERE prefix=?1",
            params![prefix],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .ok();
    let (tid, uid, stored, read_only, expires) = row?;
    if !util::ct_eq(&hash, &stored) {
        return None;
    }
    if let Some(exp) = expires {
        if exp.as_str() < util::now_iso().as_str() {
            return None;
        }
    }
    let mut u = user_by_id(conn, &uid)?;
    u.via = "token".into();
    u.read_only = read_only != 0;
    let _ = conn.execute(
        "UPDATE api_token SET last_used_at=?1 WHERE id=?2",
        params![util::now_iso(), tid],
    );
    Some(u)
}

/// Deny-by-default entity/action grants (8.5). Superuser bypasses.
/// Object-level constraints (M5) are evaluated in crate::rbac; this is
/// the coarse "any grant exists" check.
pub fn can(conn: &Connection, user: &AuthUser, entity_name: &str, action: &str) -> bool {
    !crate::rbac::grants(conn, user, entity_name, action).is_empty()
}

pub fn make_token() -> (String, String, String) {
    // (full token shown once, prefix, sha256 hash stored)
    let prefix = format!("fst_{}", hex::encode(&util::random_bytes(4)));
    let secret = hex::encode(&util::random_bytes(24));
    let full = format!("{}_{}", prefix, secret);
    let hash = util::sha256_hex(&full);
    (full, prefix, hash)
}

pub fn login(
    conn: &Connection,
    username: &str,
    password: &str,
) -> Option<(AuthUser, String, String)> {
    // returns (user, session token, csrf)
    let row: Option<(String, Option<String>)> = conn
        .query_row(
            "SELECT id, password_hash FROM user WHERE username=?1",
            params![username],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .ok();
    let (uid, hash) = row?;
    let hash = hash?;
    if !util::verify_password(password, &hash) {
        return None;
    }
    let user = user_by_id(conn, &uid)?;
    let (session, csrf) = create_session(conn, &uid, false, false);
    let _ = conn.execute(
        "UPDATE user SET last_login=?1 WHERE id=?2",
        params![util::now_iso(), uid],
    );
    let mut u = user;
    u.via = "session".into();
    u.csrf = Some(csrf.clone());
    Some((u, session, csrf))
}

/// Existing session mechanism, shared by local break-glass login and
/// OIDC callback. Returns (session token for the cookie, CSRF token).
pub fn create_session(conn: &Connection, uid: &str, read_only: bool, oidc: bool) -> (String, String) {
    let session = hex::encode(&util::random_bytes(32));
    let csrf = hex::encode(&util::random_bytes(16));
    let _ = conn.execute(
        "INSERT INTO _sessions(token_hash,user_id,csrf,expires_at,read_only,oidc) VALUES(?1,?2,?3,?4,?5,?6)",
        params![
            util::sha256_hex(&session),
            uid,
            csrf,
            util::now_unix() + 12 * 3600,
            read_only as i64,
            oidc as i64
        ],
    );
    (session, csrf)
}

pub fn user_json(u: &AuthUser) -> Value {
    serde_json::json!({
        "id": u.id, "username": u.username,
        "is_superuser": u.is_superuser, "read_only": u.read_only, "via": u.via, "oidc": u.oidc
    })
}
