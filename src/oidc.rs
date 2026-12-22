//! SSO M6: Molecule OIDC relying party (ES256 only).
//!
//! Config (env, read at serve/router construction; secret never stored
//! or logged): `MOLECULE_OIDC_ISSUER`, `MOLECULE_OIDC_CLIENT_ID`
//! (default `forgesot`), `MOLECULE_OIDC_CLIENT_SECRET`,
//! `MOLECULE_OIDC_REDIRECT_URI`. All of issuer+secret+redirect must be
//! set or OIDC is disabled and local break-glass login is untouched.
//!
//! Role mapping onto existing ForgeSoT RBAC (honest, no new authz model):
//! - `admin`           -> local shadow user with `is_superuser=1`
//!                        (existing superuser bypass), group `sso-admins`.
//! - `l3`              -> group `sso-l3`: view/add/change/delete on every
//!                        non-system entity, view-only on system entities
//!                        (user/group/permission/api_token/changelog/
//!                        journal/attachment/field_provenance/
//!                        webhook_delivery). ForgeSoT has no non-superuser
//!                        "admin" tier, so l3 is data-admin, NOT superuser:
//!                        it cannot manage users/groups/permissions/tokens
//!                        (that would be a privilege-escalation path).
//! - `operator`        -> group `sso-operators`: view everywhere,
//!                        add/change (no delete) on non-system entities.
//! - `viewer`/`l1`/`l2`-> group `sso-viewers`: view everywhere plus the
//!                        read-only flag on the session/Bearer identity,
//!                        so mutations are rejected on every route.
//!
//! Shadow users are provisioned by username with NO local password
//! (`password_hash` NULL) and an `oidc_identity` marker (issuer+subject).
//! Every login / Bearer verification re-syncs role from the token:
//! downgrade replaces superuser flag + group and (on login) revokes all
//! prior sessions, so it takes effect immediately. Unknown/missing role
//! or a disabled claim deactivates the shadow and revokes its sessions.
//! An OIDC username colliding with a local password account (break-glass)
//! or a different subject is refused, never merged/overwritten — with
//! one reserved-name exception: `admin` belongs to the Molecule OIDC
//! shadow superuser, so a legacy local password account named `admin`
//! (any case) is first renamed in place to `breakglass-admin`
//! (`db::migrate_local_admin_to_breakglass`, run on migrate/init/serve
//! and defensively in `sync_user`), preserving its id, password,
//! groups, sessions and tokens. Bootstrap likewise creates
//! `breakglass-admin` when `admin` is requested. If `breakglass-admin`
//! already exists as a different account the rename fails loudly and
//! nothing is merged or deleted.

use crate::auth::AuthUser;
use crate::registry::registry;
use crate::util;
use rusqlite::{params, Connection};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const SKEW_SECS: i64 = 60;
const CACHE_TTL_SECS: i64 = 3600;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Viewer,
    Operator,
    L3,
    Admin,
}

impl Role {
    pub fn parse(s: &str) -> Option<Role> {
        match s.trim().to_ascii_lowercase().as_str() {
            "admin" => Some(Role::Admin),
            "l3" => Some(Role::L3),
            "operator" => Some(Role::Operator),
            "viewer" | "l1" | "l2" => Some(Role::Viewer),
            _ => None,
        }
    }
    pub fn group_name(&self) -> &'static str {
        match self {
            Role::Admin => "sso-admins",
            Role::L3 => "sso-l3",
            Role::Operator => "sso-operators",
            Role::Viewer => "sso-viewers",
        }
    }
    pub fn read_only(&self) -> bool {
        *self == Role::Viewer
    }
}

#[derive(Clone, Debug)]
pub struct Claims {
    pub sub: String,
    pub username: String,
    pub email: Option<String>,
    pub role: Option<Role>,
    pub disabled: bool,
}

#[derive(Clone, Debug)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub end_session_endpoint: Option<String>,
}

pub struct Oidc {
    pub issuer: String,
    pub client_id: String,
    client_secret: String,
    pub redirect_uri: String,
    discovery_cache: Mutex<Option<(i64, Discovery)>>,
    jwks_cache: Mutex<Option<(i64, Value)>>,
}

impl Oidc {
    pub fn new(issuer: &str, client_id: &str, client_secret: &str, redirect_uri: &str) -> Arc<Oidc> {
        Arc::new(Oidc {
            issuer: issuer.trim_end_matches('/').to_string(),
            client_id: client_id.to_string(),
            client_secret: client_secret.to_string(),
            redirect_uri: redirect_uri.to_string(),
            discovery_cache: Mutex::new(None),
            jwks_cache: Mutex::new(None),
        })
    }

    /// From env; None (disabled) unless issuer+secret+redirect all set.
    pub fn from_env() -> Option<Arc<Oidc>> {
        let issuer = std::env::var("MOLECULE_OIDC_ISSUER").ok().filter(|s| !s.trim().is_empty())?;
        let secret = std::env::var("MOLECULE_OIDC_CLIENT_SECRET").ok().filter(|s| !s.is_empty());
        let redirect = std::env::var("MOLECULE_OIDC_REDIRECT_URI").ok().filter(|s| !s.trim().is_empty());
        let (secret, redirect) = match (secret, redirect) {
            (Some(s), Some(r)) => (s, r),
            _ => {
                eprintln!(
                    "WARNING: MOLECULE_OIDC_ISSUER set but MOLECULE_OIDC_CLIENT_SECRET and/or \
                     MOLECULE_OIDC_REDIRECT_URI missing; OIDC login disabled"
                );
                return None;
            }
        };
        let client_id = std::env::var("MOLECULE_OIDC_CLIENT_ID")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "forgesot".to_string());
        Some(Oidc::new(&issuer, &client_id, &secret, &redirect))
    }

    fn agent() -> ureq::Agent {
        ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(10)))
            .http_status_as_error(false)
            .max_redirects(0)
            .build()
            .into()
    }

    fn get_json(url: &str) -> Result<Value, String> {
        let mut resp = Self::agent()
            .get(url)
            .header("accept", "application/json")
            .call()
            .map_err(|e| format!("OIDC fetch {} failed: {}", url, e))?;
        let code = resp.status().as_u16();
        let text = resp.body_mut().read_to_string().unwrap_or_default();
        if !(200..300).contains(&code) {
            return Err(format!("OIDC fetch {} returned HTTP {}", url, code));
        }
        serde_json::from_str(&text).map_err(|e| format!("OIDC fetch {} bad JSON: {}", url, e))
    }

    pub fn discovery(&self) -> Result<Discovery, String> {
        if let Some((at, d)) = &*self.discovery_cache.lock().unwrap() {
            if util::now_unix() - at < CACHE_TTL_SECS {
                return Ok(d.clone());
            }
        }
        let url = format!("{}/.well-known/openid-configuration", self.issuer);
        let v = Self::get_json(&url)?;
        let get = |k: &str| {
            v.get(k)
                .and_then(|x| x.as_str())
                .map(|s| s.to_string())
                .ok_or_else(|| format!("OIDC discovery missing {}", k))
        };
        let d = Discovery {
            issuer: get("issuer")?.trim_end_matches('/').to_string(),
            authorization_endpoint: get("authorization_endpoint")?,
            token_endpoint: get("token_endpoint")?,
            jwks_uri: get("jwks_uri")?,
            end_session_endpoint: v
                .get("end_session_endpoint")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string()),
        };
        if d.issuer != self.issuer {
            return Err(format!(
                "OIDC discovery issuer mismatch: configured {}, discovered {}",
                self.issuer, d.issuer
            ));
        }
        *self.discovery_cache.lock().unwrap() = Some((util::now_unix(), d.clone()));
        Ok(d)
    }

    fn jwks(&self, force_refresh: bool) -> Result<Value, String> {
        if !force_refresh {
            if let Some((at, j)) = &*self.jwks_cache.lock().unwrap() {
                if util::now_unix() - at < CACHE_TTL_SECS {
                    return Ok(j.clone());
                }
            }
        }
        let d = self.discovery()?;
        let j = Self::get_json(&d.jwks_uri)?;
        *self.jwks_cache.lock().unwrap() = Some((util::now_unix(), j.clone()));
        Ok(j)
    }

    /// Authorization-code exchange (client_secret_post + PKCE verifier).
    /// Returns the id_token. Secret/verifier are never logged.
    pub fn exchange_code(&self, code: &str, verifier: &str) -> Result<String, String> {
        let d = self.discovery()?;
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &self.redirect_uri),
            ("client_id", &self.client_id),
            ("client_secret", &self.client_secret),
            ("code_verifier", verifier),
        ]
        .iter()
        .map(|(k, v)| format!("{}={}", k, url_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
        let mut resp = Self::agent()
            .post(&d.token_endpoint)
            .header("content-type", "application/x-www-form-urlencoded")
            .header("accept", "application/json")
            .send(form.as_str())
            .map_err(|e| format!("OIDC token exchange failed: {}", e))?;
        let code_http = resp.status().as_u16();
        let text = resp.body_mut().read_to_string().unwrap_or_default();
        if !(200..300).contains(&code_http) {
            // Do not echo the provider body (may contain hints); status only.
            return Err(format!("OIDC token exchange returned HTTP {}", code_http));
        }
        let v: Value = serde_json::from_str(&text)
            .map_err(|e| format!("OIDC token response bad JSON: {}", e))?;
        v.get("id_token")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| "OIDC token response missing id_token".to_string())
    }

    /// Verify an ES256 JWT (id_token or Bearer access token) against the
    /// issuer JWKS: alg pinned ES256, kid must exist (one forced JWKS
    /// refresh on unknown kid, then reject — covers key rotation and
    /// revoked/unknown kids), signature, iss, aud contains client_id,
    /// exp/nbf with 60s skew, and nonce when `expected_nonce` is given.
    pub fn verify_jwt(&self, token: &str, expected_nonce: Option<&str>) -> Result<Claims, String> {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return Err("not a JWT".into());
        }
        let header: Value = serde_json::from_slice(&b64url_decode(parts[0])?)
            .map_err(|_| "bad JWT header".to_string())?;
        if header.get("alg").and_then(|v| v.as_str()) != Some("ES256") {
            return Err("JWT alg is not ES256".into());
        }
        let kid = header
            .get("kid")
            .and_then(|v| v.as_str())
            .ok_or("JWT missing kid")?
            .to_string();
        let payload: Value = serde_json::from_slice(&b64url_decode(parts[1])?)
            .map_err(|_| "bad JWT payload".to_string())?;
        let sig_bytes = b64url_decode(parts[2])?;
        if sig_bytes.len() != 64 {
            return Err("ES256 signature must be 64 bytes (r||s)".into());
        }
        let signing_input = format!("{}.{}", parts[0], parts[1]);

        let mut verified = false;
        for attempt in 0..2 {
            let jwks = self.jwks(attempt == 1)?;
            let keys = jwks.get("keys").and_then(|k| k.as_array()).cloned().unwrap_or_default();
            let Some(jwk) = keys.iter().find(|k| k.get("kid").and_then(|v| v.as_str()) == Some(&kid))
            else {
                if attempt == 0 {
                    continue; // unknown kid: refresh JWKS once (rotation)
                }
                return Err(format!("unknown/revoked kid '{}'", kid));
            };
            if jwk.get("kty").and_then(|v| v.as_str()) != Some("EC")
                || jwk.get("crv").and_then(|v| v.as_str()) != Some("P-256")
            {
                return Err("JWKS key is not EC P-256".into());
            }
            if let Some(alg) = jwk.get("alg").and_then(|v| v.as_str()) {
                if alg != "ES256" {
                    return Err("JWKS key alg is not ES256".into());
                }
            }
            if let Some(use_) = jwk.get("use").and_then(|v| v.as_str()) {
                if use_ != "sig" {
                    return Err("JWKS key use is not sig".into());
                }
            }
            let x = b64url_decode(jwk.get("x").and_then(|v| v.as_str()).ok_or("JWK missing x")?)?;
            let y = b64url_decode(jwk.get("y").and_then(|v| v.as_str()).ok_or("JWK missing y")?)?;
            if x.len() != 32 || y.len() != 32 {
                return Err("JWK coordinates must be 32 bytes".into());
            }
            let mut sec1 = vec![0x04u8];
            sec1.extend_from_slice(&x);
            sec1.extend_from_slice(&y);
            let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)
                .map_err(|_| "invalid P-256 public key in JWKS".to_string())?;
            let sig = p256::ecdsa::Signature::from_slice(&sig_bytes)
                .map_err(|_| "invalid ES256 signature encoding".to_string())?;
            use p256::ecdsa::signature::Verifier;
            if vk.verify(signing_input.as_bytes(), &sig).is_err() {
                return Err("JWT signature verification failed".into());
            }
            verified = true;
            break;
        }
        if !verified {
            return Err("JWT signature verification failed".into());
        }

        // Claims.
        let iss = payload.get("iss").and_then(|v| v.as_str()).unwrap_or("");
        if iss.trim_end_matches('/') != self.issuer {
            return Err(format!("JWT iss mismatch: {}", iss));
        }
        let aud_ok = match payload.get("aud") {
            Some(Value::String(a)) => a == &self.client_id,
            Some(Value::Array(arr)) => arr.iter().any(|a| a.as_str() == Some(&self.client_id)),
            _ => false,
        };
        if !aud_ok {
            return Err("JWT aud does not contain this client_id".into());
        }
        let now = util::now_unix();
        let exp = payload
            .get("exp")
            .and_then(|v| v.as_i64())
            .ok_or("JWT missing exp")?;
        if now > exp + SKEW_SECS {
            return Err("JWT expired".into());
        }
        if let Some(nbf) = payload.get("nbf").and_then(|v| v.as_i64()) {
            if now + SKEW_SECS < nbf {
                return Err("JWT not yet valid (nbf)".into());
            }
        }
        if let Some(expected) = expected_nonce {
            let nonce = payload.get("nonce").and_then(|v| v.as_str()).unwrap_or("");
            if !util::ct_eq(nonce, expected) {
                return Err("JWT nonce mismatch".into());
            }
        }
        let sub = payload
            .get("sub")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or("JWT missing sub")?
            .to_string();
        let username = ["preferred_username", "username"]
            .iter()
            .find_map(|k| payload.get(k).and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()))
            .unwrap_or(&sub)
            .trim()
            .to_string();
        if username.len() > 128 || username.chars().any(|c| c.is_control()) {
            return Err("JWT username claim invalid".into());
        }
        // Role: `role` / `molecule_role` string or `roles` array; highest
        // recognized role wins. Unknown values are ignored, and if none
        // is recognized the caller denies + deactivates the shadow.
        let mut role: Option<Role> = None;
        let mut consider = |s: &str| {
            if let Some(r) = Role::parse(s) {
                role = Some(role.map(|cur| cur.max(r)).unwrap_or(r));
            }
        };
        for k in ["role", "molecule_role"] {
            if let Some(s) = payload.get(k).and_then(|v| v.as_str()) {
                consider(s);
            }
        }
        if let Some(arr) = payload.get("roles").and_then(|v| v.as_array()) {
            for v in arr {
                if let Some(s) = v.as_str() {
                    consider(s);
                }
            }
        }
        let disabled = payload.get("disabled").and_then(|v| v.as_bool()) == Some(true)
            || payload.get("enabled").and_then(|v| v.as_bool()) == Some(false)
            || payload.get("active").and_then(|v| v.as_bool()) == Some(false)
            || payload.get("is_active").and_then(|v| v.as_bool()) == Some(false);
        Ok(Claims {
            sub,
            username,
            email: payload
                .get("email")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string()),
            role,
            disabled,
        })
    }
}

pub fn b64url_encode(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(T[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(T[n as usize & 63] as char);
        }
    }
    out
}

pub fn b64url_decode(s: &str) -> Result<Vec<u8>, String> {
    let mut vals = Vec::with_capacity(s.len());
    for c in s.trim_end_matches('=').chars() {
        let v = match c {
            'A'..='Z' => c as u8 - b'A',
            'a'..='z' => c as u8 - b'a' + 26,
            '0'..='9' => c as u8 - b'0' + 52,
            '-' => 62,
            '_' => 63,
            _ => return Err("invalid base64url".into()),
        };
        vals.push(v);
    }
    let mut out = Vec::new();
    for chunk in vals.chunks(4) {
        if chunk.len() == 1 {
            return Err("invalid base64url length".into());
        }
        let mut n: u32 = 0;
        for (i, v) in chunk.iter().enumerate() {
            n |= (*v as u32) << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

pub fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

pub fn random_token() -> String {
    b64url_encode(&util::random_bytes(32))
}

pub fn pkce_challenge(verifier: &str) -> String {
    b64url_encode(&Sha256::digest(verifier.as_bytes()))
}

fn ensure_group(conn: &Connection, role: Role) -> Result<String, String> {
    let name = role.group_name();
    if let Ok(id) = conn.query_row("SELECT id FROM \"group\" WHERE name=?1", params![name], |r| {
        r.get::<_, String>(0)
    }) {
        enforce_group_permissions(conn, &id, role)?;
        return Ok(id);
    }
    let id = util::new_uuid();
    let now = util::now_iso();
    conn.execute(
        "INSERT INTO \"group\"(id,created,updated,version,name) VALUES(?1,?2,?2,1,?3)",
        params![id, now, name],
    )
    .map_err(|e| e.to_string())?;
    enforce_group_permissions(conn, &id, role)?;
    Ok(id)
}

/// SSO groups are managed: their permission rows are reset to exactly the
/// mapped actions on every sync (local edits to sso-* groups do not stick;
/// use separate local groups for local users).
fn enforce_group_permissions(conn: &Connection, group_id: &str, role: Role) -> Result<(), String> {
    if role == Role::Admin {
        return Ok(()); // superuser bypass; no permission rows needed
    }
    for e in registry() {
        let actions: Vec<&str> = if e.group == "system" {
            vec!["view"]
        } else {
            match role {
                Role::Viewer => vec!["view"],
                Role::Operator => vec!["view", "add", "change"],
                Role::L3 => vec!["view", "add", "change", "delete"],
                Role::Admin => unreachable!(),
            }
        };
        let actions_json = serde_json::json!(actions).to_string();
        let existing: Option<(String, Option<String>)> = conn
            .query_row(
                "SELECT id, actions FROM permission WHERE group_id=?1 AND entity=?2",
                params![group_id, e.name],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok();
        match existing {
            Some((_pid, Some(cur))) if cur == actions_json => {}
            Some((pid, _)) => {
                conn.execute(
                    "UPDATE permission SET actions=?1, constraints=NULL, updated=?2, version=version+1 WHERE id=?3",
                    params![actions_json, util::now_iso(), pid],
                )
                .map_err(|e| e.to_string())?;
            }
            None => {
                let now = util::now_iso();
                conn.execute(
                    "INSERT INTO permission(id,created,updated,version,group_id,entity,actions,constraints)
                     VALUES(?1,?2,?2,1,?3,?4,?5,NULL)",
                    params![util::new_uuid(), now, group_id, e.name, actions_json],
                )
                .map_err(|e| e.to_string())?;
            }
        }
    }
    Ok(())
}

/// Provision/sync the shadow user from verified claims. `login=true`
/// revokes all prior sessions (downgrade/disable takes effect at once)
/// and stamps last_login. Returns the identity (via set by caller).
pub fn sync_user(
    conn: &Connection,
    issuer: &str,
    claims: &Claims,
    login: bool,
) -> Result<AuthUser, String> {
    // Defensive reserved-name migration before the collision check
    // below: a legacy local password `admin` becomes `breakglass-admin`
    // so Molecule OIDC `admin` provisions its own shadow superuser
    // instead of being refused. A `breakglass-admin` name conflict
    // fails loudly here (never merged/deleted). Every other local
    // password-account collision is still refused below.
    crate::db::migrate_local_admin_to_breakglass(conn)?;
    let identity = format!("{}\n{}", issuer.trim_end_matches('/'), claims.sub);
    let existing: Option<(String, Option<String>, Option<String>)> = conn
        .query_row(
            "SELECT id, password_hash, oidc_identity FROM user WHERE username=?1",
            params![claims.username],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .ok();

    let Some(role) = claims.role.filter(|_| !claims.disabled) else {
        // Disabled in Molecule or no recognized role: deactivate shadow
        // (if it is ours) and revoke sessions, then deny.
        if let Some((uid, _, Some(marker))) = &existing {
            if *marker == identity {
                let _ = conn.execute(
                    "UPDATE user SET is_active=0, is_superuser=0, updated=?1, version=version+1 WHERE id=?2",
                    params![util::now_iso(), uid],
                );
                let _ = conn.execute("DELETE FROM _sessions WHERE user_id=?1", params![uid]);
            }
        }
        return Err(if claims.disabled {
            "account disabled in Molecule".into()
        } else {
            "no recognized Molecule role (admin/l3/operator/viewer/l1/l2)".into()
        });
    };

    if let Some((_, password_hash, marker)) = &existing {
        match marker {
            Some(m) if *m == identity => {}
            Some(_) => {
                return Err(format!(
                    "username '{}' is already bound to a different OIDC subject",
                    claims.username
                ))
            }
            None if password_hash.is_some() => {
                return Err(format!(
                    "username '{}' is a local password account; OIDC login refused \
                     (break-glass accounts are never merged)",
                    claims.username
                ))
            }
            None => {} // password-less pre-provisioned row: adopt + bind
        }
    }

    let group_id = ensure_group(conn, role)?;
    let now = util::now_iso();
    let group_ids = serde_json::json!([group_id]).to_string();
    let uid = match &existing {
        Some((uid, _, _)) => {
            conn.execute(
                "UPDATE user SET email=COALESCE(?1,email), password_hash=NULL, is_active=1,
                 is_superuser=?2, group_ids=?3, oidc_identity=?4, updated=?5, version=version+1
                 WHERE id=?6",
                params![
                    claims.email,
                    (role == Role::Admin) as i64,
                    group_ids,
                    identity,
                    now,
                    uid
                ],
            )
            .map_err(|e| e.to_string())?;
            uid.clone()
        }
        None => {
            let uid = util::new_uuid();
            conn.execute(
                "INSERT INTO user(id,created,updated,version,username,email,password_hash,
                 is_active,is_superuser,group_ids,oidc_identity)
                 VALUES(?1,?2,?2,1,?3,?4,NULL,1,?5,?6,?7)",
                params![
                    uid,
                    now,
                    claims.username,
                    claims.email,
                    (role == Role::Admin) as i64,
                    group_ids,
                    identity
                ],
            )
            .map_err(|e| e.to_string())?;
            uid
        }
    };
    if login {
        // Role sync point: kill every prior session so a downgrade (or a
        // stale read-only flag) cannot outlive this login.
        let _ = conn.execute("DELETE FROM _sessions WHERE user_id=?1", params![uid]);
        let _ = conn.execute(
            "UPDATE user SET last_login=?1 WHERE id=?2",
            params![util::now_iso(), uid],
        );
    }
    Ok(AuthUser {
        id: uid,
        username: claims.username.clone(),
        is_superuser: role == Role::Admin,
        read_only: role.read_only(),
        via: String::new(),
        csrf: None,
        oidc: true,
    })
}
