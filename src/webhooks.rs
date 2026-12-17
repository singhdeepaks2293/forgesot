//! Webhook delivery engine (plan §8.7): enqueue in the mutation
//! transaction, deliver from a background worker in serve mode.
//!
//! Rules that must not regress:
//! - Payloads never contain secret values or secret_ref resolution;
//!   secret-bearing fields are stripped from the snapshot.
//! - The HMAC signing key comes only from the environment
//!   (`FORGESOT_SECRET_<SECRET_REF_NAME_UPPER_SNAKE>`); it is never
//!   stored or logged.
//! - SSRF guard at delivery time: loopback/private/link-local/metadata
//!   targets are blocked unless `--allow-private-webhooks` was passed.
//!   Hostnames are resolved and checked too (residual DNS-rebinding
//!   TOCTOU between check and connect is documented in README).
//! - Bounded queue + bounded retries (max 5 attempts, then `dead`).

use crate::db;
use crate::registry::{entity, Entity};
use crate::util;
use crate::validate::{self, VErr};
use rusqlite::{params, Connection};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, ToSocketAddrs};
use std::time::Duration;

pub const MAX_ATTEMPTS: i64 = 5;
pub const QUEUE_CAP: i64 = 10_000;
/// Entities whose mutations never enqueue webhooks (derived/internal,
/// would recurse or flood).
const EXCLUDED: &[&str] = &["changelog", "journal", "webhook", "webhook_delivery"];

fn event_matches(webhook: &Map<String, Value>, entity_name: &str, event: &str) -> bool {
    if validate::s(webhook, "enabled") == Some("false")
        || webhook.get("enabled").and_then(|v| v.as_bool()) == Some(false)
    {
        return false;
    }
    let cts = validate::arr(webhook, "content_types");
    if !cts.is_empty()
        && !cts.iter().any(|v| {
            let s = v.as_str().unwrap_or("");
            s == entity_name || s == "*"
        })
    {
        return false;
    }
    let events = validate::arr(webhook, "events");
    if events.is_empty() {
        return true;
    }
    let aliases: &[&str] = match event {
        "created" => &["created", "create"],
        "updated" => &["updated", "update"],
        "deleted" => &["deleted", "delete"],
        other => &[other],
    };
    events.iter().any(|v| {
        let s = v.as_str().unwrap_or("");
        s == "*" || aliases.contains(&s)
    })
}

/// Snapshot for the payload: object fields minus anything secret-bearing.
fn snapshot(obj: &Map<String, Value>) -> Value {
    let mut m = Map::new();
    for (k, v) in obj {
        let lk = k.to_ascii_lowercase();
        if lk.contains("secret") || lk.contains("password") || lk.contains("token") {
            continue;
        }
        m.insert(k.clone(), v.clone());
    }
    Value::Object(m)
}

pub fn payload(event: &str, entity_name: &str, obj: &Map<String, Value>) -> Value {
    json!({
        "event": event,
        "object_type": entity_name,
        "object_id": validate::s(obj, "id").unwrap_or(""),
        "timestamp": util::now_iso(),
        "data": snapshot(obj),
    })
}

fn insert_delivery(
    conn: &Connection,
    webhook_id: &str,
    event: &str,
    payload: &Value,
) -> Result<String, VErr> {
    let pending: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM webhook_delivery WHERE status IN ('pending','failed')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);
    if pending >= QUEUE_CAP {
        return Err(VErr::new(503, "webhook delivery queue is full"));
    }
    let id = util::new_uuid();
    let now = util::now_iso();
    conn.execute(
        "INSERT INTO webhook_delivery(id,created,updated,version,webhook_id,event,payload,status,attempts)
         VALUES(?1,?2,?2,1,?3,?4,?5,'pending',0)",
        params![id, now, webhook_id, event, payload.to_string()],
    )
    .map_err(|e| VErr::new(500, format!("webhook enqueue failed: {}", e)))?;
    Ok(id)
}

/// Enqueue deliveries for a mutation. Called inside the mutation
/// transaction (same tx as the object write + changelog). Queue-full
/// drops the delivery rather than failing the user's mutation, but the
/// drop is visible on stderr — never silent in code.
pub fn enqueue(conn: &Connection, e: &Entity, event: &str, obj: &Map<String, Value>) {
    if EXCLUDED.contains(&e.name.as_str()) {
        return;
    }
    let hooks = validate::all_rows(conn, entity("webhook").unwrap());
    if hooks.is_empty() {
        return;
    }
    let payload = payload(event, &e.name, obj);
    for hook in &hooks {
        if !event_matches(hook, &e.name, event) {
            continue;
        }
        let wid = validate::s(hook, "id").unwrap_or("");
        if let Err(err) = insert_delivery(conn, wid, event, &payload) {
            eprintln!("webhook delivery dropped for webhook {}: {}", wid, err.message);
        }
    }
}

/// Explicit test event (POST /webhooks/{id}/test). Works even if the
/// webhook is disabled (explicit operator action); SSRF guard still
/// applies at delivery time.
pub fn enqueue_test(conn: &Connection, webhook: &Map<String, Value>) -> Result<String, VErr> {
    let wid = validate::s(webhook, "id").unwrap_or("");
    let payload = json!({
        "event": "test",
        "object_type": "webhook",
        "object_id": wid,
        "timestamp": util::now_iso(),
        "data": {"name": validate::s(webhook, "name").unwrap_or("")},
    });
    insert_delivery(conn, wid, "test", &payload)
}

// ---------- SSRF guard ----------

pub struct ParsedUrl {
    pub scheme: String,
    pub host: String,
    pub port: u16,
}

pub fn parse_url(url: &str) -> Result<ParsedUrl, String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| "webhook url must be http:// or https://".to_string())?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err("webhook url must be http:// or https://".into());
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        // IPv6 literal [::1]:8080
        let (h, tail) = stripped
            .split_once(']')
            .ok_or_else(|| "invalid IPv6 host in webhook url".to_string())?;
        let port = tail
            .strip_prefix(':')
            .map(|p| p.parse::<u16>().map_err(|_| "invalid port".to_string()))
            .transpose()?;
        (h.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() {
            (
                h.to_string(),
                Some(p.parse::<u16>().map_err(|_| "invalid port".to_string())?),
            )
        } else {
            (authority.to_string(), None)
        }
    } else {
        (authority.to_string(), None)
    };
    if host.is_empty() {
        return Err("webhook url has no host".into());
    }
    let port = port.unwrap_or(if scheme == "https" { 443 } else { 80 });
    Ok(ParsedUrl { scheme, host, port })
}

fn ip_is_private(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || (o[0] == 100 && (64..=127).contains(&o[1])) // CGNAT 100.64/10
                || o[0] == 0
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return ip_is_private(&IpAddr::V4(v4));
            }
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00 // unique local fc00::/7
                || (seg[0] & 0xffc0) == 0xfe80 // link local fe80::/10
        }
    }
}

/// Returns Err(reason) if the URL must not be delivered to.
pub fn ssrf_check(url: &str, allow_private: bool) -> Result<ParsedUrl, String> {
    let parsed = parse_url(url)?;
    let host_l = parsed.host.to_ascii_lowercase();
    // Cloud metadata is blocked unconditionally, even with the flag:
    // there is no legitimate webhook target there.
    if host_l == "metadata.google.internal" || host_l == "metadata.google" {
        return Err("webhook url blocked by SSRF guard (cloud metadata)".into());
    }
    if let Ok(ip) = parsed.host.parse::<IpAddr>() {
        if ip.to_string() == "169.254.169.254" {
            return Err("webhook url blocked by SSRF guard (cloud metadata)".into());
        }
        if ip_is_private(&ip) && !allow_private {
            return Err(format!(
                "webhook url blocked by SSRF guard (private/loopback target {}); pass --allow-private-webhooks to permit",
                ip
            ));
        }
        return Ok(parsed);
    }
    if host_l == "localhost" || host_l.ends_with(".localhost") {
        if !allow_private {
            return Err(
                "webhook url blocked by SSRF guard (localhost); pass --allow-private-webhooks to permit"
                    .into(),
            );
        }
        return Ok(parsed);
    }
    if !allow_private {
        // Resolve and check every answer; a public name pointing at a
        // private address is still SSRF.
        match (parsed.host.as_str(), parsed.port).to_socket_addrs() {
            Ok(addrs) => {
                for addr in addrs {
                    if ip_is_private(&addr.ip()) {
                        return Err(format!(
                            "webhook url blocked by SSRF guard ({} resolves to private {})",
                            parsed.host,
                            addr.ip()
                        ));
                    }
                }
            }
            Err(_) => {
                // Unresolvable now; delivery attempt will fail and retry.
            }
        }
    }
    Ok(parsed)
}

// ---------- HMAC-SHA256 (manual, sha2 only) ----------

pub fn hmac_sha256_hex(key: &[u8], msg: &[u8]) -> String {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        block[..32].copy_from_slice(&digest);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let ipad: Vec<u8> = block.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = block.iter().map(|b| b ^ 0x5c).collect();
    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(inner_hash);
    hex::encode(outer.finalize())
}

fn signing_key(conn: &Connection, webhook: &Map<String, Value>) -> Option<String> {
    let ref_id = validate::s(webhook, "secret_ref_id")?;
    let secret_ref = db::fetch(conn, entity("secret_ref").unwrap(), ref_id)?;
    let name = validate::s(&secret_ref, "name")?;
    let upper_snake: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    std::env::var(format!("FORGESOT_SECRET_{}", upper_snake)).ok()
}

// ---------- delivery ----------

fn backoff_secs(attempts: i64) -> i64 {
    let base: i64 = std::env::var("FORGESOT_WEBHOOK_RETRY_BASE_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2);
    if base <= 0 {
        return 0;
    }
    // attempts=1 -> base, 2 -> 4*base, 3 -> 9*base, 4 -> 16*base (capped)
    (attempts * attempts * base).min(3600)
}

struct Job {
    delivery: Map<String, Value>,
    webhook: Map<String, Value>,
    signing_key: Option<String>,
}

fn claim_due(conn: &Connection, limit: usize) -> Vec<Job> {
    let now = util::now_iso();
    let deliveries: Vec<Map<String, Value>> =
        validate::all_rows(conn, entity("webhook_delivery").unwrap())
            .into_iter()
            .filter(|d| {
                let status = validate::s(d, "status").unwrap_or("");
                if status != "pending" && status != "failed" {
                    return false;
                }
                if d.get("attempts").and_then(|v| v.as_i64()).unwrap_or(0) >= MAX_ATTEMPTS {
                    return false;
                }
                match validate::s(d, "next_retry") {
                    None => true,
                    Some(t) => t <= now.as_str(),
                }
            })
            .take(limit)
            .collect();
    let mut jobs = vec![];
    for delivery in deliveries {
        let Some(wid) = validate::s(&delivery, "webhook_id") else {
            continue;
        };
        let Some(webhook) = db::fetch(conn, entity("webhook").unwrap(), wid) else {
            continue;
        };
        let key = signing_key(conn, &webhook);
        jobs.push(Job { delivery, webhook, signing_key: key });
    }
    jobs
}

fn record_result(
    conn: &Connection,
    delivery_id: &str,
    attempts: i64,
    status: &str,
    response_code: Option<i64>,
    next_retry: Option<String>,
) {
    let _ = conn.execute(
        "UPDATE webhook_delivery SET status=?1, attempts=?2, response_code=?3, next_retry=?4, updated=?5, version=version+1 WHERE id=?6",
        params![status, attempts, response_code, next_retry, util::now_iso(), delivery_id],
    );
}

/// Attempt one delivery. Returns (status, response_code).
fn attempt(job: &Job, allow_private: bool) -> (String, Option<i64>, bool) {
    // (status, response_code, permanent)
    let url = validate::s(&job.webhook, "url").unwrap_or("").to_string();
    if let Err(reason) = ssrf_check(&url, allow_private) {
        eprintln!("webhook delivery blocked: {}", reason);
        return ("dead".into(), None, true);
    }
    let payload = job
        .delivery
        .get("payload")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let event = validate::s(&job.delivery, "event").unwrap_or("").to_string();
    let delivery_id = validate::s(&job.delivery, "id").unwrap_or("").to_string();
    let body = match validate::s(&job.webhook, "body_template") {
        Some(t) if !t.trim().is_empty() => t
            .replace("{{event}}", &event)
            .replace(
                "{{object_type}}",
                payload.get("object_type").and_then(|v| v.as_str()).unwrap_or(""),
            )
            .replace(
                "{{object_id}}",
                payload.get("object_id").and_then(|v| v.as_str()).unwrap_or(""),
            )
            .replace("{{data}}", &payload.get("data").cloned().unwrap_or(json!({})).to_string()),
        _ => payload.to_string(),
    };
    let method = validate::s(&job.webhook, "method").unwrap_or("POST").to_string();
    let ssl_verify = job
        .webhook
        .get("ssl_verify")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let mut config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .http_status_as_error(false)
        .max_redirects(0);
    if !ssl_verify {
        config = config.tls_config(
            ureq::tls::TlsConfig::builder()
                .disable_verification(true)
                .build(),
        );
    }
    let agent: ureq::Agent = config.build().into();
    let mut req = match method.as_str() {
        "PUT" => agent.put(&url),
        "PATCH" => agent.patch(&url),
        _ => agent.post(&url),
    };
    req = req
        .header("content-type", "application/json")
        .header("x-forgesot-event", &event)
        .header("x-forgesot-delivery", &delivery_id);
    if let Some(headers) = job.webhook.get("headers").and_then(|v| v.as_object()) {
        for (k, v) in headers {
            if let Some(vs) = v.as_str() {
                // never let stored headers override our delivery headers
                let lk = k.to_ascii_lowercase();
                if lk.starts_with("x-forgesot-") || lk == "content-type" || lk == "host" {
                    continue;
                }
                req = req.header(k, vs);
            }
        }
    }
    if let Some(key) = &job.signing_key {
        let sig = hmac_sha256_hex(key.as_bytes(), body.as_bytes());
        req = req.header("x-forgesot-signature", &format!("sha256={}", sig));
    }
    match req.send(body.as_str()) {
        Ok(mut resp) => {
            let code = resp.status().as_u16() as i64;
            let _ = resp.body_mut().read_to_string();
            if (200..300).contains(&code) {
                ("delivered".into(), Some(code), false)
            } else {
                ("failed".into(), Some(code), false)
            }
        }
        Err(e) => {
            eprintln!("webhook delivery to {} failed: {}", url, e);
            ("failed".into(), None, false)
        }
    }
}

/// One worker pass: claim due deliveries under the DB lock, deliver
/// without holding it, record results under the lock.
pub fn deliver_due(state: &crate::api::AppState) -> usize {
    let jobs = {
        let conn = state.conn.lock().unwrap();
        claim_due(&conn, 20)
    };
    let n = jobs.len();
    for job in &jobs {
        let delivery_id = validate::s(&job.delivery, "id").unwrap_or("").to_string();
        let attempts = job.delivery.get("attempts").and_then(|v| v.as_i64()).unwrap_or(0) + 1;
        let (status, code, permanent) = attempt(job, state.allow_private_webhooks);
        let (final_status, next_retry) = if status == "delivered" {
            ("delivered".to_string(), None)
        } else if permanent || attempts >= MAX_ATTEMPTS {
            ("dead".to_string(), None)
        } else {
            (
                "failed".to_string(),
                Some(util::iso8601(util::now_unix() + backoff_secs(attempts))),
            )
        };
        let conn = state.conn.lock().unwrap();
        record_result(&conn, &delivery_id, attempts, &final_status, code, next_retry);
    }
    n
}

/// Background worker thread (serve mode). Holds only a Weak reference
/// so test servers shut down cleanly with their state.
pub fn spawn_worker(state: std::sync::Weak<crate::api::AppState>) {
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_millis(250));
        let Some(state) = state.upgrade() else {
            return;
        };
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            deliver_due(&state);
        }));
    });
}
