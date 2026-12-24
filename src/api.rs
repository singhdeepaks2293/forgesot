use crate::auth::{self, AuthUser};
use crate::db;
use crate::ipam;
use crate::registry::{by_plural, entity, registry, Entity};
use crate::util;
use crate::validate::{self, VErr};
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::response::Response;
use axum::Router;
use rusqlite::{params, Connection};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

pub struct AppState {
    pub conn: Mutex<Connection>,
    pub gui: bool,
    pub allow_private_webhooks: bool,
    pub login_failures: Mutex<HashMap<String, Vec<i64>>>,
    pub oidc: Option<Arc<crate::oidc::Oidc>>,
    /// Pending authorization-code flows: state -> (nonce, PKCE verifier, expiry).
    pub oidc_pending: Mutex<HashMap<String, (String, String, i64)>>,
}

pub fn router(conn: Connection, gui: bool) -> Router {
    router_with_options(conn, gui, false)
}

pub fn router_with_options(conn: Connection, gui: bool, allow_private_webhooks: bool) -> Router {
    router_with_oidc(conn, gui, allow_private_webhooks, crate::oidc::Oidc::from_env())
}

pub fn router_with_oidc(
    conn: Connection,
    gui: bool,
    allow_private_webhooks: bool,
    oidc: Option<Arc<crate::oidc::Oidc>>,
) -> Router {
    let state = Arc::new(AppState {
        conn: Mutex::new(conn),
        gui,
        allow_private_webhooks,
        login_failures: Mutex::new(HashMap::new()),
        oidc,
        oidc_pending: Mutex::new(HashMap::new()),
    });
    // webhook delivery worker (serve mode; Weak ref so it exits with state)
    crate::webhooks::spawn_worker(Arc::downgrade(&state));
    Router::new().fallback(dispatch).with_state(state)
}

fn resp(status: u16, body: Value) -> Response {
    Response::builder()
        .status(StatusCode::from_u16(status).unwrap())
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}
fn err_resp(status: u16, code: &str, message: &str) -> Response {
    resp(status, json!({"error": {"code": code, "message": message, "fields": {}}}))
}
fn verr_resp(e: &VErr) -> Response {
    resp(
        e.status,
        json!({"error": {"code": "validation", "message": e.message, "fields": e.fields}}),
    )
}

pub fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                if let Ok(n) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                    out.push(n);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}
fn parse_query(q: &str) -> Vec<(String, String)> {
    q.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| match p.split_once('=') {
            Some((k, v)) => (url_decode(k), url_decode(v)),
            None => (url_decode(p), String::new()),
        })
        .collect()
}
fn qget<'a>(q: &'a [(String, String)], k: &str) -> Option<&'a str> {
    q.iter().find(|(a, _)| a == k).map(|(_, v)| v.as_str())
}

// ---------- core store (shared by API + CLI import) ----------

pub fn prepare(
    e: &Entity,
    input: &Map<String, Value>,
    existing: Option<&Map<String, Value>>,
    allow_import_only: bool,
) -> Result<Map<String, Value>, VErr> {
    let mut obj: Map<String, Value> = existing.cloned().unwrap_or_default();
    for (k, v) in input {
        if allow_import_only && k == "id" {
            continue; // preserved below
        }
        if k.starts_with('_') {
            continue; // internal flags (_reconcile etc.) handled by caller
        }
        let Some(f) = e.field(k) else {
            return Err(VErr::new(422, format!("unknown field '{}' for {}", k, e.name))
                .field(k, "unknown field"));
        };
        let writable = f.mutability == "writable"
            || (f.mutability == "import-only" && (allow_import_only || (e.name == "user" && k == "password")));
        if !writable {
            return Err(VErr::new(
                422,
                format!("field '{}' is {} and cannot be written", k, f.mutability),
            )
            .field(k, "not writable"));
        }
        obj.insert(k.clone(), v.clone());
    }
    if existing.is_none() {
        for f in &e.fields {
            if !obj.contains_key(&f.name) {
                if let Some(d) = &f.default {
                    let d = if f.ty == "enum" && d.is_number() {
                        json!(d.to_string())
                    } else {
                        d.clone()
                    };
                    obj.insert(f.name.clone(), d);
                }
            }
        }
        // import may supply id, but only in the safe ID charset
        // (stored-XSS via quote/angle-bearing CSV/JSON import IDs)
        if allow_import_only {
            if let Some(idv) = input.get("id") {
                let Some(id) = idv.as_str() else {
                    return Err(VErr::new(422, "id must be a string").field("id", "must be a string"));
                };
                validate::check_object_id(id)?;
                obj.insert("id".into(), json!(id));
            }
        }
        obj.entry("id".to_string()).or_insert_with(|| json!(util::new_uuid()));
        obj.insert("created".into(), json!(util::now_iso()));
        obj.insert("version".into(), json!(1));
    }
    obj.insert("updated".into(), json!(util::now_iso()));
    Ok(obj)
}

fn sql_val_field(f: &crate::registry::Field, v: &Value) -> rusqlite::types::Value {
    // JSON-typed columns store JSON text: a scalar string/bool/number
    // value must be JSON-encoded, not stored raw (CHECK json_valid and
    // round-trip type both depend on it).
    if matches!(f.ty.as_str(), "json" | "strings" | "ints" | "fklist") && !v.is_null() {
        return rusqlite::types::Value::Text(v.to_string());
    }
    sql_val(v)
}
fn sql_val(v: &Value) -> rusqlite::types::Value {
    match v {
        Value::Null => rusqlite::types::Value::Null,
        Value::Bool(b) => rusqlite::types::Value::Integer(*b as i64),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                rusqlite::types::Value::Integer(i)
            } else {
                rusqlite::types::Value::Real(n.as_f64().unwrap_or(0.0))
            }
        }
        Value::String(s) => rusqlite::types::Value::Text(s.clone()),
        other => rusqlite::types::Value::Text(other.to_string()),
    }
}

fn hidden_values(e: &Entity, obj: &Map<String, Value>) -> Vec<(String, rusqlite::types::Value)> {
    let mut out: Vec<(String, rusqlite::types::Value)> = vec![];
    let scope = validate::s(obj, "vrf_id").unwrap_or("global").to_string();
    match e.name.as_str() {
        "prefix" | "aggregate" => {
            if let Some(net) = validate::s(obj, "prefix").and_then(ipam::parse_cidr) {
                out.push(("_family".into(), sql_val(&json!(net.family))));
                out.push(("_bytes".into(), rusqlite::types::Value::Blob(net.bytes())));
                out.push(("_plen".into(), sql_val(&json!(net.prefixlen))));
            }
            if e.name == "prefix" {
                out.push(("_vrf_scope".into(), sql_val(&json!(scope))));
            }
        }
        "ip_address" => {
            if let Some(net) = validate::s(obj, "address").and_then(ipam::parse_cidr) {
                out.push(("_family".into(), sql_val(&json!(net.family))));
                out.push(("_bytes".into(), rusqlite::types::Value::Blob(net.bytes())));
                out.push(("_plen".into(), sql_val(&json!(net.prefixlen))));
            }
            out.push(("_vrf_scope".into(), sql_val(&json!(scope))));
        }
        "ip_range" => {
            if let (Some((fam, a)), Some((_, b))) = (
                validate::s(obj, "start_address").and_then(ipam::parse_ip),
                validate::s(obj, "end_address").and_then(ipam::parse_ip),
            ) {
                let mk = |addr: u128| {
                    rusqlite::types::Value::Blob(
                        ipam::Net { family: fam, addr, prefixlen: 0 }.bytes(),
                    )
                };
                out.push(("_family".into(), sql_val(&json!(fam))));
                out.push(("_start".into(), mk(a)));
                out.push(("_end".into(), mk(b)));
            }
            out.push(("_vrf_scope".into(), sql_val(&json!(scope))));
        }
        _ => {}
    }
    out
}

fn changelog(
    conn: &Connection,
    e: &Entity,
    obj: &Map<String, Value>,
    action: &str,
    user_id: Option<&str>,
    request_id: &str,
    pre: Option<&Map<String, Value>>,
) {
    if e.name == "changelog" {
        return;
    }
    let post: Value = if action == "delete" {
        Value::Null
    } else if let Some(pre) = pre {
        let mut diff = Map::new();
        for (k, v) in obj {
            if pre.get(k) != Some(v) {
                diff.insert(k.clone(), v.clone());
            }
        }
        Value::Object(diff)
    } else {
        Value::Object(obj.clone())
    };
    let pre_v: Value = match (action, pre) {
        ("create", _) => Value::Null,
        (_, Some(p)) => {
            let mut diff = Map::new();
            for (k, v) in p {
                if obj.get(k) != Some(v) {
                    diff.insert(k.clone(), v.clone());
                }
            }
            if action == "delete" {
                Value::Object(p.clone())
            } else {
                Value::Object(diff)
            }
        }
        _ => Value::Null,
    };
    let _ = conn.execute(
        "INSERT INTO changelog(id,created,updated,version,object_type,object_id,object_label,action,user_id,request_id,prechange,postchange)
         VALUES(?1,?2,?2,1,?3,?4,?5,?6,?7,?8,?9,?10)",
        params![
            util::new_uuid(),
            util::now_iso(),
            e.name,
            validate::s(obj, "id").unwrap_or(""),
            db::label_of(obj),
            action,
            user_id,
            request_id,
            if pre_v.is_null() { None } else { Some(pre_v.to_string()) },
            if post.is_null() { None } else { Some(post.to_string()) },
        ],
    );
}

/// Recompute prefix parent_id/depth materialization (8.3).
pub fn recompute_prefix_hierarchy(conn: &Connection) {
    let e = entity("prefix").unwrap();
    let rows = validate::all_rows(conn, e);
    let nets: Vec<(String, ipam::Net, String, String)> = rows
        .iter()
        .filter_map(|r| {
            let net = validate::s(r, "prefix").and_then(ipam::parse_cidr)?;
            Some((
                validate::s(r, "id")?.to_string(),
                net,
                validate::s(r, "namespace_id").unwrap_or("").to_string(),
                validate::s(r, "vrf_id").unwrap_or("global").to_string(),
            ))
        })
        .collect();
    for (id, net, ns, vrf) in &nets {
        let mut best: Option<&(String, ipam::Net, String, String)> = None;
        for cand in &nets {
            if cand.0 == *id || &cand.2 != ns || &cand.3 != vrf {
                continue;
            }
            if cand.1.prefixlen < net.prefixlen && cand.1.contains(net) {
                if best.map(|b| cand.1.prefixlen > b.1.prefixlen).unwrap_or(true) {
                    best = Some(cand);
                }
            }
        }
        // depth = number of ancestors
        let mut depth = 0i64;
        let mut cur = best;
        let mut guard = 0;
        while let Some(c) = cur {
            depth += 1;
            guard += 1;
            if guard > 200 {
                break;
            }
            cur = nets
                .iter()
                .filter(|x| {
                    x.0 != c.0 && &x.2 == ns && &x.3 == vrf
                        && x.1.prefixlen < c.1.prefixlen && x.1.contains(&c.1)
                })
                .max_by_key(|x| x.1.prefixlen);
        }
        let _ = conn.execute(
            "UPDATE prefix SET parent_id=?1, depth=?2 WHERE id=?3",
            params![best.map(|b| b.0.clone()), depth, id],
        );
    }
}

pub fn insert_object(
    conn: &Connection,
    e: &Entity,
    obj: &mut Map<String, Value>,
    user_id: Option<&str>,
    request_id: &str,
) -> Result<Option<String>, VErr> {
    // fill read-only derived IPAM fields before validation output
    if e.name == "prefix" || e.name == "ip_address" {
        let key = if e.name == "prefix" { "prefix" } else { "address" };
        if let Some(net) = validate::s(obj, key).and_then(ipam::parse_cidr) {
            obj.insert("family".into(), json!(net.family));
            obj.insert("prefix_length".into(), json!(net.prefixlen));
            // canonical text
            obj.insert(key.into(), json!(net.text()));
        }
        if e.name == "prefix" {
            obj.insert("depth".into(), json!(0));
        }
    }
    // Central create-path ID check: every insert (REST, bulk, CSV/JSON
    // import, template instantiation) carries a safe-charset ID.
    // Updates deliberately do not re-check, so a legacy row stays
    // editable/deletable; the GUI escapes it in attributes regardless.
    match validate::s(obj, "id") {
        Some(id) => validate::check_object_id(id)?,
        None => return Err(VErr::new(422, "id is required").field("id", "required")),
    }
    validate::validate(conn, e, obj, None)?;
    let mut cols: Vec<String> = vec![];
    let mut vals: Vec<rusqlite::types::Value> = vec![];
    for f in &e.fields {
        if db::is_virtual(e, f) {
            continue;
        }
        cols.push(format!("\"{}\"", f.name));
        vals.push(sql_val_field(f, obj.get(&f.name).unwrap_or(&Value::Null)));
    }
    let mut token_once = None;
    for (n, v) in hidden_values(e, obj) {
        cols.push(format!("\"{}\"", n));
        vals.push(v);
    }
    if e.name == "user" {
        let hash = validate::s(obj, "password").map(util::hash_password);
        cols.push("\"password_hash\"".into());
        vals.push(match hash {
            Some(h) => rusqlite::types::Value::Text(h),
            None => rusqlite::types::Value::Null,
        });
    }
    if e.name == "api_token" {
        let (full, prefix, hash) = auth::make_token();
        // rewrite prefix column value
        if let Some(idx) = cols.iter().position(|c| c == "\"prefix\"") {
            vals[idx] = rusqlite::types::Value::Text(prefix.clone());
        }
        obj.insert("prefix".into(), json!(prefix));
        cols.push("\"token_hash\"".into());
        vals.push(rusqlite::types::Value::Text(hash));
        token_once = Some(full);
    }
    let ph: Vec<String> = (1..=vals.len()).map(|i| format!("?{}", i)).collect();
    let sql = format!(
        "INSERT INTO \"{}\"({}) VALUES({})",
        e.name,
        cols.join(","),
        ph.join(",")
    );
    conn.execute(&sql, rusqlite::params_from_iter(vals.iter()))
        .map_err(|err| VErr::new(409, format!("insert failed: {}", err)))?;
    if e.name == "prefix" {
        recompute_prefix_hierarchy(conn);
        if let Some(fresh) = db::fetch(conn, e, validate::s(obj, "id").unwrap_or("")) {
            *obj = fresh;
        }
    }
    let mut clean = obj.clone();
    clean.remove("password");
    changelog(conn, e, &clean, "create", user_id, request_id, None);
    crate::webhooks::enqueue(conn, e, "created", &clean);
    Ok(token_once)
}

pub fn update_object(
    conn: &Connection,
    e: &Entity,
    id: &str,
    patch: &Map<String, Value>,
    user_id: Option<&str>,
    request_id: &str,
    reconcile: bool,
    force: bool,
) -> Result<Map<String, Value>, VErr> {
    let existing = db::fetch(conn, e, id)
        .ok_or_else(|| VErr::new(404, format!("{} {} not found", e.name, id)))?;
    // provenance reconcile rule (8.6/9.2)
    if reconcile && !force {
        let provs = validate::all_rows(conn, entity("field_provenance").unwrap());
        let mut conflicts = Map::new();
        for p in &provs {
            if validate::s(p, "object_type") == Some(e.name.as_str())
                && validate::s(p, "object_id") == Some(id)
                && validate::s(p, "authority") == Some("local")
            {
                let fname = validate::s(p, "field_name").unwrap_or("");
                if let Some(newv) = patch.get(fname) {
                    if existing.get(fname) != Some(newv) {
                        conflicts.insert(
                            fname.into(),
                            json!({"local": existing.get(fname), "incoming": newv}),
                        );
                    }
                }
            }
        }
        if !conflicts.is_empty() {
            let mut err = VErr::new(
                409,
                "reconcile would overwrite locally-authoritative field(s); use force=true to override (audited)",
            );
            err.fields = conflicts;
            return Err(err);
        }
    }
    let mut obj = prepare(e, patch, Some(&existing), false)?;
    if e.name == "prefix" || e.name == "ip_address" {
        let key = if e.name == "prefix" { "prefix" } else { "address" };
        if let Some(net) = validate::s(&obj, key).and_then(ipam::parse_cidr) {
            obj.insert("family".into(), json!(net.family));
            obj.insert("prefix_length".into(), json!(net.prefixlen));
            obj.insert(key.into(), json!(net.text()));
        }
    }
    validate::validate(conn, e, &obj, Some(id))?;
    let new_version = existing.get("version").and_then(|v| v.as_i64()).unwrap_or(1) + 1;
    obj.insert("version".into(), json!(new_version));
    let mut sets: Vec<String> = vec![];
    let mut vals: Vec<rusqlite::types::Value> = vec![];
    for f in &e.fields {
        if db::is_virtual(e, f) || f.name == "id" || f.name == "created" {
            continue;
        }
        if e.name == "prefix" && (f.name == "parent_id" || f.name == "depth") {
            continue; // recomputed below
        }
        sets.push(format!("\"{}\"=?{}", f.name, vals.len() + 1));
        vals.push(sql_val_field(f, obj.get(&f.name).unwrap_or(&Value::Null)));
    }
    for (n, v) in hidden_values(e, &obj) {
        sets.push(format!("\"{}\"=?{}", n, vals.len() + 1));
        vals.push(v);
    }
    if e.name == "user" {
        if let Some(pw) = validate::s(&obj, "password") {
            sets.push(format!("\"password_hash\"=?{}", vals.len() + 1));
            vals.push(rusqlite::types::Value::Text(util::hash_password(pw)));
        }
    }
    let sql = format!(
        "UPDATE \"{}\" SET {} WHERE id=?{}",
        e.name,
        sets.join(","),
        vals.len() + 1
    );
    vals.push(rusqlite::types::Value::Text(id.to_string()));
    conn.execute(&sql, rusqlite::params_from_iter(vals.iter()))
        .map_err(|err| VErr::new(409, format!("update failed: {}", err)))?;
    if e.name == "user"
        && (validate::s(patch, "password").is_some()
            || patch.get("is_active").and_then(|v| v.as_bool()) == Some(false))
    {
        // Password change (or deactivation) revokes every existing
        // session for that user, in the same transaction: a stolen /
        // stale session must not outlive the credential it was minted
        // under. API tokens are deliberately not revoked here.
        let _ = conn.execute("DELETE FROM _sessions WHERE user_id=?1", params![id]);
    }
    if e.name == "prefix" {
        recompute_prefix_hierarchy(conn);
    }
    // local edits flip provenance authority to local (9.2); forced reconcile audited
    let provs = validate::all_rows(conn, entity("field_provenance").unwrap());
    for p in &provs {
        if validate::s(p, "object_type") == Some(e.name.as_str())
            && validate::s(p, "object_id") == Some(id)
        {
            let fname = validate::s(p, "field_name").unwrap_or("");
            if patch.contains_key(fname) && !reconcile {
                let _ = conn.execute(
                    "UPDATE field_provenance SET authority='local', updated_by=?1, updated=?2 WHERE id=?3",
                    params![user_id, util::now_iso(), validate::s(p, "id").unwrap_or("")],
                );
            }
        }
    }
    let fresh = db::fetch(conn, e, id).unwrap_or(obj);
    let mut clean = fresh.clone();
    clean.remove("password");
    let action = if reconcile && force { "update (forced reconcile)" } else { "update" };
    changelog(conn, e, &clean, action, user_id, request_id, Some(&existing));
    crate::webhooks::enqueue(conn, e, "updated", &clean);
    Ok(fresh)
}

pub fn delete_object(
    conn: &Connection,
    e: &Entity,
    id: &str,
    user_id: Option<&str>,
    request_id: &str,
) -> Result<Map<String, Value>, VErr> {
    let existing = db::fetch(conn, e, id)
        .ok_or_else(|| VErr::new(404, format!("{} {} not found", e.name, id)))?;
    validate::check_delete(conn, e, id)?;
    // provenance cascades on object delete (9.2)
    let _ = conn.execute(
        "DELETE FROM field_provenance WHERE object_type=?1 AND object_id=?2",
        params![e.name, id],
    );
    if e.name == "prefix" {
        // promote children: detach, hierarchy recompute re-parents them
        let _ = conn.execute("UPDATE prefix SET parent_id=NULL WHERE parent_id=?1", params![id]);
    }
    conn.execute(&format!("DELETE FROM \"{}\" WHERE id=?1", e.name), params![id])
        .map_err(|err| VErr::new(409, format!("delete blocked: {}", err)))?;
    if e.name == "prefix" {
        recompute_prefix_hierarchy(conn); // child promotion
    }
    changelog(conn, e, &existing, "delete", user_id, request_id, Some(&existing));
    crate::webhooks::enqueue(conn, e, "deleted", &existing);
    Ok(existing)
}

// ---------- presentation ----------

pub fn prefix_utilization(conn: &Connection, obj: &Map<String, Value>) -> f64 {
    let Some(net) = validate::s(obj, "prefix").and_then(ipam::parse_cidr) else {
        return 0.0;
    };
    if validate::b(obj, "mark_utilized") {
        return 100.0;
    }
    let total = net.size_f64();
    if total <= 0.0 {
        return 0.0;
    }
    let id = validate::s(obj, "id").unwrap_or("");
    let children = validate::rows_where(conn, entity("prefix").unwrap(), "parent_id", id);
    let child_nets: Vec<ipam::Net> = children
        .iter()
        .filter_map(|c| validate::s(c, "prefix").and_then(ipam::parse_cidr))
        .collect();
    let mut used: f64 = child_nets.iter().map(|n| n.size_f64()).sum();
    // direct IPs in range, via _bytes index; exclude those in child prefixes
    let lo = net.bytes();
    let hi_net = ipam::Net {
        family: net.family,
        addr: net.addr + ((1u128 << (net.bits() - net.prefixlen).min(127)) - 1).min(u128::MAX - net.addr),
        prefixlen: net.prefixlen,
    };
    let hi = if net.prefixlen == 0 {
        vec![0xffu8; lo.len()]
    } else {
        hi_net.bytes()
    };
    let ips: Vec<Vec<u8>> = match conn.prepare(
        "SELECT _bytes FROM ip_address WHERE namespace_id=?1 AND _vrf_scope=?2 AND _family=?3 AND _bytes>=?4 AND _bytes<=?5",
    ) {
        Ok(mut stmt) => stmt
            .query_map(
                params![
                    validate::s(obj, "namespace_id").unwrap_or(""),
                    validate::s(obj, "vrf_id").unwrap_or("global"),
                    net.family,
                    lo,
                    hi
                ],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .map(|it| it.filter_map(|r| r.ok()).collect())
            .unwrap_or_default(),
        Err(_) => vec![],
    };
    for b in &ips {
        let mut addr: u128 = 0;
        for byte in b {
            addr = (addr << 8) | *byte as u128;
        }
        if !child_nets.iter().any(|c| c.contains_addr(net.family, addr)) {
            used += 1.0;
        }
    }
    ((used / total) * 10000.0).round() / 100.0
}

fn present(conn: &Connection, e: &Entity, obj: &Map<String, Value>, brief: bool, nested: bool) -> Value {
    let mut o = obj.clone();
    o.remove("password");
    if e.name == "prefix" {
        o.insert("utilization".into(), json!(prefix_utilization(conn, obj)));
    }
    if e.name == "power_feed" {
        let v = obj.get("voltage").and_then(|x| x.as_f64());
        let a = obj.get("amperage").and_then(|x| x.as_f64());
        let mu = obj.get("max_utilization").and_then(|x| x.as_f64()).unwrap_or(80.0);
        o.insert(
            "available_power".into(),
            match (v, a) {
                (Some(v), Some(a)) => json!((v * a * mu / 100.0 * 100.0).round() / 100.0),
                _ => Value::Null,
            },
        );
    }
    if nested {
        for f in &e.fields {
            if f.ty == "fk" {
                if let Some(fid) = validate::s(obj, &f.name) {
                    if let Some(target) = f.fk.as_deref().and_then(entity) {
                        if let Some(row) = db::fetch(conn, target, fid) {
                            let key = f.name.trim_end_matches("_id").to_string();
                            o.insert(
                                key,
                                json!({"id": fid, "label": db::label_of(&row)}),
                            );
                        }
                    }
                }
            }
        }
    }
    if brief {
        let mut b = Map::new();
        b.insert("id".into(), o.get("id").cloned().unwrap_or(Value::Null));
        b.insert("label".into(), json!(db::label_of(obj)));
        for k in ["name", "slug"] {
            if let Some(v) = o.get(k) {
                b.insert(k.into(), v.clone());
            }
        }
        return Value::Object(b);
    }
    Value::Object(o)
}

fn list_objects(
    conn: &Connection,
    e: &Entity,
    query: &[(String, String)],
) -> Result<Value, VErr> {
    list_objects_scoped(conn, e, query, None)
}

fn list_objects_scoped(
    conn: &Connection,
    e: &Entity,
    query: &[(String, String)],
    scope: Option<&AuthUser>,
) -> Result<Value, VErr> {
    let limit: i64 = qget(query, "limit").and_then(|v| v.parse().ok()).unwrap_or(50).clamp(1, 1000);
    let offset: i64 = qget(query, "offset").and_then(|v| v.parse().ok()).unwrap_or(0).max(0);
    let brief = qget(query, "brief") == Some("1");
    let nested = qget(query, "nested") == Some("1");
    let mut conds: Vec<String> = vec![];
    let mut vals: Vec<rusqlite::types::Value> = vec![];
    for (k, v) in query {
        if matches!(k.as_str(), "limit" | "offset" | "ordering" | "q" | "brief" | "nested") {
            continue;
        }
        let (fname, op) = match k.split_once("__") {
            Some((a, b)) => (a, b),
            None => (k.as_str(), "eq"),
        };
        let Some(f) = e.field(fname) else {
            return Err(VErr::new(422, format!("unknown filter field '{}'", fname)));
        };
        if db::is_virtual(e, f) {
            return Err(VErr::new(422, format!("field '{}' is not filterable", fname)));
        }
        let sqlop = match op {
            "eq" => "=",
            "ne" => "!=",
            "gt" => ">",
            "gte" => ">=",
            "lt" => "<",
            "lte" => "<=",
            "contains" => "LIKE",
            _ => return Err(VErr::new(422, format!("unknown filter operator '{}'", op))),
        };
        vals.push(match f.ty.as_str() {
            "int" | "vid" | "asn" => rusqlite::types::Value::Integer(
                v.parse().map_err(|_| VErr::new(422, format!("filter {} must be integer", fname)))?,
            ),
            "bool" => rusqlite::types::Value::Integer(matches!(v.as_str(), "true" | "1") as i64),
            "decimal" | "lat" | "long" => rusqlite::types::Value::Real(
                v.parse().map_err(|_| VErr::new(422, format!("filter {} must be number", fname)))?,
            ),
            _ => {
                if op == "contains" {
                    let esc = v.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_");
                    rusqlite::types::Value::Text(format!("%{}%", esc))
                } else {
                    rusqlite::types::Value::Text(v.clone())
                }
            }
        });
        if op == "contains" {
            conds.push(format!("\"{}\" LIKE ?{} ESCAPE '\\'", fname, vals.len()));
        } else {
            conds.push(format!("\"{}\" {} ?{}", fname, sqlop, vals.len()));
        }
    }
    if let Some(q) = qget(query, "q") {
        if !q.is_empty() {
            let esc = q.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_");
            let searchable: Vec<&str> = e
                .fields
                .iter()
                .filter(|f| f.searchable && !db::is_virtual(e, f))
                .map(|f| f.name.as_str())
                .collect();
            if !searchable.is_empty() {
                let ors: Vec<String> = searchable
                    .iter()
                    .map(|c| format!("\"{}\" LIKE ?{} ESCAPE '\\'", c, vals.len() + 1))
                    .collect();
                conds.push(format!("({})", ors.join(" OR ")));
                vals.push(rusqlite::types::Value::Text(format!("%{}%", esc)));
            }
        }
    }
    let where_sql = if conds.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", conds.join(" AND "))
    };
    let constrained = scope
        .map(|u| !crate::rbac::has_unconstrained(conn, u, &e.name, "view"))
        .unwrap_or(false);
    let count: i64 = conn
        .query_row(
            &format!("SELECT COUNT(*) FROM \"{}\"{}", e.name, where_sql),
            rusqlite::params_from_iter(vals.iter()),
            |r| r.get(0),
        )
        .unwrap_or(0);
    let ordering = qget(query, "ordering").unwrap_or("created");
    let (dir, ofield) = if let Some(rest) = ordering.strip_prefix('-') {
        ("DESC", rest)
    } else {
        ("ASC", ordering)
    };
    if e.field(ofield).is_none() || db::is_virtual(e, e.field(ofield).unwrap()) {
        return Err(VErr::new(422, format!("ordering field '{}' not allowed", ofield)));
    }
    let sql = format!(
        "SELECT * FROM \"{}\"{} ORDER BY \"{}\" {} LIMIT ?{} OFFSET ?{}",
        e.name,
        where_sql,
        ofield,
        dir,
        vals.len() + 1,
        vals.len() + 2
    );
    let (fetch_limit, fetch_offset) = if constrained {
        (100_000i64, 0i64)
    } else {
        (limit, offset)
    };
    let mut all_vals = vals.clone();
    all_vals.push(rusqlite::types::Value::Integer(fetch_limit));
    all_vals.push(rusqlite::types::Value::Integer(fetch_offset));
    let mut stmt = conn.prepare(&sql).map_err(|x| VErr::new(500, x.to_string()))?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(all_vals.iter()), |r| db::row_to_json(e, r))
        .map_err(|x| VErr::new(500, x.to_string()))?;
    let mut raw: Vec<Map<String, Value>> = rows.filter_map(|r| r.ok()).collect();
    let count = if constrained {
        raw = crate::rbac::filter_allowed(conn, scope.unwrap(), e, "view", raw);
        let c = raw.len() as i64;
        raw = raw
            .into_iter()
            .skip(offset.max(0) as usize)
            .take(limit.max(0) as usize)
            .collect();
        c
    } else {
        count
    };
    let results: Vec<Value> = raw
        .iter()
        .map(|o| present(conn, e, o, brief, nested))
        .collect();
    Ok(json!({
        "count": count,
        "next": if offset + limit < count { json!(offset + limit) } else { Value::Null },
        "previous": if offset > 0 { json!((offset - limit).max(0)) } else { Value::Null },
        "results": results
    }))
}

fn schema_json() -> Value {
    json!({
        "name": "ForgeSoT",
        "version": env!("CARGO_PKG_VERSION"),
        "api_version": "v1",
        "entities": registry().iter().map(|e| json!({
            "name": e.name, "plural": e.plural, "group": e.group,
            "fields": e.fields.iter().map(|f| json!({
                "name": f.name, "type": f.ty, "required": f.required,
                "unique": f.unique, "fk": f.fk, "enum_values": f.enum_values,
                "mutability": f.mutability, "group": f.group,
                "default": f.default, "searchable": f.searchable, "filterable": f.filterable
            })).collect::<Vec<_>>(),
            "unique_together": e.unique_together,
            "polymorphic": e.polymorphic.iter().map(|p| json!({
                "type_field": p.type_field, "id_field": p.id_field,
                "allowlist": p.allowlist, "historical": p.historical
            })).collect::<Vec<_>>()
        })).collect::<Vec<_>>()
    })
}

fn openapi_json() -> Value {
    let mut paths = Map::new();
    for e in registry() {
        paths.insert(
            format!("/api/v1/{}", e.plural),
            json!({
                "get": {"summary": format!("List {}", e.plural), "responses": {"200": {"description": "OK"}}},
                "post": {"summary": format!("Create {}", e.name), "responses": {"201": {"description": "Created"}}}
            }),
        );
        paths.insert(
            format!("/api/v1/{}/{{id}}", e.plural),
            json!({
                "get": {"summary": format!("Get {}", e.name), "responses": {"200": {"description": "OK"}}},
                "patch": {"summary": format!("Update {}", e.name), "responses": {"200": {"description": "OK"}}},
                "delete": {"summary": format!("Delete {}", e.name), "responses": {"200": {"description": "OK"}}}
            }),
        );
    }
    for (p, summary) in [
        ("/api/v1/inventory/ansible", "Ansible dynamic inventory JSON"),
        ("/api/v1/inventory/nornir", "Nornir inventory JSON"),
        ("/api/v1/trace", "Cable trace (?object_type=&object_id=)"),
        ("/api/v1/racks/{id}/elevation", "Rack elevation"),
        ("/api/v1/interfaces/{id}/trace", "Interface cable trace"),
        ("/api/v1/cables/{id}/trace", "Cable trace"),
        ("/api/v1/webhooks/{id}/test", "Enqueue webhook test delivery"),
        ("/api/v1/webhook-deliveries/{id}/retry", "Retry dead/failed delivery"),
    ] {
        paths.insert(
            p.to_string(),
            json!({"get": {"summary": summary, "responses": {"200": {"description": "OK"}}},
                   "post": {"summary": summary, "responses": {"200": {"description": "OK"}}}}),
        );
    }
    // every field of every entity, with mutability (field-editable audit)
    let mut schemas = Map::new();
    for e in registry() {
        let mut props = Map::new();
        for f in &e.fields {
            let ty = match f.ty.as_str() {
                "int" | "vid" | "asn" => "integer",
                "decimal" | "lat" | "long" => "number",
                "bool" => "boolean",
                "json" => "object",
                "strings" | "ints" | "fklist" => "array",
                _ => "string",
            };
            let mut prop = json!({
                "type": ty,
                "x-forgesot-type": f.ty,
                "x-mutability": f.mutability,
                "readOnly": f.mutability != "writable",
            });
            if let Some(fk) = &f.fk {
                prop["x-fk-entity"] = json!(fk);
            }
            if !f.enum_values.is_empty() {
                prop["enum"] = json!(f.enum_values);
            }
            props.insert(f.name.clone(), prop);
        }
        schemas.insert(e.name.clone(), json!({
            "type": "object",
            "properties": props,
            "required": e.fields.iter().filter(|f| f.required).map(|f| f.name.clone()).collect::<Vec<_>>(),
        }));
    }
    json!({
        "openapi": "3.0.3",
        "info": {"title": "ForgeSoT API", "version": env!("CARGO_PKG_VERSION"),
                 "description": "Selected documented compatibility subset of NetBox+Nautobot concepts. Full field schema at /api/v1/schema."},
        "paths": paths,
        "components": {"schemas": schemas}
    })
}

// ---------- HTTP dispatch ----------

async fn dispatch(State(state): State<Arc<AppState>>, req: Request<Body>) -> Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let path = uri.path().to_string();
    let query = parse_query(uri.query().unwrap_or(""));
    let headers = req.headers().clone();
    let request_id = util::new_uuid();
    let body_bytes = match axum::body::to_bytes(req.into_body(), 5 * 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => return err_resp(413, "too_large", "request body too large (max 5MB)"),
    };
    let body: Value = if path.ends_with("/import.csv") {
        Value::String(String::from_utf8_lossy(&body_bytes).to_string())
    } else if body_bytes.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(&body_bytes) {
            Ok(v) => v,
            Err(e) => return err_resp(400, "bad_json", &format!("invalid JSON: {}", e)),
        }
    };
    let mut response = handle(&state, &method, &path, &query, &headers, &body, &request_id);
    response
        .headers_mut()
        .insert("x-request-id", request_id.parse().unwrap());
    response
}

fn handle(
    state: &AppState,
    method: &Method,
    path: &str,
    query: &[(String, String)],
    headers: &HeaderMap,
    body: &Value,
    request_id: &str,
) -> Response {
    // public / GUI
    if path == "/" || path == "/gui" || path.starts_with("/gui/") {
        if !state.gui {
            return err_resp(404, "not_found", "GUI disabled (API-only mode)");
        }
        if *method != Method::GET {
            return err_resp(405, "method", "method not allowed");
        }
        return Response::builder()
            .status(200)
            .header("content-type", "text/html; charset=utf-8")
            .body(Body::from(crate::gui::GUI_HTML))
            .unwrap();
    }
    if path == "/healthz" {
        return resp(200, json!({"status": "ok"}));
    }
    if path == "/readyz" {
        let conn = state.conn.lock().unwrap();
        let ok = conn.query_row("SELECT 1", [], |_| Ok(())).is_ok();
        return if ok {
            resp(200, json!({"status": "ready"}))
        } else {
            err_resp(503, "not_ready", "database not ready")
        };
    }
    // Public auth config for the GUI login screen (no secrets).
    if path == "/api/v1/auth/config" && *method == Method::GET {
        return resp(200, json!({
            "local_login": true,
            "oidc_enabled": state.oidc.is_some(),
            "oidc_login_url": if state.oidc.is_some() { json!("/auth/oidc/login") } else { Value::Null },
        }));
    }
    // OIDC relying-party routes (network I/O happens before the DB lock).
    if path.starts_with("/auth/oidc/") {
        return handle_oidc(state, method, path, query, headers);
    }
    // Bearer OIDC JWT: verify against issuer JWKS before the DB lock.
    // Existing fst_ API tokens keep the existing path untouched.
    let mut oidc_claims: Option<crate::oidc::Claims> = None;
    if let Some(h) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        if let Some(tok) = h.strip_prefix("Bearer ") {
            let tok = tok.trim();
            if !tok.starts_with("fst_") && tok.matches('.').count() == 2 {
                let Some(oidc) = &state.oidc else {
                    return err_resp(401, "unauthorized", "OIDC Bearer tokens not enabled");
                };
                match oidc.verify_jwt(tok, None) {
                    Ok(c) => oidc_claims = Some(c),
                    Err(e) => return err_resp(401, "unauthorized", &format!("OIDC token rejected: {}", e)),
                }
            }
        }
    }

    let conn = state.conn.lock().unwrap();

    if path == "/api/v1/auth/login" && *method == Method::POST {
        let username = body.get("username").and_then(|v| v.as_str()).unwrap_or("");
        let password = body.get("password").and_then(|v| v.as_str()).unwrap_or("");
        // rate limit: 10 failures / 5 min per username
        {
            let mut fails = state.login_failures.lock().unwrap();
            let now = util::now_unix();
            let entry = fails.entry(username.to_string()).or_default();
            entry.retain(|t| now - t < 300);
            if entry.len() >= 10 {
                return err_resp(429, "rate_limited", "too many failed logins; try again later");
            }
        }
        return match auth::login(&conn, username, password) {
            Some((user, session, csrf)) => {
                state.login_failures.lock().unwrap().remove(username);
                let mut r = resp(200, json!({"user": auth::user_json(&user), "csrf_token": csrf}));
                r.headers_mut().insert(
                    "set-cookie",
                    format!(
                        "forgesot_session={}; HttpOnly; SameSite=Lax; Path=/; Max-Age=43200",
                        session
                    )
                    .parse()
                    .unwrap(),
                );
                r
            }
            None => {
                state
                    .login_failures
                    .lock()
                    .unwrap()
                    .entry(username.to_string())
                    .or_default()
                    .push(util::now_unix());
                err_resp(401, "unauthorized", "invalid username or password")
            }
        };
    }

    // everything below requires authentication (deny by default, 8.5)
    let user = if let Some(claims) = &oidc_claims {
        // Role re-synced from the token on every Bearer request, so a
        // downgrade/disable in Molecule applies to the next call.
        let oidc = state.oidc.as_ref().unwrap();
        match crate::oidc::sync_user(&conn, &oidc.issuer, claims, false) {
            Ok(mut u) => {
                u.via = "oidc".into();
                u
            }
            Err(e) => return err_resp(403, "forbidden", &e),
        }
    } else {
        let Some(user) = auth::authenticate(&conn, headers) else {
            return err_resp(401, "unauthorized", "authentication required");
        };
        user
    };
    if path == "/api/v1/auth/me" && *method == Method::GET {
        return resp(200, json!({"user": auth::user_json(&user), "csrf_token": user.csrf}));
    }
    if path == "/api/v1/auth/logout" && *method == Method::POST {
        if let Some(cookie) = headers.get("cookie").and_then(|v| v.to_str().ok()) {
            for part in cookie.split(';') {
                if let Some(v) = part.trim().strip_prefix("forgesot_session=") {
                    let _ = conn.execute(
                        "DELETE FROM _sessions WHERE token_hash=?1",
                        params![util::sha256_hex(v)],
                    );
                }
            }
        }
        let mut r = resp(200, json!({"ok": true}));
        r.headers_mut().insert(
            "set-cookie",
            "forgesot_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0".parse().unwrap(),
        );
        return r;
    }
    // read-only tokens: read-only on every route (8.5)
    if user.read_only && *method != Method::GET {
        return err_resp(403, "forbidden", "read-only token cannot perform mutations");
    }
    // CSRF for session mutations
    if user.via == "session" && *method != Method::GET {
        let sent = headers.get("x-csrf-token").and_then(|v| v.to_str().ok()).unwrap_or("");
        if user.csrf.as_deref() != Some(sent) || sent.is_empty() {
            return err_resp(403, "csrf", "missing or invalid CSRF token");
        }
    }
    if path == "/api/openapi.json" && *method == Method::GET {
        return resp(200, openapi_json());
    }
    if path == "/api/v1/status" && *method == Method::GET {
        // counts only for entities the caller may view (no count leak)
        let mut counts = Map::new();
        for e in registry() {
            if auth::can(&conn, &user, &e.name, "view") {
                counts.insert(e.plural.clone(), json!(db::count(&conn, &e.name)));
            }
        }
        return resp(200, json!({
            "name": "ForgeSoT", "version": env!("CARGO_PKG_VERSION"),
            "api_version": "v1", "gui": state.gui,
            "entity_count": registry().len(), "counts": counts
        }));
    }
    if path == "/api/v1/schema" && *method == Method::GET {
        return resp(200, schema_json());
    }
    if path == "/api/v1/search" && *method == Method::GET {
        let q = qget(query, "q").unwrap_or("");
        let mut out = Map::new();
        if !q.is_empty() {
            for e in registry() {
                // audit/history entities are not global-search targets
                if matches!(e.name.as_str(), "changelog" | "journal" | "webhook_delivery" | "field_provenance") {
                    continue;
                }
                if db::count(&conn, &e.name) == 0 {
                    continue;
                }
                if !auth::can(&conn, &user, &e.name, "view") {
                    continue;
                }
                if let Ok(list) = list_objects_scoped(
                    &conn,
                    e,
                    &[("q".into(), q.to_string()), ("limit".into(), "10".into()), ("brief".into(), "1".into())],
                    Some(&user),
                ) {
                    let n = list.get("count").and_then(|v| v.as_i64()).unwrap_or(0);
                    if n > 0 {
                        out.insert(e.plural.clone(), list);
                    }
                }
            }
        }
        return resp(200, json!({"query": q, "results": out}));
    }

    // inventory export + generic trace (not entity plurals)
    if path == "/api/v1/inventory/ansible" || path == "/api/v1/inventory/nornir" {
        if *method != Method::GET {
            return err_resp(405, "method", "method not allowed");
        }
        if !auth::can(&conn, &user, "device", "view") {
            return err_resp(403, "forbidden", "no view permission on device");
        }
        return if path.ends_with("ansible") {
            resp(200, crate::extras::inventory_ansible_scoped(&conn, Some(&user)))
        } else {
            resp(200, crate::extras::inventory_nornir_scoped(&conn, Some(&user)))
        };
    }
    if path == "/api/v1/trace" {
        if *method != Method::GET {
            return err_resp(405, "method", "method not allowed");
        }
        let (Some(ot), Some(oid)) = (qget(query, "object_type"), qget(query, "object_id")) else {
            return err_resp(422, "validation", "object_type and object_id query params required");
        };
        if !auth::can(&conn, &user, ot, "view") {
            return err_resp(403, "forbidden", &format!("no view permission on {}", ot));
        }
        return match crate::extras::trace_scoped(&conn, ot, oid, Some(&user)) {
            Ok(v) => resp(200, v),
            Err(e2) => verr_resp(&e2),
        };
    }

    // /api/v1/{plural}[/{id}[/{sub}]]
    let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    if parts.len() < 3 || parts[0] != "api" || parts[1] != "v1" {
        return err_resp(404, "not_found", "no such route");
    }
    let Some(e) = by_plural(parts[2]) else {
        return err_resp(404, "not_found", &format!("unknown entity '{}'", parts[2]));
    };
    let id = parts.get(3).copied();
    let sub = parts.get(4).copied();

    // changelog is read-only via API
    if e.name == "changelog" && *method != Method::GET {
        return err_resp(405, "method", "changelog is read-only");
    }

    let action = match (method, sub) {
        (&Method::POST, Some("test")) => "change",  // webhook test
        (&Method::POST, Some("retry")) => "change", // delivery retry
        (&Method::GET, _) => "view",
        (&Method::POST, _) => "add",
        (&Method::PATCH | &Method::PUT, _) => "change",
        (&Method::DELETE, _) => "delete",
        _ => return err_resp(405, "method", "method not allowed"),
    };
    // sub-endpoint permission mapping
    let perm_entity: &str = match sub {
        Some("journal") if *method == Method::POST => "journal",
        Some("available-ips") if *method == Method::POST => "ip_address",
        Some("available-prefixes") if *method == Method::POST => "prefix",
        _ => &e.name,
    };
    if !auth::can(&conn, &user, perm_entity, action) {
        return err_resp(403, "forbidden", &format!("no {} permission on {}", action, perm_entity));
    }
    if sub == Some("journal") && *method == Method::POST && !auth::can(&conn, &user, &e.name, "view") {
        return err_resp(403, "forbidden", "no view permission on object");
    }

    match (method.clone(), id, sub) {
        (Method::GET, Some("export.csv"), None) => {
            // all matching rows, paged through list_objects (filters apply)
            let mut rows: Vec<Map<String, Value>> = vec![];
            let mut offset = 0i64;
            loop {
                let mut q: Vec<(String, String)> = query
                    .iter()
                    .filter(|(k, _)| k != "limit" && k != "offset")
                    .cloned()
                    .collect();
                q.push(("limit".into(), "1000".into()));
                q.push(("offset".into(), offset.to_string()));
                match list_objects_scoped(&conn, e, &q, Some(&user)) {
                    Ok(v) => {
                        let results = v["results"].as_array().cloned().unwrap_or_default();
                        let n = results.len();
                        for r in results {
                            if let Some(o) = r.as_object() {
                                rows.push(o.clone());
                            }
                        }
                        offset += n as i64;
                        if n < 1000 || offset >= 10000 {
                            break;
                        }
                    }
                    Err(e2) => return verr_resp(&e2),
                }
            }
            Response::builder()
                .status(200)
                .header("content-type", "text/csv; charset=utf-8")
                .header(
                    "content-disposition",
                    format!("attachment; filename=\"{}.csv\"", e.plural),
                )
                .body(Body::from(crate::extras::to_csv(e, &rows)))
                .unwrap()
        }
        (Method::POST, Some("import.csv"), None) => {
            if e.name == "changelog" || e.name == "api_token" {
                return err_resp(405, "method", "this entity cannot be CSV-imported");
            }
            let text = body.as_str().unwrap_or("").to_string();
            let instantiate = qget(query, "instantiate") != Some("false");
            let result = tx(&conn, || {
                crate::extras::import_csv(&conn, e, &text, Some(&user), request_id, instantiate)
            });
            match result {
                Ok(n) => resp(201, json!({"imported": n})),
                Err(e2) => verr_resp(&e2),
            }
        }
        (Method::GET, None, None) => match list_objects_scoped(&conn, e, query, Some(&user)) {
            Ok(v) => resp(200, v),
            Err(e2) => verr_resp(&e2),
        },
        (Method::GET, Some(id), None) => match db::fetch(&conn, e, id) {
            Some(obj) if !crate::rbac::object_allowed(&conn, &user, e, "view", &obj) => {
                err_resp(404, "not_found", &format!("{} {} not found", e.name, id))
            }
            Some(obj) => {
                let mut r = resp(200, present(&conn, e, &obj, qget(query, "brief") == Some("1"), qget(query, "nested") == Some("1")));
                if let Some(v) = obj.get("version").and_then(|x| x.as_i64()) {
                    r.headers_mut().insert("etag", format!("\"{}\"", v).parse().unwrap());
                }
                r
            }
            None => err_resp(404, "not_found", &format!("{} {} not found", e.name, id)),
        },
        (Method::POST, None, None) => create_one(
            &conn, e, body, &user, headers, path, request_id,
            qget(query, "instantiate") != Some("false"),
        ),
        (Method::POST, Some("bulk"), None) => bulk_create(
            &conn, e, body, &user, request_id,
            qget(query, "instantiate") != Some("false"),
        ),
        (Method::PATCH, Some("bulk"), None) => bulk_update(&conn, e, body, &user, request_id),
        (Method::DELETE, Some("bulk"), None) => bulk_delete(&conn, e, body, &user, request_id),
        (Method::PATCH, Some(id), None) | (Method::PUT, Some(id), None) => {
            if let Some(ifm) = headers.get("if-match").and_then(|v| v.to_str().ok()) {
                let want: i64 = ifm.trim_matches('"').parse().unwrap_or(-1);
                match db::fetch(&conn, e, id) {
                    Some(cur) => {
                        if cur.get("version").and_then(|v| v.as_i64()) != Some(want) {
                            return err_resp(409, "conflict", "stale version (If-Match mismatch)");
                        }
                    }
                    None => return err_resp(404, "not_found", "not found"),
                }
            }
            let Some(patch) = body.as_object() else {
                return err_resp(400, "bad_json", "body must be a JSON object");
            };
            match db::fetch(&conn, e, id) {
                Some(cur) => {
                    if !crate::rbac::object_allowed(&conn, &user, e, "change", &cur) {
                        return err_resp(403, "forbidden", "object is outside your permission constraints");
                    }
                    if let Err(e2) = guard_privileged(&conn, e, patch, &user, Some(&cur)) {
                        return verr_resp(&e2);
                    }
                    if let Ok(resulting) = prepare(e, patch, Some(&cur), false) {
                        if !crate::rbac::object_allowed(&conn, &user, e, "change", &resulting) {
                            return err_resp(403, "forbidden", "resulting object would be outside your permission constraints");
                        }
                    }
                }
                None => return err_resp(404, "not_found", "not found"),
            }
            let reconcile = headers.get("x-reconcile").and_then(|v| v.to_str().ok()) == Some("true")
                || patch.get("_reconcile").and_then(|v| v.as_bool()) == Some(true);
            let force = qget(query, "force") == Some("true")
                || patch.get("_force").and_then(|v| v.as_bool()) == Some(true);
            tx(&conn, || {
                update_object(&conn, e, id, patch, Some(&user.id), request_id, reconcile, force)
            })
            .map(|obj| resp(200, present(&conn, e, &obj, false, false)))
            .unwrap_or_else(|e2| verr_resp(&e2))
        }
        (Method::DELETE, Some(id), None) => {
            if let Some(ifm) = headers.get("if-match").and_then(|v| v.to_str().ok()) {
                let want: i64 = ifm.trim_matches('"').parse().unwrap_or(-1);
                if let Some(cur) = db::fetch(&conn, e, id) {
                    if cur.get("version").and_then(|v| v.as_i64()) != Some(want) {
                        return err_resp(409, "conflict", "stale version (If-Match mismatch)");
                    }
                }
            }
            match db::fetch(&conn, e, id) {
                Some(cur) if !crate::rbac::object_allowed(&conn, &user, e, "delete", &cur) => {
                    return err_resp(403, "forbidden", "object is outside your permission constraints");
                }
                Some(cur) => {
                    if let Err(e2) = guard_privileged_delete(&conn, e, &cur, &user) {
                        return verr_resp(&e2);
                    }
                }
                None => return err_resp(404, "not_found", "not found"),
            }
            tx(&conn, || delete_object(&conn, e, id, Some(&user.id), request_id))
                .map(|obj| resp(200, json!({"deleted": true, "id": id, "label": db::label_of(&obj)})))
                .unwrap_or_else(|e2| verr_resp(&e2))
        }
        (_, Some(id), Some(sub)) => sub_route(&conn, e, id, sub, method, query, body, &user, request_id),
        _ => err_resp(405, "method", "method not allowed"),
    }
}

/// Run closure in BEGIN IMMEDIATE; commit on Ok, rollback on Err.
fn tx<T>(conn: &Connection, f: impl FnOnce() -> Result<T, VErr>) -> Result<T, VErr> {
    conn.execute_batch("BEGIN IMMEDIATE")
        .map_err(|e| VErr::new(503, format!("database busy: {}", e)))?;
    match f() {
        Ok(v) => {
            conn.execute_batch("COMMIT")
                .map_err(|e| VErr::new(500, e.to_string()))?;
            Ok(v)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

fn create_one(
    conn: &Connection,
    e: &Entity,
    body: &Value,
    user: &AuthUser,
    headers: &HeaderMap,
    path: &str,
    request_id: &str,
    instantiate: bool,
) -> Response {
    let Some(input) = body.as_object() else {
        return err_resp(400, "bad_json", "body must be a JSON object");
    };
    if let Err(e2) = guard_privileged(conn, e, input, user, None) {
        return verr_resp(&e2);
    }
    // idempotency replay (7-day window, 8.7)
    let idem_key = headers.get("idempotency-key").and_then(|v| v.to_str().ok()).map(|s| s.to_string());
    if let Some(key) = &idem_key {
        let row: Option<(i64, String, i64)> = conn
            .query_row(
                "SELECT status, response, created_at FROM _idempotency WHERE key=?1 AND user_id=?2 AND method='POST' AND path=?3",
                params![key, user.id, path],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .ok();
        if let Some((status, response, created)) = row {
            if util::now_unix() - created < 7 * 86400 {
                let v: Value = serde_json::from_str(&response).unwrap_or(json!({}));
                let mut r = resp(status as u16, v);
                r.headers_mut().insert("idempotency-replayed", "true".parse().unwrap());
                return r;
            }
        }
    }
    let result = tx(conn, || {
        let mut obj = prepare(e, input, None, false)?;
        if !crate::rbac::object_allowed(conn, user, e, "add", &obj) {
            return Err(VErr::new(403, "object is outside your permission constraints"));
        }
        let token = insert_object(conn, e, &mut obj, Some(&user.id), request_id)?;
        let instantiated = if instantiate && e.name == "device" {
            crate::extras::instantiate_templates(conn, &obj, Some(&user.id), request_id)?
        } else {
            0
        };
        Ok((obj, token, instantiated))
    });
    match result {
        Ok((obj, token, instantiated)) => {
            let mut out = present(conn, e, &obj, false, false);
            if e.name == "device" {
                if let Some(m) = out.as_object_mut() {
                    m.insert("_instantiated_components".into(), json!(instantiated));
                }
            }
            if let (Some(t), Some(m)) = (token, out.as_object_mut()) {
                m.insert("token".into(), json!(t));
                m.insert("token_note".into(), json!("shown once; store it now"));
            }
            if let Some(key) = &idem_key {
                // never store a one-time token in the replay record
                let mut stored = out.clone();
                if let Some(m) = stored.as_object_mut() {
                    m.remove("token");
                }
                let _ = conn.execute(
                    "INSERT OR REPLACE INTO _idempotency(key,user_id,method,path,status,response,created_at) VALUES(?1,?2,'POST',?3,201,?4,?5)",
                    params![key, user.id, path, stored.to_string(), util::now_unix()],
                );
            }
            resp(201, out)
        }
        Err(e2) => verr_resp(&e2),
    }
}

fn group_ids_of(obj: Option<&Map<String, Value>>) -> Vec<String> {
    obj.and_then(|o| o.get("group_ids"))
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

/// Groups that confer privilege-administration power: a write grant
/// (add/change/delete) on user/group/permission/api_token (or `*`),
/// plus the seeded/SSO admin group names (which carry no permission
/// rows because their members are superusers by construction).
fn privileged_group_ids(conn: &Connection) -> std::collections::HashSet<String> {
    let mut out = std::collections::HashSet::new();
    if let Some(ge) = entity("group") {
        for g in validate::all_rows(conn, ge) {
            let name = validate::s(&g, "name").unwrap_or("").to_ascii_lowercase();
            if matches!(name.as_str(), "admins" | "sso-admins" | "user-admins" | "administrators") {
                if let Some(id) = validate::s(&g, "id") {
                    out.insert(id.to_string());
                }
            }
        }
    }
    if let Some(pe) = entity("permission") {
        for p in validate::all_rows(conn, pe) {
            let ent = validate::s(&p, "entity").unwrap_or("");
            if !matches!(ent, "user" | "group" | "permission" | "api_token" | "*") {
                continue;
            }
            let writes = p
                .get("actions")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter().any(|x| {
                        matches!(x.as_str(), Some("add") | Some("change") | Some("delete"))
                    })
                })
                .unwrap_or(false);
            if writes {
                if let Some(gid) = validate::s(&p, "group_id") {
                    out.insert(gid.to_string());
                }
            }
        }
    }
    out
}

fn user_is_privileged(
    privileged_groups: &std::collections::HashSet<String>,
    obj: &Map<String, Value>,
) -> bool {
    obj.get("is_superuser").and_then(|v| v.as_bool()) == Some(true)
        || group_ids_of(Some(obj))
            .iter()
            .any(|g| privileged_groups.contains(g))
}

/// Delegated-administration guard (all user/api_token write paths:
/// single, bulk, CSV import). A non-superuser who was granted user
/// `change` must not be able to take over a privileged account or
/// escalate: previously only `is_superuser=true` and token-minting
/// for others were blocked, so PATCHing a superuser's `password`
/// (or `group_ids`/`is_active`) was a full takeover.
///
/// Rules for non-superusers (superusers retain full control):
/// - never grant `is_superuser`;
/// - on a privileged target (superuser, or member of a privileged
///   group) never change username/email/password/group_ids/
///   is_superuser/is_active — except own password/email;
/// - never add a group the actor does not themselves hold (create,
///   PATCH, bulk and CSV alike; unchanged groups in a GUI form save
///   are not "added", so ordinary delegated edits still work);
/// - never create a token for another user or reassign a token's
///   `user_id` (reassigning own token to a superuser is takeover).
/// `password_hash` is not a registry field, so PATCHing it is
/// already rejected as an unknown field by `prepare`.
pub fn guard_privileged(
    conn: &Connection,
    e: &Entity,
    input: &Map<String, Value>,
    user: &AuthUser,
    existing: Option<&Map<String, Value>>,
) -> Result<(), VErr> {
    if user.is_superuser {
        return Ok(());
    }
    if e.name == "api_token" {
        match existing {
            None => {
                if input.get("user_id").and_then(|v| v.as_str()) != Some(user.id.as_str()) {
                    return Err(VErr::new(403, "cannot create tokens for other users"));
                }
            }
            Some(cur) => {
                if let Some(uid) = input.get("user_id") {
                    if cur.get("user_id") != Some(uid) {
                        return Err(VErr::new(
                            403,
                            "only superusers can reassign an API token to another user",
                        ));
                    }
                }
            }
        }
        return Ok(());
    }
    if e.name != "user" {
        return Ok(());
    }
    // grant superuser (create, or flip an existing non-superuser)
    if input.get("is_superuser").and_then(|v| v.as_bool()) == Some(true)
        && existing
            .and_then(|c| c.get("is_superuser"))
            .and_then(|v| v.as_bool())
            != Some(true)
    {
        return Err(VErr::new(403, "only superusers can grant superuser"));
    }
    // groups: only newly-added groups are a grant, and the actor must
    // hold every one of them
    if input.contains_key("group_ids") {
        let new_groups = group_ids_of(Some(input));
        let old_groups = group_ids_of(existing);
        let actor_groups = entity("user")
            .and_then(|ue| db::fetch(conn, ue, &user.id))
            .map(|row| group_ids_of(Some(&row)))
            .unwrap_or_default();
        for g in &new_groups {
            if !old_groups.contains(g) && !actor_groups.contains(g) {
                return Err(VErr::new(
                    403,
                    "cannot grant a group you do not hold",
                ));
            }
        }
    }
    // privileged target: identity/privilege fields are superuser-only
    if let Some(cur) = existing {
        let privileged_groups = privileged_group_ids(conn);
        if user_is_privileged(&privileged_groups, cur) {
            let self_target = validate::s(cur, "id") == Some(user.id.as_str());
            let changed = |field: &str| -> bool {
                match field {
                    // existing rows never carry the virtual password
                    "password" => validate::s(input, "password").is_some(),
                    "group_ids" => {
                        input.contains_key("group_ids")
                            && {
                                let mut a = group_ids_of(Some(input));
                                let mut b = group_ids_of(Some(cur));
                                a.sort();
                                b.sort();
                                a != b
                            }
                    }
                    _ => {
                        input.contains_key(field)
                            && input.get(field) != cur.get(field)
                    }
                }
            };
            for field in ["username", "email", "password", "group_ids", "is_superuser", "is_active"] {
                if changed(field) && !(self_target && matches!(field, "email" | "password")) {
                    return Err(VErr::new(
                        403,
                        format!(
                            "only superusers can change '{}' on a privileged user",
                            field
                        ),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Non-superusers must not delete a privileged user either (same
/// takeover/DoS class as PATCHing one).
pub fn guard_privileged_delete(
    conn: &Connection,
    e: &Entity,
    cur: &Map<String, Value>,
    user: &AuthUser,
) -> Result<(), VErr> {
    if user.is_superuser || e.name != "user" {
        return Ok(());
    }
    if user_is_privileged(&privileged_group_ids(conn), cur) {
        return Err(VErr::new(
            403,
            "only superusers can delete a privileged user",
        ));
    }
    Ok(())
}
fn bulk_create(conn: &Connection, e: &Entity, body: &Value, user: &AuthUser, request_id: &str, instantiate: bool) -> Response {
    let Some(items) = body.get("objects").and_then(|v| v.as_array()) else {
        return err_resp(400, "bad_json", "body must be {objects: [...]}");
    };
    if items.len() > 500 {
        return err_resp(422, "validation", "bulk limit is 500 objects");
    }
    let result = tx(conn, || {
        let mut out = vec![];
        for (idx, item) in items.iter().enumerate() {
            let Some(input) = item.as_object() else {
                return Err(VErr::new(422, format!("objects[{}] must be an object", idx)));
            };
            guard_privileged(conn, e, input, user, None)?;
            let mut obj = prepare(e, input, None, false)
                .map_err(|mut e2| { e2.message = format!("objects[{}]: {}", idx, e2.message); e2 })?;
            if !crate::rbac::object_allowed(conn, user, e, "add", &obj) {
                return Err(VErr::new(403, format!("objects[{}]: outside your permission constraints", idx)));
            }
            insert_object(conn, e, &mut obj, Some(&user.id), request_id)
                .map_err(|mut e2| { e2.message = format!("objects[{}]: {}", idx, e2.message); e2 })?;
            if instantiate && e.name == "device" {
                crate::extras::instantiate_templates(conn, &obj, Some(&user.id), request_id)
                    .map_err(|mut e2| { e2.message = format!("objects[{}]: {}", idx, e2.message); e2 })?;
            }
            out.push(obj);
        }
        Ok(out)
    });
    match result {
        Ok(objs) => resp(201, json!({
            "count": objs.len(),
            "results": objs.iter().map(|o| present(conn, e, o, false, false)).collect::<Vec<_>>()
        })),
        Err(e2) => verr_resp(&e2),
    }
}

fn bulk_update(conn: &Connection, e: &Entity, body: &Value, user: &AuthUser, request_id: &str) -> Response {
    let Some(items) = body.get("objects").and_then(|v| v.as_array()) else {
        return err_resp(400, "bad_json", "body must be {objects: [{id, version, ...}]}");
    };
    if items.len() > 500 {
        return err_resp(422, "validation", "bulk limit is 500 objects");
    }
    let result = tx(conn, || {
        let mut out = vec![];
        let mut stale: Vec<String> = vec![];
        for item in items {
            let Some(input) = item.as_object() else {
                return Err(VErr::new(422, "each object must be a JSON object"));
            };
            let Some(id) = input.get("id").and_then(|v| v.as_str()) else {
                return Err(VErr::new(422, "each object needs an id"));
            };
            if let Some(want) = input.get("version").and_then(|v| v.as_i64()) {
                match db::fetch(conn, e, id) {
                    Some(cur) if cur.get("version").and_then(|v| v.as_i64()) == Some(want) => {}
                    Some(_) => stale.push(id.to_string()),
                    None => return Err(VErr::new(404, format!("{} {} not found", e.name, id))),
                }
            }
            let mut patch = input.clone();
            patch.remove("id");
            patch.remove("version");
            let cur = db::fetch(conn, e, id)
                .ok_or_else(|| VErr::new(404, format!("{} {} not found", e.name, id)))?;
            guard_privileged(conn, e, &patch, user, Some(&cur))?;
            if !crate::rbac::object_allowed(conn, user, e, "change", &cur) {
                return Err(VErr::new(403, "object is outside your permission constraints"));
            }
            if let Ok(resulting) = prepare(e, &patch, Some(&cur), false) {
                if !crate::rbac::object_allowed(conn, user, e, "change", &resulting) {
                    return Err(VErr::new(403, "resulting object would be outside your permission constraints"));
                }
            }
            out.push(update_object(conn, e, id, &patch, Some(&user.id), request_id, false, false)?);
        }
        if !stale.is_empty() {
            return Err(VErr::new(409, format!("stale version for rows: {}", stale.join(", "))));
        }
        Ok(out)
    });
    match result {
        Ok(objs) => resp(200, json!({
            "count": objs.len(),
            "results": objs.iter().map(|o| present(conn, e, o, false, false)).collect::<Vec<_>>()
        })),
        Err(e2) => verr_resp(&e2),
    }
}

fn bulk_delete(conn: &Connection, e: &Entity, body: &Value, user: &AuthUser, request_id: &str) -> Response {
    let Some(ids) = body.get("ids").and_then(|v| v.as_array()) else {
        return err_resp(400, "bad_json", "body must be {ids: [...]}");
    };
    if ids.len() > 500 {
        return err_resp(422, "validation", "bulk limit is 500 objects");
    }
    let result = tx(conn, || {
        let mut n = 0;
        for id in ids {
            let Some(id) = id.as_str() else {
                return Err(VErr::new(422, "ids must be strings"));
            };
            let cur = db::fetch(conn, e, id)
                .ok_or_else(|| VErr::new(404, format!("{} {} not found", e.name, id)))?;
            if !crate::rbac::object_allowed(conn, user, e, "delete", &cur) {
                return Err(VErr::new(403, "object is outside your permission constraints"));
            }
            guard_privileged_delete(conn, e, &cur, user)?;
            delete_object(conn, e, id, Some(&user.id), request_id)?;
            n += 1;
        }
        Ok(n)
    });
    match result {
        Ok(n) => resp(200, json!({"deleted": n})),
        Err(e2) => verr_resp(&e2),
    }
}

fn sub_route(
    conn: &Connection,
    e: &Entity,
    id: &str,
    sub: &str,
    method: &Method,
    query: &[(String, String)],
    body: &Value,
    user: &AuthUser,
    request_id: &str,
) -> Response {
    let Some(obj) = db::fetch(conn, e, id) else {
        return err_resp(404, "not_found", &format!("{} {} not found", e.name, id));
    };
    // object-level constraints: parent object must be visible; webhook
    // test / delivery retry additionally need change on that object
    let need_action = if matches!(sub, "test" | "retry") { "change" } else { "view" };
    if !crate::rbac::object_allowed(conn, user, e, need_action, &obj) {
        return err_resp(404, "not_found", &format!("{} {} not found", e.name, id));
    }
    match (sub, method.clone()) {
        ("journal", Method::GET) => {
            let q = vec![
                ("object_type".into(), e.name.clone()),
                ("object_id".into(), id.to_string()),
                ("limit".into(), qget(query, "limit").unwrap_or("50").to_string()),
                ("offset".into(), qget(query, "offset").unwrap_or("0").to_string()),
                ("ordering".into(), "-created".into()),
            ];
            match list_objects(conn, entity("journal").unwrap(), &q) {
                Ok(v) => resp(200, v),
                Err(e2) => verr_resp(&e2),
            }
        }
        ("journal", Method::POST) => {
            let mut input = body.as_object().cloned().unwrap_or_default();
            input.insert("object_type".into(), json!(e.name));
            input.insert("object_id".into(), json!(id));
            let je = entity("journal").unwrap();
            let result = tx(conn, || {
                let mut jobj = prepare(je, &input, None, false)?;
                jobj.insert("object_label".into(), json!(db::label_of(&obj)));
                jobj.insert("user_id".into(), json!(user.id));
                insert_object(conn, je, &mut jobj, Some(&user.id), request_id)?;
                Ok(jobj)
            });
            match result {
                Ok(jobj) => resp(201, present(conn, je, &jobj, false, false)),
                Err(e2) => verr_resp(&e2),
            }
        }
        ("changelog", Method::GET) => {
            let q = vec![
                ("object_type".into(), e.name.clone()),
                ("object_id".into(), id.to_string()),
                ("limit".into(), qget(query, "limit").unwrap_or("50").to_string()),
                ("ordering".into(), "-created".into()),
            ];
            match list_objects(conn, entity("changelog").unwrap(), &q) {
                Ok(v) => resp(200, v),
                Err(e2) => verr_resp(&e2),
            }
        }
        ("children", Method::GET) if e.name == "prefix" => {
            let q = vec![
                ("parent_id".into(), id.to_string()),
                ("limit".into(), qget(query, "limit").unwrap_or("200").to_string()),
            ];
            match list_objects_scoped(conn, e, &q, Some(user)) {
                Ok(v) => resp(200, v),
                Err(e2) => verr_resp(&e2),
            }
        }
        ("utilization", Method::GET) if e.name == "prefix" => {
            let net = validate::s(&obj, "prefix").and_then(ipam::parse_cidr);
            resp(200, json!({
                "prefix": validate::s(&obj, "prefix"),
                "utilization_percent": prefix_utilization(conn, &obj),
                "total_addresses": net.map(|n| n.size_f64()),
                "mark_utilized": validate::b(&obj, "mark_utilized"),
                "is_pool": validate::b(&obj, "is_pool")
            }))
        }
        ("utilization", Method::GET) if e.name == "ip_range" => {
            let (fa, a) = validate::s(&obj, "start_address").and_then(ipam::parse_ip).unwrap_or((4, 0));
            let (_, b) = validate::s(&obj, "end_address").and_then(ipam::parse_ip).unwrap_or((4, 0));
            let total = (b - a + 1) as f64;
            let mut used = 0f64;
            for ip in validate::all_rows(conn, entity("ip_address").unwrap()) {
                if validate::s(&ip, "namespace_id") == validate::s(&obj, "namespace_id")
                    && validate::s(&ip, "vrf_id") == validate::s(&obj, "vrf_id")
                {
                    if let Some(n) = validate::s(&ip, "address").and_then(ipam::parse_cidr) {
                        if n.family == fa && n.addr >= a && n.addr <= b {
                            used += 1.0;
                        }
                    }
                }
            }
            let pct = if validate::b(&obj, "mark_utilized") {
                100.0
            } else if total > 0.0 {
                (used / total * 10000.0).round() / 100.0
            } else {
                0.0
            };
            resp(200, json!({"utilization_percent": pct, "total_addresses": total, "used": used}))
        }
        ("available-prefixes", Method::GET) if e.name == "prefix" => {
            // preview only, never mutates (8.2)
            let plen: i64 = qget(query, "prefix_length").and_then(|v| v.parse().ok()).unwrap_or(0);
            let count: usize = qget(query, "count").and_then(|v| v.parse().ok()).unwrap_or(5).min(100);
            match available_prefixes(conn, &obj, plen, count) {
                Ok(list) => resp(200, json!({"available": list.iter().map(|n| n.text()).collect::<Vec<_>>() })),
                Err(e2) => verr_resp(&e2),
            }
        }
        ("available-prefixes", Method::POST) if e.name == "prefix" => {
            let plen = body.get("prefix_length").and_then(|v| v.as_i64()).unwrap_or(0);
            let result = tx(conn, || {
                let cand = available_prefixes(conn, &obj, plen, 1)?;
                let Some(net) = cand.first() else {
                    return Err(VErr::new(409, "no available prefix of that length"));
                };
                let mut input = Map::new();
                input.insert("prefix".into(), json!(net.text()));
                input.insert("namespace_id".into(), obj.get("namespace_id").cloned().unwrap_or(Value::Null));
                for k in ["vrf_id", "tenant_id", "role_id", "status_id", "description"] {
                    if let Some(v) = body.get(k).or_else(|| obj.get(k)) {
                        if !v.is_null() {
                            input.insert(k.into(), v.clone());
                        }
                    }
                }
                let mut child = prepare(e, &input, None, false)?;
                if !crate::rbac::object_allowed(conn, user, e, "add", &child) {
                    return Err(VErr::new(403, "allocated prefix would be outside your permission constraints"));
                }
                insert_object(conn, e, &mut child, Some(&user.id), request_id)?;
                Ok(child)
            });
            match result {
                Ok(child) => resp(201, present(conn, e, &child, false, false)),
                Err(e2) => verr_resp(&e2),
            }
        }
        ("available-ips", Method::GET) if e.name == "prefix" => {
            let count: usize = qget(query, "count").and_then(|v| v.parse().ok()).unwrap_or(5).min(100);
            match available_ips(conn, &obj, count) {
                Ok(list) => resp(200, json!({"available": list})),
                Err(e2) => verr_resp(&e2),
            }
        }
        ("available-ips", Method::POST) if e.name == "prefix" => {
            let ipe = entity("ip_address").unwrap();
            let result = tx(conn, || {
                // allocation inside BEGIN IMMEDIATE (tx) covering read->choose->insert
                let cand = available_ips(conn, &obj, 1)?;
                let Some(addr) = cand.first() else {
                    return Err(VErr::new(409, "no available IP addresses in prefix"));
                };
                let mut input = Map::new();
                input.insert("address".into(), json!(addr));
                input.insert("namespace_id".into(), obj.get("namespace_id").cloned().unwrap_or(Value::Null));
                for k in ["vrf_id", "tenant_id", "role_id", "status_id", "dns_name", "description"] {
                    if let Some(v) = body.get(k).or_else(|| obj.get(k)) {
                        if !v.is_null() {
                            input.insert(k.into(), v.clone());
                        }
                    }
                }
                let mut ip = prepare(ipe, &input, None, false)?;
                if !crate::rbac::object_allowed(conn, user, ipe, "add", &ip) {
                    return Err(VErr::new(403, "allocated IP would be outside your permission constraints"));
                }
                insert_object(conn, ipe, &mut ip, Some(&user.id), request_id)?;
                Ok(ip)
            });
            match result {
                Ok(ip) => resp(201, present(conn, ipe, &ip, false, false)),
                Err(e2) => verr_resp(&e2),
            }
        }
        ("members", Method::GET) if e.name == "dynamic_group" => {
            let ct = validate::s(&obj, "content_type").unwrap_or("");
            let Some(target) = entity(ct) else {
                return err_resp(422, "validation", "dynamic group has unknown content_type");
            };
            if !auth::can(conn, user, ct, "view") {
                return err_resp(403, "forbidden", "no view permission on member entity");
            }
            if validate::s(&obj, "group_type") == Some("static") {
                let ids: Vec<String> = validate::arr(&obj, "member_ids")
                    .iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect();
                let members: Vec<Value> = ids
                    .iter()
                    .filter_map(|mid| db::fetch(conn, target, mid))
                    .filter(|o| crate::rbac::object_allowed(conn, user, target, "view", o))
                    .map(|o| present(conn, target, &o, true, false))
                    .collect();
                return resp(200, json!({"count": members.len(), "results": members}));
            }
            let mut q: Vec<(String, String)> = vec![("limit".into(), "200".into())];
            if let Some(filter) = obj.get("filter").and_then(|v| v.as_object()) {
                for (k, v) in filter {
                    let vs = match v {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    q.push((k.clone(), vs));
                }
            }
            match list_objects_scoped(conn, target, &q, Some(user)) {
                Ok(v) => resp(200, v),
                Err(e2) => verr_resp(&e2),
            }
        }
        ("elevation", Method::GET) if e.name == "rack" => {
            resp(200, crate::extras::rack_elevation_scoped(conn, &obj, Some(user)))
        }
        ("trace", Method::GET) => match crate::extras::trace_scoped(conn, &e.name, id, Some(user)) {
            Ok(v) => resp(200, v),
            Err(e2) => verr_resp(&e2),
        },
        ("test", Method::POST) if e.name == "webhook" => {
            let result = tx(conn, || crate::webhooks::enqueue_test(conn, &obj));
            match result {
                Ok(delivery_id) => resp(
                    201,
                    json!({"queued": true, "delivery_id": delivery_id, "event": "test"}),
                ),
                Err(e2) => verr_resp(&e2),
            }
        }
        ("retry", Method::POST) if e.name == "webhook_delivery" => {
            let status = validate::s(&obj, "status").unwrap_or("");
            if status != "dead" && status != "failed" {
                return err_resp(
                    422,
                    "validation",
                    &format!("only dead/failed deliveries can be retried (status={})", status),
                );
            }
            let result = tx(conn, || {
                conn.execute(
                    "UPDATE webhook_delivery SET status='pending', attempts=0, next_retry=NULL, response_code=NULL, updated=?1, version=version+1 WHERE id=?2",
                    params![util::now_iso(), id],
                )
                .map_err(|err| VErr::new(500, err.to_string()))?;
                Ok(db::fetch(conn, e, id).unwrap_or_default())
            });
            match result {
                Ok(fresh) => resp(200, present(conn, e, &fresh, false, false)),
                Err(e2) => verr_resp(&e2),
            }
        }
        ("config-context", Method::GET) if e.name == "device" => {
            resp(200, json!({"device": id, "config_context": resolve_config_context(conn, &obj)}))
        }
        _ => err_resp(404, "not_found", "no such sub-resource"),
    }
}

fn available_prefixes(
    conn: &Connection,
    obj: &Map<String, Value>,
    plen: i64,
    count: usize,
) -> Result<Vec<ipam::Net>, VErr> {
    let net = validate::s(obj, "prefix")
        .and_then(ipam::parse_cidr)
        .ok_or_else(|| VErr::new(422, "invalid prefix"))?;
    if plen <= net.prefixlen || plen > net.bits() {
        return Err(VErr::new(422, format!(
            "prefix_length must be {}..{}", net.prefixlen + 1, net.bits()
        )));
    }
    let taken: Vec<ipam::Net> = validate::rows_where(
        conn,
        entity("prefix").unwrap(),
        "namespace_id",
        validate::s(obj, "namespace_id").unwrap_or(""),
    )
        .iter()
        .filter(|r| {
            validate::s(r, "namespace_id") == validate::s(obj, "namespace_id")
                && validate::s(r, "vrf_id") == validate::s(obj, "vrf_id")
                && validate::s(r, "id") != validate::s(obj, "id")
        })
        .filter_map(|r| validate::s(r, "prefix").and_then(ipam::parse_cidr))
        .filter(|n| net.contains(n))
        .collect();
    Ok(ipam::free_child_prefixes(&net, plen, &taken, count))
}

fn available_ips(
    conn: &Connection,
    obj: &Map<String, Value>,
    count: usize,
) -> Result<Vec<String>, VErr> {
    let net = validate::s(obj, "prefix")
        .and_then(ipam::parse_cidr)
        .ok_or_else(|| VErr::new(422, "invalid prefix"))?;
    let lo = net.bytes();
    let hi = if net.prefixlen == 0 {
        vec![0xffu8; lo.len()]
    } else {
        let span = (net.bits() - net.prefixlen).min(127);
        ipam::Net {
            family: net.family,
            addr: net.addr.saturating_add((1u128 << span) - 1),
            prefixlen: net.prefixlen,
        }
        .bytes()
    };
    let used: Vec<u128> = match conn.prepare(
        "SELECT _bytes FROM ip_address WHERE namespace_id=?1 AND _vrf_scope=?2 AND _family=?3 AND _bytes>=?4 AND _bytes<=?5",
    ) {
        Ok(mut stmt) => stmt
            .query_map(
                params![
                    validate::s(obj, "namespace_id").unwrap_or(""),
                    validate::s(obj, "vrf_id").unwrap_or("global"),
                    net.family,
                    lo,
                    hi
                ],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .map(|it| {
                it.filter_map(|r| r.ok())
                    .map(|b| b.iter().fold(0u128, |a, byte| (a << 8) | *byte as u128))
                    .collect()
            })
            .unwrap_or_default(),
        Err(_) => vec![],
    };
    Ok(ipam::free_addresses(&net, &used, count)
        .iter()
        .map(|a| format!("{}/{}", ipam::addr_text(net.family, *a), net.prefixlen))
        .collect())
}

/// Config-context merge (8.7/9.2): weight asc, tie name asc then id asc;
/// deep-merge objects, arrays/scalars/null replace.
pub fn resolve_config_context(conn: &Connection, device: &Map<String, Value>) -> Value {
    // location ancestors
    let mut loc_ids: Vec<String> = vec![];
    let mut cur = validate::s(device, "location_id").map(|s| s.to_string());
    while let Some(lid) = cur {
        loc_ids.push(lid.clone());
        cur = db::fetch(conn, entity("location").unwrap(), &lid)
            .and_then(|r| validate::s(&r, "parent_id").map(|s| s.to_string()));
    }
    let mut contexts: Vec<Map<String, Value>> = validate::all_rows(conn, entity("config_context").unwrap())
        .into_iter()
        .filter(|c| validate::b(c, "is_active"))
        .filter(|c| {
            let has = |field: &str, val: Option<&str>| {
                val.map(|v| validate::arr(c, field).iter().any(|x| x.as_str() == Some(v)))
                    .unwrap_or(false)
            };
            let any_scope = ["location_ids", "tenant_ids", "role_ids", "platform_ids", "device_type_ids", "cluster_ids", "cluster_group_ids"]
                .iter().any(|f| !validate::arr(c, f).is_empty());
            if !any_scope {
                return true; // global context
            }
            let cluster_group_id = validate::s(device, "cluster_id")
                .and_then(|cid| db::fetch(conn, entity("cluster").unwrap(), cid))
                .and_then(|cl| validate::s(&cl, "group_id").map(|x| x.to_string()));
            loc_ids.iter().any(|lid| has("location_ids", Some(lid)))
                || has("tenant_ids", validate::s(device, "tenant_id"))
                || has("role_ids", validate::s(device, "role_id"))
                || has("platform_ids", validate::s(device, "platform_id"))
                || has("device_type_ids", validate::s(device, "device_type_id"))
                || has("cluster_ids", validate::s(device, "cluster_id"))
                || has("cluster_group_ids", cluster_group_id.as_deref())
        })
        .collect();
    contexts.sort_by(|a, b| {
        let wa = a.get("weight").and_then(|v| v.as_i64()).unwrap_or(1000);
        let wb = b.get("weight").and_then(|v| v.as_i64()).unwrap_or(1000);
        wa.cmp(&wb)
            .then_with(|| validate::s(a, "name").cmp(&validate::s(b, "name")))
            .then_with(|| validate::s(a, "id").cmp(&validate::s(b, "id")))
    });
    let mut merged = json!({});
    for c in &contexts {
        if let Some(data) = c.get("data") {
            deep_merge(&mut merged, data);
        }
    }
    if let Some(local) = device.get("config_context") {
        if local.is_object() {
            deep_merge(&mut merged, local);
        }
    }
    merged
}

fn deep_merge(base: &mut Value, overlay: &Value) {
    match (base, overlay) {
        (Value::Object(b), Value::Object(o)) => {
            for (k, v) in o {
                match b.get_mut(k) {
                    Some(existing) => deep_merge(existing, v),
                    None => {
                        b.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        (b, o) => *b = o.clone(),
    }
}

// ---------- OIDC relying party (SSO M6) ----------

fn redirect_resp(location: &str, set_cookies: &[String]) -> Response {
    let mut b = Response::builder().status(302).header("location", location);
    for c in set_cookies {
        b = b.header("set-cookie", c);
    }
    b.body(Body::empty()).unwrap()
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let cookie = headers.get("cookie").and_then(|v| v.to_str().ok())?;
    for part in cookie.split(';') {
        if let Some(v) = part.trim().strip_prefix(&format!("{}=", name)) {
            return Some(v.to_string());
        }
    }
    None
}

fn handle_oidc(
    state: &AppState,
    method: &Method,
    path: &str,
    query: &[(String, String)],
    headers: &HeaderMap,
) -> Response {
    let Some(oidc) = &state.oidc else {
        return err_resp(404, "not_found", "OIDC login not configured");
    };
    match (path, method) {
        ("/auth/oidc/login", &Method::GET) => {
            let discovery = match oidc.discovery() {
                Ok(d) => d,
                Err(e) => return err_resp(502, "oidc", &e),
            };
            let state_token = crate::oidc::random_token();
            let nonce = crate::oidc::random_token();
            let verifier = crate::oidc::random_token();
            {
                let mut pending = state.oidc_pending.lock().unwrap();
                let now = util::now_unix();
                pending.retain(|_, (_, _, exp)| *exp > now);
                pending.insert(
                    state_token.clone(),
                    (nonce.clone(), verifier.clone(), now + 600),
                );
            }
            let sep = if discovery.authorization_endpoint.contains('?') { "&" } else { "?" };
            let url = format!(
                "{}{}response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
                discovery.authorization_endpoint,
                sep,
                crate::oidc::url_encode(&oidc.client_id),
                crate::oidc::url_encode(&oidc.redirect_uri),
                crate::oidc::url_encode("openid profile email"),
                crate::oidc::url_encode(&state_token),
                crate::oidc::url_encode(&nonce),
                crate::oidc::pkce_challenge(&verifier),
            );
            redirect_resp(
                &url,
                &[format!(
                    "forgesot_oidc_state={}; HttpOnly; SameSite=Lax; Path=/auth/oidc; Max-Age=600",
                    state_token
                )],
            )
        }
        ("/auth/oidc/callback", &Method::GET) => {
            if let Some(err) = qget(query, "error") {
                return err_resp(401, "oidc", &format!("OIDC provider returned error: {}", err));
            }
            let (Some(code), Some(state_token)) = (qget(query, "code"), qget(query, "state"))
            else {
                return err_resp(400, "oidc", "callback requires code and state");
            };
            // State must match the browser-bound cookie AND a live,
            // single-use pending flow (CSRF / login-confusion guard).
            let cookie_state = cookie_value(headers, "forgesot_oidc_state").unwrap_or_default();
            if !util::ct_eq(&cookie_state, state_token) {
                return err_resp(401, "oidc", "OIDC state mismatch");
            }
            let pending = state.oidc_pending.lock().unwrap().remove(state_token);
            let Some((nonce, verifier, exp)) = pending else {
                return err_resp(401, "oidc", "OIDC state unknown or already used");
            };
            if exp <= util::now_unix() {
                return err_resp(401, "oidc", "OIDC login flow expired; retry");
            }
            let id_token = match oidc.exchange_code(code, &verifier) {
                Ok(t) => t,
                Err(e) => return err_resp(401, "oidc", &e),
            };
            let claims = match oidc.verify_jwt(&id_token, Some(&nonce)) {
                Ok(c) => c,
                Err(e) => return err_resp(401, "oidc", &format!("id_token rejected: {}", e)),
            };
            let conn = state.conn.lock().unwrap();
            let user = match crate::oidc::sync_user(&conn, &oidc.issuer, &claims, true) {
                Ok(u) => u,
                Err(e) => return err_resp(403, "forbidden", &e),
            };
            let (session, _csrf) =
                auth::create_session(&conn, &user.id, user.read_only, true);
            let clear_state =
                "forgesot_oidc_state=; HttpOnly; SameSite=Lax; Path=/auth/oidc; Max-Age=0"
                    .to_string();
            let session_cookie = format!(
                "forgesot_session={}; HttpOnly; SameSite=Lax; Path=/; Max-Age=43200",
                session
            );
            if state.gui {
                redirect_resp("/", &[session_cookie, clear_state])
            } else {
                let mut r = resp(200, json!({"user": auth::user_json(&user)}));
                r.headers_mut()
                    .insert("set-cookie", session_cookie.parse().unwrap());
                r.headers_mut()
                    .append("set-cookie", clear_state.parse().unwrap());
                r
            }
        }
        ("/auth/oidc/logout", &Method::GET) | ("/auth/oidc/logout", &Method::POST) => {
            if let Some(v) = cookie_value(headers, "forgesot_session") {
                let conn = state.conn.lock().unwrap();
                let _ = conn.execute(
                    "DELETE FROM _sessions WHERE token_hash=?1",
                    params![util::sha256_hex(&v)],
                );
            }
            let clear =
                "forgesot_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0".to_string();
            // RP-initiated logout when the provider advertises it. No
            // id_token_hint: the id_token is never stored (documented
            // limit; provider may show its own logout confirmation).
            match oidc.discovery() {
                Ok(d) => match d.end_session_endpoint {
                    Some(ep) => redirect_resp(&ep, &[clear]),
                    None => redirect_resp("/", &[clear]),
                },
                Err(_) => redirect_resp("/", &[clear]),
            }
        }
        _ => err_resp(404, "not_found", "no such OIDC route"),
    }
}
