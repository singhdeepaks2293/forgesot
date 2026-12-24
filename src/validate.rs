use crate::db;
use crate::ipam;
use crate::registry::{entity, registry, valid_ident, Entity, CABLE_TARGETS};
use rusqlite::{params, Connection};
use serde_json::{json, Map, Value};

#[derive(Debug)]
pub struct VErr {
    pub status: u16,
    pub message: String,
    pub fields: Map<String, Value>,
}
impl VErr {
    pub fn new(status: u16, msg: impl Into<String>) -> Self {
        VErr { status, message: msg.into(), fields: Map::new() }
    }
    pub fn field(mut self, f: &str, msg: &str) -> Self {
        self.fields.insert(f.into(), json!(msg));
        self
    }
}
pub type VRes<T> = Result<T, VErr>;
fn bad(msg: impl Into<String>) -> VErr {
    VErr::new(422, msg)
}

pub fn s<'a>(o: &'a Map<String, Value>, k: &str) -> Option<&'a str> {
    o.get(k).and_then(|v| v.as_str()).filter(|x| !x.is_empty())
}
pub fn i(o: &Map<String, Value>, k: &str) -> Option<i64> {
    o.get(k).and_then(|v| v.as_i64())
}
pub fn b(o: &Map<String, Value>, k: &str) -> bool {
    o.get(k).and_then(|v| v.as_bool()).unwrap_or(false)
}
pub fn arr<'a>(o: &'a Map<String, Value>, k: &str) -> Vec<&'a Value> {
    o.get(k).and_then(|v| v.as_array()).map(|a| a.iter().collect()).unwrap_or_default()
}
pub fn all_rows(conn: &Connection, e: &Entity) -> Vec<Map<String, Value>> {
    let Ok(mut stmt) = conn.prepare(&format!("SELECT * FROM \"{}\"", e.name)) else {
        return vec![];
    };
    let rows = stmt.query_map([], |r| db::row_to_json(e, r));
    match rows {
        Ok(it) => it.filter_map(|r| r.ok()).collect(),
        Err(_) => vec![],
    }
}
/// Indexed subset query (load-test hot paths; avoids full-table scans).
pub fn rows_where(conn: &Connection, e: &Entity, col: &str, val: &str) -> Vec<Map<String, Value>> {
    let Ok(mut stmt) = conn.prepare(&format!(
        "SELECT * FROM \"{}\" WHERE \"{}\"=?1", e.name, col
    )) else {
        return vec![];
    };
    let rows = stmt.query_map(params![val], |r| db::row_to_json(e, r));
    match rows {
        Ok(it) => it.filter_map(|r| r.ok()).collect(),
        Err(_) => vec![],
    }
}
fn fetch(conn: &Connection, name: &str, id: &str) -> Option<Map<String, Value>> {
    entity(name).and_then(|e| db::fetch(conn, e, id))
}

/// Object IDs are interpolated into GUI data-attributes, option values
/// and URL path segments, so an import-supplied ID must never carry
/// quotes, angle brackets, whitespace/control or path separators
/// (stored-XSS / route-confusion via CSV/JSON import). Generated IDs
/// are UUIDs; imports may keep an external ID only in this charset:
/// `^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$` (leading alnum also rejects
/// "." / ".." path segments).
pub fn valid_object_id(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 128
        && v.chars().next().map(|c| c.is_ascii_alphanumeric()).unwrap_or(false)
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-'))
}

pub fn check_object_id(v: &str) -> VRes<()> {
    if valid_object_id(v) {
        Ok(())
    } else {
        Err(bad(
            "id must match ^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$ \
             (no quotes, angle brackets, spaces or slashes)",
        )
        .field("id", "invalid object id"))
    }
}

fn valid_slug(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 100
        && v.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
        && !v.starts_with('-')
}
fn valid_mac(v: &str) -> bool {
    let parts: Vec<&str> = v.split([':', '-']).collect();
    parts.len() == 6
        && parts.iter().all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
}
fn valid_date(v: &str) -> bool {
    let p: Vec<&str> = v.split('-').collect();
    p.len() == 3
        && p[0].len() == 4
        && p.iter().all(|x| x.chars().all(|c| c.is_ascii_digit()))
        && p[1].parse::<u32>().map(|m| (1..=12).contains(&m)).unwrap_or(false)
        && p[2].parse::<u32>().map(|d| (1..=31).contains(&d)).unwrap_or(false)
}

pub fn validate_field_types(e: &Entity, o: &Map<String, Value>) -> VRes<()> {
    for f in &e.fields {
        let Some(v) = o.get(&f.name) else { continue };
        if v.is_null() {
            if f.required {
                return Err(bad(format!("{} is required", f.name)).field(&f.name, "required"));
            }
            continue;
        }
        let err = |m: &str| bad(format!("{}: {}", f.name, m)).field(&f.name, m);
        match f.ty.as_str() {
            "string" | "text" | "fk" => {
                if !v.is_string() {
                    return Err(err("must be a string"));
                }
                if f.required && v.as_str().unwrap().trim().is_empty() {
                    return Err(err("must not be empty"));
                }
                // FK values are object IDs: same charset as `id` itself,
                // so a quote-bearing reference can never be stored and
                // later rendered into a GUI attribute.
                if f.ty == "fk"
                    && !v.as_str().unwrap().is_empty()
                    && !valid_object_id(v.as_str().unwrap())
                {
                    return Err(err("invalid object id reference"));
                }
            }
            "slug" => {
                if !v.as_str().map(valid_slug).unwrap_or(false) {
                    return Err(err("invalid slug"));
                }
            }
            "int" => {
                if !v.is_i64() {
                    return Err(err("must be an integer"));
                }
            }
            "vid" => match v.as_i64() {
                Some(n) if (1..=4094).contains(&n) => {}
                _ => return Err(err("vid must be 1..4094")),
            },
            "asn" => match v.as_i64() {
                Some(n) if (1..=4294967295).contains(&n) => {}
                _ => return Err(err("asn must be 1..4294967295")),
            },
            "decimal" | "lat" | "long" => {
                let Some(n) = v.as_f64() else {
                    return Err(err("must be a number"));
                };
                if f.ty == "lat" && !(-90.0..=90.0).contains(&n) {
                    return Err(err("latitude -90..90"));
                }
                if f.ty == "long" && !(-180.0..=180.0).contains(&n) {
                    return Err(err("longitude -180..180"));
                }
            }
            "bool" => {
                if !v.is_boolean() {
                    return Err(err("must be a boolean"));
                }
            }
            "date" => {
                if !v.as_str().map(valid_date).unwrap_or(false) {
                    return Err(err("invalid date YYYY-MM-DD"));
                }
            }
            "datetime" => {
                let ok = v.as_str().map(|x| x.len() >= 19 && valid_date(&x[..10])).unwrap_or(false);
                if !ok {
                    return Err(err("invalid datetime"));
                }
            }
            "email" => {
                let ok = v.as_str().map(|x| {
                    let p: Vec<&str> = x.split('@').collect();
                    p.len() == 2 && !p[0].is_empty() && p[1].contains('.')
                }).unwrap_or(false);
                if !ok {
                    return Err(err("invalid email"));
                }
            }
            "url" => {
                let ok = v.as_str().map(|x| x.starts_with("http://") || x.starts_with("https://")).unwrap_or(false);
                if !ok {
                    return Err(err("url must start http:// or https://"));
                }
            }
            "mac" => {
                if !v.as_str().map(valid_mac).unwrap_or(false) {
                    return Err(err("invalid MAC address"));
                }
            }
            "ip" => {
                if v.as_str().and_then(ipam::parse_ip).is_none() {
                    return Err(err("invalid IP address"));
                }
            }
            "cidr" => {
                if v.as_str().and_then(ipam::parse_cidr).is_none() {
                    return Err(err("invalid CIDR (address/prefixlen)"));
                }
            }
            "color" => {
                let ok = v.as_str().map(|x| {
                    let h = x.strip_prefix('#').unwrap_or(x);
                    h.len() == 6 && h.chars().all(|c| c.is_ascii_hexdigit())
                }).unwrap_or(false);
                if !ok {
                    return Err(err("color must be 6 hex digits"));
                }
            }
            "enum" => {
                if !v.as_str().map(|x| f.enum_values.iter().any(|e| e == x)).unwrap_or(false) {
                    return Err(err(&format!("must be one of {}", f.enum_values.join(", "))));
                }
            }
            "strings" | "fklist" => {
                let Some(a) = v.as_array() else {
                    return Err(err("must be an array of strings"));
                };
                if a.iter().any(|x| !x.is_string()) {
                    return Err(err("must be an array of strings"));
                }
                if f.ty == "fklist"
                    && a.iter().any(|x| !valid_object_id(x.as_str().unwrap()))
                {
                    return Err(err("invalid object id reference"));
                }
            }
            "ints" => {
                let Some(a) = v.as_array() else {
                    return Err(err("must be an array of integers"));
                };
                if a.iter().any(|x| !x.is_i64()) {
                    return Err(err("must be an array of integers"));
                }
            }
            "json" => {}
            _ => {}
        }
    }
    Ok(())
}

fn check_unique(conn: &Connection, e: &Entity, o: &Map<String, Value>, self_id: Option<&str>) -> VRes<()> {
    let mut sets: Vec<Vec<String>> = e
        .fields
        .iter()
        .filter(|f| f.unique)
        .map(|f| vec![f.name.clone()])
        .collect();
    sets.extend(e.unique_together.clone());
    for set in sets {
        // skip if all null (e.g. asset_tag)
        if set.iter().all(|c| o.get(c).map(|v| v.is_null()).unwrap_or(true)) {
            continue;
        }
        // normalized NULL-scope comparison via IS (8.2)
        let conds: Vec<String> = set.iter().enumerate().map(|(idx, c)| format!("\"{}\" IS ?{}", c, idx + 1)).collect();
        let sql = format!("SELECT id FROM \"{}\" WHERE {}", e.name, conds.join(" AND "));
        let vals: Vec<rusqlite::types::Value> = set
            .iter()
            .map(|c| match o.get(c) {
                Some(Value::String(s)) => rusqlite::types::Value::Text(s.clone()),
                Some(Value::Number(n)) => {
                    if let Some(i) = n.as_i64() {
                        rusqlite::types::Value::Integer(i)
                    } else {
                        rusqlite::types::Value::Real(n.as_f64().unwrap_or(0.0))
                    }
                }
                Some(Value::Bool(b)) => rusqlite::types::Value::Integer(*b as i64),
                _ => rusqlite::types::Value::Null,
            })
            .collect();
        if let Ok(mut stmt) = conn.prepare(&sql) {
            if let Ok(ids) = stmt.query_map(rusqlite::params_from_iter(vals.iter()), |r| r.get::<_, String>(0)) {
                for id in ids.flatten() {
                    if Some(id.as_str()) != self_id {
                        return Err(VErr::new(409, format!(
                            "{} with same {} already exists", e.name, set.join("+")
                        )).field(&set[0], "duplicate"));
                    }
                }
            }
        }
    }
    // source+external_ref uniqueness (8.6)
    if let (Some(src), Some(ext)) = (s(o, "source"), s(o, "external_ref")) {
        let dup: Option<String> = conn
            .query_row(
                &format!("SELECT id FROM \"{}\" WHERE source=?1 AND external_ref=?2", e.name),
                params![src, ext],
                |r| r.get(0),
            )
            .ok();
        if let Some(id) = dup {
            if Some(id.as_str()) != self_id {
                return Err(VErr::new(409, "duplicate source+external_ref"));
            }
        }
    }
    Ok(())
}

fn check_custom_fields(conn: &Connection, e: &Entity, o: &Map<String, Value>) -> VRes<()> {
    let empty = Map::new();
    let obj = match o.get("custom_fields") {
        None | Some(Value::Null) => &empty,
        Some(cf) => match cf.as_object() {
            Some(obj) => obj,
            None => {
                return Err(bad("custom_fields must be an object")
                    .field("custom_fields", "must be object"))
            }
        },
    };
    let defs = all_rows(conn, entity("custom_field").unwrap());
    let applicable: Vec<&Map<String, Value>> = defs
        .iter()
        .filter(|d| {
            arr(d, "content_types").iter().any(|x| x.as_str() == Some(&e.name))
        })
        .collect();
    for (k, v) in obj {
        if !valid_ident(k) {
            return Err(bad(format!("invalid custom field key {}", k)).field("custom_fields", "bad key"));
        }
        let Some(def) = applicable.iter().find(|d| s(d, "name") == Some(k.as_str())) else {
            return Err(bad(format!("undeclared custom field '{}' for {}", k, e.name))
                .field("custom_fields", "undeclared key"));
        };
        if v.to_string().len() > 65536 {
            return Err(bad("custom field value too large"));
        }
        let ty = s(def, "type").unwrap_or("text");
        let ok = match ty {
            "int" => v.is_i64(),
            "decimal" => v.is_number(),
            "bool" => v.is_boolean(),
            "text" | "longtext" | "date" | "datetime" | "url" | "object" => v.is_string(),
            "select" => arr(def, "choices").iter().any(|c| *c == v),
            "multi-select" => v.as_array().map(|a| {
                a.iter().all(|x| arr(def, "choices").iter().any(|c| *c == x))
            }).unwrap_or(false),
            "multi-object" => v.is_array(),
            _ => true,
        };
        if !ok {
            return Err(bad(format!("custom field '{}' wrong type ({})", k, ty))
                .field("custom_fields", "wrong type"));
        }
        if let Some(n) = v.as_f64() {
            if let Some(min) = def.get("validation_min").and_then(|x| x.as_f64()) {
                if n < min { return Err(bad(format!("custom field '{}' below min", k))); }
            }
            if let Some(max) = def.get("validation_max").and_then(|x| x.as_f64()) {
                if n > max { return Err(bad(format!("custom field '{}' above max", k))); }
            }
        }
    }
    for def in &applicable {
        if b(def, "required") {
            let name = s(def, "name").unwrap_or("");
            if !obj.contains_key(name) {
                return Err(bad(format!("required custom field '{}' missing", name))
                    .field("custom_fields", "required missing"));
            }
        }
    }
    Ok(())
}

fn check_status_role(conn: &Connection, e: &Entity, o: &Map<String, Value>) -> VRes<()> {
    for (field, target) in [("status_id", "status"), ("role_id", "role")] {
        if let Some(id) = s(o, field) {
            if let Some(row) = fetch(conn, target, id) {
                let cts = arr(&row, "content_types");
                if !cts.is_empty()
                    && !cts.iter().any(|x| x.as_str() == Some(&e.name) || x.as_str() == Some("*"))
                {
                    return Err(bad(format!(
                        "{} '{}' is not applicable to {}",
                        target,
                        s(&row, "name").unwrap_or(id),
                        e.name
                    )).field(field, "not applicable to this entity"));
                }
            }
        }
    }
    Ok(())
}

fn check_poly(conn: &Connection, e: &Entity, o: &Map<String, Value>) -> VRes<()> {
    for p in &e.polymorphic {
        let (t, id) = (s(o, &p.type_field), s(o, &p.id_field));
        match (t, id) {
            (None, None) => {
                // required-ness handled by field required flags
            }
            (Some(t), Some(id)) => {
                if !p.allowlist.is_empty() && !p.allowlist.iter().any(|a| a == t) {
                    return Err(bad(format!(
                        "{} '{}' not in allowlist for {}",
                        p.type_field, t, e.name
                    )).field(&p.type_field, "not allowed"));
                }
                let Some(target) = entity(t) else {
                    return Err(bad(format!("unknown entity type '{}'", t))
                        .field(&p.type_field, "unknown type"));
                };
                if !db::exists(conn, &target.name, id) {
                    return Err(bad(format!("{} target {}:{} does not exist", e.name, t, id))
                        .field(&p.id_field, "does not exist"));
                }
            }
            _ => {
                return Err(bad(format!(
                    "{} and {} must be set together", p.type_field, p.id_field
                )));
            }
        }
    }
    Ok(())
}

fn cycle_check(conn: &Connection, e: &Entity, o: &Map<String, Value>, self_id: Option<&str>) -> VRes<()> {
    // generic parent_id self-reference cycle check (8.3)
    let Some(pf) = e.field("parent_id") else { return Ok(()) };
    if pf.fk.as_deref() != Some(e.name.as_str()) {
        return Ok(());
    }
    let mut cur = s(o, "parent_id").map(|x| x.to_string());
    let mut seen = std::collections::HashSet::new();
    while let Some(id) = cur {
        if Some(id.as_str()) == self_id || !seen.insert(id.clone()) {
            return Err(bad(format!("{} parent cycle", e.name)).field("parent_id", "cycle"));
        }
        cur = fetch(conn, &e.name, &id).and_then(|r| s(&r, "parent_id").map(|x| x.to_string()));
    }
    Ok(())
}

fn exactly_one(o: &Map<String, Value>, fields: &[&str], what: &str) -> VRes<()> {
    let n = fields.iter().filter(|f| s(o, f).is_some()).count();
    if n != 1 {
        return Err(bad(format!("{}: exactly one of {} must be set", what, fields.join(", "))));
    }
    Ok(())
}

pub fn validate(conn: &Connection, e: &Entity, o: &Map<String, Value>, self_id: Option<&str>) -> VRes<()> {
    validate_field_types(e, o)?;
    // FK existence
    for f in &e.fields {
        if f.ty == "fk" {
            if let Some(id) = s(o, &f.name) {
                let t = f.fk.as_ref().unwrap();
                if !db::exists(conn, t, id) {
                    return Err(bad(format!("{} references missing {} {}", f.name, t, id))
                        .field(&f.name, "does not exist"));
                }
                if self_id == Some(id) && t == &e.name
                    && matches!(f.name.as_str(), "parent_id" | "lag_id" | "bridge_id" | "qinq_svlan_id" | "nat_inside_id" | "parent_device_id")
                {
                    return Err(bad(format!("{} cannot reference itself", f.name)).field(&f.name, "self reference"));
                }
            }
        }
        if f.ty == "fklist" {
            let t = f.fk.as_ref().unwrap();
            for v in arr(o, &f.name) {
                if let Some(id) = v.as_str() {
                    if !db::exists(conn, t, id) {
                        return Err(bad(format!("{} references missing {} {}", f.name, t, id))
                            .field(&f.name, "does not exist"));
                    }
                }
            }
        }
    }
    check_unique(conn, e, o, self_id)?;
    check_status_role(conn, e, o)?;
    check_custom_fields(conn, e, o)?;
    check_poly(conn, e, o)?;
    cycle_check(conn, e, o, self_id)?;
    specific(conn, e, o, self_id)
}

fn iface_kind(o: &Map<String, Value>) -> &'static str {
    match s(o, "type").unwrap_or("") {
        "lag" => "lag",
        "bridge" => "bridge",
        "virtual" => "virtual",
        t if t.starts_with("802.11") => "wireless",
        _ => "physical",
    }
}

fn specific(conn: &Connection, e: &Entity, o: &Map<String, Value>, self_id: Option<&str>) -> VRes<()> {
    match e.name.as_str() {
        "location" => {
            if let Some(pid) = s(o, "parent_id") {
                let parent = fetch(conn, "location", pid).unwrap();
                let child_type = fetch(conn, "location_type", s(o, "location_type_id").unwrap_or(""));
                let parent_type = fetch(conn, "location_type", s(&parent, "location_type_id").unwrap_or(""));
                if let (Some(ct), Some(pt)) = (child_type, parent_type) {
                    let allowed: Vec<String> = arr(&pt, "allowed_child_types")
                        .iter().filter_map(|x| x.as_str().map(|y| y.to_string())).collect();
                    let ct_slug = s(&ct, "slug").unwrap_or("");
                    if !allowed.is_empty() && !allowed.iter().any(|a| a == ct_slug) {
                        // nestable same-type allowed
                        if !(b(&pt, "nestable") && s(&pt, "slug") == Some(ct_slug)) {
                            return Err(bad(format!(
                                "location type '{}' cannot contain '{}'",
                                s(&pt, "slug").unwrap_or("?"), ct_slug
                            )).field("parent_id", "parent type does not allow this child type"));
                        }
                    } else if allowed.is_empty() {
                        if let Some(expected) = s(&ct, "parent_id") {
                            if expected != s(&parent, "location_type_id").unwrap_or("") {
                                return Err(bad("location parent is of the wrong location_type")
                                    .field("parent_id", "wrong parent type"));
                            }
                        }
                    }
                }
            }
        }
        "interface" => validate_interface(conn, o, self_id)?,
        "vm_interface" => {
            let vm = s(o, "vm_id").unwrap_or("");
            for f in ["parent_id", "bridge_id"] {
                if let Some(tid) = s(o, f) {
                    let t = fetch(conn, "vm_interface", tid).unwrap();
                    if s(&t, "vm_id") != Some(vm) {
                        return Err(bad(format!("{} must be on same VM", f)).field(f, "different VM"));
                    }
                    if s(&t, "parent_id").is_some() || s(&t, "bridge_id").is_some() {
                        return Err(bad(format!("{} target must not itself have parent/bridge", f)));
                    }
                }
            }
            if s(o, "parent_id").is_some() && s(o, "bridge_id").is_some() {
                return Err(bad("vm_interface cannot have both parent and bridge"));
            }
        }
        "cable" => validate_cable(conn, o, self_id)?,
        "device" => {
            if let (Some(rack_id), Some(pos)) = (s(o, "rack_id"), i(o, "position")) {
                let rack = fetch(conn, "rack", rack_id).unwrap();
                if s(&rack, "location_id") != s(o, "location_id") {
                    return Err(bad("device location must match rack location").field("rack_id", "location mismatch"));
                }
                let dt = fetch(conn, "device_type", s(o, "device_type_id").unwrap_or(""));
                let height = dt.as_ref()
                    .and_then(|d| d.get("u_height")).and_then(|v| v.as_f64())
                    .map(|h| h.ceil() as i64).unwrap_or(1).max(1);
                let rack_u = i(&rack, "u_height").unwrap_or(42);
                if pos < 1 || pos + height - 1 > rack_u {
                    return Err(bad(format!("position {}+height {} exceeds rack {}U", pos, height, rack_u))
                        .field("position", "out of rack bounds"));
                }
                let face = s(o, "face").unwrap_or("front");
                for other in rows_where(conn, e, "rack_id", rack_id) {
                    if Some(other["id"].as_str().unwrap_or("")) == self_id { continue; }
                    let oface = s(&other, "face").unwrap_or("front");
                    if oface != face { continue; }
                    if let Some(opos) = i(&other, "position") {
                        let odt = fetch(conn, "device_type", s(&other, "device_type_id").unwrap_or(""));
                        let oh = odt.as_ref().and_then(|d| d.get("u_height"))
                            .and_then(|v| v.as_f64()).map(|h| h.ceil() as i64).unwrap_or(1).max(1);
                        if pos < opos + oh && opos < pos + height {
                            return Err(VErr::new(409, format!(
                                "rack unit overlap with device '{}' at U{}",
                                db::label_of(&other), opos
                            )).field("position", "rack overlap"));
                        }
                    }
                }
            }
            check_primary_ip(conn, o, "device")?;
        }
        "virtual_machine" => check_primary_ip(conn, o, "virtual_machine")?,
        "rack_reservation" => {
            let units: Vec<i64> = arr(o, "units").iter().filter_map(|v| v.as_i64()).collect();
            if units.is_empty() {
                return Err(bad("units must be a non-empty array").field("units", "required"));
            }
            for other in rows_where(conn, e, "rack_id", s(o, "rack_id").unwrap_or("")) {
                if Some(other["id"].as_str().unwrap_or("")) == self_id { continue; }
                let ou: Vec<i64> = arr(&other, "units").iter().filter_map(|v| v.as_i64()).collect();
                if units.iter().any(|u| ou.contains(u)) {
                    return Err(VErr::new(409, "rack reservation unit overlap"));
                }
            }
        }
        "prefix" | "aggregate" => {
            let net = ipam::parse_cidr(s(o, "prefix").unwrap_or("")).unwrap();
            if !net.is_network() {
                return Err(bad(format!("{} is not a network address (host bits set)", net.text()))
                    .field("prefix", "host bits set"));
            }
            if e.name == "prefix" {
                check_vrf_namespace(conn, o)?;
                // duplicate in scope (unique index also enforces)
                for other in rows_where(conn, e, "prefix", s(o, "prefix").unwrap_or("")) {
                    if Some(other["id"].as_str().unwrap_or("")) == self_id { continue; }
                    if s(&other, "namespace_id") == s(o, "namespace_id")
                        && s(&other, "vrf_id") == s(o, "vrf_id")
                        && s(&other, "prefix") == s(o, "prefix")
                    {
                        return Err(VErr::new(409, "duplicate prefix in namespace/vrf scope"));
                    }
                }
            }
        }
        "ip_address" => {
            check_vrf_namespace(conn, o)?;
            let net = ipam::parse_cidr(s(o, "address").unwrap_or("")).unwrap();
            let dup_rows: Vec<Map<String, Value>> = {
                let bytes = net.bytes();
                match conn.prepare(
                    "SELECT * FROM ip_address WHERE namespace_id=?1 AND _vrf_scope=?2 AND _family=?3 AND _bytes=?4",
                ) {
                    Ok(mut stmt) => stmt
                        .query_map(
                            params![
                                s(o, "namespace_id").unwrap_or(""),
                                s(o, "vrf_id").unwrap_or("global"),
                                net.family,
                                bytes
                            ],
                            |r| db::row_to_json(e, r),
                        )
                        .map(|it| it.filter_map(|r| r.ok()).collect())
                        .unwrap_or_default(),
                    Err(_) => vec![],
                }
            };
            for other in dup_rows {
                if Some(other["id"].as_str().unwrap_or("")) == self_id { continue; }
                if s(&other, "namespace_id") != s(o, "namespace_id")
                    || s(&other, "vrf_id") != s(o, "vrf_id") { continue; }
                if let Some(onet) = s(&other, "address").and_then(ipam::parse_cidr) {
                    if onet.family == net.family && onet.addr == net.addr {
                        // duplicate allowed only when one side has nat_inside (8.2)
                        if s(o, "nat_inside_id").is_none() && s(&other, "nat_inside_id").is_none() {
                            return Err(VErr::new(409,
                                "duplicate IP address in namespace/vrf (set nat_inside to allow)"));
                        }
                    }
                }
            }
        }
        "ip_range" => {
            check_vrf_namespace(conn, o)?;
            let (fa, a) = ipam::parse_ip(s(o, "start_address").unwrap_or("")).unwrap();
            let (fb, baddr) = ipam::parse_ip(s(o, "end_address").unwrap_or("")).unwrap();
            if fa != fb {
                return Err(bad("ip_range start/end family mismatch"));
            }
            if a > baddr {
                return Err(bad("ip_range start must be <= end"));
            }
        }
        "vlan" => {
            if let Some(gid) = s(o, "group_id") {
                let g = fetch(conn, "vlan_group", gid).unwrap();
                let vid = i(o, "vid").unwrap_or(0);
                let (min, max) = (i(&g, "min_vid").unwrap_or(1), i(&g, "max_vid").unwrap_or(4094));
                if vid < min || vid > max {
                    return Err(bad(format!("vid {} outside group range {}-{}", vid, min, max))
                        .field("vid", "outside group range"));
                }
            }
        }
        "asn_range" => {
            if i(o, "start").unwrap_or(0) > i(o, "end").unwrap_or(0) {
                return Err(bad("asn_range start must be <= end"));
            }
        }
        "service" | "service_template" => {
            let ports: Vec<i64> = arr(o, "ports").iter().filter_map(|v| v.as_i64()).collect();
            if ports.iter().any(|p| !(1..=65535).contains(p)) {
                return Err(bad("ports must be 1..65535").field("ports", "out of range"));
            }
            let mut dedup = ports.clone();
            dedup.sort();
            dedup.dedup();
            if dedup.len() != ports.len() {
                return Err(bad("duplicate ports").field("ports", "duplicates"));
            }
            if e.name == "service" {
                exactly_one(o, &["device_id", "vm_id"], "service")?;
            }
        }
        "fhrp_group" => {
            let gid = i(o, "group_id").unwrap_or(-1);
            let proto = s(o, "protocol").unwrap_or("");
            let max = if proto.starts_with("vrrp") || proto == "carp" { 255 } else { 4095 };
            if !(0..=max).contains(&gid) {
                return Err(bad(format!("group_id must be 0..{} for {}", max, proto)));
            }
        }
        "ip_assignment" => {
            exactly_one(o, &["interface_id", "vm_interface_id", "fhrp_group_id"], "ip_assignment")?;
            let (tcol, tval) = ["interface_id", "vm_interface_id", "fhrp_group_id"]
                .iter()
                .find_map(|f| s(o, f).map(|v| (*f, v)))
                .unwrap_or(("interface_id", ""));
            for other in rows_where(conn, e, tcol, tval) {
                if Some(other["id"].as_str().unwrap_or("")) == self_id { continue; }
                let same_target = ["interface_id", "vm_interface_id", "fhrp_group_id"]
                    .iter().any(|f| s(o, f).is_some() && s(o, f) == s(&other, f));
                if same_target && s(&other, "ip_address_id") == s(o, "ip_address_id") {
                    return Err(VErr::new(409, "ip already assigned to this target"));
                }
                if same_target && b(o, "is_primary") && b(&other, "is_primary") {
                    let fam = |row: &Map<String, Value>| {
                        s(row, "ip_address_id")
                            .and_then(|id| fetch(conn, "ip_address", id))
                            .and_then(|ip| s(&ip, "address").and_then(ipam::parse_cidr))
                            .map(|n| n.family)
                    };
                    if fam(o) == fam(&other) {
                        return Err(VErr::new(409, "target already has a primary IP of this family"));
                    }
                }
            }
        }
        "fhrp_assignment" => {
            exactly_one(o, &["interface_id", "vm_interface_id"], "fhrp_assignment")?;
            for other in rows_where(conn, e, "group_id", s(o, "group_id").unwrap_or("")) {
                if Some(other["id"].as_str().unwrap_or("")) == self_id { continue; }
                if s(&other, "group_id") == s(o, "group_id")
                    && ((s(o, "interface_id").is_some() && s(o, "interface_id") == s(&other, "interface_id"))
                        || (s(o, "vm_interface_id").is_some()
                            && s(o, "vm_interface_id") == s(&other, "vm_interface_id")))
                {
                    return Err(VErr::new(409, "fhrp group already assigned to this interface"));
                }
            }
        }
        "contact_assignment" => exactly_one(o, &["contact_id", "team_id"], "contact_assignment")?,
        "circuit_termination" => {
            exactly_one(o, &["location_id", "provider_network_id"], "circuit_termination")?;
        }
        "circuit" => {
            if let Some(pa) = s(o, "provider_account_id") {
                let row = fetch(conn, "provider_account", pa).unwrap();
                if s(&row, "provider_id") != s(o, "provider_id") {
                    return Err(bad("provider_account does not belong to provider"));
                }
            }
        }
        "tunnel_termination" => {
            exactly_one(o, &["device_id", "vm_id", "location_id"], "tunnel_termination")?;
        }
        "l2vpn_termination" => {
            exactly_one(o, &["vlan_id", "interface_id", "vm_interface_id"], "l2vpn_termination")?;
        }
        "wireless_link" => {
            if s(o, "interface_a_id") == s(o, "interface_b_id") {
                return Err(bad("wireless_link interfaces must differ"));
            }
        }
        "front_port" => {
            let rear = fetch(conn, "rear_port", s(o, "rear_port_id").unwrap_or("")).unwrap();
            if s(&rear, "device_id") != s(o, "device_id") {
                return Err(bad("rear_port must be on same device"));
            }
        }
        "power_outlet" => {
            if let Some(pp) = s(o, "power_port_id") {
                let row = fetch(conn, "power_port", pp).unwrap();
                if s(&row, "device_id") != s(o, "device_id") {
                    return Err(bad("power_port must be on same device"));
                }
            }
        }
        "module" => {
            if let Some(bay) = s(o, "module_bay_id") {
                let row = fetch(conn, "module_bay", bay).unwrap();
                if s(&row, "device_id") != s(o, "device_id") {
                    return Err(bad("module_bay must be on same device"));
                }
            }
        }
        "secrets_group" => {
            for a in arr(o, "associations") {
                let Some(obj) = a.as_object() else {
                    return Err(bad("associations must be objects {secret_ref_id,access_type,secret_type}"));
                };
                let Some(rid) = obj.get("secret_ref_id").and_then(|v| v.as_str()) else {
                    return Err(bad("association missing secret_ref_id"));
                };
                if !db::exists(conn, "secret_ref", rid) {
                    return Err(bad("association secret_ref does not exist"));
                }
            }
        }
        "config_context" => {
            if let Some(d) = o.get("data") {
                if !d.is_null() && !d.is_object() {
                    return Err(bad("config_context data must be a JSON object"));
                }
            }
        }
        "dynamic_group" => {
            let ct = s(o, "content_type").unwrap_or("");
            if entity(ct).is_none() {
                return Err(bad(format!("unknown content_type '{}'", ct)));
            }
            if let Some(f) = o.get("filter") {
                if !f.is_null() && !f.is_object() {
                    return Err(bad("filter must be a JSON object"));
                }
                if let Some(obj) = f.as_object() {
                    if let Some(target) = entity(ct) {
                        for k in obj.keys() {
                            let fname = k.split("__").next().unwrap_or(k);
                            if target.field(fname).is_none() {
                                return Err(bad(format!(
                                    "dynamic group filter field '{}' is not a field of {}",
                                    fname, ct
                                )));
                            }
                        }
                    }
                }
            }
        }
        "permission" => {
            let ent = s(o, "entity").unwrap_or("");
            if ent != "*" && entity(ent).is_none() {
                return Err(bad(format!("unknown entity '{}'", ent)).field("entity", "unknown"));
            }
            for a in arr(o, "actions") {
                if !matches!(a.as_str(), Some("view" | "add" | "change" | "delete")) {
                    return Err(bad("actions must be subset of view/add/change/delete"));
                }
            }
            // M5 constraint grammar (8.5): validate strictly, reject
            // anything outside it — never store-and-ignore.
            if let Err(m) = crate::rbac::parse_constraints(ent, o.get("constraints")) {
                return Err(bad(m).field("constraints", "invalid constraint grammar"));
            }
        }
        "user" => {
            let un = s(o, "username").unwrap_or("");
            if un.len() < 2 || !un.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
                return Err(bad("invalid username").field("username", "invalid"));
            }
            if let Some(pw) = s(o, "password") {
                if pw.len() < 8 {
                    return Err(bad("password must be at least 8 characters").field("password", "too short"));
                }
            }
        }
        "custom_field" => {
            if !valid_ident(s(o, "name").unwrap_or("")) {
                return Err(bad("custom field name must match ^[a-z][a-z0-9_]*$"));
            }
            let ty = s(o, "type").unwrap_or("");
            if (ty == "select" || ty == "multi-select") && arr(o, "choices").is_empty() {
                return Err(bad("select custom field requires choices"));
            }
            for ct in arr(o, "content_types") {
                if ct.as_str().and_then(entity).is_none() {
                    return Err(bad("content_types contains unknown entity"));
                }
            }
        }
        "status" | "role" => {
            for ct in arr(o, "content_types") {
                if ct.as_str() != Some("*") && ct.as_str().and_then(entity).is_none() {
                    return Err(bad("content_types contains unknown entity"));
                }
            }
        }
        "relationship" => {
            for f in ["source_type", "destination_type"] {
                if s(o, f).and_then(entity).is_none() {
                    return Err(bad(format!("{} is not a known entity", f)));
                }
            }
        }
        "relationship_association" => {
            if let Some(rel) = s(o, "relationship_id").and_then(|id| fetch(conn, "relationship", id)) {
                if s(o, "source_type") != s(&rel, "source_type")
                    || s(o, "destination_type") != s(&rel, "destination_type")
                {
                    return Err(bad("association types must match relationship definition"));
                }
            }
        }
        "field_provenance" => {
            let (t, fname) = (s(o, "object_type").unwrap_or(""), s(o, "field_name").unwrap_or(""));
            match entity(t) {
                Some(te) if te.field(fname).is_some() => {}
                _ => return Err(bad("field_name is not a registry field of object_type")
                    .field("field_name", "unknown field")),
            }
        }
        "webhook" => {
            let url = s(o, "url").unwrap_or("");
            // SSRF guard (8.7): scheme/host sanity + cloud metadata is
            // blocked unconditionally. Private/loopback targets may be
            // stored but are blocked at delivery time unless the server
            // was started with --allow-private-webhooks.
            let parsed = crate::webhooks::parse_url(url)
                .map_err(|e| bad(e).field("url", "invalid webhook url"))?;
            let host = parsed.host.to_ascii_lowercase();
            if host == "169.254.169.254"
                || host == "metadata.google.internal"
                || host == "metadata.google"
            {
                return Err(bad("webhook url blocked by SSRF guard (cloud metadata)"));
            }
            if let Some(events) = o.get("events") {
                if let Some(list) = events.as_array() {
                    for ev in list {
                        let ev = ev.as_str().unwrap_or("");
                        if !matches!(
                            ev,
                            "created" | "create" | "updated" | "update" | "deleted"
                                | "delete" | "test" | "*"
                        ) {
                            return Err(bad(format!("unknown webhook event '{}'", ev))
                                .field("events", "unknown event"));
                        }
                    }
                }
            }
            if let Some(cts) = o.get("content_types").and_then(|v| v.as_array()) {
                for ct in cts {
                    let ct = ct.as_str().unwrap_or("");
                    if ct != "*" && entity(ct).is_none() {
                        return Err(bad(format!("unknown webhook content_type '{}'", ct))
                            .field("content_types", "unknown entity"));
                    }
                }
            }
        }
        "vrf" => {
            // rd uniqueness per namespace handled by unique_together+normalized check
        }
        _ => {}
    }
    Ok(())
}

fn check_vrf_namespace(conn: &Connection, o: &Map<String, Value>) -> VRes<()> {
    if let Some(vrf_id) = s(o, "vrf_id") {
        if let Some(vrf) = fetch(conn, "vrf", vrf_id) {
            if let Some(vns) = s(&vrf, "namespace_id") {
                if Some(vns) != s(o, "namespace_id") {
                    return Err(bad("vrf belongs to a different namespace").field("vrf_id", "namespace mismatch"));
                }
            }
        }
    }
    Ok(())
}

fn check_primary_ip(conn: &Connection, o: &Map<String, Value>, owner: &str) -> VRes<()> {
    for (field, family) in [("primary_ip4_id", 4), ("primary_ip6_id", 6)] {
        let Some(ip_id) = s(o, field) else { continue };
        let ip = fetch(conn, "ip_address", ip_id).unwrap();
        let net = s(&ip, "address").and_then(ipam::parse_cidr).unwrap();
        if net.family != family {
            return Err(bad(format!("{} must be an IPv{} address", field, family)).field(field, "wrong family"));
        }
        // must be assigned to an interface of this device / vm (or its VDC host)
        let assignments = all_rows(conn, entity("ip_assignment").unwrap());
        let self_id = s(o, "id");
        let ok = assignments.iter().any(|a| {
            if s(a, "ip_address_id") != Some(ip_id) {
                return false;
            }
            if owner == "device" {
                s(a, "interface_id")
                    .and_then(|id| fetch(conn, "interface", id))
                    .map(|iface| s(&iface, "device_id") == self_id)
                    .unwrap_or(false)
            } else {
                s(a, "vm_interface_id")
                    .and_then(|id| fetch(conn, "vm_interface", id))
                    .map(|iface| s(&iface, "vm_id") == self_id)
                    .unwrap_or(false)
            }
        });
        if !ok {
            return Err(bad(format!(
                "{} is not assigned to any interface of this {} (assign it first)",
                field, owner
            )).field(field, "not assigned to this object"));
        }
    }
    Ok(())
}

/// Plan 9.1 interface invariants.
fn validate_interface(conn: &Connection, o: &Map<String, Value>, self_id: Option<&str>) -> VRes<()> {
    let kind = iface_kind(o);
    let device = s(o, "device_id").unwrap_or("");
    let (parent, lag, bridge) = (s(o, "parent_id"), s(o, "lag_id"), s(o, "bridge_id"));
    if lag.is_some() && bridge.is_some() {
        return Err(bad("interface cannot have both lag and bridge set (lag member joins bridge via its lag)"));
    }
    if parent.is_some() && (lag.is_some() || bridge.is_some()) {
        return Err(bad("subinterface cannot be a lag/bridge member"));
    }
    let get = |id: &str| fetch(conn, "interface", id).unwrap();
    if let Some(pid) = parent {
        let t = get(pid);
        if s(&t, "device_id") != Some(device) {
            return Err(bad("parent interface must be on same device").field("parent_id", "different device"));
        }
        if s(&t, "parent_id").is_some() {
            return Err(bad("parent chain not allowed: target is itself a subinterface")
                .field("parent_id", "one level only"));
        }
        // target may be physical/virtual/lag/bridge (any kind) per 9.1
    }
    if let Some(lid) = lag {
        if kind != "physical" {
            return Err(bad("only physical interfaces can be lag members").field("lag_id", "member must be physical"));
        }
        let t = get(lid);
        if s(&t, "device_id") != Some(device) {
            return Err(bad("lag must be on same device").field("lag_id", "different device"));
        }
        if iface_kind(&t) != "lag" {
            return Err(bad("lag target must be type=lag").field("lag_id", "target not a lag"));
        }
        if s(&t, "lag_id").is_some() || s(&t, "bridge_id").is_some() || s(&t, "parent_id").is_some() {
            return Err(bad("lag target cannot itself have lag/bridge/parent set"));
        }
    }
    if let Some(bid) = bridge {
        if !matches!(kind, "physical" | "virtual" | "lag") {
            return Err(bad("bridge member must be physical, virtual or lag").field("bridge_id", "invalid member type"));
        }
        let t = get(bid);
        if s(&t, "device_id") != Some(device) {
            return Err(bad("bridge must be on same device").field("bridge_id", "different device"));
        }
        if iface_kind(&t) != "bridge" {
            return Err(bad("bridge target must be type=bridge").field("bridge_id", "target not a bridge"));
        }
        if s(&t, "bridge_id").is_some() || s(&t, "lag_id").is_some() || s(&t, "parent_id").is_some() {
            return Err(bad("bridge target cannot itself have bridge/lag/parent set"));
        }
    }
    // Mode/VLAN live on logical interface: lag/bridge members reject VLAN.
    // A standalone physical switchport CAN carry VLAN (task clarification).
    let is_member = lag.is_some() || bridge.is_some();
    let has_vlan = s(o, "untagged_vlan_id").is_some()
        || !arr(o, "tagged_vlan_ids").is_empty()
        || s(o, "mode").is_some();
    if is_member && has_vlan {
        return Err(bad(
            "mode/VLAN fields live on the logical interface (lag/bridge/subinterface), not on members",
        ).field("untagged_vlan_id", "set VLAN on the lag/bridge, not the member"));
    }
    if s(o, "mode") == Some("access") && !arr(o, "tagged_vlan_ids").is_empty() {
        return Err(bad("access mode interface cannot have tagged VLANs"));
    }
    // If this interface is a lag/bridge, it cannot become a member/child
    if matches!(kind, "lag" | "bridge") && parent.is_some() {
        return Err(bad("lag/bridge cannot be a subinterface"));
    }
    // Existing dependents: changing type away from lag/bridge while members exist
    if let Some(sid) = self_id {
        let members = all_rows(conn, entity("interface").unwrap());
        let has_members = members.iter().any(|m| {
            s(m, "lag_id") == Some(sid) || s(m, "bridge_id") == Some(sid) || s(m, "parent_id") == Some(sid)
        });
        if has_members && kind == "physical" && lag.is_none() && bridge.is_none() {
            // only a problem if it previously was lag/bridge/parent target type change;
            // members pointing here with wrong target type are caught on their own
            // validation; block type change that invalidates them:
            let invalid = members.iter().any(|m| {
                (s(m, "lag_id") == Some(sid) && kind != "lag")
                    || (s(m, "bridge_id") == Some(sid) && kind != "bridge")
            });
            if invalid {
                return Err(bad("cannot change type while lag/bridge members exist"));
            }
        }
    }
    let _ = registry();
    Ok(())
}

fn validate_cable(conn: &Connection, o: &Map<String, Value>, self_id: Option<&str>) -> VRes<()> {
    let parse_side = |k: &str| -> VRes<Vec<(String, String)>> {
        let mut out = vec![];
        for v in arr(o, k) {
            let Some(obj) = v.as_object() else {
                return Err(bad(format!("{} entries must be {{type,id}}", k)));
            };
            let (Some(t), Some(id)) = (
                obj.get("type").and_then(|x| x.as_str()),
                obj.get("id").and_then(|x| x.as_str()),
            ) else {
                return Err(bad(format!("{} entries must be {{type,id}}", k)));
            };
            if !CABLE_TARGETS.contains(&t) {
                return Err(bad(format!("cable termination type '{}' not allowed", t)));
            }
            if !db::exists(conn, t, id) {
                return Err(bad(format!("cable termination {}:{} does not exist", t, id)));
            }
            out.push((t.to_string(), id.to_string()));
        }
        Ok(out)
    };
    let a = parse_side("a_terminations")?;
    let bside = parse_side("b_terminations")?;
    if a.is_empty() || bside.is_empty() {
        return Err(bad("cable needs at least one A and one B termination"));
    }
    let profile = s(o, "profile").unwrap_or("single");
    if profile == "single" && (a.len() != 1 || bside.len() != 1) {
        return Err(bad("single-profile cable must have exactly 1 A and 1 B termination"));
    }
    let mut all = a.clone();
    all.extend(bside.clone());
    let mut dedup = all.clone();
    dedup.sort();
    dedup.dedup();
    if dedup.len() != all.len() {
        return Err(bad("cable endpoints must be distinct"));
    }
    // one cable per component
    for other in all_rows(conn, entity("cable").unwrap()) {
        if Some(other["id"].as_str().unwrap_or("")) == self_id {
            continue;
        }
        for k in ["a_terminations", "b_terminations"] {
            for v in arr(&other, k) {
                if let Some(obj) = v.as_object() {
                    let t = obj.get("type").and_then(|x| x.as_str()).unwrap_or("");
                    let id = obj.get("id").and_then(|x| x.as_str()).unwrap_or("");
                    if all.iter().any(|(tt, ii)| tt == t && ii == id) {
                        return Err(VErr::new(409, format!(
                            "{}:{} is already cabled", t, id
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Delete protection (8.1): FK RESTRICT + polymorphic inbound, historical exempt.
/// Also covers cascade children: deleting a device cascades its
/// interfaces, so a wireless_link/cable referencing one of those
/// interfaces must block with a clear message, not a raw FK failure.
pub fn check_delete(conn: &Connection, e: &Entity, id: &str) -> VRes<()> {
    // collect cascade-descendant (entity,id) set, breadth-first
    let mut cascade_set: Vec<(String, String)> = vec![(e.name.clone(), id.to_string())];
    let mut frontier: Vec<(String, String)> = cascade_set.clone();
    while let Some((parent_entity, parent_id)) = frontier.pop() {
        for other in registry() {
            for f in &other.fields {
                if f.ty == "fk" && f.cascade && f.fk.as_deref() == Some(parent_entity.as_str()) {
                    for row in rows_where(conn, other, &f.name, &parent_id) {
                        if let Some(cid) = s(&row, "id") {
                            let node = (other.name.clone(), cid.to_string());
                            if !cascade_set.contains(&node) {
                                cascade_set.push(node.clone());
                                frontier.push(node);
                            }
                        }
                    }
                }
            }
        }
    }
    if cascade_set.len() > 1 {
        for (child_entity, child_id) in cascade_set.iter().skip(1) {
            for other in registry() {
                for f in &other.fields {
                    if f.ty == "fk" && !f.cascade && f.fk.as_deref() == Some(child_entity.as_str()) {
                        for row in rows_where(conn, other, &f.name, child_id) {
                            let rid = s(&row, "id").unwrap_or("");
                            if cascade_set.contains(&(other.name.clone(), rid.to_string())) {
                                continue;
                            }
                            return Err(VErr::new(409, format!(
                                "cannot delete {}: {} {} references its {} {} via {} (delete/unlink that first)",
                                e.name, other.name, rid, child_entity, child_id, f.name
                            )));
                        }
                    }
                    if f.ty == "fklist" && f.fk.as_deref() == Some(child_entity.as_str()) {
                        for row in all_rows(conn, other) {
                            if arr(&row, &f.name).iter().any(|v| v.as_str() == Some(child_id.as_str())) {
                                let rid = s(&row, "id").unwrap_or("");
                                if cascade_set.contains(&(other.name.clone(), rid.to_string())) {
                                    continue;
                                }
                                return Err(VErr::new(409, format!(
                                    "cannot delete {}: {} references its {} via {}",
                                    e.name, other.name, child_entity, f.name
                                )));
                            }
                        }
                    }
                }
            }
            if CABLE_TARGETS.contains(&child_entity.as_str()) {
                for cable in all_rows(conn, entity("cable").unwrap()) {
                    for k in ["a_terminations", "b_terminations"] {
                        for v in arr(&cable, k) {
                            if let Some(obj) = v.as_object() {
                                if obj.get("type").and_then(|x| x.as_str()) == Some(child_entity.as_str())
                                    && obj.get("id").and_then(|x| x.as_str()) == Some(child_id.as_str())
                                {
                                    return Err(VErr::new(409, format!(
                                        "cannot delete {}: its {} {} is cabled (delete the cable first)",
                                        e.name, child_entity, child_id
                                    )));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    // FK inbound non-cascade
    for other in registry() {
        for f in &other.fields {
            // prefix parent: child promotion on delete instead of RESTRICT (8.3)
            if e.name == "prefix" && other.name == "prefix" && f.name == "parent_id" {
                continue;
            }
            if f.ty == "fk" && f.fk.as_deref() == Some(e.name.as_str()) && !f.cascade {
                let n = db::count_where(conn, &other.name, &f.name, id);
                if n > 0 {
                    return Err(VErr::new(409, format!(
                        "cannot delete {}: {} {} row(s) reference it via {}",
                        e.name, n, other.name, f.name
                    )));
                }
            }
            if f.ty == "fklist" && f.fk.as_deref() == Some(e.name.as_str()) {
                for row in all_rows(conn, other) {
                    if arr(&row, &f.name).iter().any(|v| v.as_str() == Some(id)) {
                        return Err(VErr::new(409, format!(
                            "cannot delete {}: {} references it via {}",
                            e.name, other.name, f.name
                        )));
                    }
                }
            }
        }
        for p in &other.polymorphic {
            if p.historical {
                continue;
            }
            let rows = all_rows(conn, other);
            if rows.iter().any(|r| {
                s(r, &p.type_field) == Some(e.name.as_str()) && s(r, &p.id_field) == Some(id)
            }) {
                return Err(VErr::new(409, format!(
                    "cannot delete {}: {} references it polymorphically",
                    e.name, other.name
                )));
            }
        }
    }
    // cable terminations referencing this component
    if CABLE_TARGETS.contains(&e.name.as_str()) {
        for cable in all_rows(conn, entity("cable").unwrap()) {
            for k in ["a_terminations", "b_terminations"] {
                for v in arr(&cable, k) {
                    if let Some(obj) = v.as_object() {
                        if obj.get("type").and_then(|x| x.as_str()) == Some(e.name.as_str())
                            && obj.get("id").and_then(|x| x.as_str()) == Some(id)
                        {
                            return Err(VErr::new(409,
                                "cannot delete: component is cabled (delete the cable first)"));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}
