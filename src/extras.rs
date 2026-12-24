//! M3/M4 extras: rack elevation, cable trace, Ansible/Nornir inventory
//! export, CSV import/export helpers, component-template instantiation.
//! All read paths go through the registry + public object shapes; all
//! writes go through `api::insert_object` (same validation/RBAC/
//! changelog/webhook path as REST create).

use crate::api;
use crate::auth::AuthUser;
use crate::db;
use crate::registry::{entity, Entity};
use crate::validate::{self, VErr};
use rusqlite::Connection;
use serde_json::{json, Map, Value};
use std::collections::HashSet;

// ---------- rack elevation ----------

fn device_height(conn: &Connection, device: &Map<String, Value>) -> i64 {
    let h = validate::s(device, "device_type_id")
        .and_then(|id| db::fetch(conn, entity("device_type").unwrap(), id))
        .and_then(|dt| dt.get("u_height").and_then(|v| v.as_f64()))
        .unwrap_or(1.0);
    (h.ceil() as i64).max(1)
}

pub fn rack_elevation(conn: &Connection, rack: &Map<String, Value>) -> Value {
    rack_elevation_scoped(conn, rack, None)
}

pub fn rack_elevation_scoped(
    conn: &Connection,
    rack: &Map<String, Value>,
    user: Option<&AuthUser>,
) -> Value {
    let rack_id = validate::s(rack, "id").unwrap_or("");
    let u_height = rack
        .get("u_height")
        .and_then(|v| v.as_i64())
        .filter(|h| *h > 0)
        .or_else(|| {
            validate::s(rack, "rack_type_id")
                .and_then(|id| db::fetch(conn, entity("rack_type").unwrap(), id))
                .and_then(|rt| rt.get("u_height").and_then(|v| v.as_i64()))
        })
        .unwrap_or(42);
    let mut front: Vec<Value> = vec![];
    let mut rear: Vec<Value> = vec![];
    let mut front_units: HashSet<i64> = HashSet::new();
    let mut rear_units: HashSet<i64> = HashSet::new();
    for d in validate::all_rows(conn, entity("device").unwrap()) {
        if validate::s(&d, "rack_id") != Some(rack_id) {
            continue;
        }
        if let Some(u) = user {
            if !crate::rbac::object_allowed(conn, u, entity("device").unwrap(), "view", &d) {
                continue; // constrained out: do not leak device in elevation
            }
        }
        let Some(position) = d.get("position").and_then(|v| v.as_i64()) else {
            continue;
        };
        let height = device_height(conn, &d);
        let face = validate::s(&d, "face").unwrap_or("front");
        let entry = json!({
            "unit": position,
            "device_id": validate::s(&d, "id"),
            "name": validate::s(&d, "name"),
            "position": position,
            "height": height,
            "face": face,
            "status": validate::s(&d, "status_id")
                .and_then(|id| db::fetch(conn, entity("status").unwrap(), id))
                .and_then(|s| validate::s(&s, "name").map(|x| x.to_string())),
            "status_id": validate::s(&d, "status_id"),
        });
        let units = if face == "rear" { &mut rear_units } else { &mut front_units };
        for u in position..position + height {
            units.insert(u);
        }
        if face == "rear" {
            rear.push(entry);
        } else {
            front.push(entry);
        }
    }
    front.sort_by_key(|e| -e.get("unit").and_then(|v| v.as_i64()).unwrap_or(0));
    rear.sort_by_key(|e| -e.get("unit").and_then(|v| v.as_i64()).unwrap_or(0));
    let reservations: Vec<Value> = validate::all_rows(conn, entity("rack_reservation").unwrap())
        .into_iter()
        .filter(|r| validate::s(r, "rack_id") == Some(rack_id))
        .filter(|r| {
            user.map(|u| {
                crate::rbac::object_allowed(conn, u, entity("rack_reservation").unwrap(), "view", r)
            })
            .unwrap_or(true)
        })
        .map(|r| {
            json!({
                "id": validate::s(&r, "id"),
                "units": r.get("units").cloned().unwrap_or(json!([])),
                "tenant_id": validate::s(&r, "tenant_id"),
                "user_id": validate::s(&r, "user_id"),
                "description": validate::s(&r, "description"),
            })
        })
        .collect();
    let pct = |used: usize| -> f64 {
        if u_height <= 0 {
            0.0
        } else {
            ((used as f64 / u_height as f64) * 10000.0).round() / 100.0
        }
    };
    json!({
        "rack": {"id": rack_id, "name": validate::s(rack, "name")},
        "u_height": u_height,
        "front": front,
        "rear": rear,
        "reservations": reservations,
        "utilization": pct(front_units.len()),
        "utilization_percent": pct(front_units.len()),
        "front_utilization_percent": pct(front_units.len()),
        "rear_utilization_percent": pct(rear_units.len()),
        "front_units_used": front_units.len(),
        "rear_units_used": rear_units.len(),
    })
}

// ---------- cable trace ----------

type Node = (String, String); // (object_type, object_id)

fn node_label(conn: &Connection, node: &Node) -> String {
    let Some(e) = entity(&node.0) else {
        return node.1.clone();
    };
    let Some(obj) = db::fetch(conn, e, &node.1) else {
        return node.1.clone();
    };
    let base = db::label_of(&obj);
    // components: prefix with owning device name
    if let Some(dev_id) = validate::s(&obj, "device_id") {
        if let Some(dev) = db::fetch(conn, entity("device").unwrap(), dev_id) {
            if let Some(dname) = validate::s(&dev, "name") {
                return format!("{}:{}", dname, base);
            }
        }
    }
    if node.0 == "cable" {
        return validate::s(&obj, "label")
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("cable {}", &node.1[..8.min(node.1.len())]));
    }
    base
}

fn cable_terminations(cable: &Map<String, Value>) -> Vec<Node> {
    let mut out = vec![];
    for k in ["a_terminations", "b_terminations"] {
        for v in validate::arr(cable, k) {
            if let Some(o) = v.as_object() {
                if let (Some(t), Some(id)) = (
                    o.get("type").and_then(|x| x.as_str()),
                    o.get("id").and_then(|x| x.as_str()),
                ) {
                    out.push((t.to_string(), id.to_string()));
                }
            }
        }
    }
    out
}

/// Neighbors of a node in the physical graph.
fn neighbors(conn: &Connection, node: &Node) -> Vec<Node> {
    let mut out: Vec<Node> = vec![];
    let (ty, id) = (&node.0, &node.1);
    // cable <-> terminations
    if ty == "cable" {
        if let Some(cable) = db::fetch(conn, entity("cable").unwrap(), id) {
            out.extend(cable_terminations(&cable));
        }
        return out;
    }
    for cable in validate::all_rows(conn, entity("cable").unwrap()) {
        if cable_terminations(&cable).contains(node) {
            out.push(("cable".into(), validate::s(&cable, "id").unwrap_or("").into()));
        }
    }
    match ty.as_str() {
        "front_port" => {
            if let Some(obj) = db::fetch(conn, entity("front_port").unwrap(), id) {
                if let Some(rear) = validate::s(&obj, "rear_port_id") {
                    out.push(("rear_port".into(), rear.into()));
                }
            }
        }
        "rear_port" => {
            for fp in validate::all_rows(conn, entity("front_port").unwrap()) {
                if validate::s(&fp, "rear_port_id") == Some(id.as_str()) {
                    out.push(("front_port".into(), validate::s(&fp, "id").unwrap_or("").into()));
                }
            }
        }
        "circuit_termination" => {
            if let Some(obj) = db::fetch(conn, entity("circuit_termination").unwrap(), id) {
                if let Some(c) = validate::s(&obj, "circuit_id") {
                    out.push(("circuit".into(), c.into()));
                }
            }
        }
        "circuit" => {
            for ct in validate::all_rows(conn, entity("circuit_termination").unwrap()) {
                if validate::s(&ct, "circuit_id") == Some(id.as_str()) {
                    out.push((
                        "circuit_termination".into(),
                        validate::s(&ct, "id").unwrap_or("").into(),
                    ));
                }
            }
        }
        "power_outlet" => {
            if let Some(obj) = db::fetch(conn, entity("power_outlet").unwrap(), id) {
                if let Some(p) = validate::s(&obj, "power_port_id") {
                    out.push(("power_port".into(), p.into()));
                }
                if let Some(f) = validate::s(&obj, "power_feed_id") {
                    out.push(("power_feed".into(), f.into()));
                }
            }
        }
        "power_port" => {
            if let Some(obj) = db::fetch(conn, entity("power_port").unwrap(), id) {
                if let Some(f) = validate::s(&obj, "power_feed_id") {
                    out.push(("power_feed".into(), f.into()));
                }
            }
            for po in validate::all_rows(conn, entity("power_outlet").unwrap()) {
                if validate::s(&po, "power_port_id") == Some(id.as_str()) {
                    out.push(("power_outlet".into(), validate::s(&po, "id").unwrap_or("").into()));
                }
            }
        }
        "interface" => {
            for wl in validate::all_rows(conn, entity("wireless_link").unwrap()) {
                let a = validate::s(&wl, "interface_a_id");
                let b = validate::s(&wl, "interface_b_id");
                if a == Some(id.as_str()) {
                    if let Some(b) = b {
                        out.push(("interface".into(), b.into()));
                    }
                } else if b == Some(id.as_str()) {
                    if let Some(a) = a {
                        out.push(("interface".into(), a.into()));
                    }
                }
            }
        }
        _ => {}
    }
    out
}

pub const TRACEABLE: &[&str] = &[
    "interface", "console_port", "console_server_port", "power_port",
    "power_outlet", "front_port", "rear_port", "circuit_termination",
    "circuit", "cable", "power_feed", "device_bay", "module_bay",
];

/// Walk the physical path from a start node. At each step take the
/// first neighbor that is not where we came from and not yet visited;
/// breakout branches beyond the first are not followed (documented).
pub fn trace(conn: &Connection, start_type: &str, start_id: &str) -> Result<Value, VErr> {
    trace_scoped(conn, start_type, start_id, None)
}

pub fn trace_scoped(
    conn: &Connection,
    start_type: &str,
    start_id: &str,
    user: Option<&AuthUser>,
) -> Result<Value, VErr> {
    let result = trace_inner(conn, start_type, start_id)?;
    if let Some(u) = user {
        // every hop AND breakout branch termination must be viewable
        let mut nodes: Vec<Value> = result
            .get("hops")
            .and_then(|h| h.as_array())
            .cloned()
            .unwrap_or_default();
        if let Some(branches) = result.get("branches").and_then(|b| b.as_array()) {
            for b in branches {
                if let Some(terms) = b.get("terminations").and_then(|t| t.as_array()) {
                    nodes.extend(terms.iter().cloned());
                }
            }
        }
        {
            for h in &nodes {
                let (Some(t), Some(id)) = (
                    h.get("object_type").and_then(|v| v.as_str()),
                    h.get("object_id").and_then(|v| v.as_str()),
                ) else {
                    return Err(VErr::new(403, "trace contains objects outside your permissions"));
                };
                let allowed = entity(t)
                    .and_then(|e| db::fetch(conn, e, id).map(|o| (e, o)))
                    .map(|(e, o)| crate::rbac::object_allowed(conn, u, e, "view", &o))
                    .unwrap_or(false);
                if !allowed {
                    return Err(VErr::new(403, "trace contains objects outside your permissions"));
                }
            }
        }
    }
    Ok(result)
}

fn trace_inner(conn: &Connection, start_type: &str, start_id: &str) -> Result<Value, VErr> {
    let Some(start_entity) = entity(start_type) else {
        return Err(VErr::new(422, format!("unknown object_type '{}'", start_type)));
    };
    if db::fetch(conn, start_entity, start_id).is_none() {
        return Err(VErr::new(404, format!("{} {} not found", start_type, start_id)));
    }
    let mut hops: Vec<Node> = vec![];
    let mut cable_ids: Vec<Option<String>> = vec![];
    let mut visited: HashSet<Node> = HashSet::new();
    let mut reason = "end";

    let push = |hops: &mut Vec<Node>, cable_ids: &mut Vec<Option<String>>, node: Node| {
        let cable_id = if node.0 == "cable" {
            Some(node.1.clone())
        } else {
            cable_ids.last().cloned().flatten()
        };
        hops.push(node);
        cable_ids.push(cable_id);
    };

    if start_type == "cable" {
        // A termination -> cable -> B termination -> onward
        let cable = db::fetch(conn, start_entity, start_id).unwrap();
        let terms = cable_terminations(&cable);
        if terms.is_empty() {
            return Ok(json!({
                "start": {"object_type": start_type, "object_id": start_id},
                "hops": [], "termination_reason": "unconnected", "complete": false
            }));
        }
        let a = terms[0].clone();
        visited.insert(a.clone());
        push(&mut hops, &mut cable_ids, a);
        let cable_node: Node = ("cable".into(), start_id.into());
        visited.insert(cable_node.clone());
        push(&mut hops, &mut cable_ids, cable_node.clone());
        let mut prev = cable_node;
        let mut current = match terms.get(1) {
            Some(b) => {
                visited.insert(b.clone());
                push(&mut hops, &mut cable_ids, b.clone());
                b.clone()
            }
            None => {
                return Ok(trace_result(conn, start_type, start_id, &hops, &cable_ids, "end"));
            }
        };
        loop {
            let nexts = neighbors(conn, &current);
            let Some(next) = nexts.iter().find(|n| **n != prev && !visited.contains(*n)).cloned()
            else {
                if nexts.iter().any(|n| *n != prev && visited.contains(n)) {
                    reason = "loop";
                }
                break;
            };
            visited.insert(next.clone());
            push(&mut hops, &mut cable_ids, next.clone());
            prev = current;
            current = next;
            if hops.len() > 200 {
                reason = "loop";
                break;
            }
        }
        return Ok(trace_result(conn, start_type, start_id, &hops, &cable_ids, reason));
    }

    let start: Node = (start_type.into(), start_id.into());
    visited.insert(start.clone());
    push(&mut hops, &mut cable_ids, start.clone());
    let mut prev: Option<Node> = None;
    let mut current = start;
    loop {
        let nexts = neighbors(conn, &current);
        let candidates: Vec<Node> = nexts
            .iter()
            .filter(|n| Some(*n) != prev.as_ref())
            .cloned()
            .collect();
        if candidates.is_empty() {
            reason = if hops.len() == 1 { "unconnected" } else { "end" };
            break;
        }
        let Some(next) = candidates.iter().find(|n| !visited.contains(*n)).cloned() else {
            reason = "loop";
            break;
        };
        visited.insert(next.clone());
        push(&mut hops, &mut cable_ids, next.clone());
        prev = Some(current);
        current = next;
        if hops.len() > 200 {
            reason = "loop";
            break;
        }
    }
    Ok(trace_result(conn, start_type, start_id, &hops, &cable_ids, reason))
}

fn trace_result(
    conn: &Connection,
    start_type: &str,
    start_id: &str,
    hops: &[Node],
    cable_ids: &[Option<String>],
    reason: &str,
) -> Value {
    // breakout cables: list every termination branch, not just first
    let mut branches: Vec<Value> = vec![];
    for n in hops {
        if n.0 == "cable" {
            if let Some(cable) = db::fetch(conn, entity("cable").unwrap(), &n.1) {
                let terms = cable_terminations(&cable);
                if terms.len() > 2 || validate::s(&cable, "profile") == Some("breakout") {
                    branches.push(json!({
                        "cable_id": n.1,
                        "terminations": terms.iter().map(|t| json!({
                            "object_type": t.0, "object_id": t.1,
                            "label": node_label(conn, t),
                        })).collect::<Vec<_>>(),
                    }));
                }
            }
        }
    }
    json!({
        "start": {"object_type": start_type, "object_id": start_id},
        "branches": branches,
        "hops": hops.iter().enumerate().map(|(i, n)| json!({
            "object_type": n.0,
            "object_id": n.1,
            "label": node_label(conn, n),
            "cable_id": cable_ids.get(i).cloned().flatten(),
        })).collect::<Vec<_>>(),
        "termination_reason": reason,
        "complete": reason == "end",
    })
}

// ---------- inventory export ----------

fn sanitize_group(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            out.push(c.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    let out = out.trim_matches('_').to_string();
    if out.is_empty() || out.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
        format!("g_{}", out)
    } else {
        out
    }
}

fn slug_of(conn: &Connection, entity_name: &str, id: Option<&str>) -> Option<String> {
    let id = id?;
    let row = db::fetch(conn, entity(entity_name)?, id)?;
    validate::s(&row, "slug")
        .or_else(|| validate::s(&row, "name"))
        .map(|s| s.to_string())
}

fn ip_text(conn: &Connection, id: Option<&str>) -> Option<String> {
    let id = id?;
    let row = db::fetch(conn, entity("ip_address").unwrap(), id)?;
    let addr = validate::s(&row, "address")?;
    Some(addr.split('/').next().unwrap_or(addr).to_string())
}

struct HostInfo {
    name: String,
    hostname: String,
    platform: Option<String>,
    groups: Vec<String>,
    vars: Map<String, Value>,
}

fn collect_hosts(conn: &Connection, user: Option<&AuthUser>) -> (Vec<HostInfo>, usize) {
    let mut hosts: Vec<HostInfo> = vec![];
    let mut skipped = 0usize;
    let mut used_names: HashSet<String> = HashSet::new();
    let interfaces = validate::all_rows(conn, entity("interface").unwrap());
    let assignments = validate::all_rows(conn, entity("ip_assignment").unwrap());
    // label caches: avoid 5 point-queries per device at 10k scale
    let slug_map = |name: &str| -> std::collections::HashMap<String, String> {
        validate::all_rows(conn, entity(name).unwrap())
            .iter()
            .filter_map(|r| {
                Some((
                    validate::s(r, "id")?.to_string(),
                    validate::s(r, "slug")
                        .or_else(|| validate::s(r, "name"))?
                        .to_string(),
                ))
            })
            .collect()
    };
    let loc_map = slug_map("location");
    let role_map = slug_map("role");
    let tenant_map = slug_map("tenant");
    let status_map = slug_map("status");
    let platform_map: std::collections::HashMap<String, String> =
        validate::all_rows(conn, entity("platform").unwrap())
            .iter()
            .filter_map(|r| {
                Some((
                    validate::s(r, "id")?.to_string(),
                    validate::s(r, "napalm_driver")
                        .filter(|x| !x.is_empty())
                        .or_else(|| validate::s(r, "slug"))?
                        .to_string(),
                ))
            })
            .collect();
    let devices = validate::all_rows(conn, entity("device").unwrap());
    // only IPs actually referenced as primary/oob (not all 100k)
    let ip_map: std::collections::HashMap<String, String> = {
        let mut m = std::collections::HashMap::new();
        let mut needed: HashSet<String> = HashSet::new();
        for d in &devices {
            for f in ["primary_ip4_id", "primary_ip6_id", "oob_ip_id"] {
                if let Some(id) = validate::s(d, f) {
                    needed.insert(id.to_string());
                }
            }
        }
        // interface-assigned IPs too
        for a in &assignments {
            if let Some(id) = validate::s(a, "ip_address_id") {
                needed.insert(id.to_string());
            }
        }
        for id in needed {
            if let Some(t) = ip_text(conn, Some(&id)) {
                m.insert(id, t);
            }
        }
        m
    };
    let has_contexts = db::count(conn, "config_context") > 0;
    let ifaces_by_device: std::collections::HashMap<String, Vec<&Map<String, Value>>> = {
        let mut m: std::collections::HashMap<String, Vec<&Map<String, Value>>> = Default::default();
        for i in &interfaces {
            if let Some(d) = validate::s(i, "device_id") {
                m.entry(d.to_string()).or_default().push(i);
            }
        }
        m
    };
    let assigns_by_iface: std::collections::HashMap<String, Vec<&Map<String, Value>>> = {
        let mut m: std::collections::HashMap<String, Vec<&Map<String, Value>>> = Default::default();
        for a in &assignments {
            if let Some(i) = validate::s(a, "interface_id") {
                m.entry(i.to_string()).or_default().push(a);
            }
        }
        m
    };
    for d in devices {
        if let Some(u) = user {
            if !crate::rbac::object_allowed(conn, u, entity("device").unwrap(), "view", &d) {
                continue;
            }
        }
        let Some(raw_name) = validate::s(&d, "name").filter(|n| !n.trim().is_empty()) else {
            skipped += 1;
            continue;
        };
        let mut name = raw_name.to_string();
        if used_names.contains(&name) {
            let mut i = 2;
            while used_names.contains(&format!("{}-{}", name, i)) {
                i += 1;
            }
            name = format!("{}-{}", name, i);
        }
        used_names.insert(name.clone());
        let hostname = validate::s(&d, "primary_ip4_id")
            .and_then(|id| ip_map.get(id).cloned())
            .or_else(|| validate::s(&d, "primary_ip6_id").and_then(|id| ip_map.get(id).cloned()))
            .or_else(|| validate::s(&d, "oob_ip_id").and_then(|id| ip_map.get(id).cloned()))
            .unwrap_or_else(|| raw_name.to_string());
        let location = validate::s(&d, "location_id").and_then(|id| loc_map.get(id).cloned());
        let role = validate::s(&d, "role_id").and_then(|id| role_map.get(id).cloned());
        let platform = validate::s(&d, "platform_id").and_then(|id| platform_map.get(id).cloned());
        let tenant = validate::s(&d, "tenant_id").and_then(|id| tenant_map.get(id).cloned());
        let status = validate::s(&d, "status_id").and_then(|id| status_map.get(id).cloned());
        let mut groups = vec![];
        if let Some(v) = &location {
            groups.push(format!("loc_{}", sanitize_group(v)));
        }
        if let Some(v) = &role {
            groups.push(format!("role_{}", sanitize_group(v)));
        }
        if let Some(v) = &platform {
            groups.push(format!("platform_{}", sanitize_group(v)));
        }
        if let Some(v) = &tenant {
            groups.push(format!("tenant_{}", sanitize_group(v)));
        }
        let dev_id = validate::s(&d, "id").unwrap_or("");
        let iface_summary: Vec<Value> = ifaces_by_device
            .get(dev_id)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
            .iter()
            .map(|i| {
                let iid = validate::s(i, "id").unwrap_or("");
                let ips: Vec<Value> = assigns_by_iface
                    .get(iid)
                    .map(|v| v.as_slice())
                    .unwrap_or(&[])
                    .iter()
                    .filter_map(|a| {
                        validate::s(a, "ip_address_id")
                            .and_then(|id| ip_map.get(id).cloned())
                    })
                    .map(|s| json!(s))
                    .collect();
                json!({
                    "name": validate::s(i, "name"),
                    "type": validate::s(i, "type"),
                    "enabled": i.get("enabled").cloned().unwrap_or(json!(true)),
                    "mac_address": validate::s(i, "mac_address"),
                    "mode": validate::s(i, "mode"),
                    "untagged_vlan_id": validate::s(i, "untagged_vlan_id"),
                    "ip_addresses": ips,
                })
            })
            .collect();
        let mut vars = Map::new();
        vars.insert("ansible_host".into(), json!(hostname));
        vars.insert("forgesot_id".into(), json!(dev_id));
        vars.insert("location".into(), json!(location));
        vars.insert("role".into(), json!(role));
        vars.insert("platform".into(), json!(platform));
        vars.insert("status".into(), json!(status));
        vars.insert("serial".into(), json!(validate::s(&d, "serial")));
        vars.insert("asset_tag".into(), json!(validate::s(&d, "asset_tag")));
        vars.insert("interfaces".into(), json!(iface_summary));
        vars.insert(
            "config_context".into(),
            if has_contexts {
                api::resolve_config_context(conn, &d)
            } else {
                d.get("config_context").cloned().unwrap_or_else(|| json!({}))
            },
        );
        hosts.push(HostInfo { name, hostname, platform, groups, vars });
    }
    (hosts, skipped)
}

pub fn inventory_ansible(conn: &Connection) -> Value {
    inventory_ansible_scoped(conn, None)
}

pub fn inventory_ansible_scoped(conn: &Connection, user: Option<&AuthUser>) -> Value {
    let (hosts, skipped) = collect_hosts(conn, user);
    let mut hostvars = Map::new();
    let mut group_hosts: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    for h in &hosts {
        hostvars.insert(h.name.clone(), Value::Object(h.vars.clone()));
        for g in &h.groups {
            group_hosts.entry(g.clone()).or_default().push(h.name.clone());
        }
    }
    let mut root = Map::new();
    root.insert(
        "_meta".into(),
        json!({"hostvars": hostvars, "forgesot_skipped_unnamed": skipped}),
    );
    root.insert(
        "all".into(),
        json!({"children": group_hosts.keys().cloned().collect::<Vec<_>>()}),
    );
    for (g, members) in group_hosts {
        root.insert(g, json!({"hosts": members}));
    }
    Value::Object(root)
}

pub fn inventory_nornir(conn: &Connection) -> Value {
    inventory_nornir_scoped(conn, None)
}

pub fn inventory_nornir_scoped(conn: &Connection, user: Option<&AuthUser>) -> Value {
    let (hosts, skipped) = collect_hosts(conn, user);
    let mut host_map = Map::new();
    let mut group_map = Map::new();
    for h in &hosts {
        for g in &h.groups {
            group_map
                .entry(g.clone())
                .or_insert_with(|| json!({"data": {}, "groups": []}));
        }
        host_map.insert(
            h.name.clone(),
            json!({
                "hostname": h.hostname,
                "platform": h.platform,
                "groups": h.groups,
                "data": h.vars,
            }),
        );
    }
    json!({
        "hosts": host_map,
        "groups": group_map,
        "forgesot_skipped_unnamed": skipped,
    })
}

// ---------- CSV ----------

fn csv_escape(cell: &str) -> String {
    if cell.contains(',') || cell.contains('"') || cell.contains('\n') || cell.contains('\r') {
        format!("\"{}\"", cell.replace('"', "\"\""))
    } else {
        cell.to_string()
    }
}

pub fn to_csv(e: &Entity, rows: &[Map<String, Value>]) -> String {
    let fields: Vec<&crate::registry::Field> = e
        .fields
        .iter()
        .filter(|f| !db::is_virtual(e, f) && f.name != "password")
        .collect();
    let mut out = String::new();
    out.push_str(
        &fields
            .iter()
            .map(|f| csv_escape(&f.name))
            .collect::<Vec<_>>()
            .join(","),
    );
    out.push('\n');
    for row in rows {
        let cells: Vec<String> = fields
            .iter()
            .map(|f| {
                let cell = match row.get(&f.name) {
                    None | Some(Value::Null) => String::new(),
                    Some(Value::Bool(b)) => b.to_string(),
                    Some(Value::Number(n)) => n.to_string(),
                    Some(Value::String(s)) => s.clone(),
                    Some(other) => other.to_string(),
                };
                csv_escape(&cell)
            })
            .collect();
        out.push_str(&cells.join(","));
        out.push('\n');
    }
    out
}

/// Minimal RFC-4180 parser: quoted cells, embedded commas/quotes/newlines.
pub fn parse_csv(text: &str) -> Result<Vec<Vec<String>>, VErr> {
    let mut rows: Vec<Vec<String>> = vec![];
    let mut row: Vec<String> = vec![];
    let mut cell = String::new();
    let mut chars = text.chars().peekable();
    let mut in_quotes = false;
    let mut any = false;
    while let Some(c) = chars.next() {
        any = true;
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    cell.push('"');
                    chars.next();
                } else {
                    in_quotes = false;
                }
            } else {
                cell.push(c);
            }
        } else {
            match c {
                '"' if cell.is_empty() => in_quotes = true,
                ',' => {
                    row.push(std::mem::take(&mut cell));
                }
                '\r' => {}
                '\n' => {
                    row.push(std::mem::take(&mut cell));
                    rows.push(std::mem::take(&mut row));
                }
                _ => cell.push(c),
            }
        }
    }
    if in_quotes {
        return Err(VErr::new(422, "unterminated quoted CSV cell"));
    }
    if any && (!cell.is_empty() || !row.is_empty()) {
        row.push(cell);
        rows.push(row);
    }
    // drop fully-empty trailing rows
    while rows.last().map(|r| r.iter().all(|c| c.is_empty())).unwrap_or(false) {
        rows.pop();
    }
    Ok(rows)
}

fn coerce_cell(f: &crate::registry::Field, cell: &str) -> Result<Value, VErr> {
    let bad = |msg: &str| {
        VErr::new(422, format!("column '{}': {}", f.name, msg)).field(&f.name, msg)
    };
    Ok(match f.ty.as_str() {
        "int" | "vid" | "asn" => json!(cell
            .parse::<i64>()
            .map_err(|_| bad("must be an integer"))?),
        "decimal" | "lat" | "long" => json!(cell
            .parse::<f64>()
            .map_err(|_| bad("must be a number"))?),
        "bool" => match cell.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => json!(true),
            "false" | "0" | "no" => json!(false),
            _ => return Err(bad("must be true/false")),
        },
        "json" | "strings" | "ints" | "fklist" => {
            serde_json::from_str(cell).map_err(|_| bad("must be valid JSON"))?
        }
        _ => json!(cell),
    })
}

/// Import CSV rows through the same prepare/insert path as REST create.
/// Caller wraps in a transaction: all-or-nothing.
pub fn import_csv(
    conn: &Connection,
    e: &Entity,
    text: &str,
    user: Option<&AuthUser>,
    request_id: &str,
    instantiate: bool,
) -> Result<usize, VErr> {
    let rows = parse_csv(text)?;
    if rows.is_empty() {
        return Err(VErr::new(422, "CSV is empty (header row required)"));
    }
    let header = &rows[0];
    for col in header {
        if e.field(col).is_none() {
            return Err(VErr::new(422, format!("unknown column '{}' for {}", col, e.name))
                .field(col, "unknown column"));
        }
    }
    if rows.len() - 1 > 1000 {
        return Err(VErr::new(422, "CSV import limit is 1000 rows"));
    }
    let mut imported = 0usize;
    for (idx, row) in rows.iter().skip(1).enumerate() {
        let row_no = idx + 2; // 1-based, header is row 1
        if row.iter().all(|c| c.trim().is_empty()) {
            continue;
        }
        if row.len() > header.len() {
            return Err(VErr::new(
                422,
                format!("row {}: {} cells but {} columns", row_no, row.len(), header.len()),
            ));
        }
        let mut input = Map::new();
        for (col, cell) in header.iter().zip(row.iter()) {
            let f = e.field(col).unwrap();
            if cell.is_empty() {
                continue;
            }
            if col == "id" {
                // Reject quote/angle/space/slash-bearing IDs before the
                // upsert lookup too: they are stored-XSS payloads in
                // GUI attributes (see validate::valid_object_id).
                validate::check_object_id(cell).map_err(|mut err| {
                    err.message = format!("row {}: {}", row_no, err.message);
                    err
                })?;
                input.insert("id".into(), json!(cell));
                continue;
            }
            // read-only/computed columns from an export are ignored so
            // export -> import round-trips; writable ones are coerced
            if f.mutability != "writable" && f.mutability != "import-only" {
                continue;
            }
            let v = coerce_cell(f, cell).map_err(|mut err| {
                err.message = format!("row {}: {}", row_no, err.message);
                err
            })?;
            input.insert(col.clone(), v);
        }
        if let Some(u) = user {
            // Same delegated-admin guard as REST: CSV create/upsert
            // must not reset a privileged user's password, grant
            // groups the importer does not hold, etc.
            let existing = input
                .get("id")
                .and_then(|v| v.as_str())
                .and_then(|id| db::fetch(conn, e, id));
            api::guard_privileged(conn, e, &input, u, existing.as_ref()).map_err(
                |mut err| {
                    err.message = format!("row {}: {}", row_no, err.message);
                    err
                },
            )?;
        }
        // export -> import round-trip on the same DB: existing id updates
        if let Some(existing_id) = input.get("id").and_then(|v| v.as_str()).map(|x| x.to_string()) {
            if db::exists(conn, &e.name, &existing_id) {
                let mut patch = input.clone();
                patch.remove("id");
                if let Some(u) = user {
                    let cur = db::fetch(conn, e, &existing_id).unwrap_or_default();
                    if !crate::rbac::object_allowed(conn, u, e, "change", &cur) {
                        return Err(VErr::new(403, format!("row {}: outside your permission constraints", row_no)));
                    }
                }
                api::update_object(conn, e, &existing_id, &patch, user.map(|u| u.id.as_str()), request_id, false, false)
                    .map_err(|mut err| { err.message = format!("row {}: {}", row_no, err.message); err })?;
                imported += 1;
                continue;
            }
        }
        let mut obj = api::prepare(e, &input, None, true).map_err(|mut err| {
            err.message = format!("row {}: {}", row_no, err.message);
            err
        })?;
        if let Some(u) = user {
            if !crate::rbac::object_allowed(conn, u, e, "add", &obj) {
                return Err(VErr::new(
                    403,
                    format!("row {}: outside your permission constraints", row_no),
                ));
            }
        }
        let user_id = user.map(|u| u.id.as_str());
        api::insert_object(conn, e, &mut obj, user_id, request_id).map_err(|mut err| {
            err.message = format!("row {}: {}", row_no, err.message);
            err
        })?;
        if instantiate && e.name == "device" {
            instantiate_templates(conn, &obj, user_id, request_id).map_err(|mut err| {
                err.message = format!("row {}: {}", row_no, err.message);
                err
            })?;
        }
        imported += 1;
    }
    Ok(imported)
}

// ---------- component template instantiation ----------

const TEMPLATE_MAP: &[(&str, &str)] = &[
    ("interface_template", "interface"),
    ("console_port_template", "console_port"),
    ("console_server_port_template", "console_server_port"),
    ("power_port_template", "power_port"),
    ("power_outlet_template", "power_outlet"),
    ("rear_port_template", "rear_port"),
    ("front_port_template", "front_port"),
    ("device_bay_template", "device_bay"),
    ("module_bay_template", "module_bay"),
    ("inventory_item_template", "inventory_item"),
];

/// Create components on a device from its device_type templates, in the
/// caller's transaction. `{position}` in a template name expands to the
/// template's position field (module_bay) or its 1-based index among
/// templates of that kind; `{device}` expands to the device name.
/// Existing component names are skipped. Each instantiated component
/// gets its own changelog (and webhook event) via insert_object.
pub fn instantiate_templates(
    conn: &Connection,
    device: &Map<String, Value>,
    user_id: Option<&str>,
    request_id: &str,
) -> Result<usize, VErr> {
    let device_id = validate::s(device, "id").unwrap_or("").to_string();
    let device_type_id = validate::s(device, "device_type_id").unwrap_or("").to_string();
    let device_name = validate::s(device, "name").unwrap_or("").to_string();
    let mut created = 0usize;
    // rear_port template id -> instantiated/existing rear_port id
    let mut rear_map: std::collections::HashMap<String, String> = Default::default();
    for (template_name, component_name) in TEMPLATE_MAP {
        let te = entity(template_name).unwrap();
        let ce = entity(component_name).unwrap();
        let templates: Vec<Map<String, Value>> = validate::all_rows(conn, te)
            .into_iter()
            .filter(|t| validate::s(t, "device_type_id") == Some(device_type_id.as_str()))
            .collect();
        let existing_names: HashSet<String> = validate::all_rows(conn, ce)
            .into_iter()
            .filter(|c| validate::s(c, "device_id") == Some(device_id.as_str()))
            .filter_map(|c| validate::s(&c, "name").map(|s| s.to_string()))
            .collect();
        for (idx, t) in templates.iter().enumerate() {
            let raw_name = validate::s(t, "name").unwrap_or("");
            let position = validate::s(t, "position")
                .map(|s| s.to_string())
                .unwrap_or_else(|| (idx + 1).to_string());
            let name = raw_name
                .replace("{position}", &position)
                .replace("{device}", &device_name);
            if existing_names.contains(&name) {
                if *component_name == "rear_port" {
                    if let Some(existing) = validate::all_rows(conn, ce).into_iter().find(|c| {
                        validate::s(c, "device_id") == Some(device_id.as_str())
                            && validate::s(c, "name") == Some(name.as_str())
                    }) {
                        if let (Some(tid), Some(cid)) =
                            (validate::s(t, "id"), validate::s(&existing, "id"))
                        {
                            rear_map.insert(tid.to_string(), cid.to_string());
                        }
                    }
                }
                continue;
            }
            let mut input = Map::new();
            input.insert("device_id".into(), json!(device_id));
            input.insert("name".into(), json!(name));
            for f in &ce.fields {
                if f.mutability != "writable"
                    || matches!(f.name.as_str(), "device_id" | "name")
                {
                    continue;
                }
                if let Some(v) = t.get(&f.name) {
                    if !v.is_null() {
                        input.insert(f.name.clone(), v.clone());
                    }
                }
            }
            if *component_name == "front_port" {
                if let Some(rt) = validate::s(t, "rear_port_template_id") {
                    if let Some(rear_id) = rear_map.get(rt) {
                        input.insert("rear_port_id".into(), json!(rear_id));
                    }
                }
                if !input.contains_key("rear_port_id") {
                    // front_port requires a rear_port; skip rather than
                    // fail the whole device create on a dangling template
                    continue;
                }
            }
            let mut obj = api::prepare(ce, &input, None, false)?;
            api::insert_object(conn, ce, &mut obj, user_id, request_id)?;
            if *component_name == "rear_port" {
                if let (Some(tid), Some(cid)) = (validate::s(t, "id"), validate::s(&obj, "id")) {
                    rear_map.insert(tid.to_string(), cid.to_string());
                }
            }
            created += 1;
        }
    }
    Ok(created)
}
