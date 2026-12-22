use crate::registry::{entity, registry, Entity, Field};
use crate::util;
use rusqlite::{params, Connection};
use serde_json::{json, Map, Value};

pub type Res<T> = Result<T, String>;

pub fn hidden_columns(name: &str) -> Vec<(&'static str, &'static str)> {
    match name {
        "user" => vec![("password_hash", "TEXT"), ("oidc_identity", "TEXT")],
        "api_token" => vec![("token_hash", "TEXT")],
        "prefix" | "ip_address" => vec![
            ("_family", "INTEGER"),
            ("_bytes", "BLOB"),
            ("_plen", "INTEGER"),
            ("_vrf_scope", "TEXT"),
        ],
        "aggregate" => vec![("_family", "INTEGER"), ("_bytes", "BLOB"), ("_plen", "INTEGER")],
        "ip_range" => vec![
            ("_family", "INTEGER"),
            ("_start", "BLOB"),
            ("_end", "BLOB"),
            ("_vrf_scope", "TEXT"),
        ],
        _ => vec![],
    }
}

/// Fields that are virtual (never a column / never returned).
pub fn is_virtual(e: &Entity, f: &Field) -> bool {
    e.name == "user" && f.name == "password"
        || f.mutability == "computed"
}

fn col_type(f: &Field) -> &'static str {
    match f.ty.as_str() {
        "int" | "vid" | "asn" | "bool" => "INTEGER",
        "decimal" | "lat" | "long" => "REAL",
        _ => "TEXT",
    }
}

pub fn ddl_for(e: &Entity) -> Vec<String> {
    let mut cols: Vec<String> = vec![];
    for f in &e.fields {
        if is_virtual(e, f) {
            continue;
        }
        let mut c = format!("\"{}\" {}", f.name, col_type(f));
        if f.name == "id" {
            c.push_str(" PRIMARY KEY");
        }
        if f.required || matches!(f.name.as_str(), "created" | "updated" | "version") {
            c.push_str(" NOT NULL");
        }
        if f.name == "version" {
            c.push_str(" DEFAULT 1");
        }
        if f.ty == "bool" {
            c.push_str(" CHECK (\"\" IS NULL OR \"\" IN (0,1))".replace("\"\"", &format!("\"{}\"", f.name)).as_str());
        }
        if matches!(f.ty.as_str(), "json" | "strings" | "ints" | "fklist") {
            c.push_str(&format!(
                " CHECK (\"{0}\" IS NULL OR json_valid(\"{0}\"))",
                f.name
            ));
        }
        if f.ty == "fk" {
            if let Some(t) = &f.fk {
                c.push_str(&format!(
                    " REFERENCES \"{}\"(\"id\") ON DELETE {}",
                    t,
                    if f.cascade { "CASCADE" } else { "RESTRICT" }
                ));
            }
        }
        cols.push(c);
    }
    for (n, t) in hidden_columns(&e.name) {
        cols.push(format!("\"{}\" {}", n, t));
    }
    if matches!(e.name.as_str(), "prefix" | "ip_address" | "aggregate") {
        cols.push("CHECK (_bytes IS NULL OR (_family=4 AND length(_bytes)=4) OR (_family=6 AND length(_bytes)=16))".into());
    }
    let mut stmts = vec![format!(
        "CREATE TABLE IF NOT EXISTS \"{}\" ({})",
        e.name,
        cols.join(", ")
    )];
    for f in &e.fields {
        if f.unique && !is_virtual(e, f) {
            stmts.push(format!(
                "CREATE UNIQUE INDEX IF NOT EXISTS \"uq_{0}_{1}\" ON \"{0}\"(\"{1}\") WHERE \"{1}\" IS NOT NULL",
                e.name, f.name
            ));
        }
        if f.ty == "fk" {
            stmts.push(format!(
                "CREATE INDEX IF NOT EXISTS \"ix_{0}_{1}\" ON \"{0}\"(\"{1}\")",
                e.name, f.name
            ));
        }
    }
    for (i, ut) in e.unique_together.iter().enumerate() {
        // index helps; NULL-scope semantics enforced by validators (8.2)
        let cols: Vec<String> = ut.iter().map(|c| format!("\"{}\"", c)).collect();
        stmts.push(format!(
            "CREATE UNIQUE INDEX IF NOT EXISTS \"uq_{}_t{}\" ON \"{}\"({})",
            e.name,
            i,
            e.name,
            cols.join(",")
        ));
    }
    // provenance / external_ref uniqueness (8.6)
    if e.field("external_ref").is_some() {
        stmts.push(format!(
            "CREATE UNIQUE INDEX IF NOT EXISTS \"uq_{0}_extref\" ON \"{0}\"(source, external_ref) WHERE source IS NOT NULL AND external_ref IS NOT NULL",
            e.name
        ));
    }
    match e.name.as_str() {
        "prefix" => stmts.push(
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_prefix_scope ON prefix(namespace_id,_vrf_scope,_family,_bytes,_plen)".into()),
        "ip_address" => stmts.push(
            "CREATE INDEX IF NOT EXISTS ix_ip_scope ON ip_address(namespace_id,_vrf_scope,_family,_bytes,_plen)".into()),
        "aggregate" => stmts.push(
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_aggregate_net ON aggregate(_family,_bytes,_plen)".into()),
        "ip_range" => stmts.push(
            "CREATE INDEX IF NOT EXISTS ix_iprange_scope ON ip_range(namespace_id,_vrf_scope,_family,_start,_end)".into()),
        "changelog" | "journal" | "attachment" | "field_provenance" => stmts.push(format!(
            "CREATE INDEX IF NOT EXISTS ix_{0}_obj ON \"{0}\"(object_type,object_id)", e.name)),
        _ => {}
    }
    stmts
}

pub fn open(path: &str) -> Res<Connection> {
    let conn = Connection::open(path).map_err(|e| e.to_string())?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000; PRAGMA synchronous=NORMAL;",
    )
    .map_err(|e| e.to_string())?;
    Ok(conn)
}

pub fn migrate(conn: &Connection) -> Res<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS _migrations(version INTEGER PRIMARY KEY, applied_at TEXT);
         CREATE TABLE IF NOT EXISTS _meta(key TEXT PRIMARY KEY, value TEXT);
         CREATE TABLE IF NOT EXISTS _sessions(token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, csrf TEXT NOT NULL, expires_at INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS _idempotency(key TEXT NOT NULL, user_id TEXT NOT NULL, method TEXT NOT NULL, path TEXT NOT NULL, status INTEGER NOT NULL, response TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY(key,user_id,method,path));",
    )
    .map_err(|e| e.to_string())?;
    for e in registry() {
        for s in ddl_for(e) {
            conn.execute_batch(&s).map_err(|err| format!("{}: {}", s, err))?;
        }
    }
    // Additive columns for DBs created before SSO M6 (idempotent).
    for (table, col, decl) in [
        ("user", "oidc_identity", "TEXT"),
        ("_sessions", "read_only", "INTEGER NOT NULL DEFAULT 0"),
        ("_sessions", "oidc", "INTEGER NOT NULL DEFAULT 0"),
    ] {
        let cols: Vec<String> = conn
            .prepare(&format!("PRAGMA table_info(\"{}\")", table))
            .map_err(|e| e.to_string())?
            .query_map([], |r| r.get::<_, String>(1))
            .map_err(|e| e.to_string())?
            .filter_map(|r| r.ok())
            .collect();
        if !cols.iter().any(|c| c == col) {
            conn.execute_batch(&format!(
                "ALTER TABLE \"{}\" ADD COLUMN \"{}\" {}",
                table, col, decl
            ))
            .map_err(|e| e.to_string())?;
        }
    }
    conn.execute_batch(
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_user_oidc_identity ON user(oidc_identity) WHERE oidc_identity IS NOT NULL",
    )
    .map_err(|e| e.to_string())?;
    conn.execute(
        "INSERT OR IGNORE INTO _migrations(version,applied_at) VALUES(1,?1)",
        params![util::now_iso()],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

/// Startup schema-drift check (8.4): refuse to serve on drift.
pub fn drift_check(conn: &Connection) -> Res<()> {
    let mut problems = vec![];
    for e in registry() {
        let mut stmt = conn
            .prepare(&format!("PRAGMA table_info(\"{}\")", e.name))
            .map_err(|x| x.to_string())?;
        let cols: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .map_err(|x| x.to_string())?
            .filter_map(|r| r.ok())
            .collect();
        if cols.is_empty() {
            problems.push(format!("missing table {}", e.name));
            continue;
        }
        let mut expected: Vec<String> = e
            .fields
            .iter()
            .filter(|f| !is_virtual(e, f))
            .map(|f| f.name.clone())
            .collect();
        expected.extend(hidden_columns(&e.name).iter().map(|(n, _)| n.to_string()));
        for c in &expected {
            if !cols.contains(c) {
                problems.push(format!("{}.{} missing", e.name, c));
            }
        }
        for c in &cols {
            if !expected.contains(c) {
                problems.push(format!("{}.{} unexpected", e.name, c));
            }
        }
    }
    if problems.len() == registry().len()
        && problems.iter().all(|p| p.starts_with("missing table"))
    {
        return Err("database is not initialized; run `forgesot init --db <path>` first".into());
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!("schema drift detected, refusing to serve: {}", problems.join("; ")))
    }
}

pub fn row_to_json(e: &Entity, row: &rusqlite::Row) -> rusqlite::Result<Map<String, Value>> {
    let mut m = Map::new();
    for f in &e.fields {
        if e.name == "user" && f.name == "password" {
            continue;
        }
        if f.mutability == "computed" {
            m.insert(f.name.clone(), Value::Null);
            continue;
        }
        let v: Value = match f.ty.as_str() {
            "bool" => match row.get::<_, Option<i64>>(&*f.name)? {
                Some(n) => json!(n != 0),
                None => Value::Null,
            },
            "int" | "vid" | "asn" => match row.get::<_, Option<i64>>(&*f.name)? {
                Some(n) => json!(n),
                None => Value::Null,
            },
            "decimal" | "lat" | "long" => match row.get::<_, Option<f64>>(&*f.name)? {
                Some(n) => json!(n),
                None => Value::Null,
            },
            "json" | "strings" | "ints" | "fklist" => {
                match row.get::<_, Option<String>>(&*f.name)? {
                    Some(s) => serde_json::from_str(&s).unwrap_or(Value::Null),
                    None => Value::Null,
                }
            }
            _ => match row.get::<_, Option<String>>(&*f.name)? {
                Some(s) => json!(s),
                None => Value::Null,
            },
        };
        m.insert(f.name.clone(), v);
    }
    Ok(m)
}

pub fn fetch(conn: &Connection, e: &Entity, id: &str) -> Option<Map<String, Value>> {
    let mut stmt = conn
        .prepare(&format!("SELECT * FROM \"{}\" WHERE id=?1", e.name))
        .ok()?;
    stmt.query_row(params![id], |r| row_to_json(e, r)).ok()
}

pub fn exists(conn: &Connection, entity_name: &str, id: &str) -> bool {
    conn.query_row(
        &format!("SELECT 1 FROM \"{}\" WHERE id=?1", entity_name),
        params![id],
        |_| Ok(()),
    )
    .is_ok()
}

pub fn label_of(obj: &Map<String, Value>) -> String {
    for k in ["name", "slug", "cid", "ssid", "username", "software_version", "label", "prefix", "address"] {
        if let Some(s) = obj.get(k).and_then(|v| v.as_str()) {
            if !s.is_empty() {
                return s.to_string();
            }
        }
    }
    obj.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string()
}

pub fn count(conn: &Connection, table: &str) -> i64 {
    conn.query_row(&format!("SELECT COUNT(*) FROM \"{}\"", table), [], |r| r.get(0))
        .unwrap_or(0)
}

/// Seed statuses/roles/location-types/namespace/admin group (idempotent).
pub fn seed(conn: &Connection) -> Res<()> {
    let now = util::now_iso();
    let all: Vec<String> = registry().iter().map(|e| e.name.clone()).collect();
    let ins = |table: &str, cols: &[&str], vals: &[Value]| -> Res<()> {
        let ph: Vec<String> = (1..=vals.len()).map(|i| format!("?{}", i)).collect();
        let sql = format!(
            "INSERT OR IGNORE INTO \"{}\"({}) VALUES({})",
            table,
            cols.join(","),
            ph.join(",")
        );
        let params: Vec<rusqlite::types::Value> = vals
            .iter()
            .map(|v| match v {
                Value::String(s) => rusqlite::types::Value::Text(s.clone()),
                Value::Number(n) => rusqlite::types::Value::Integer(n.as_i64().unwrap_or(0)),
                Value::Bool(b) => rusqlite::types::Value::Integer(*b as i64),
                Value::Null => rusqlite::types::Value::Null,
                other => rusqlite::types::Value::Text(other.to_string()),
            })
            .collect();
        conn.execute(&sql, rusqlite::params_from_iter(params.iter()))
            .map_err(|e| e.to_string())?;
        Ok(())
    };
    let statuses = [
        ("active", "Active", "2e7d32"), ("planned", "Planned", "1565c0"),
        ("staged", "Staged", "6a1b9a"), ("failed", "Failed", "c62828"),
        ("decommissioning", "Decommissioning", "ef6c00"), ("offline", "Offline", "616161"),
        ("deprecated", "Deprecated", "8d6e63"), ("reserved", "Reserved", "00838f"),
        ("dhcp", "DHCP", "4527a0"), ("slaac", "SLAAC", "283593"),
        ("container", "Container", "00695c"), ("available", "Available", "558b2f"),
        ("connected", "Connected", "2e7d32"), ("provisioning", "Provisioning", "1565c0"),
    ];
    for (slug, name, color) in statuses {
        ins("status",
            &["id", "created", "updated", "version", "name", "slug", "color", "content_types"],
            &[json!(util::new_uuid()), json!(now), json!(now), json!(1), json!(name),
              json!(slug), json!(color), json!(all)])?;
    }
    let roles = [
        ("switch", "Switch"), ("router", "Router"), ("firewall", "Firewall"),
        ("server", "Server"), ("access-point", "Access Point"), ("load-balancer", "Load Balancer"),
        ("storage", "Storage"), ("pdu", "PDU"), ("console-server", "Console Server"),
        ("wan", "WAN"), ("lan", "LAN"), ("management", "Management"), ("loopback", "Loopback"),
    ];
    for (slug, name) in roles {
        ins("role",
            &["id", "created", "updated", "version", "name", "slug", "weight", "content_types"],
            &[json!(util::new_uuid()), json!(now), json!(now), json!(1), json!(name),
              json!(slug), json!(1000), json!(all)])?;
    }
    // location type hierarchy region>site>building>floor>room>row
    let chain = ["region", "site", "building", "floor", "room", "row"];
    let mut parent_id: Option<String> = None;
    for (i, slug) in chain.iter().enumerate() {
        let existing: Option<String> = conn
            .query_row("SELECT id FROM location_type WHERE slug=?1", params![slug], |r| r.get(0))
            .ok();
        let id = existing.unwrap_or_else(util::new_uuid);
        let children: Vec<String> = chain.get(i + 1).map(|s| vec![s.to_string()]).unwrap_or_default();
        ins("location_type",
            &["id", "created", "updated", "version", "name", "slug", "parent_id", "nestable", "content_types", "allowed_child_types"],
            &[json!(id), json!(now), json!(now), json!(1),
              json!(slug[..1].to_uppercase() + &slug[1..]), json!(slug),
              parent_id.clone().map(Value::String).unwrap_or(Value::Null),
              json!(1), json!(all), json!(children)])?;
        parent_id = Some(id);
    }
    ins("namespace",
        &["id", "created", "updated", "version", "name", "description"],
        &[json!(util::new_uuid()), json!(now), json!(now), json!(1), json!("Global"),
          json!("Default namespace")])?;
    ins("group",
        &["id", "created", "updated", "version", "name"],
        &[json!(util::new_uuid()), json!(now), json!(now), json!(1), json!("admins")])?;
    Ok(())
}

pub fn get_entity(name: &str) -> &'static Entity {
    entity(name).expect("known entity")
}

pub fn count_where(conn: &Connection, table: &str, col: &str, val: &str) -> i64 {
    conn.query_row(
        &format!("SELECT COUNT(*) FROM \"{}\" WHERE \"{}\"=?1", table, col),
        params![val],
        |r| r.get(0),
    )
    .unwrap_or(0)
}
