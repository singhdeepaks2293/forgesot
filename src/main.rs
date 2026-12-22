use forgesot::{api, auth, db, registry, util, validate};
use rusqlite::Connection;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::process::ExitCode;

fn usage() -> String {
    "ForgeSoT — lightweight Rust Network Source of Truth\n\n\
     USAGE:\n  forgesot init   --db <path>\n  \
     forgesot serve  --api-only|--with-gui --bind <addr> --db <path> [--insecure-http] [--allow-private-webhooks]\n  \
     forgesot token create --db <path> --user <username> --name <name> [--read-only]\n  \
     forgesot backup --db <path> --out <path>\n  \
     forgesot check  --db <path>\n  \
     forgesot export --db <path> --out <file.json>\n  \
     forgesot import --db <path> --in <file.json>\n  \
     forgesot export-audit --db <path> --out <file.jsonl>\n\n\
     init reads FORGESOT_ADMIN_USER / FORGESOT_ADMIN_PASSWORD from the environment\n\
     (never a default password; user 'admin' is reserved for Molecule OIDC,\n\
     so it creates the local break-glass user 'breakglass-admin' instead).\n\
     Serve refuses non-loopback binds without\n\
     --insecure-http (terminate TLS in front, or acknowledge plain HTTP)."
        .to_string()
}

fn parse_args(args: &[String]) -> (Vec<String>, HashMap<String, String>, Vec<String>) {
    let mut pos = vec![];
    let mut opts = HashMap::new();
    let mut flags = vec![];
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if let Some(k) = a.strip_prefix("--") {
            if matches!(
                k,
                "api-only" | "with-gui" | "insecure-http" | "read-only" | "help"
                    | "allow-private-webhooks"
            ) {
                flags.push(k.to_string());
            } else if let Some((k2, v)) = k.split_once('=') {
                opts.insert(k2.to_string(), v.to_string());
            } else if i + 1 < args.len() {
                opts.insert(k.to_string(), args[i + 1].clone());
                i += 1;
            }
        } else {
            pos.push(a.clone());
        }
        i += 1;
    }
    (pos, opts, flags)
}

struct LockFile(String);
impl Drop for LockFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}
fn acquire_lock(db_path: &str) -> Result<LockFile, String> {
    let lock_path = format!("{}.lock", db_path);
    for _ in 0..2 {
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&lock_path) {
            Ok(mut f) => {
                use std::io::Write;
                let _ = write!(f, "{}", std::process::id());
                return Ok(LockFile(lock_path));
            }
            Err(_) => {
                // stale lock from a dead process?
                let pid: i64 = std::fs::read_to_string(&lock_path)
                    .ok()
                    .and_then(|s| s.trim().parse().ok())
                    .unwrap_or(-1);
                if pid > 0 && std::path::Path::new(&format!("/proc/{}", pid)).exists() {
                    return Err(format!(
                        "another forgesot instance (pid {}) holds {}",
                        pid, lock_path
                    ));
                }
                let _ = std::fs::remove_file(&lock_path);
            }
        }
    }
    Err("could not acquire instance lock".into())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (pos, opts, flags) = parse_args(&args);
    if pos.is_empty() || flags.iter().any(|f| f == "help") {
        println!("{}", usage());
        return ExitCode::SUCCESS;
    }
    let db_path = opts.get("db").cloned().unwrap_or_else(|| "forgesot.db".into());
    let result: Result<String, String> = match pos[0].as_str() {
        "init" => cmd_init(&db_path),
        "serve" => cmd_serve(&db_path, &opts, &flags),
        "token" => {
            if pos.get(1).map(|s| s.as_str()) == Some("create") {
                cmd_token(&db_path, &opts, &flags)
            } else {
                Err(usage())
            }
        }
        "backup" => cmd_backup(&db_path, &opts),
        "check" => cmd_check(&db_path),
        "export" => cmd_export(&db_path, &opts),
        "import" => cmd_import(&db_path, &opts),
        "export-audit" => cmd_export_audit(&db_path, &opts),
        _ => Err(usage()),
    };
    match result {
        Ok(msg) => {
            if !msg.is_empty() {
                println!("{}", msg);
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {}", e);
            ExitCode::FAILURE
        }
    }
}

fn cmd_init(db_path: &str) -> Result<String, String> {
    let conn = forgesot::init_db(db_path)?;
    let mut msg = format!(
        "initialized {} ({} entity types, seeded statuses/roles/location types/Global namespace)",
        db_path,
        registry::registry().len()
    );
    match (
        std::env::var("FORGESOT_ADMIN_USER"),
        std::env::var("FORGESOT_ADMIN_PASSWORD"),
    ) {
        (Ok(user), Ok(pass)) => {
            if forgesot::bootstrap_admin(&conn, &user, &pass)? {
                // `admin` is reserved for Molecule OIDC; bootstrap
                // creates `breakglass-admin` instead — say so plainly.
                let effective = db::effective_bootstrap_username(&user);
                if effective != user {
                    msg.push_str(&format!(
                        "\ncreated admin user '{}' (requested '{}' is reserved for Molecule OIDC; \
                         log in locally as '{}')",
                        effective, user, effective
                    ));
                } else {
                    msg.push_str(&format!("\ncreated admin user '{}'", effective));
                }
            } else {
                msg.push_str("\nusers already exist; admin bootstrap skipped");
            }
        }
        _ => {
            if db::count(&conn, "user") == 0 {
                msg.push_str(
                    "\nWARNING: no users yet. Set FORGESOT_ADMIN_USER and FORGESOT_ADMIN_PASSWORD and re-run init.",
                );
            }
        }
    }
    Ok(msg)
}

fn cmd_serve(db_path: &str, opts: &HashMap<String, String>, flags: &[String]) -> Result<String, String> {
    let gui = flags.iter().any(|f| f == "with-gui");
    let api_only = flags.iter().any(|f| f == "api-only");
    if gui == api_only {
        return Err("choose exactly one of --api-only or --with-gui".into());
    }
    let bind = opts.get("bind").cloned().unwrap_or_else(|| "127.0.0.1:8080".into());
    let addr: std::net::SocketAddr = bind.parse().map_err(|_| format!("invalid --bind {}", bind))?;
    if !addr.ip().is_loopback() && !flags.iter().any(|f| f == "insecure-http") {
        return Err(format!(
            "refusing non-loopback bind {} over plain HTTP; terminate TLS in front or pass --insecure-http to acknowledge",
            bind
        ));
    }
    if !addr.ip().is_loopback() {
        eprintln!("WARNING: serving plain HTTP on {} (--insecure-http acknowledged)", bind);
    }
    let _lock = acquire_lock(db_path)?;
    let conn = db::open(db_path)?;
    db::migrate(&conn)?; // additive migrations (SSO M6 columns; local `admin` -> `breakglass-admin`) before drift check
    db::drift_check(&conn)?; // refuse to serve on drift (8.4)
    if let Ok(issuer) = std::env::var("MOLECULE_OIDC_ISSUER") {
        if !issuer.trim().is_empty() {
            println!("OIDC relying party configured for issuer {}", issuer.trim());
        }
    }
    if db::count(&conn, "user") == 0 {
        eprintln!("WARNING: no users exist; run `forgesot init` with FORGESOT_ADMIN_* env first");
    }
    let allow_private = flags.iter().any(|f| f == "allow-private-webhooks");
    if allow_private {
        eprintln!(
            "WARNING: webhook deliveries to private/loopback targets allowed (--allow-private-webhooks)"
        );
    }
    let app = api::router_with_options(conn, gui, allow_private);
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|e| e.to_string())?;
        println!(
            "ForgeSoT listening on http://{} ({})",
            addr,
            if gui { "API + GUI" } else { "API only" }
        );
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await
            .map_err(|e| e.to_string())
    })?;
    Ok(String::new())
}

fn cmd_token(db_path: &str, opts: &HashMap<String, String>, flags: &[String]) -> Result<String, String> {
    let username = opts.get("user").ok_or("--user required")?;
    let name = opts.get("name").cloned().unwrap_or_else(|| "cli".into());
    let conn = db::open(db_path)?;
    db::drift_check(&conn)?;
    let uid: String = conn
        .query_row("SELECT id FROM user WHERE username=?1", [username], |r| r.get(0))
        .map_err(|_| format!("user '{}' not found", username))?;
    let (full, prefix, hash) = auth::make_token();
    conn.execute(
        "INSERT INTO api_token(id,created,updated,version,user_id,name,prefix,token_hash,read_only)
         VALUES(?1,?2,?2,1,?3,?4,?5,?6,?7)",
        rusqlite::params![
            util::new_uuid(),
            util::now_iso(),
            uid,
            name,
            prefix,
            hash,
            flags.iter().any(|f| f == "read-only") as i64
        ],
    )
    .map_err(|e| e.to_string())?;
    Ok(format!("token (shown once, store it now): {}", full))
}

fn cmd_backup(db_path: &str, opts: &HashMap<String, String>) -> Result<String, String> {
    let out = opts.get("out").ok_or("--out required")?;
    if std::path::Path::new(out).exists() {
        return Err(format!("{} already exists", out));
    }
    let conn = db::open(db_path)?;
    conn.execute_batch(&format!("VACUUM INTO '{}'", out.replace('\'', "''")))
        .map_err(|e| e.to_string())?;
    Ok(format!("backup written to {}", out))
}

fn cmd_check(db_path: &str) -> Result<String, String> {
    let conn = db::open(db_path)?;
    db::drift_check(&conn)?;
    let mut problems: Vec<String> = vec![];
    // FK integrity
    {
        let mut stmt = conn.prepare("PRAGMA foreign_key_check").map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok(format!(
                    "fk violation: {} row {} -> {}",
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1).unwrap_or_default(),
                    r.get::<_, String>(2)?
                ))
            })
            .map_err(|e| e.to_string())?;
        for r in rows.flatten() {
            problems.push(r);
        }
    }
    // polymorphic dangling scan (historical rows exempt, 8.1)
    for e in registry::registry() {
        for p in &e.polymorphic {
            if p.historical {
                continue;
            }
            for row in validate::all_rows(&conn, e) {
                if let (Some(t), Some(id)) = (
                    validate::s(&row, &p.type_field),
                    validate::s(&row, &p.id_field),
                ) {
                    match registry::entity(t) {
                        Some(target) => {
                            if !db::exists(&conn, &target.name, id) {
                                problems.push(format!(
                                    "dangling polymorphic: {}.{} -> {}:{}",
                                    e.name,
                                    validate::s(&row, "id").unwrap_or("?"),
                                    t,
                                    id
                                ));
                            }
                        }
                        None => problems.push(format!(
                            "unknown polymorphic type {} in {}",
                            t, e.name
                        )),
                    }
                }
            }
        }
    }
    // cable terminations
    if let Some(cable) = registry::entity("cable") {
        for row in validate::all_rows(&conn, cable) {
            for k in ["a_terminations", "b_terminations"] {
                for v in validate::arr(&row, k) {
                    if let Some(o) = v.as_object() {
                        let t = o.get("type").and_then(|x| x.as_str()).unwrap_or("");
                        let id = o.get("id").and_then(|x| x.as_str()).unwrap_or("");
                        if registry::entity(t).is_none() || !db::exists(&conn, t, id) {
                            problems.push(format!("dangling cable termination {}:{}", t, id));
                        }
                    }
                }
            }
        }
    }
    if problems.is_empty() {
        Ok(format!(
            "check OK: schema matches registry ({} entities), no FK or polymorphic dangling references",
            registry::registry().len()
        ))
    } else {
        Err(format!("check found {} problem(s):\n{}", problems.len(), problems.join("\n")))
    }
}

fn cmd_export(db_path: &str, opts: &HashMap<String, String>) -> Result<String, String> {
    let out = opts.get("out").ok_or("--out required")?;
    let conn = db::open(db_path)?;
    db::drift_check(&conn)?;
    let mut root = Map::new();
    let mut total = 0;
    for e in registry::registry() {
        let rows = validate::all_rows(&conn, e);
        total += rows.len();
        root.insert(
            e.name.clone(),
            Value::Array(rows.into_iter().map(Value::Object).collect()),
        );
    }
    let doc = json!({"forgesot_export": 1, "exported_at": util::now_iso(), "entities": root});
    std::fs::write(out, serde_json::to_string_pretty(&doc).unwrap())
        .map_err(|e| e.to_string())?;
    Ok(format!("exported {} objects to {}", total, out))
}

fn cmd_import(db_path: &str, opts: &HashMap<String, String>) -> Result<String, String> {
    let input = opts.get("in").ok_or("--in required")?;
    let text = std::fs::read_to_string(input).map_err(|e| e.to_string())?;
    let doc: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let entities = doc
        .get("entities")
        .and_then(|v| v.as_object())
        .ok_or("import file must have an 'entities' object")?;
    // migrate without seeding: the export already carries seeded rows,
    // and re-seeding would duplicate unique names with different ids
    let conn = db::open(db_path)?;
    db::migrate(&conn)?;
    db::drift_check(&conn)?;
    conn.execute_batch("BEGIN IMMEDIATE").map_err(|e| e.to_string())?;
    let mut total = 0;
    let result = (|| -> Result<(), String> {
        // Two-phase import. Phase 1 inserts every row, deferring
        // optional FK/fklist/polymorphic references whose target does
        // not exist yet — this breaks real cycles in exported data
        // (device -> primary_ip -> ip_assignment -> interface -> device,
        // cluster <-> device, virtual_chassis <-> device, ...).
        // Phase 2 patches the deferred fields back once all rows exist.
        let mut pending: Vec<(&registry::Entity, Value)> = vec![];
        for e in registry::registry() {
            // changelog is historical (regenerated); api_token hashes are
            // never exported, so tokens must be re-created after import
            if matches!(e.name.as_str(), "changelog" | "api_token") {
                continue;
            }
            if let Some(rows) = entities.get(&e.name).and_then(|v| v.as_array()) {
                for row in rows {
                    pending.push((e, row.clone()));
                }
            }
        }
        let clean_row = |e: &registry::Entity, row: &Value| -> Map<String, Value> {
            let mut clean = Map::new();
            if let Some(obj_in) = row.as_object() {
                for (k, v) in obj_in {
                    if k == "id" {
                        clean.insert(k.clone(), v.clone());
                    } else if let Some(f) = e.field(k) {
                        if f.mutability == "writable" || f.mutability == "import-only" {
                            clean.insert(k.clone(), v.clone());
                        }
                    }
                }
            }
            clean
        };
        // strip references to not-yet-imported rows; returns true if stripped
        let strip_deferred = |conn: &Connection, e: &registry::Entity, clean: &Map<String, Value>| -> (Map<String, Value>, bool) {
            let mut out = clean.clone();
            let mut stripped = false;
            // Strip ALL optional FK references in the deferred attempt,
            // not only missing targets: some validations depend on
            // other rows that cannot exist yet (device/VM primary IP
            // must be assigned via ip_assignment -> interface -> device,
            // a true cycle). Phase 2 restores every stripped field.
            for f in &e.fields {
                if f.ty == "fk" && !f.required {
                    if out.get(&f.name).map(|v| !v.is_null()).unwrap_or(false) {
                        out.remove(&f.name);
                        stripped = true;
                    }
                }
                if f.ty == "fklist" {
                    if let Some(list) = out.get(&f.name).and_then(|v| v.as_array()) {
                        if !list.is_empty() {
                            out.insert(f.name.clone(), Value::Array(vec![]));
                            stripped = true;
                        }
                    }
                }
            }
            for poly in &e.polymorphic {
                let t = out.get(&poly.type_field).and_then(|v| v.as_str()).map(|x| x.to_string());
                let id = out.get(&poly.id_field).and_then(|v| v.as_str()).map(|x| x.to_string());
                if let (Some(t), Some(id)) = (t, id) {
                    if registry::entity(&t).is_none() || !db::exists(conn, &t, &id) {
                        out.remove(&poly.type_field);
                        out.remove(&poly.id_field);
                        stripped = true;
                    }
                }
            }
            (out, stripped)
        };
        let mut patch_pending: Vec<(&registry::Entity, Value)> = vec![];
        let mut last_err = String::new();
        for _pass in 0..30 {
            if pending.is_empty() { break; }
            let mut deferred = vec![];
            let mut progressed = false;
            for (e, row) in pending {
                let id = row.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                if !id.is_empty() && db::exists(&conn, &e.name, &id) {
                    progressed = true;
                    continue;
                }
                let clean = clean_row(e, &row);
                let (stripped, was_stripped) = strip_deferred(&conn, e, &clean);
                let mut inserted = false;
                for attempt_body in [&clean, &stripped] {
                    let _ = conn.execute_batch("SAVEPOINT import_row");
                    let attempt = api::prepare(e, attempt_body, None, true).and_then(|mut obj| {
                        api::insert_object(&conn, e, &mut obj, None, "import")
                    });
                    match attempt {
                        Ok(_) => {
                            let _ = conn.execute_batch("RELEASE import_row");
                            total += 1;
                            progressed = true;
                            inserted = true;
                            if was_stripped && std::ptr::eq(attempt_body, &stripped) {
                                patch_pending.push((e, row.clone()));
                            }
                            break;
                        }
                        Err(e2) => {
                            let _ = conn.execute_batch("ROLLBACK TO import_row");
                            let _ = conn.execute_batch("RELEASE import_row");
                            last_err = format!("{} {}: {}", e.name, id, e2.message);
                        }
                    }
                }
                if !inserted {
                    deferred.push((e, row));
                }
            }
            pending = deferred;
            if !progressed { break; }
        }
        if !pending.is_empty() {
            return Err(format!("{} row(s) could not be imported; last error: {}", pending.len(), last_err));
        }
        // Phase 2: restore deferred references
        for _pass in 0..30 {
            if patch_pending.is_empty() { break; }
            let mut deferred = vec![];
            let mut progressed = false;
            for (e, row) in patch_pending {
                let id = row.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let mut patch = clean_row(e, &row);
                patch.remove("id");
                let _ = conn.execute_batch("SAVEPOINT import_patch");
                match api::update_object(&conn, e, &id, &patch, None, "import", false, false) {
                    Ok(_) => {
                        let _ = conn.execute_batch("RELEASE import_patch");
                        progressed = true;
                    }
                    Err(e2) => {
                        let _ = conn.execute_batch("ROLLBACK TO import_patch");
                        let _ = conn.execute_batch("RELEASE import_patch");
                        last_err = format!("patch {} {}: {}", e.name, id, e2.message);
                        deferred.push((e, row));
                    }
                }
            }
            patch_pending = deferred;
            if !progressed { break; }
        }
        if patch_pending.is_empty() {
            Ok(())
        } else {
            Err(format!("{} row(s) imported but deferred fields could not be restored; last error: {}",
                patch_pending.len(), last_err))
        }
    })();
    match result {
        Ok(()) => {
            conn.execute_batch("COMMIT").map_err(|e| e.to_string())?;
            Ok(format!("imported {} objects from {}", total, input))
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(format!("import failed (rolled back): {}", e))
        }
    }
}

fn cmd_export_audit(db_path: &str, opts: &HashMap<String, String>) -> Result<String, String> {
    let out = opts.get("out").ok_or("--out required")?;
    let conn = db::open(db_path)?;
    let e = registry::entity("changelog").unwrap();
    let mut stmt = conn
        .prepare("SELECT * FROM changelog ORDER BY created, id")
        .map_err(|x| x.to_string())?;
    let rows = stmt
        .query_map([], |r| db::row_to_json(e, r))
        .map_err(|x| x.to_string())?;
    let mut lines = String::new();
    let mut n = 0usize;
    for row in rows {
        let mut obj = row.map_err(|x| x.to_string())?;
        // defence in depth: never export credential material
        for k in ["prechange", "postchange"] {
            if let Some(Value::Object(m)) = obj.get_mut(k) {
                m.remove("password");
                m.remove("password_hash");
                m.remove("token_hash");
            }
        }
        lines.push_str(&Value::Object(obj).to_string());
        lines.push('\n');
        n += 1;
    }
    std::fs::write(out, lines).map_err(|x| x.to_string())?;
    Ok(format!("exported {} audit entries to {}", n, out))
}
