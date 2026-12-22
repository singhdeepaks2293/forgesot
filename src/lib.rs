pub mod api;
pub mod auth;
pub mod db;
pub mod extras;
pub mod gui;
pub mod ipam;
pub mod oidc;
pub mod rbac;
pub mod registry;
pub mod util;
pub mod validate;
pub mod webhooks;

use rusqlite::Connection;

/// Open + migrate + seed a database (used by `init` and tests).
pub fn init_db(path: &str) -> Result<Connection, String> {
    let conn = db::open(path)?;
    db::migrate(&conn)?;
    db::drift_check(&conn)?;
    db::seed(&conn)?;
    Ok(conn)
}

/// Create the bootstrap admin if no users exist. Password comes from the
/// caller (env); never a default, never logged. Requesting `admin`
/// (any case) creates `breakglass-admin` instead: `admin` is reserved
/// for the Molecule OIDC shadow superuser, so the local break-glass
/// account must not collide with it (see
/// `db::migrate_local_admin_to_breakglass` for pre-existing DBs).
pub fn bootstrap_admin(conn: &Connection, username: &str, password: &str) -> Result<bool, String> {
    // Defensive: a legacy local `admin` is renamed even if the caller
    // skipped init_db/migrate; a name conflict fails loudly here too.
    db::migrate_local_admin_to_breakglass(conn)?;
    if db::count(conn, "user") > 0 {
        return Ok(false);
    }
    let username = db::effective_bootstrap_username(username);
    if password.len() < 8 {
        return Err("admin password must be at least 8 characters".into());
    }
    let admins: Option<String> = conn
        .query_row("SELECT id FROM \"group\" WHERE name='admins'", [], |r| r.get(0))
        .ok();
    conn.execute(
        "INSERT INTO user(id,created,updated,version,username,email,password_hash,is_active,is_superuser,group_ids)
         VALUES(?1,?2,?2,1,?3,NULL,?4,1,1,?5)",
        rusqlite::params![
            util::new_uuid(),
            util::now_iso(),
            username,
            util::hash_password(password),
            admins.map(|id| serde_json::json!([id]).to_string()),
        ],
    )
    .map_err(|e| e.to_string())?;
    Ok(true)
}
