//! Object-level RBAC constraints (plan §8.5, M5 grammar).
//!
//! Grammar: `{"all":[{"field":"tenant_id","op":"eq","value":"<id>"},
//! {"field":"location_id.slug","op":"in","value":["pune-dc"]}]}`.
//! Ops: eq ne in not_in is_null not_null. `field` is a declared scalar
//! registry field of the permission's entity, or ONE FK hop
//! `<fk_field>.<target_scalar_field>`. Anything else is rejected at
//! permission create/update; evaluation error = deny (never permissive).
//! Multiple permissions union: any matching grant allows. Superuser
//! bypasses. Empty/null constraints = unconstrained grant.

use crate::auth::AuthUser;
use crate::db;
use crate::registry::{entity, Entity, Field};
use crate::validate;
use rusqlite::Connection;
use serde_json::{Map, Value};

#[derive(Clone, Debug)]
pub struct Rule {
    pub field: String, // direct field, or fk field for one-hop
    pub hop: Option<String>,
    pub op: String,
    pub value: Value,
}

pub type Constraints = Vec<Rule>;

fn scalar(f: &Field) -> bool {
    !matches!(f.ty.as_str(), "json" | "strings" | "ints" | "fklist")
}

fn value_type_ok(f: &Field, v: &Value) -> bool {
    match f.ty.as_str() {
        "int" | "vid" | "asn" => v.is_i64() || v.is_u64(),
        "decimal" | "lat" | "long" => v.is_number(),
        "bool" => v.is_boolean(),
        "enum" => v
            .as_str()
            .map(|s| f.enum_values.iter().any(|x| x == s))
            .unwrap_or(false),
        _ => v.is_string(),
    }
}

/// Validate + parse constraints for a permission on `entity_name`.
/// Ok(None) = unconstrained. Err = reject the permission write.
pub fn parse_constraints(entity_name: &str, c: Option<&Value>) -> Result<Option<Constraints>, String> {
    let Some(c) = c else { return Ok(None) };
    if c.is_null() {
        return Ok(None);
    }
    let Some(obj) = c.as_object() else {
        return Err("constraints must be an object {\"all\":[...]}".into());
    };
    if obj.is_empty() {
        return Ok(None);
    }
    if obj.len() != 1 || !obj.contains_key("all") {
        return Err("constraints must have exactly one key: \"all\"".into());
    }
    let Some(rules) = obj["all"].as_array() else {
        return Err("constraints.all must be an array".into());
    };
    if rules.is_empty() {
        return Err("constraints.all must not be empty (omit constraints for unconstrained)".into());
    }
    if rules.len() > 20 {
        return Err("constraints.all: max 20 rules".into());
    }
    if entity_name == "*" {
        return Err("constraints cannot be used with entity \"*\" (fields are entity-specific)".into());
    }
    let Some(e) = entity(entity_name) else {
        return Err(format!("unknown entity '{}'", entity_name));
    };
    let mut out = vec![];
    for (i, r) in rules.iter().enumerate() {
        let bad = |m: String| format!("constraints.all[{}]: {}", i, m);
        let Some(r) = r.as_object() else {
            return Err(bad("rule must be an object {field,op,value}".into()));
        };
        for k in r.keys() {
            if !matches!(k.as_str(), "field" | "op" | "value") {
                return Err(bad(format!("unknown key '{}'", k)));
            }
        }
        let field = r.get("field").and_then(|v| v.as_str())
            .ok_or_else(|| bad("field (string) required".into()))?;
        let op = r.get("op").and_then(|v| v.as_str())
            .ok_or_else(|| bad("op (string) required".into()))?;
        if !matches!(op, "eq" | "ne" | "in" | "not_in" | "is_null" | "not_null") {
            return Err(bad(format!("unknown op '{}'", op)));
        }
        let (direct, hop) = match field.split_once('.') {
            Some((a, b)) => {
                if b.contains('.') {
                    return Err(bad("max one FK hop".into()));
                }
                (a, Some(b.to_string()))
            }
            None => (field, None),
        };
        let Some(f) = e.field(direct) else {
            return Err(bad(format!("unknown field '{}' on {}", direct, entity_name)));
        };
        let target_field: &Field = if let Some(h) = &hop {
            if f.ty != "fk" {
                return Err(bad(format!("'{}' is not an FK field, cannot hop", direct)));
            }
            let Some(te) = f.fk.as_deref().and_then(entity) else {
                return Err(bad("FK target unknown".into()));
            };
            let Some(tf) = te.field(h) else {
                return Err(bad(format!("unknown field '{}' on {}", h, te.name)));
            };
            if !scalar(tf) || tf.ty == "fk" {
                return Err(bad(format!("hop target '{}' must be a scalar non-FK field", h)));
            }
            tf
        } else {
            if !scalar(f) {
                return Err(bad(format!("field '{}' is not scalar, cannot constrain", direct)));
            }
            f
        };
        let value = r.get("value").cloned().unwrap_or(Value::Null);
        match op {
            "is_null" | "not_null" => {
                if r.contains_key("value") && !value.is_null() {
                    return Err(bad(format!("op {} takes no value", op)));
                }
            }
            "in" | "not_in" => {
                let Some(arr) = value.as_array() else {
                    return Err(bad(format!("op {} requires an array value", op)));
                };
                if arr.is_empty() || arr.len() > 100 {
                    return Err(bad("in/not_in value: 1..100 items".into()));
                }
                for v in arr {
                    if !value_type_ok(target_field, v) {
                        return Err(bad(format!(
                            "value {:?} does not match type {} of {}",
                            v, target_field.ty, field
                        )));
                    }
                }
            }
            _ => {
                if !r.contains_key("value") || value.is_null() {
                    return Err(bad(format!("op {} requires a non-null value (use is_null)", op)));
                }
                if !value_type_ok(target_field, &value) {
                    return Err(bad(format!(
                        "value {:?} does not match type {} of {}",
                        value, target_field.ty, field
                    )));
                }
            }
        }
        out.push(Rule {
            field: direct.to_string(),
            hop,
            op: op.to_string(),
            value,
        });
    }
    Ok(Some(out))
}

fn values_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => {
            x.as_f64().zip(y.as_f64()).map(|(p, q)| p == q).unwrap_or(false)
        }
        _ => a == b,
    }
}

/// Evaluate constraints against an object. Any error = false (deny).
pub fn satisfies(conn: &Connection, e: &Entity, obj: &Map<String, Value>, rules: &Constraints) -> bool {
    for rule in rules {
        let actual: Value = if let Some(hop) = &rule.hop {
            let Some(f) = e.field(&rule.field) else { return false };
            let Some(te) = f.fk.as_deref().and_then(entity) else { return false };
            match obj.get(&rule.field).and_then(|v| v.as_str()) {
                None => Value::Null,
                Some(id) => match db::fetch(conn, te, id) {
                    Some(row) => row.get(hop).cloned().unwrap_or(Value::Null),
                    None => return false, // dangling hop target: deny
                },
            }
        } else {
            obj.get(&rule.field).cloned().unwrap_or(Value::Null)
        };
        let ok = match rule.op.as_str() {
            "is_null" => actual.is_null(),
            "not_null" => !actual.is_null(),
            "eq" => !actual.is_null() && values_equal(&actual, &rule.value),
            "ne" => !actual.is_null() && !values_equal(&actual, &rule.value),
            "in" => rule
                .value
                .as_array()
                .map(|a| !actual.is_null() && a.iter().any(|v| values_equal(&actual, v)))
                .unwrap_or(false),
            "not_in" => rule
                .value
                .as_array()
                .map(|a| !actual.is_null() && !a.iter().any(|v| values_equal(&actual, v)))
                .unwrap_or(false),
            _ => false,
        };
        if !ok {
            return false;
        }
    }
    true
}

/// All grants for (entity, action): None entry = unconstrained grant.
/// Invalid stored constraints are ignored (deny), never permissive.
pub fn grants(conn: &Connection, user: &AuthUser, entity_name: &str, action: &str) -> Vec<Option<Constraints>> {
    if user.is_superuser {
        return vec![None];
    }
    if user.read_only && action != "view" {
        return vec![];
    }
    let Some(urow) = db::fetch(conn, entity("user").unwrap(), &user.id) else {
        return vec![];
    };
    let groups: Vec<String> = urow
        .get("group_ids")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();
    if groups.is_empty() {
        return vec![];
    }
    let mut out = vec![];
    for p in validate::all_rows(conn, entity("permission").unwrap()) {
        let gid = p.get("group_id").and_then(|v| v.as_str()).unwrap_or("");
        let ent = p.get("entity").and_then(|v| v.as_str()).unwrap_or("");
        if !(ent == entity_name || ent == "*") || !groups.iter().any(|g| g == gid) {
            continue;
        }
        let has_action = p
            .get("actions")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().any(|x| x.as_str() == Some(action)))
            .unwrap_or(false);
        if !has_action {
            continue;
        }
        match parse_constraints(ent, p.get("constraints")) {
            Ok(c) => out.push(c),
            Err(_) => {} // invalid stored constraint: grant does not apply
        }
    }
    out
}

pub fn has_unconstrained(conn: &Connection, user: &AuthUser, entity_name: &str, action: &str) -> bool {
    grants(conn, user, entity_name, action).iter().any(|g| g.is_none())
}

/// May user perform `action` on this specific object?
pub fn object_allowed(
    conn: &Connection,
    user: &AuthUser,
    e: &Entity,
    action: &str,
    obj: &Map<String, Value>,
) -> bool {
    grants(conn, user, &e.name, action)
        .iter()
        .any(|g| match g {
            None => true,
            Some(rules) => satisfies(conn, e, obj, rules),
        })
}

pub fn filter_allowed(
    conn: &Connection,
    user: &AuthUser,
    e: &Entity,
    action: &str,
    rows: Vec<Map<String, Value>>,
) -> Vec<Map<String, Value>> {
    let gs = grants(conn, user, &e.name, action);
    if gs.iter().any(|g| g.is_none()) {
        return rows;
    }
    if gs.is_empty() {
        return vec![];
    }
    rows.into_iter()
        .filter(|obj| {
            gs.iter().any(|g| match g {
                None => true,
                Some(rules) => satisfies(conn, e, obj, rules),
            })
        })
        .collect()
}
