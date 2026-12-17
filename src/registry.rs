//! Schema registry: every entity declared once; DDL, REST, OpenAPI and GUI
//! are derived from this. Field spec DSL: `name:type[!][u][r|c|i][~][=default]`
//!   ! required   u unique   r read-only   c computed   i import-only
//!   ~ FK cascades on parent delete (default RESTRICT)
//! Types: string text slug int decimal bool date datetime url email json
//!   enum(a|b) fk:<entity> fklist:<entity> strings ints mac ip cidr vid asn
//!   lat long color
use serde::Serialize;
use std::sync::OnceLock;

#[derive(Clone, Debug, Serialize)]
pub struct Field {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    pub required: bool,
    pub unique: bool,
    pub fk: Option<String>,
    pub enum_values: Vec<String>,
    pub mutability: String, // writable | read-only | computed | import-only
    pub group: String,
    pub cascade: bool,
    pub default: Option<serde_json::Value>,
    pub searchable: bool,
    pub filterable: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Poly {
    pub type_field: String,
    pub id_field: String,
    pub allowlist: Vec<String>,
    pub historical: bool, // changelog/journal/attachment: never blocks delete
}

#[derive(Clone, Debug, Serialize)]
pub struct Entity {
    pub name: String,
    pub plural: String,
    pub group: String,
    pub fields: Vec<Field>,
    pub unique_together: Vec<Vec<String>>,
    pub polymorphic: Vec<Poly>,
}

impl Entity {
    pub fn field(&self, n: &str) -> Option<&Field> {
        self.fields.iter().find(|f| f.name == n)
    }
    pub fn table(&self) -> String {
        format!("\"{}\"", self.name)
    }
}

pub const ENTITY_NAMES: &[&str] = &["tenant_group", "tenant", "contact_group", "contact_role", "contact", "team", "contact_assignment", "manufacturer", "platform", "status", "role", "tag", "custom_field", "relationship", "relationship_association", "config_context", "config_context_schema", "dynamic_group", "webhook", "data_source", "secret_ref", "secrets_group", "software", "software_image", "location_type", "location", "rack_type", "rack", "rack_reservation", "power_panel", "power_feed", "device_type", "module_type", "virtual_chassis", "device", "virtual_device_context", "module", "interface", "console_port", "console_server_port", "power_port", "power_outlet", "rear_port", "front_port", "device_bay", "module_bay", "inventory_item", "cable", "interface_template", "console_port_template", "console_server_port_template", "power_port_template", "power_outlet_template", "front_port_template", "rear_port_template", "device_bay_template", "module_bay_template", "inventory_item_template", "wireless_lan_group", "wireless_lan", "wireless_link", "namespace", "rir", "aggregate", "asn_range", "asn", "route_target", "vrf", "vlan_group", "vlan", "prefix", "ip_range", "ip_address", "ip_assignment", "fhrp_group", "fhrp_assignment", "service_template", "service", "provider", "provider_account", "provider_network", "circuit_type", "circuit_group", "circuit", "circuit_termination", "cluster_type", "cluster_group", "cluster", "virtual_machine", "vm_interface", "virtual_disk", "cloud_resource_type", "cloud_account", "cloud_network", "tunnel_group", "ike_proposal", "ike_policy", "ipsec_proposal", "ipsec_policy", "ipsec_profile", "tunnel", "tunnel_termination", "l2vpn", "l2vpn_termination", "user", "group", "permission", "api_token", "changelog", "journal", "attachment", "field_provenance", "webhook_delivery"];

fn parse_field(spec: &str, group: &str) -> Field {
    let (spec, default) = match spec.split_once('=') {
        Some((a, b)) => {
            let v = if b == "true" {
                serde_json::json!(true)
            } else if b == "false" {
                serde_json::json!(false)
            } else if let Ok(n) = b.parse::<i64>() {
                serde_json::json!(n)
            } else {
                serde_json::json!(b)
            };
            (a, Some(v))
        }
        None => (spec, None),
    };
    let (name, rest) = spec.split_once(':').expect("field spec name:type");
    // enum(...) may contain no suffix chars inside parens; suffix after ')'
    let (typart, suffix) = if let Some(close) = rest.find(')') {
        (&rest[..=close], &rest[close + 1..])
    } else if rest.starts_with("fk:") || rest.starts_with("fklist:") {
        // longest known entity name that prefixes the target; rest is suffix
        let colon = rest.find(':').unwrap();
        let target = &rest[colon + 1..];
        let mut best = 0usize;
        for n in ENTITY_NAMES {
            if target.starts_with(n) && n.len() > best
                && target[n.len()..].chars().all(|c| "!urci~".contains(c)) {
                best = n.len();
            }
        }
        assert!(best > 0, "unknown fk target in spec: {rest}");
        (&rest[..colon + 1 + best], &rest[colon + 1 + best..])
    } else {
        // longest known type that prefixes rest; remainder is suffix flags
        const TYPES: &[&str] = &["string", "text", "slug", "int", "decimal", "bool",
            "date", "datetime", "url", "email", "json", "strings", "ints",
            "mac", "ip", "cidr", "vid", "asn", "lat", "long", "color"];
        let mut best = 0usize;
        for t in TYPES {
            if rest.starts_with(t) && t.len() > best
                && rest[t.len()..].chars().all(|c| "!urci~".contains(c)) {
                best = t.len();
            }
        }
        assert!(best > 0, "unknown field type in spec: {rest}");
        (&rest[..best], &rest[best..])
    };
    let (ty, fk, enum_values) = if let Some(inner) = typart
        .strip_prefix("enum(")
        .and_then(|s| s.strip_suffix(')'))
    {
        (
            "enum".to_string(),
            None,
            inner.split('|').map(|s| s.to_string()).collect(),
        )
    } else if let Some(t) = typart.strip_prefix("fklist:") {
        ("fklist".to_string(), Some(t.to_string()), vec![])
    } else if let Some(t) = typart.strip_prefix("fk:") {
        ("fk".to_string(), Some(t.to_string()), vec![])
    } else {
        (typart.to_string(), None, vec![])
    };
    let mutability = if suffix.contains('r') {
        "read-only"
    } else if suffix.contains('c') {
        "computed"
    } else if suffix.contains('i') {
        "import-only"
    } else {
        "writable"
    }
    .to_string();
    Field {
        name: name.to_string(),
        searchable: matches!(ty.as_str(), "string" | "text" | "slug" | "email" | "url"),
        filterable: true,
        ty,
        required: suffix.contains('!'),
        unique: suffix.contains('u'),
        fk,
        enum_values,
        mutability,
        group: group.to_string(),
        cascade: suffix.contains('~'),
        default,
    }
}

fn plural(name: &str) -> String {
    let p = match name {
        "status" => "statuses".into(),
        "virtual_chassis" => "virtual_chassis".into(),
        "changelog" => "changelog".into(),
        _ if name.ends_with('y')
            && !matches!(name.chars().rev().nth(1), Some('a' | 'e' | 'i' | 'o' | 'u')) =>
        {
            format!("{}ies", &name[..name.len() - 1])
        }
        _ if name.ends_with('s') || name.ends_with('x') => format!("{}es", name),
        _ => format!("{}s", name),
    };
    p.replace('_', "-")
}

const SYSTEM: &[&str] = &[
    "user", "group", "permission", "api_token", "changelog", "journal",
    "attachment", "field_provenance", "webhook_delivery",
];

fn ent(
    name: &str,
    group: &str,
    spec: &str,
    unique_together: &[&[&str]],
) -> Entity {
    let mut fields: Vec<Field> = spec
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| parse_field(s, group))
        .collect();
    // base fields first
    let mut all = vec![
        parse_field("id:stringr", "system"),
        parse_field("created:datetimer", "system"),
        parse_field("updated:datetimer", "system"),
        parse_field("version:intr", "system"),
    ];
    all.append(&mut fields);
    if !SYSTEM.contains(&name) {
        for s in [
            "description:text",
            "comments:text",
            "tags:strings",
            "custom_fields:json",
            "source:string",
            "external_ref:string",
        ] {
            let f = parse_field(s, "common");
            if all.iter().all(|x| x.name != f.name) {
                all.push(f);
            }
        }
    }
    Entity {
        name: name.into(),
        plural: plural(name),
        group: group.into(),
        fields: all,
        unique_together: unique_together
            .iter()
            .map(|u| u.iter().map(|s| s.to_string()).collect())
            .collect(),
        polymorphic: vec![],
    }
}

fn poly(e: &mut Entity, tf: &str, idf: &str, allow: &[&str], historical: bool) {
    e.polymorphic.push(Poly {
        type_field: tf.into(),
        id_field: idf.into(),
        allowlist: allow.iter().map(|s| s.to_string()).collect(),
        historical,
    });
}

pub fn registry() -> &'static Vec<Entity> {
    static REG: OnceLock<Vec<Entity>> = OnceLock::new();
    REG.get_or_init(build)
}

pub fn entity(name: &str) -> Option<&'static Entity> {
    registry().iter().find(|e| e.name == name)
}
pub fn by_plural(p: &str) -> Option<&'static Entity> {
    registry().iter().find(|e| e.plural == p)
}

const IFACE_TYPES: &str = "enum(1000base-t|10gbase-t|25gbase-x-sfp28|40gbase-x-qsfpp|100gbase-x-qsfp28|400gbase-x-qsfpdd|virtual|lag|bridge|802.11a|802.11b|802.11g|802.11n|802.11ac|802.11ax|other)";
const CABLE_TYPES: &str = "enum(cat3|cat5|cat5e|cat6|cat6a|cat7|cat8|dac|mmf|smf|aoc|power|usb|other)";

fn build() -> Vec<Entity> {
    let mut v: Vec<Entity> = vec![];
    let mut add = |e: Entity| v.push(e);

    // ---- Organization / tenancy ----
    add(ent("tenant_group", "organization", "name:string!,slug:slug!u,parent_id:fk:tenant_group", &[]));
    add(ent("tenant", "organization", "name:string!u,slug:slug!u,group_id:fk:tenant_group", &[]));
    add(ent("contact_group", "organization", "name:string!,slug:slug!u,parent_id:fk:contact_group", &[]));
    add(ent("contact_role", "organization", "name:string!u,slug:slug!u,color:color", &[]));
    add(ent("contact", "organization", "name:string!,title:string,phone:string,email:email,address:text,link:url,group_ids:fklist:contact_group", &[]));
    add(ent("team", "organization", "name:string!u,phone:string,email:email,address:text,contact_ids:fklist:contact", &[]));
    add(ent("contact_assignment", "organization",
        "contact_id:fk:contact,team_id:fk:team,role_id:fk:contact_role!,status_id:fk:status,object_type:string!,object_id:string!,priority:enum(primary|secondary|tertiary)=primary", &[]));
    add(ent("manufacturer", "organization", "name:string!u,slug:slug!u", &[]));
    add(ent("platform", "organization",
        "name:string!u,slug:slug!u,manufacturer_id:fk:manufacturer,parent_id:fk:platform,napalm_driver:string,napalm_args:json,config_template_ref:string", &[]));
    add(ent("status", "organization", "name:string!u,slug:slug!u,color:color,content_types:strings", &[]));
    add(ent("role", "organization", "name:string!u,slug:slug!u,color:color,weight:int=1000,content_types:strings,vm_role:bool=false", &[]));
    add(ent("tag", "organization", "name:string!u,slug:slug!u,color:color", &[]));
    add(ent("custom_field", "extensibility",
        "name:slug!u,label:string!,type:enum(text|longtext|int|decimal|bool|date|datetime|url|json|select|multi-select|object|multi-object)!,required:bool=false,default:json,choices:strings,validation_regex:string,validation_min:decimal,validation_max:decimal,content_types:strings,weight:int=100,filterable:bool=false", &[]));
    add(ent("relationship", "extensibility",
        "key:slug!u,label:string!,type:enum(one-to-one|one-to-many|many-to-many)!,source_type:string!,destination_type:string!,source_label:string,destination_label:string,required_on:enum(none|source|destination|both)=none", &[]));
    add(ent("relationship_association", "extensibility",
        "relationship_id:fk:relationship!~,source_type:string!,source_id:string!,destination_type:string!,destination_id:string!", &[]));
    add(ent("config_context", "extensibility",
        "name:string!u,weight:int=1000,is_active:bool=true,data:json,location_ids:fklist:location,tenant_ids:fklist:tenant,role_ids:fklist:role,platform_ids:fklist:platform,device_type_ids:fklist:device_type,cluster_group_ids:fklist:cluster_group,cluster_ids:fklist:cluster", &[]));
    add(ent("config_context_schema", "extensibility", "name:string!u,data_schema:json", &[]));
    add(ent("dynamic_group", "extensibility",
        "name:string!u,content_type:string!,filter:json,group_type:enum(dynamic|static)=dynamic,member_ids:strings", &[]));
    add(ent("webhook", "extensibility",
        "name:string!u,content_types:strings,events:strings,url:url!,method:enum(POST|PUT|PATCH)=POST,headers:json,body_template:text,secret_ref_id:fk:secret_ref,ssl_verify:bool=true,enabled:bool=true", &[]));
    add(ent("data_source", "extensibility",
        "name:string!u,type:enum(git|local|http)!,source_url:string,branch:string,sync_interval:int,status_id:fk:status,last_synced:datetime", &[]));
    add(ent("secret_ref", "extensibility", "name:string!u,provider:string!,parameters:json", &[]));
    add(ent("secrets_group", "extensibility", "name:string!u,associations:json", &[]));
    add(ent("software", "extensibility",
        "software_version:string!,platform_id:fk:platform,release_date:date,end_of_support:date,documentation_url:url,long_term_support:bool=false,pre_release:bool=false",
        &[&["software_version", "platform_id"]]));
    add(ent("software_image", "extensibility",
        "software_id:fk:software!,image_file_name:string!,image_file_checksum:string,download_url:url,default_image:bool=false,device_type_ids:fklist:device_type", &[]));

    // ---- Locations / DCIM ----
    add(ent("location_type", "dcim",
        "name:string!u,slug:slug!u,parent_id:fk:location_type,nestable:bool=false,content_types:strings,allowed_child_types:strings", &[]));
    add(ent("location", "dcim",
        "name:string!,slug:slug!,location_type_id:fk:location_type!,parent_id:fk:location,status_id:fk:status,tenant_id:fk:tenant,facility:string,physical_address:text,shipping_address:text,latitude:lat,longitude:long,contact_name:string,contact_phone:string,contact_email:email,asn:asn,time_zone:string",
        &[&["slug", "parent_id"]]));
    add(ent("rack_type", "dcim",
        "manufacturer_id:fk:manufacturer,model:string!,slug:slug!u,width:enum(19|23|10)=19,u_height:int=42,outer_width:decimal,outer_depth:decimal,outer_unit:enum(mm|in),weight:decimal,max_weight:decimal", &[]));
    add(ent("rack", "dcim",
        "name:string!,facility_id:string,location_id:fk:location!,tenant_id:fk:tenant,status_id:fk:status,role_id:fk:role,rack_type_id:fk:rack_type,width:enum(19|23|10)=19,u_height:int=42,serial:string,asset_tag:string,type:enum(cabinet|frame|wall-mounted-cabinet|wall-mounted-frame|2-post-frame|4-post-frame)=cabinet,outer_width:decimal,outer_depth:decimal,outer_unit:enum(mm|in),airflow:enum(front-to-rear|rear-to-front|left-to-right|right-to-left|side-to-rear|passive),cooling_capability:decimal,max_utilization:int",
        &[&["name", "location_id"]]));
    add(ent("rack_reservation", "dcim",
        "rack_id:fk:rack!~,units:ints,tenant_id:fk:tenant,user_id:fk:user", &[]));
    add(ent("power_panel", "dcim", "name:string!,location_id:fk:location!,type:string,power_path:enum(a|b)", &[&["name", "location_id"]]));
    add(ent("power_feed", "dcim",
        "name:string!,power_panel_id:fk:power_panel!,rack_id:fk:rack,status_id:fk:status,type:enum(primary|redundant)=primary,power_path:enum(a|b),supply:enum(ac|dc)=ac,phase:enum(single|three)=single,voltage:int,amperage:int,max_utilization:int=80,available_power:decimalc",
        &[&["name", "power_panel_id"]]));
    add(ent("device_type", "dcim",
        "manufacturer_id:fk:manufacturer!,model:string!,slug:slug!u,part_number:string,u_height:decimal=1,is_full_depth:bool=true,exclude_from_utilization:bool=false,subdevice_role:enum(parent|child),airflow:enum(front-to-rear|rear-to-front|left-to-right|right-to-left|side-to-rear|passive),weight:decimal,weight_unit:enum(kg|g|lb|oz)", &[]));
    add(ent("module_type", "dcim",
        "manufacturer_id:fk:manufacturer!,model:string!,part_number:string,weight:decimal,attribute_data:json", &[]));
    add(ent("virtual_chassis", "dcim", "name:string!u,domain:string,master_id:fk:device", &[]));
    add(ent("device", "dcim",
        "name:string,device_type_id:fk:device_type!,role_id:fk:role!,platform_id:fk:platform,software_id:fk:software,location_id:fk:location!,rack_id:fk:rack,position:int,face:enum(front|rear),status_id:fk:status,tenant_id:fk:tenant,serial:string,asset_tag:string,primary_ip4_id:fk:ip_address,primary_ip6_id:fk:ip_address,oob_ip_id:fk:ip_address,cluster_id:fk:cluster,virtual_chassis_id:fk:virtual_chassis,vc_position:int,vc_priority:int,parent_device_id:fk:device,airflow:enum(front-to-rear|rear-to-front|left-to-right|right-to-left|side-to-rear|passive),config_context:json,secrets_group_id:fk:secrets_group",
        &[&["name", "location_id"], &["asset_tag"]]));
    add(ent("virtual_device_context", "dcim",
        "device_id:fk:device!~,name:string!,identifier:int,status_id:fk:status,role_id:fk:role,tenant_id:fk:tenant,primary_ip4_id:fk:ip_address,primary_ip6_id:fk:ip_address",
        &[&["device_id", "identifier"]]));
    add(ent("module", "dcim",
        "module_type_id:fk:module_type!,device_id:fk:device!~,module_bay_id:fk:module_bay,status_id:fk:status,serial:string,asset_tag:string", &[]));
    // components
    add(ent("interface", "dcim", &format!(
        "device_id:fk:device!~,name:string!,label:string,type:{}=1000base-t,enabled:bool=true,parent_id:fk:interface,bridge_id:fk:interface,lag_id:fk:interface,mtu:int,mac_address:mac,speed:int,duplex:enum(half|full|auto),poe_mode:enum(pd|pse),poe_type:string,rf_role:enum(ap|station),rf_channel:decimal,rf_frequency:decimal,tx_power:int,mode:enum(access|tagged|tagged-all),untagged_vlan_id:fk:vlan,tagged_vlan_ids:fklist:vlan,vrf_id:fk:vrf,wireless_link_id:fk:wireless_link,wwn:string,mgmt_only:bool=false,status_id:fk:status,role_id:fk:role,mark_connected:bool=false",
        IFACE_TYPES), &[&["device_id", "name"]]));
    add(ent("console_port", "dcim", "device_id:fk:device!~,name:string!,label:string,type:enum(rj-45|usb-a|usb-b|usb-c|db-9|other)=rj-45,speed:int,mark_connected:bool=false", &[&["device_id", "name"]]));
    add(ent("console_server_port", "dcim", "device_id:fk:device!~,name:string!,label:string,type:enum(rj-45|usb-a|other)=rj-45,speed:int,mark_connected:bool=false", &[&["device_id", "name"]]));
    add(ent("power_port", "dcim", "device_id:fk:device!~,name:string!,label:string,type:string,maximum_draw:int,allocated_draw:int,power_feed_id:fk:power_feed,mark_connected:bool=false", &[&["device_id", "name"]]));
    add(ent("power_outlet", "dcim", "device_id:fk:device!~,name:string!,label:string,type:string,power_port_id:fk:power_port,feed_leg:enum(a|b|c),power_feed_id:fk:power_feed,mark_connected:bool=false", &[&["device_id", "name"]]));
    add(ent("rear_port", "dcim", "device_id:fk:device!~,name:string!,label:string,type:string,positions:int=1,mark_connected:bool=false", &[&["device_id", "name"]]));
    add(ent("front_port", "dcim", "device_id:fk:device!~,name:string!,label:string,type:string,rear_port_id:fk:rear_port!,rear_port_position:int=1,mark_connected:bool=false", &[&["device_id", "name"]]));
    add(ent("device_bay", "dcim", "device_id:fk:device!~,name:string!,label:string,installed_device_id:fk:device,mark_connected:bool=false", &[&["device_id", "name"]]));
    add(ent("module_bay", "dcim", "device_id:fk:device!~,name:string!,label:string,position:string,installed_module_id:fk:module,mark_connected:bool=false", &[&["device_id", "name"]]));
    add(ent("inventory_item", "dcim",
        "device_id:fk:device!~,name:string!,label:string,manufacturer_id:fk:manufacturer,part_id:string,serial:string,asset_tag:string,status_id:fk:status,role_id:fk:role,parent_id:fk:inventory_item,discovered:bool=false,software_id:fk:software",
        &[&["device_id", "name"]]));
    add(ent("cable", "dcim", &format!(
        "type:{}=cat6,status_id:fk:status,a_terminations:json,b_terminations:json,length:decimal,length_unit:enum(m|cm|ft|in),color:color,label:string,profile:enum(single|breakout)=single",
        CABLE_TYPES), &[]));
    // component templates (mirror component fields)
    add(ent("interface_template", "dcim", &format!(
        "device_type_id:fk:device_type!~,module_type_id:fk:module_type,name:string!,label:string,type:{}=1000base-t,enabled:bool=true,mtu:int,mgmt_only:bool=false", IFACE_TYPES),
        &[&["device_type_id", "name"]]));
    add(ent("console_port_template", "dcim", "device_type_id:fk:device_type!~,module_type_id:fk:module_type,name:string!,label:string,type:string", &[&["device_type_id", "name"]]));
    add(ent("console_server_port_template", "dcim", "device_type_id:fk:device_type!~,module_type_id:fk:module_type,name:string!,label:string,type:string", &[&["device_type_id", "name"]]));
    add(ent("power_port_template", "dcim", "device_type_id:fk:device_type!~,module_type_id:fk:module_type,name:string!,label:string,type:string,maximum_draw:int,allocated_draw:int", &[&["device_type_id", "name"]]));
    add(ent("power_outlet_template", "dcim", "device_type_id:fk:device_type!~,module_type_id:fk:module_type,name:string!,label:string,type:string,feed_leg:enum(a|b|c)", &[&["device_type_id", "name"]]));
    add(ent("front_port_template", "dcim", "device_type_id:fk:device_type!~,module_type_id:fk:module_type,name:string!,label:string,type:string,rear_port_template_id:fk:rear_port_template,rear_port_position:int=1", &[&["device_type_id", "name"]]));
    add(ent("rear_port_template", "dcim", "device_type_id:fk:device_type!~,module_type_id:fk:module_type,name:string!,label:string,type:string,positions:int=1", &[&["device_type_id", "name"]]));
    add(ent("device_bay_template", "dcim", "device_type_id:fk:device_type!~,module_type_id:fk:module_type,name:string!,label:string", &[&["device_type_id", "name"]]));
    add(ent("module_bay_template", "dcim", "device_type_id:fk:device_type!~,module_type_id:fk:module_type,name:string!,label:string,position:string", &[&["device_type_id", "name"]]));
    add(ent("inventory_item_template", "dcim", "device_type_id:fk:device_type!~,module_type_id:fk:module_type,name:string!,label:string,manufacturer_id:fk:manufacturer,part_id:string", &[&["device_type_id", "name"]]));
    add(ent("wireless_lan_group", "wireless", "name:string!,slug:slug!u,parent_id:fk:wireless_lan_group", &[]));
    add(ent("wireless_lan", "wireless",
        "ssid:string!,group_id:fk:wireless_lan_group,status_id:fk:status,role_id:fk:role,vlan_id:fk:vlan,auth_type:enum(open|wpa-personal|wpa-enterprise)=open,auth_cipher:enum(tkip|aes|auto),auth_psk_ref_id:fk:secret_ref", &[]));
    add(ent("wireless_link", "wireless",
        "interface_a_id:fk:interface!,interface_b_id:fk:interface!,ssid:string,auth_type:string,auth_cipher:string,status_id:fk:status", &[]));

    // ---- IPAM ----
    add(ent("namespace", "ipam", "name:string!u,tenant_id:fk:tenant", &[]));
    add(ent("rir", "ipam", "name:string!u,slug:slug!u,is_private:bool=false", &[]));
    add(ent("aggregate", "ipam", "prefix:cidr!,rir_id:fk:rir!,tenant_id:fk:tenant,date_added:date", &[]));
    add(ent("asn_range", "ipam", "name:string!,slug:slug!u,rir_id:fk:rir,tenant_id:fk:tenant,start:asn!,end:asn!", &[]));
    add(ent("asn", "ipam", "asn:asn!u,rir_id:fk:rir,tenant_id:fk:tenant,role_id:fk:role", &[]));
    add(ent("route_target", "ipam", "name:string!u,tenant_id:fk:tenant", &[]));
    add(ent("vrf", "ipam",
        "name:string!,rd:string,namespace_id:fk:namespace,tenant_id:fk:tenant,enforce_unique:bool=true,import_target_ids:fklist:route_target,export_target_ids:fklist:route_target",
        &[&["name", "namespace_id"], &["rd", "namespace_id"]]));
    add(ent("vlan_group", "ipam",
        "name:string!,slug:slug!u,scope_type:string,scope_id:string,min_vid:vid=1,max_vid:vid=4094", &[]));
    add(ent("vlan", "ipam",
        "vid:vid!,name:string!,group_id:fk:vlan_group,status_id:fk:status,role_id:fk:role,tenant_id:fk:tenant,qinq_role:enum(svlan|cvlan),qinq_svlan_id:fk:vlan",
        &[&["vid", "group_id"]]));
    add(ent("prefix", "ipam",
        "prefix:cidr!,namespace_id:fk:namespace!,vrf_id:fk:vrf,status_id:fk:status,role_id:fk:role,tenant_id:fk:tenant,vlan_id:fk:vlan,scope_type:string,scope_id:string,is_pool:bool=false,mark_utilized:bool=false,parent_id:fk:prefixr,depth:intr,family:intr,prefix_length:intr,utilization:decimalc", &[]));
    add(ent("ip_range", "ipam",
        "start_address:ip!,end_address:ip!,namespace_id:fk:namespace!,vrf_id:fk:vrf,status_id:fk:status,role_id:fk:role,tenant_id:fk:tenant,mark_populated:bool=false,mark_utilized:bool=false", &[]));
    add(ent("ip_address", "ipam",
        "address:cidr!,namespace_id:fk:namespace!,vrf_id:fk:vrf,status_id:fk:status,role_id:fk:role,tenant_id:fk:tenant,dns_name:string,nat_inside_id:fk:ip_address,family:intr,prefix_length:intr", &[]));
    add(ent("ip_assignment", "ipam",
        "ip_address_id:fk:ip_address!~,interface_id:fk:interface,vm_interface_id:fk:vm_interface,fhrp_group_id:fk:fhrp_group,is_primary:bool=false", &[]));
    add(ent("fhrp_group", "ipam",
        "protocol:enum(vrrp2|vrrp3|hsrp|hsrp2|glbp|carp)!,group_id:int!,name:string,auth_type:enum(none|simple|md5)=none,auth_key_ref_id:fk:secret_ref", &[]));
    add(ent("fhrp_assignment", "ipam",
        "group_id:fk:fhrp_group!~,interface_id:fk:interface,vm_interface_id:fk:vm_interface,priority:int=100",
        &[&["group_id", "interface_id"]]));
    add(ent("service_template", "ipam", "name:string!u,protocol:enum(tcp|udp|sctp)!,ports:ints", &[]));
    add(ent("service", "ipam",
        "name:string!,protocol:enum(tcp|udp|sctp)!,ports:ints,device_id:fk:device,vm_id:fk:virtual_machine,ip_address_ids:fklist:ip_address", &[]));

    // ---- Circuits ----
    add(ent("provider", "circuits", "name:string!u,slug:slug!u,asn:asn,account:string,portal_url:url,noc_contact:string,admin_contact:string", &[]));
    add(ent("provider_account", "circuits", "provider_id:fk:provider!,name:string!,account:string", &[&["provider_id", "name"]]));
    add(ent("provider_network", "circuits", "provider_id:fk:provider!,name:string!,service_id:string", &[&["provider_id", "name"]]));
    add(ent("circuit_type", "circuits", "name:string!u,slug:slug!u,color:color", &[]));
    add(ent("circuit_group", "circuits", "name:string!u,slug:slug!u", &[]));
    add(ent("circuit", "circuits",
        "cid:string!,provider_id:fk:provider!,provider_account_id:fk:provider_account,type_id:fk:circuit_type,status_id:fk:status,tenant_id:fk:tenant,group_id:fk:circuit_group,install_date:date,termination_date:date,commit_rate_kbps:int",
        &[&["cid", "provider_id"]]));
    add(ent("circuit_termination", "circuits",
        "circuit_id:fk:circuit!~,term_side:enum(A|Z)!,location_id:fk:location,provider_network_id:fk:provider_network,port_speed_kbps:int,upstream_speed_kbps:int,xconnect_id:string,pp_info:string,mark_connected:bool=false",
        &[&["circuit_id", "term_side"]]));

    // ---- Virtualization / cloud ----
    add(ent("cluster_type", "virtualization", "name:string!u,slug:slug!u", &[]));
    add(ent("cluster_group", "virtualization", "name:string!u,slug:slug!u", &[]));
    add(ent("cluster", "virtualization",
        "name:string!u,type_id:fk:cluster_type,group_id:fk:cluster_group,status_id:fk:status,scope_type:string,scope_id:string,tenant_id:fk:tenant,device_ids:fklist:device", &[]));
    add(ent("virtual_machine", "virtualization",
        "name:string!,cluster_id:fk:cluster,device_id:fk:device,status_id:fk:status,role_id:fk:role,tenant_id:fk:tenant,platform_id:fk:platform,software_id:fk:software,primary_ip4_id:fk:ip_address,primary_ip6_id:fk:ip_address,vcpus:decimal,memory_mb:int,disk_gb:int,serial:string,asset_tag:string,start_on_boot:bool=false,config_context:json,secrets_group_id:fk:secrets_group",
        &[&["name", "cluster_id"]]));
    add(ent("vm_interface", "virtualization", &format!(
        "vm_id:fk:virtual_machine!~,name:string!,enabled:bool=true,mac_address:mac,mtu:int,mode:enum(access|tagged|tagged-all),untagged_vlan_id:fk:vlan,tagged_vlan_ids:fklist:vlan,vrf_id:fk:vrf,parent_id:fk:vm_interface,bridge_id:fk:vm_interface,status_id:fk:status,role_id:fk:role,type:{}=virtual",
        IFACE_TYPES), &[&["vm_id", "name"]]));
    add(ent("virtual_disk", "virtualization", "vm_id:fk:virtual_machine!~,name:string!,size_gb:int", &[&["vm_id", "name"]]));
    add(ent("cloud_resource_type", "cloud", "name:string!,provider:string!", &[&["name", "provider"]]));
    add(ent("cloud_account", "cloud", "name:string!u,account_number:string,provider:string,secrets_group_id:fk:secrets_group", &[]));
    add(ent("cloud_network", "cloud",
        "name:string!,cloud_account_id:fk:cloud_account!,resource_type_id:fk:cloud_resource_type,parent_id:fk:cloud_network,prefix_ids:fklist:prefix,extra_config:json", &[]));

    // ---- VPN ----
    add(ent("tunnel_group", "vpn", "name:string!u,slug:slug!u", &[]));
    add(ent("ike_proposal", "vpn", "name:string!u,auth_algorithm:string,auth_method:string,encryption_algorithm:string,group:int", &[]));
    add(ent("ike_policy", "vpn", "name:string!u,mode:enum(main|aggressive)=main,proposal_ids:fklist:ike_proposal,pre_shared_key_ref_id:fk:secret_ref", &[]));
    add(ent("ipsec_proposal", "vpn", "name:string!u,auth_algorithm:string,encryption_algorithm:string", &[]));
    add(ent("ipsec_policy", "vpn", "name:string!u,pfs_group:int,proposal_ids:fklist:ipsec_proposal", &[]));
    add(ent("ipsec_profile", "vpn", "name:string!u,ike_policy_id:fk:ike_policy,ipsec_policy_id:fk:ipsec_policy,mode:enum(tunnel|transport)=tunnel", &[]));
    add(ent("tunnel", "vpn",
        "name:string!,status_id:fk:status,group_id:fk:tunnel_group,encapsulation:enum(ipsec|gre|ipip|wireguard|openvpn|other)=ipsec,ipsec_profile_id:fk:ipsec_profile,tenant_id:fk:tenant", &[]));
    add(ent("tunnel_termination", "vpn",
        "tunnel_id:fk:tunnel!~,device_id:fk:device,vm_id:fk:virtual_machine,location_id:fk:location,outside_ip_id:fk:ip_address,inside_ip_ids:fklist:ip_address,role_id:fk:role", &[]));
    add(ent("l2vpn", "vpn",
        "name:string!,slug:slug!u,type:enum(vxlan-evpn|vxlan|mpls-evpn|pbb-evpn|vpls|vpws)!,identifier:int,status_id:fk:status,tenant_id:fk:tenant,import_target_ids:fklist:route_target,export_target_ids:fklist:route_target", &[]));
    add(ent("l2vpn_termination", "vpn",
        "l2vpn_id:fk:l2vpn!~,vlan_id:fk:vlan,interface_id:fk:interface,vm_interface_id:fk:vm_interface", &[]));

    // ---- System ----
    add(ent("user", "system",
        "username:string!u,email:email,password:stringi,is_active:bool=true,is_superuser:bool=false,group_ids:fklist:group,last_login:datetimer", &[]));
    add(ent("group", "system", "name:string!u", &[]));
    add(ent("permission", "system",
        "group_id:fk:group!~,entity:string!,actions:strings,constraints:json", &[&["group_id", "entity"]]));
    add(ent("api_token", "system",
        "user_id:fk:user!~,name:string!,prefix:stringr,read_only:bool=false,expires_at:datetime,last_used_at:datetimer", &[]));
    add(ent("changelog", "system",
        "object_type:stringr,object_id:stringr,object_label:stringr,action:stringr,user_id:stringr,request_id:stringr,prechange:jsonr,postchange:jsonr", &[]));
    add(ent("journal", "system",
        "object_type:string!,object_id:string!,object_label:stringr,user_id:stringr,kind:enum(info|success|warning|danger)=info,comments:text!", &[]));
    add(ent("attachment", "system",
        "object_type:string!,object_id:string!,object_label:stringr,name:string!,content_type:string,size:int,sha256:string,storage_path:string,uploaded_by:stringr", &[]));
    add(ent("field_provenance", "system",
        "object_type:string!,object_id:string!,field_name:string!,source:string!,external_ref:string,authority:enum(local|external)=external,updated_by:stringr",
        &[&["object_type", "object_id", "field_name"]]));
    add(ent("webhook_delivery", "system",
        "webhook_id:fk:webhook!~,event:string!,payload:json,status:enum(pending|delivered|failed|dead)=pending,attempts:int=0,next_retry:datetime,response_code:int", &[]));

    // ---- Polymorphic declarations (Section 8.1) ----
    let any_obj = ["device", "location", "rack", "tenant", "prefix", "ip_address",
        "vlan", "circuit", "virtual_machine", "cluster", "provider", "interface"];
    for e in v.iter_mut() {
        match e.name.as_str() {
            "contact_assignment" => poly(e, "object_type", "object_id", &any_obj, false),
            "relationship_association" => {
                poly(e, "source_type", "source_id", &[], false);
                poly(e, "destination_type", "destination_id", &[], false);
            }
            "vlan_group" => poly(e, "scope_type", "scope_id",
                &["location", "cluster", "tenant", "cluster_group"], false),
            "prefix" => poly(e, "scope_type", "scope_id",
                &["location", "cluster", "tenant", "device", "virtual_machine"], false),
            "cluster" => poly(e, "scope_type", "scope_id",
                &["location", "tenant", "cluster_group"], false),
            "changelog" | "journal" | "attachment" => {
                poly(e, "object_type", "object_id", &[], true)
            }
            "field_provenance" => poly(e, "object_type", "object_id", &[], false),
            _ => {}
        }
    }
    v
}

/// Cable termination target allowlist (Section 8.1 / 8.7).
pub const CABLE_TARGETS: &[&str] = &[
    "interface", "console_port", "console_server_port", "power_port",
    "power_outlet", "front_port", "rear_port", "circuit_termination",
    "power_feed",
];

pub fn valid_ident(s: &str) -> bool {
    let mut c = s.chars();
    matches!(c.next(), Some(ch) if ch.is_ascii_lowercase())
        && s.chars().all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_')
}
