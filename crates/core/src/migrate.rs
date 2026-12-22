//! Move clients and inbounds from a 3x-ui database backup onto the fleet.
//!
//! Clients go to the master with the same UUID/subId/limits, so their keys and subscription URLs keep working. Inbounds
//! that ran on the old server itself are recreated on a chosen node (same Reality keys); inbounds that lived on the old
//! server's own nodes (its "Russia to …" relays) are replaced by the fleet cascade. Every step skips what is already
//! there, so the import can be re-run safely.
use crate::{
    backup::with_db,
    panel::{sleep, Panel},
    provision::NodeFacts,
    pyjson, reconcile,
    util::{b64, random_bytes, to_i, unb64, Log, Loose},
};
use anyhow::{bail, Context, Result};
use indexmap::IndexMap;
use regex::Regex;
use rusqlite::{types::ValueRef, Connection};
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fs,
    path::Path,
    sync::LazyLock,
};

#[derive(Debug, Default)]
pub struct Backup {
    pub inbounds: Vec<Value>,
    pub clients: Vec<Value>,
    /// client id -> old inbound ids
    pub links: HashMap<i64, Vec<i64>>,
    /// email -> counters
    pub traffic: HashMap<String, Value>,
    pub template: Value,
    pub settings: HashMap<String, String>,
}

impl Backup {
    /// Inbounds that ran on the old server itself (not on one of its nodes).
    pub fn local_inbounds(&self) -> Vec<&Value> {
        self.inbounds.iter().filter(|i| !i.b("node_id")).collect()
    }

    pub fn warp_tags(&self) -> Vec<String> {
        let local: HashSet<String> = self.local_inbounds().iter().map(|i| i.s("tag")).collect();
        let rules = self.template["routing"]
            .arr("rules")
            .iter()
            .filter(|r| r["outboundTag"] == "warp");
        rules
            .flat_map(|r| r.strs("inboundTag"))
            .filter(|t| local.contains(t))
            .collect()
    }

    pub fn warp_outbound(&self) -> Option<&Value> {
        self.template
            .arr("outbounds")
            .iter()
            .find(|o| o["tag"] == "warp")
    }
}

fn rows(con: &Connection, query: &str) -> Result<Vec<Value>> {
    let mut st = con.prepare(query)?;
    let names: Vec<String> = st.column_names().map(str::to_owned).collect();
    let out = st.query_map([], |r| {
        let mut row = Map::new();
        for (i, name) in names.iter().enumerate() {
            let v = match r.get_ref(i)? {
                ValueRef::Null => Value::Null,
                ValueRef::Integer(n) => json!(n),
                ValueRef::Real(f) => json!(f),
                ValueRef::Text(t) | ValueRef::Blob(t) => json!(String::from_utf8_lossy(t)),
            };
            row.insert(name.clone(), v);
        }
        Ok(Value::Object(row))
    })?;
    Ok(out.collect::<rusqlite::Result<_>>()?)
}

fn embedded(text: &str) -> Result<Value> {
    if text.is_empty() {
        Ok(json!({}))
    } else {
        serde_json::from_str(text).context("в базе повреждены настройки подключений")
    }
}

/// Read a 3x-ui SQLite backup. Works on a private copy; the original is never opened for writing.
pub fn read_backup(path: &Path) -> Result<Backup> {
    let data =
        fs::read(path).with_context(|| format!("не удалось прочитать {}", path.display()))?;
    with_db(&data, |con| {
        let tables = rows(con, "select name from sqlite_master where type='table'")
            .context("это не база 3x-ui")?;
        let has = |t: &str| tables.iter().any(|r| r["name"] == t);
        if !has("inbounds") || !has("settings") {
            bail!("это не база 3x-ui: нет таблиц inbounds/settings");
        }
        if !has("clients") || !has("client_inbounds") {
            bail!(
                "бэкап от 3x-ui старше v3 (нет таблицы clients) — такой формат не поддерживается"
            );
        }
        let mut b = Backup {
            inbounds: rows(con, "select * from inbounds order by id")?,
            ..Backup::default()
        };
        for i in &mut b.inbounds {
            for key in ["settings", "stream_settings", "sniffing"] {
                i[key] = embedded(&i.s(key))?;
            }
        }
        b.clients = rows(con, "select * from clients order by id")?;
        for r in rows(con, "select client_id, inbound_id from client_inbounds")? {
            b.links
                .entry(r.i("client_id"))
                .or_default()
                .push(r.i("inbound_id"));
        }
        for r in rows(con, "select * from client_traffics")? {
            let t = b
                .traffic
                .entry(r.s("email"))
                .or_insert_with(|| json!({"up": 0, "down": 0, "lastOnline": 0, "resetCount": 0}));
            t["up"] = json!(t.i("up") + r.i("up"));
            t["down"] = json!(t.i("down") + r.i("down"));
            t["lastOnline"] = json!(t.i("lastOnline").max(r.i("last_online")));
            t["resetCount"] = json!(t.i("resetCount").max(r.i("reset_count")));
        }
        b.settings = rows(con, "select key, value from settings")?
            .iter()
            .map(|r| (r.s("key"), r.s("value")))
            .collect();
        b.template = embedded(
            b.settings
                .get("xrayTemplateConfig")
                .map_or("", String::as_str),
        )?;
        Ok(b)
    })
}

/// The node an import goes to.
#[derive(Debug, Clone, Default)]
pub struct NodeTarget {
    pub node_id: i64,
    pub host: String,
    pub facts: NodeFacts,
}

#[derive(Debug, Clone, Default)]
pub struct ImportResult {
    pub changes: Vec<String>,
    pub warnings: Vec<String>,
    pub port_moves: IndexMap<String, String>,
}

fn or(v: String, default: &str) -> String {
    if v.is_empty() {
        default.to_owned()
    } else {
        v
    }
}

fn or_one(n: i64) -> i64 {
    if n == 0 {
        1
    } else {
        n
    }
}

fn client_payload(c: &Value) -> Value {
    let mut p = json!({
        "email": c["email"], "id": c.s("uuid"), "subId": c.s("sub_id"), "password": c.s("password"), "auth": c.s("auth"), "flow": c.s("flow"),
        "limitIp": c.i("limit_ip"), "totalGB": c.i("total_gb"), "expiryTime": c.i("expiry_time"), "enable": c.b("enable"), "tgId": c.i("tg_id"),
        "group": c.s("group_name"), "comment": c.s("comment"), "reset": c.i("reset"), "resetDay": c.i("reset_day"),
        "resetWeekday": c.i("reset_weekday"), "resetMax": c.i("reset_max"), "trafficReset": or(c.s("traffic_reset"), "never"),
        "trafficResetDay": or_one(c.i("traffic_reset_day")), "limitHwid": c.i("limit_hwid"),
    });
    if c.b("secret") {
        p["secret"] = c["secret"].clone();
    }
    if let Some(m) = p.as_object_mut() {
        m.retain(|k, v| v != "" || ["flow", "comment", "group"].contains(&k.as_str()));
    }
    p
}

pub struct Importer<'a> {
    pub panel: &'a Panel,
    pub backup: &'a Backup,
    pub node: &'a str,
    pub target: NodeTarget,
    pub label: String,
    pub dry: bool,
    pub log: Log,
    pub result: ImportResult,
}

impl Importer<'_> {
    pub fn change<T>(
        &mut self,
        message: String,
        make: impl FnOnce(&Panel) -> Result<T>,
    ) -> Result<Option<T>> {
        (self.log)(format!(
            "{}{message}",
            if self.dry { "[план] " } else { "" }
        ));
        self.result.changes.push(message);
        if self.dry {
            Ok(None)
        } else {
            make(self.panel).map(Some)
        }
    }

    // ---- inbounds -------------------------------------------------------
    /// Old remarks name the old country; swap the flag+country for the node label when one is set.
    fn rename(&self, remark: String) -> String {
        static OLD: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^\S+\s+[A-Za-zА-Яа-яЁё]+").expect("regex"));
        if self.label.is_empty() {
            remark
        } else {
            OLD.replace(&remark, regex::NoExpand(&self.label))
                .into_owned()
        }
    }

    fn inbound_payload(&self, old: &Value, port: u16) -> Value {
        let mut settings = old["settings"].clone();
        settings["clients"] = json!([]);
        let mut stream = old["stream_settings"].clone();
        if stream["security"] == "tls" {
            // The old cert belongs to the old server's domain; use the node's own cert and pin it in links.
            let f = &self.target.facts;
            let lines = |t: &str| t.lines().map(str::to_owned).collect::<Vec<_>>();
            let tls = &mut stream["tlsSettings"];
            tls["certificates"] = json!([{"certificate": lines(&f.cert_pem), "key": lines(&f.key_pem), "ocspStapling": 3600,
                                          "oneTimeLoading": false, "usage": "encipherment", "buildChain": false}]);
            tls["serverName"] = json!(self.target.host);
            tls["settings"]["pinnedPeerCertSha256"] = json!([f.cert_pin_hex]);
        }
        let sniffing = if old.b("sniffing") {
            old["sniffing"].clone()
        } else {
            json!({})
        };
        json!({
            "enable": old.b("enable"), "remark": self.rename(or(old.s("remark"), &old.s("tag"))), "listen": "", "port": port,
            "protocol": old["protocol"], "tag": old["tag"], "expiryTime": old.i("expiry_time"), "total": old.i("total"),
            "trafficReset": or(old.s("traffic_reset"), "never"), "trafficResetDay": or_one(old.i("traffic_reset_day")),
            "subSortIndex": or_one(old.i("sub_sort_index")), "excludeFromSub": old.b("exclude_from_sub"),
            "settings": settings, "streamSettings": stream, "sniffing": sniffing, "nodeId": self.target.node_id, "shareAddrStrategy": "node",
        })
    }

    /// Old inbound id -> new master inbound id.
    pub fn ensure_inbounds(&mut self) -> Result<HashMap<i64, i64>> {
        let mut mapping = HashMap::new();
        let live = self.panel.inbounds()?;
        let mut tcp = self.target.facts.busy_tcp.clone();
        let mut udp = self.target.facts.busy_udp.clone();
        for i in live.iter().filter(|i| i.i("nodeId") == self.target.node_id) {
            let taken = if i["protocol"] == "hysteria" {
                &mut udp
            } else {
                &mut tcp
            };
            taken.extend(u16::try_from(i.i("port")));
        }
        for old in self.backup.local_inbounds() {
            let tag = old.s("tag");
            if let Some(cur) = live.iter().rev().find(|i| i["tag"] == old["tag"]) {
                if cur.i("nodeId") == self.target.node_id {
                    mapping.insert(old.i("id"), cur.i("id"));
                } else {
                    self.result.warnings.push(format!("{tag}: на мастере уже есть inbound с этим тегом на другом сервере — пропускаю"));
                }
                continue;
            }
            let proto = old.s("protocol");
            let port = free_port(
                old,
                if ["hysteria", "tuic", "wireguard", "amneziawg"].contains(&proto.as_str()) {
                    &udp
                } else {
                    &tcp
                },
            )?;
            if proto == "hysteria" {
                &mut udp
            } else {
                &mut tcp
            }
            .insert(port);
            let was = old.i("port");
            let moved = i64::from(port) != was;
            if moved {
                self.result
                    .port_moves
                    .insert(tag, format!("{was} → {port}"));
            }
            let payload = self.inbound_payload(old, port);
            let note = if moved {
                format!(", порт {was} занят — будет {port}")
            } else {
                String::new()
            };
            let message = format!(
                "{}: создаю «{}» ({proto}:{port}{note})",
                self.node,
                payload.s("remark")
            );
            if let Some(created) = self.change(message, |p| p.add_inbound(&payload))? {
                mapping.insert(old.i("id"), created.i("id"));
            }
        }
        Ok(mapping)
    }

    // ---- clients --------------------------------------------------------
    pub fn ensure_clients(
        &mut self,
        mapping: &HashMap<i64, i64>,
        cascade_ids: &[i64],
    ) -> Result<()> {
        let relayed: HashSet<i64> = self
            .backup
            .inbounds
            .iter()
            .filter(|i| i.b("node_id"))
            .map(|i| i.i("id"))
            .collect();
        let existing: HashMap<String, Value> = self
            .panel
            .clients()?
            .iter()
            .map(|c| {
                (
                    reconcile::client_view(c).s("email"),
                    reconcile::client_view(c),
                )
            })
            .collect();
        let (mut items, mut attach) = (vec![], IndexMap::new());
        for c in &self.backup.clients {
            let email = c.s("email");
            let mut targets = BTreeSet::new();
            for old in self.backup.links.get(&c.i("id")).into_iter().flatten() {
                if let Some(id) = mapping.get(old) {
                    targets.insert(*id);
                } else if relayed.contains(old) {
                    targets.extend(cascade_ids); // the old "Russia to …" relay is now the fleet cascade
                }
            }
            if targets.is_empty() && !self.dry {
                self.result.warnings.push(format!(
                    "{email}: не был ни в одном переносимом подключении — пропускаю"
                ));
                continue;
            }
            if let Some(cur) = existing.get(&email) {
                let have: Vec<i64> = cur.arr("inboundIds").iter().map(to_i).collect();
                let missing: Vec<i64> = targets.into_iter().filter(|i| !have.contains(i)).collect();
                if !missing.is_empty() {
                    attach.insert(email, missing);
                }
            } else {
                let mut item = json!({"client": client_payload(c), "inboundIds": targets});
                if let Some(t) = self.backup.traffic.get(&email) {
                    item["traffic"] = t.clone();
                }
                items.push(item);
            }
        }
        if !items.is_empty() {
            let message = format!(
                "мастер: переношу {} клиент(ов) с теми же ключами, subId, лимитами и трафиком",
                items.len()
            );
            self.change(message, |p| {
                p.post_json(
                    "/clients/import",
                    &json!({"data": pyjson::plain(&Value::Array(items))}),
                )
            })?;
        }
        for (email, ids) in attach {
            self.change(
                format!("мастер: подключаю {email} к {} подключениям", ids.len()),
                |p| p.attach_clients(&[email], &ids),
            )?;
        }
        Ok(())
    }

    // ---- subscription ---------------------------------------------------
    /// Same path as the old panel, so old subscription URLs work once the domain points here.
    pub fn ensure_sub_path(&mut self) -> Result<()> {
        let Some(old) = self
            .backup
            .settings
            .get("subPath")
            .filter(|p| !p.is_empty())
            .cloned()
        else {
            return Ok(());
        };
        let mut settings = self.panel.settings()?;
        let current = settings.s("subPath");
        if current == old {
            return Ok(());
        }
        settings["subPath"] = json!(old);
        self.change(
            format!("мастер: путь подписки {current} → {old}, как на старом сервере"),
            |p| {
                p.update_settings(&settings)?;
                p.restart_panel()?;
                sleep(4.0);
                p.wait_ready(90)
            },
        )?;
        Ok(())
    }
}

fn free_port(old: &Value, taken: &BTreeSet<u16>) -> Result<u16> {
    let own = u16::try_from(old.i("port")).ok();
    let mut all = own
        .into_iter()
        .chain([8443, 2053, 2083, 2087, 9443, 10443])
        .chain((20443..60000).step_by(1000));
    all.find(|p| !taken.contains(p))
        .context("не нашёл свободного порта на ноде")
}

/// engage.cloudflareclient.com
const WARP_ENDPOINT_V4: &str = "162.159.192.1";

/// Put the WARP outbound and its routing rule into a server's Xray template (idempotent).
pub fn merge_warp(
    template: &Value,
    warp: &Value,
    tags: &BTreeSet<String>,
    endpoint: &str,
) -> Value {
    let mut tpl = template.clone();
    let mut warp = warp.clone();
    // The new host may lack IPv6 (the endpoint name resolves to v6 first) or behave differently with a kernel TUN; IPv4 +
    // userspace works on any VPS.
    warp["settings"]["domainStrategy"] = json!("ForceIPv4");
    warp["settings"]["noKernelTun"] = json!(true);
    // Xray may still resolve the endpoint name to IPv6 first and then fail with "network is unreachable" on a server
    // without IPv6; Cloudflare's anycast IPv4 address of the same endpoint avoids name resolution.
    for peer in warp
        .pointer_mut("/settings/peers")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        let now = peer.s("endpoint");
        let (host, port) = now.rsplit_once(':').unwrap_or(("", &now));
        if !endpoint.is_empty() {
            // measured on this server: Cloudflare entry points differ a lot from one network to another
            peer["endpoint"] = json!(endpoint);
        } else if !host.is_empty() && !host.chars().all(|c| c.is_ascii_digit() || c == '.') {
            peer["endpoint"] = json!(format!(
                "{WARP_ENDPOINT_V4}:{}",
                if port.is_empty() { "2408" } else { port }
            ));
        }
    }
    let others = tpl
        .arr("outbounds")
        .iter()
        .filter(|o| o["tag"] != "warp")
        .cloned();
    tpl["outbounds"] = others.chain([warp]).collect();
    let ours = |r: &&Value| r["outboundTag"] == "warp" && r.b("inboundTag");
    let mut rules: Vec<Value> = tpl["routing"]
        .arr("rules")
        .iter()
        .filter(|r| !ours(r))
        .cloned()
        .collect();
    let head = rules
        .iter()
        .position(|r| r["outboundTag"] == "api")
        .map_or(0, |i| i + 1);
    rules.insert(
        head,
        json!({"type": "field", "inboundTag": tags, "outboundTag": "warp"}),
    );
    tpl["routing"]["rules"] = json!(rules);
    tpl
}

/// (private, public), base64.
pub fn new_wireguard_keys() -> (String, String) {
    let mut key = [0u8; 32];
    key.copy_from_slice(&random_bytes(32));
    key[0] &= 248;
    key[31] = (key[31] & 127) | 64;
    (
        b64(&key),
        b64(&x25519_dalek::x25519(
            key,
            x25519_dalek::X25519_BASEPOINT_BYTES,
        )),
    )
}

/// The old WARP outbound with this server's own WARP identity (keys, address, reserved).
///
/// Two servers sharing one WARP device fight over the session, so each needs its own. Mirrors the panel's
/// WarpModal.buildWarpOutbound.
pub fn warp_from_registration(old: &Value, registration: &Value) -> Result<Value> {
    let data = &registration["data"];
    let outer = &registration["config"];
    let cfg = outer.get("config").unwrap_or(outer); // the raw Cloudflare reply nests it under "config"
    let peer = cfg.arr("peers").first().cloned().unwrap_or_default();
    let addrs = &cfg["interface"]["addresses"];
    let client_id = or(cfg.s("client_id"), &data.s("client_id"));
    let mut out = old.clone();
    let s = &mut out["settings"];
    s["secretKey"] = data["private_key"].clone();
    let address: Vec<String> = [("v4", 32), ("v6", 128)]
        .iter()
        .filter(|(k, _)| addrs.b(k))
        .map(|(k, bits)| format!("{}/{bits}", addrs.s(k)))
        .collect();
    s["address"] = json!(address);
    s["reserved"] = json!(if client_id.is_empty() {
        vec![]
    } else {
        unb64(&client_id)?
    });
    if !s.b("peers") {
        s["peers"] = json!([{}]);
    }
    let first = &mut s["peers"][0];
    first["publicKey"] = peer
        .get("public_key")
        .unwrap_or(&first["publicKey"])
        .clone();
    if peer["endpoint"].b("host") {
        first["endpoint"] = peer["endpoint"]["host"].clone();
    } else if !first.has("endpoint") {
        first["endpoint"] = Value::Null;
    }
    Ok(out)
}
