//! Who uses the network and how: traffic, servers in use right now, devices and IP addresses per user.
//!
//! Everything is read from the master's 3x-ui, which already merges what its nodes report:
//! - traffic and limits: `/clients/list/paged` (totals over all connections of the user — Xray counts per user);
//! - who is online on which server: `/clients/onlinesByGuid` (the master and each node by its panel GUID);
//! - recent IPs per server: `/clients/clientIpsByGuid`;
//! - devices: `/clients/hwids/<email>` — registered when an app that sends a device ID (Happ, v2RayTun, INCY)
//!   fetches the subscription. Apps that do not send one never show up there; their IPs still do.
use crate::util::{len, round_i, squeeze, to_i, to_s, truthy, Loose};
use anyhow::{bail, Result};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};

/// 3x-ui's own "subscription as a source" fetches carry no device data; they are not somebody's phone.
const SERVICE_AGENT: &str = "3x-ui-";

/// Panel GUID → server name (as in fleet.yaml). A GUID that is not a node is the master itself.
pub struct ServerNames {
    names: HashMap<String, String>,
    master: String,
}

impl ServerNames {
    pub fn new(nodes: &[Value], master: &str) -> Self {
        let names = nodes
            .iter()
            .filter(|n| n.b("guid"))
            .map(|n| {
                (
                    n.s("guid"),
                    if n.b("name") {
                        n.s("name")
                    } else {
                        n.s("remark")
                    },
                )
            })
            .collect();
        Self {
            names,
            master: master.to_owned(),
        }
    }

    pub fn get(&self, guid: &str) -> &str {
        self.names.get(guid).unwrap_or(&self.master)
    }
}

pub fn is_service_device(device: &Value) -> bool {
    device.s("userAgent").starts_with(SERVICE_AGENT)
}

fn flag_on(v: &Value, key: &str) -> bool {
    v.get(key).is_none_or(truthy)
}

fn or(text: String, default: &str) -> String {
    if text.is_empty() {
        default.to_owned()
    } else {
        text
    }
}

/// One row per user for the list: traffic, limits, servers in use now, distinct IPs, devices.
pub fn summarize(
    clients: &[Value],
    names: &ServerNames,
    online_by: &Value,
    ips_by: &Value,
    devices: &HashMap<String, Option<i64>>,
    hidden: &HashSet<String>,
) -> Value {
    let mut places: HashMap<String, Vec<String>> = HashMap::new();
    for (guid, emails) in online_by.as_object().into_iter().flatten() {
        for email in emails.as_array().into_iter().flatten().map(to_s) {
            let list = places.entry(email).or_default();
            let server = names.get(guid);
            if !list.iter().any(|s| s == server) {
                list.push(server.to_owned());
            }
        }
    }
    let mut ips: HashMap<String, HashSet<String>> = HashMap::new();
    for (_, per_user) in ips_by.as_object().into_iter().flatten() {
        for (email, entries) in per_user.as_object().into_iter().flatten() {
            for e in entries
                .as_array()
                .into_iter()
                .flatten()
                .filter(|e| e.b("ip"))
            {
                ips.entry(email.clone()).or_default().insert(e.s("ip"));
            }
        }
    }
    let mut out = Map::new();
    for c in clients {
        let email = c.s("email");
        if email.is_empty() || hidden.contains(&email) {
            continue;
        }
        let t = &c["traffic"];
        let (up, down) = (t.i("up"), t.i("down"));
        let (limit_dev, limit_ip) = (c.i("limitHwid"), c.i("limitIp"));
        let n_dev = devices.get(&email).copied().flatten();
        let n_ip = ips.get(&email).map_or(0, HashSet::len) as i64;
        let row = json!({
            "enabled": flag_on(c, "enable"), "comment": c.s("comment"),
            "up": up, "down": down, "used": up + down,
            "quota": c.i("totalGB"), "expiry": c.i("expiryTime"),
            "trafficReset": or(c.s("trafficReset"), "never"), "trafficResetDay": if c.i("trafficResetDay") == 0 { 1 } else { c.i("trafficResetDay") },
            "group": c.s("group"),
            "lastOnline": t.i("lastOnline"), "lastSubFetch": t.i("lastSubFetch"),
            "limitDevices": limit_dev, "limitIp": limit_ip,
            "devices": n_dev, "ips": n_ip, "servers": places.get(&email).cloned().unwrap_or_default(),
            // More devices or addresses than allowed: the subscription is shared further than intended.
            "over": (limit_dev != 0 && n_dev.is_some_and(|n| n > limit_dev)) || (limit_ip != 0 && n_ip > limit_ip),
        });
        out.insert(email, row);
    }
    Value::Object(out)
}

/// A registered device as the page shows it.
pub fn device_view(device: &Value) -> Value {
    let agent = device.s("userAgent");
    let app = agent.split('/').take(2).collect::<Vec<_>>().join(" ");
    json!({"id": device["id"], "os": device.s("deviceOs"), "osVersion": device.s("osVersion"), "model": device.s("deviceModel"),
           "app": app.trim(), "firstSeen": device.i("firstSeen"), "lastSeen": device.i("lastSeen"), "service": is_service_device(device)})
}

const RESET_PERIODS: [&str; 4] = ["never", "daily", "weekly", "monthly"];

/// A whole number as a person may send it: a number, numeric text or nothing (0).
fn whole(v: &Value) -> Option<i64> {
    match v {
        v if !truthy(v) => Some(0),
        Value::Number(_) | Value::Bool(_) => Some(to_i(v)),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// What the page may change about a user, checked and in 3x-ui's terms.
pub fn user_fields(body: &Value) -> Result<Value> {
    let comment = squeeze(&body.s("comment"));
    if len(&comment) > 200 {
        bail!("комментарий — не длиннее 200 символов");
    }
    let gb = if body.b("totalGb") {
        body.s("totalGb")
            .replace(',', ".")
            .trim()
            .parse::<f64>()
            .ok()
    } else {
        Some(0.0)
    };
    let (Some(gb), Some(expiry)) = (gb.filter(|g| g.is_finite()), whole(&body["expiry"])) else {
        bail!("лимит трафика и срок — числа");
    };
    if !(0.0..=100_000.0).contains(&gb) {
        bail!("лимит трафика: от 0 (без ограничения) до 100 000 ГБ");
    }
    if expiry < 0 {
        bail!("срок действия: дата или пусто");
    }
    let mut out = json!({"comment": comment, "totalGB": round_i(gb * 1024_f64.powi(3)), "expiryTime": expiry, "enable": flag_on(body, "enabled")});
    // The panel's own schedule (3x-ui 3.11, per client): on that day it zeroes the counter and switches back on a user
    // the limit switched off (one switched off by hand stays off). Only when the page sends it: older pages keep it.
    if body.has("trafficReset") {
        let period = or(body.s("trafficReset"), "never");
        if !RESET_PERIODS.contains(&period.as_str()) {
            bail!("сброс трафика: никогда, каждый день, неделю или месяц");
        }
        let day = if body.b("trafficResetDay") {
            whole(&body["trafficResetDay"])
        } else {
            Some(1)
        };
        let Some(day) = day else {
            bail!("день сброса — число от 1 до 31")
        };
        if !(1..=31).contains(&day) {
            bail!("день сброса — число от 1 до 31 (в коротком месяце — его последний день)");
        }
        out["trafficReset"] = json!(period);
        out["trafficResetDay"] = json!(day);
    }
    if body.has("group") {
        // the panel's own field; which servers it gives is in the settings (groups)
        let group = squeeze(&body.s("group"));
        if len(&group) > 30 {
            bail!("группа: не длиннее 30 символов");
        }
        out["group"] = json!(group);
    }
    Ok(out)
}

pub fn validate_limit(value: &Value, what: &str) -> Result<i64> {
    let Some(n) = whole(value) else {
        bail!("{what}: введите число")
    };
    if !(0..=1000).contains(&n) {
        bail!("{what}: от 0 (без ограничения) до 1000");
    }
    Ok(n)
}
