//! «Входящие» of the master panel.
use super::Fleet;
use crate::{
    config,
    reconcile::flatten_nodes,
    util::{truthy, Loose},
    xrayconf as xc,
};
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::collections::HashMap;

fn enabled(inbound: &Value) -> bool {
    inbound.get("enable").is_none_or(truthy)
}

impl Fleet {
    /// Every inbound of the master panel, the ones it hosts on the nodes included.
    pub fn inbounds_view(&self) -> Result<Vec<Value>> {
        let m = self.master()?;
        let hosts: HashMap<i64, String> = flatten_nodes(&m.nodes()?)
            .iter()
            .map(|n| (n.i("id"), n.s("name")))
            .collect();
        let master = &self.cfg.master.name;
        let row = |i: &Value| {
            let tag = i.s("tag");
            let (kind, owner) = xc::inbound_kind(&tag).unwrap_or(("", ""));
            let stream = &i["streamSettings"];
            json!({
                "id": i["id"], "tag": tag, "remark": i.s("remark"), "port": i["port"], "protocol": i.s("protocol"),
                "network": stream.s("network"), "security": stream.s("security"), "enabled": enabled(i), "hidden": i.b("excludeFromSub"),
                "server": hosts.get(&i.i("nodeId")).filter(|n| !n.is_empty()).unwrap_or(master), "up": i.i("up"), "down": i.i("down"),
                "clients": i["settings"].arr("clients").len(), "managed": !kind.is_empty(), "kind": kind, "owner": owner, "service": kind == "warpup",
            })
        };
        let mut rows: Vec<Value> = m.inbounds()?.iter().map(row).collect();
        rows.sort_by_key(|r| (r["server"] != *master, r.s("server"), r.i("port")));
        Ok(rows)
    }

    /// Name, port, on/off of one inbound. Returns the server to re-apply (xui-fleet's own entries: the cascade and the
    /// firewall follow a new port), or None.
    pub fn edit_inbound(&self, id: i64, body: &Value) -> Result<Option<String>> {
        self.backup_before("перед изменением входящего");
        let m = self.master()?;
        let all = m.inbounds()?;
        let cur = all
            .iter()
            .find(|i| i.i("id") == id)
            .context("такого входящего уже нет — обновите список")?;
        let tag = cur.s("tag");
        let kind = xc::inbound_kind(&tag);
        let was = cur.i("port");
        let port = if body.b("port") { body.i("port") } else { was };
        let Some(number) = u16::try_from(port).ok().filter(|p| *p != 0) else {
            bail!("порт: от 1 до 65535")
        };
        if port != was {
            let udp = |i: &Value| i["protocol"] == "hysteria";
            let same = |i: &&Value| {
                i.i("id") != id
                    && i.i("port") == port
                    && i["nodeId"] == cur["nodeId"]
                    && udp(i) == udp(cur)
            };
            if let Some(clash) = all.iter().find(same) {
                bail!(
                    "порт {port} на этом сервере уже занят: «{}»",
                    clash.s("remark")
                );
            }
        }
        let remark = if body.b("remark") || body["remark"] == "" {
            body.s("remark")
        } else {
            cur.s("remark")
        }
        .trim()
        .to_owned();
        if kind.is_some() && remark != cur.s("remark") {
            bail!("название подключений xui-fleet берётся из названия сервера — измените его в «Название и подключения» сервера");
        }
        let mut update = cur.clone();
        update["port"] = json!(port);
        update["remark"] = json!(remark);
        if body.has("enabled") {
            update["enable"] = json!(body.b("enabled"));
        }
        m.update_inbound(id, &update)?;
        if enabled(&update) != enabled(cur) {
            m.set_inbound_enable(id, enabled(&update))?;
        }
        self.say(format!(
            "«{remark}»: порт {port}, {}",
            if enabled(&update) {
                "включено"
            } else {
                "выключено"
            }
        ));
        let Some((kind, owner)) = kind.filter(|_| port != was) else {
            return Ok(None);
        };
        if kind == "direct" {
            config::set_direct_port(&self.config_path, owner, number)?;
        }
        Ok(Some(owner.to_owned()))
    }

    /// Delete one inbound. xui-fleet's own: that kind is turned off for its server in fleet.yaml and the server is returned to
    /// re-apply (otherwise `apply` would create it again).
    pub fn delete_inbound(&self, id: i64) -> Result<Option<String>> {
        self.auto_backup(0.0, "перед удалением входящего");
        let m = self.master()?;
        let all = m.inbounds()?;
        let cur = all
            .iter()
            .find(|i| i.i("id") == id)
            .context("такого входящего уже нет — обновите список")?;
        let (tag, remark) = (cur.s("tag"), cur.s("remark"));
        let Some((kind, owner)) = xc::inbound_kind(&tag) else {
            m.delete_inbound(id)?;
            self.say(format!("удалено «{remark}» (порт {})", cur.i("port")));
            return Ok(None);
        };
        drop(m);
        config::disable_connection(&self.config_path, owner, kind)?;
        let note = if kind == "direct" {
            " (прямое подключение скрывается: через него идут каскады)"
        } else {
            ""
        };
        self.say(format!(
            "«{remark}»: этот тип подключения выключен у сервера {owner} в fleet.yaml{note}"
        ));
        Ok(Some(owner.to_owned()))
    }
}
