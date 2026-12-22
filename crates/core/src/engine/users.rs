//! Users: links, traffic, devices, limits.
use super::{date_of_ms, parallel, Fleet, Master};
use crate::{
    config::{self, UserConfig},
    panel::is_panel_error,
    reconcile::{client_view, Report},
    stats::{self, ServerNames},
    util::{to_s, Loose},
    xrayconf as xc,
};
use anyhow::{bail, Context, Result};
use indexmap::IndexMap;
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

fn count(devices: &[Value]) -> i64 {
    devices
        .iter()
        .filter(|d| !stats::is_service_device(d))
        .count() as i64
}

impl Fleet {
    /// Create a user; `expiry_ms` (epoch ms, 0 — no end) is set in the panel right away, so a person given a month gets
    /// exactly a month without a second step in the card.
    pub fn add_user(&mut self, user: UserConfig, expiry_ms: i64) -> Result<String> {
        let name = user.name.clone();
        self.cfg.users.push(user);
        let m = self.master()?;
        let mut rec = self.reconciler(&m, false, self.log.clone());
        rec.ensure_users()?;
        rec.collect_subscriptions()?;
        let Some(link) = rec.report.subscriptions.get(&name).cloned() else {
            bail!("пользователь не создан: на мастере ещё нет ни одного inbound (сначала `apply`)");
        };
        if expiry_ms > 0 {
            m.update_client(&name, &json!({"expiryTime": expiry_ms}))?;
            self.say(format!("{name}: доступ до {}", date_of_ms(expiry_ms)));
        }
        Ok(link)
    }

    pub fn subscriptions(&self) -> Result<IndexMap<String, String>> {
        let m = self.master()?;
        self.subscriptions_on(&m)
    }

    pub(super) fn subscriptions_on(&self, m: &Master) -> Result<IndexMap<String, String>> {
        let mut rec = self.reconciler(m, false, self.log.clone());
        rec.collect_subscriptions()?;
        Ok(rec.report.subscriptions)
    }

    /// Traffic, servers in use right now, devices and IPs of every user (see stats.rs).
    pub fn user_stats(&self) -> Result<Value> {
        let m = Arc::new(self.master()?);
        let mut clients = m.clients_with_traffic()?;
        if !self.cfg.groups.is_empty() {
            // the paged list leaves out the group: it is on the full records
            match m.clients() {
                Ok(full) => {
                    let group: HashMap<String, String> = full
                        .iter()
                        .map(client_view)
                        .map(|v| (v.s("email"), v.s("group")))
                        .collect();
                    for c in &mut clients {
                        c["group"] = json!(group.get(&c.s("email")).map_or("", String::as_str));
                    }
                }
                Err(e) if is_panel_error(&e) => {}
                Err(e) => return Err(e),
            }
        }
        let names = ServerNames::new(&m.nodes()?, &self.cfg.master.name);
        let (online, ips) = (m.onlines_by_server()?, m.ips_by_server()?);
        let service = self.cfg.clients.service_emails();
        let emails: Vec<String> = clients
            .iter()
            .map(|c| c.s("email"))
            .filter(|e| !e.is_empty() && !service.contains(e))
            .collect();
        let panel = m.clone();
        // a panel without device tracking: shown as "—", never as 0
        let ask = move |email: String| panel.client_devices(&email).ok().map(|d| count(&d));
        let devices: HashMap<String, Option<i64>> = emails
            .iter()
            .cloned()
            .zip(parallel(&emails, 30.0, ask, |_| None))
            .collect();
        Ok(stats::summarize(
            &clients, &names, &online, &ips, &devices, &service,
        ))
    }

    /// One user: the list row plus every device and recent IP with its server.
    pub fn user_detail(&self, name: &str) -> Result<Value> {
        let m = self.master()?;
        self.user_detail_on(&m, name)
    }

    fn user_detail_on(&self, m: &Master, name: &str) -> Result<Value> {
        let mut client = m
            .clients_with_traffic()?
            .into_iter()
            .find(|c| c["email"] == name)
            .with_context(|| format!("пользователя {name} нет на главном сервере"))?;
        // The paged list leaves out the traffic reset schedule: it is on the client's own record.
        let rec = match m.client(name) {
            Ok(r) if r["client"].is_object() => r["client"].clone(),
            Ok(r) => r,
            Err(e) if is_panel_error(&e) => Value::Null,
            Err(e) => return Err(e),
        };
        for k in ["trafficReset", "trafficResetDay", "group"] {
            if let Some(v) = rec.get(k) {
                client[k] = v.clone();
            }
        }
        let proxy = if self.cfg.telegram_proxy.enabled {
            self.telegram_proxy_link(m, &rec.s("secret"))?
        } else {
            String::new()
        };
        let names = ServerNames::new(&m.nodes()?, &self.cfg.master.name);
        let devices = m.client_devices(name)?;
        let counted = HashMap::from([(name.to_owned(), Some(count(&devices)))]);
        let rows = stats::summarize(
            &[client],
            &names,
            &m.onlines_by_server()?,
            &m.ips_by_server()?,
            &counted,
            &HashSet::new(),
        );
        let mut row = rows[name].clone();
        let mut ips = m.client_ips(name)?;
        ips.sort_by_key(|x| std::cmp::Reverse(to_s(&x["time"])));
        let mut list: Vec<Value> = devices.iter().map(stats::device_view).collect();
        list.sort_by_key(|d| std::cmp::Reverse(d.i("lastSeen")));
        let place = |i: &Value| {
            if i.b("node") {
                i.s("node")
            } else {
                self.cfg.master.name.clone()
            }
        };
        row["deviceList"] = json!(list);
        row["ipList"] = ips.iter().map(|i| json!({"ip": i.s("ip"), "time": if i.has("time") { i["time"].clone() } else { json!("") }, "server": place(i)})).collect();
        row["telegramProxy"] = json!(proxy);
        Ok(row)
    }

    /// The user's own link to the Telegram proxy: opens Telegram and offers to use it (t.me works in any messenger).
    fn telegram_proxy_link(&self, m: &Master, secret: &str) -> Result<String> {
        let entry = m
            .inbounds()?
            .into_iter()
            .find(|i| i["tag"] == xc::MTPROTO_TAG);
        let Some(entry) = entry.filter(|_| !secret.is_empty()) else {
            return Ok(String::new());
        };
        let tls = self.cfg.tls_for(&self.cfg.master);
        let host = tls.domain().unwrap_or(&self.cfg.master.host);
        let query = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("server", host),
                ("port", &entry.s("port")),
                ("secret", secret),
            ])
            .finish();
        Ok(format!("https://t.me/proxy?{query}"))
    }

    /// Limits live in the panel (fleet.yaml only seeds new users), so `apply` never undoes them.
    pub fn set_user_limits(&self, name: &str, devices: &Value, ips: &Value) -> Result<()> {
        let (devices, ips) = limits(devices, ips)?;
        self.backup_before(&format!("перед изменением лимитов {name}"));
        self.master()?
            .update_client(name, &json!({"limitHwid": devices, "limitIp": ips}))?;
        let show = |n: i64| {
            if n == 0 {
                "без ограничения".into()
            } else {
                n.to_string()
            }
        };
        self.say(format!(
            "{name}: устройств — {}, IP — {}",
            show(devices),
            show(ips)
        ));
        Ok(())
    }

    /// Comment, traffic limit, expiry and on/off (and the device / IP limits, when given) — in the panel with one change, and
    /// in fleet.yaml when the user is listed there. Returns the card as it is now, read in the same connection: the «Save»
    /// button costs one trip to the master, not three.
    pub fn edit_user(
        &self,
        name: &str,
        body: &Value,
        limit: Option<(&Value, &Value)>,
    ) -> Result<Value> {
        let mut fields = stats::user_fields(body)?;
        if let Some((devices, ips)) = limit {
            let (devices, ips) = limits(devices, ips)?;
            fields["limitHwid"] = json!(devices);
            fields["limitIp"] = json!(ips);
        }
        let group = fields.s("group");
        if !group.is_empty() && self.cfg.group(&group).is_none() {
            bail!("группы «{group}» нет — создайте её в «Группы»");
        }
        self.backup_before(&format!("перед изменением пользователя {name}"));
        let m = self.master()?;
        let before = client_view(&m.client(name)?).s("group");
        m.update_client(name, &fields)?;
        if fields.has("group") && group != before {
            // The group decides the servers: give and take the entries now, not at the next «Применить».
            let mut rec = self.reconciler(&m, false, self.log.clone());
            let by_server = rec.facing_by_server()?;
            rec.sync_client(&client_view(&m.client(name)?), &by_server)?;
        }
        let out = self.user_detail_on(&m, name)?;
        drop(m);
        let gb = (fields.f("totalGB") / 1024_f64.powi(3) * 1000.0).round() / 1000.0;
        config::update_user_entry(&self.config_path, name, &fields.s("comment"), gb)?;
        Ok(out)
    }

    pub fn reset_user_traffic(&self, name: &str) -> Result<()> {
        self.backup_always(&format!("перед сбросом трафика {name}"));
        self.master()?.reset_traffic(name)
    }

    /// Delete everywhere: the panel (every connection, the subscription) and fleet.yaml.
    pub fn delete_user(&self, name: &str) -> Result<Report> {
        if self.cfg.clients.is_service(name) {
            bail!("это служебный клиент xui-fleet (каскады и проверка подключений) — его удалять нельзя");
        }
        let mut report = Report::default();
        self.auto_backup(0.0, &format!("перед удалением пользователя {name}"));
        {
            let m = self.master()?;
            if !m.client(name)?.is_null() {
                m.delete_client(name)?;
                report
                    .changes
                    .push(format!("мастер: удалён пользователь {name} и его подписка"));
            }
        }
        if config::remove_user_entry(&self.config_path, name)? {
            report.changes.push(format!("{name} убран из fleet.yaml"));
        }
        self.say(format!("{name}: удалён"));
        Ok(report)
    }

    /// Free a device slot: the device has to fetch the subscription again to come back.
    pub fn forget_device(&self, name: &str, device_id: i64) -> Result<()> {
        self.master()?.forget_device(name, device_id)
    }
}

fn limits(devices: &Value, ips: &Value) -> Result<(i64, i64)> {
    Ok((
        stats::validate_limit(devices, "устройств")?,
        stats::validate_limit(ips, "IP-адресов")?,
    ))
}
