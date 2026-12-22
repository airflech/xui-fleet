//! Cloudflare WARP on the servers: own registration, the best entry point, routing.
use super::{lock, port, Fleet, Master};
use crate::{
    config::NodeConfig,
    migrate as mg,
    panel::Panel,
    provision as pv,
    ssh::Shell,
    util::{now, Loose},
    xrayconf as xc,
};
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::collections::BTreeSet;

const RECHECK: f64 = 24.0 * 3600.0;

fn default_warp() -> Value {
    json!({"tag": "warp", "protocol": "wireguard",
           "settings": {"mtu": 1280, "secretKey": "", "address": [], "reserved": [], "workers": 2,
                        "peers": [{"publicKey": "", "endpoint": "engage.cloudflareclient.com:2408", "allowedIPs": ["0.0.0.0/0", "::/0"]}]}})
}

fn current_warp(template: &Value) -> Option<&Value> {
    template
        .arr("outbounds")
        .iter()
        .find(|o| o["tag"] == "warp")
}

/// Inbounds the template already sends to WARP (whatever else the owner put there, e.g. an imported entry).
fn routed(template: &Value) -> Vec<String> {
    let rules = template["routing"]
        .arr("rules")
        .iter()
        .filter(|r| r["outboundTag"] == "warp");
    rules.flat_map(|r| r.strs("inboundTag")).collect()
}

/// A new WARP identity from Cloudflare, put into the outbound `base`.
pub(super) fn register(panel: &Panel, base: &Value) -> Result<Value> {
    let (private, public) = mg::new_wireguard_keys();
    let reg = panel.post_form(
        "/xray/warp/reg",
        &[("privateKey", &private), ("publicKey", &public)],
    )?;
    let reg = match reg.as_str() {
        Some(text) => serde_json::from_str(text)
            .context("Cloudflare WARP: непонятный ответ при регистрации")?,
        None => reg,
    };
    mg::warp_from_registration(base, &reg)
}

fn join(tags: &BTreeSet<String>) -> String {
    tags.iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

impl Fleet {
    /// Save the template when it changed; otherwise restart Xray if the measurement took over the WARP session.
    fn put_warp(
        &self,
        panel: &Panel,
        name: &str,
        who: &str,
        template: &Value,
        merged: &Value,
        tags: &BTreeSet<String>,
    ) -> Result<()> {
        if merged != template {
            panel.save_xray_template(merged)?;
            panel.restart_xray()?;
            self.say(format!("{who}: WARP-маршрут для {}", join(tags)));
        } else if lock(&self.warp_measured).contains(name) {
            panel.restart_xray()?;
            self.say(format!("{who}: перезапускаю Xray после замера WARP — замер занимал соединение с Cloudflare"));
        }
        lock(&self.warp_measured).remove(name);
        Ok(())
    }

    /// WARP exit on the master for its own WARP entry (master.vpn or master.warp): own registration, best endpoint.
    pub(super) fn ensure_master_warp(&self, m: &Master) -> Result<()> {
        let name = &self.cfg.master.name;
        let tag = xc::tag("warp", name);
        if !m
            .inbounds()?
            .iter()
            .any(|i| i["tag"] == tag && !i.b("nodeId"))
        {
            return Ok(());
        }
        let template = m.xray_template()?;
        let warp = match current_warp(&template).filter(|w| w["settings"].b("secretKey")) {
            Some(w) => w.clone(),
            None => {
                let w = register(m, &default_warp())?;
                self.say("главный сервер: зарегистрировал собственный WARP");
                w
            }
        };
        let tags: BTreeSet<String> = routed(&template).into_iter().chain([tag]).collect();
        let endpoint = m
            .ssh()
            .map(|ssh| self.warp_endpoint(name, ssh, &warp))
            .transpose()?
            .unwrap_or_default();
        let merged = mg::merge_warp(&template, &warp, &tags, &endpoint);
        self.put_warp(m, name, "главный сервер", &template, &merged, &tags)
    }

    /// Own WARP registration on the node, and its WARP entries routed into it. Returns a warning or None.
    pub fn ensure_node_warp(
        &self,
        m: &Master,
        node: &NodeConfig,
        fresh: bool,
    ) -> Result<Option<String>> {
        let name = &node.name;
        let id = m
            .nodes()?
            .iter()
            .find(|n| n["name"] == *name)
            .map(|n| n.i("id"));
        let mine = [xc::tag("warp", name), xc::tag("warpup", name)];
        let on_node =
            |i: &&Value| id.is_some_and(|id| i.i("nodeId") == id) && mine.contains(&i.s("tag"));
        let mut tags: BTreeSet<String> = m
            .inbounds()?
            .iter()
            .filter(on_node)
            .map(|i| i.s("tag"))
            .collect();
        if tags.is_empty() {
            return Ok(None);
        }
        let ssh = match self.ssh(node) {
            Ok(s) => s,
            Err(e) if crate::ssh::is_ssh_error(&e) => {
                return Ok(Some(format!(
                    "{name}: WARP не настроен — нет доступа по SSH ({e:#})"
                )))
            }
            Err(e) => return Err(e),
        };
        self.with_node_panel(name, &*ssh, |panel| {
            let template = panel.xray_template()?;
            let registered = crate::util::truthy(&panel.post("/xray/warp/data")?);
            if fresh {
                self.state.drop_key(name, "warp_endpoint")?;
            }
            let kept = current_warp(&template)
                .filter(|w| !fresh && registered && w["settings"].b("secretKey"));
            let mut warp = match kept {
                Some(w) => w.clone(),
                None => {
                    let w = register(panel, &default_warp())?;
                    self.say(format!("{name}: зарегистрировал собственный WARP"));
                    w
                }
            };
            tags.extend(routed(&template));
            let mut endpoint = self.warp_endpoint(name, &*ssh, &warp)?;
            let bad = lock(&self.warp_bad).contains(name);
            if !fresh && bad {
                // Every entry point slow or silent: the WARP identity itself has gone bad (seen on a node whose session
                // degraded to 5 s per connection). A new registration fixes it.
                self.say(format!(
                    "⚠ {name}: WARP отвечает медленно на всех точках входа — регистрирую заново"
                ));
                warp = register(panel, &default_warp())?;
                self.state.drop_key(name, "warp_endpoint")?;
                endpoint = self.warp_endpoint(name, &*ssh, &warp)?;
            }
            let merged = mg::merge_warp(&template, &warp, &tags, &endpoint);
            self.put_warp(panel, name, name, &template, &merged, &tags)
        })?;
        Ok(None)
    }

    /// The node's own panel, through a tunnel, with a token minted for this visit.
    pub(super) fn with_node_panel<T>(
        &self,
        name: &str,
        ssh: &dyn Shell,
        work: impl FnOnce(&Panel) -> Result<T>,
    ) -> Result<T> {
        let st = self.state.server(name);
        let token = pv::mint_token(ssh, "xui-fleet-admin", "admin")?;
        let tunnel = ssh.forward(port(&st["panel_port"]))?;
        let panel = Panel::new(
            &format!(
                "{}://127.0.0.1:{}{}",
                st.s("scheme"),
                tunnel.port,
                st.s("base_path")
            ),
            &token,
        );
        panel.wait_ready(60)?;
        work(&panel)
    }

    /// Best Cloudflare entry point for this server, measured once a day (the routes change).
    fn warp_endpoint(&self, name: &str, ssh: &dyn Shell, warp: &Value) -> Result<String> {
        let mut saved = self.state.get(name, "warp_endpoint");
        let old = saved.s("endpoint");
        // "colo" is new: an entry chosen before it was known may lead out through Russia — choose again now.
        if !old.is_empty() && saved.has("colo") && now() - saved.f("at") < RECHECK {
            if !saved.has("added_ms") {
                // measured by an older version: add the delay figure once
                lock(&self.warp_measured).insert(name.to_owned());
                saved["added_ms"] = json!(self.warp_added(name, ssh, warp, &old));
                self.state.update(name, json!({"warp_endpoint": saved}))?;
            }
            return Ok(old);
        }
        lock(&self.warp_measured).insert(name.to_owned());
        let choice = pv::pick_warp_endpoint(ssh, warp, &[])?;
        let best = &choice.endpoint;
        if best.is_empty() || choice.score(best) > 1.5 {
            lock(&self.warp_bad).insert(name.to_owned());
        } else {
            lock(&self.warp_bad).remove(name);
        }
        if best.is_empty() {
            self.say(format!(
                "⚠ {name}: ни одна точка входа WARP не ответила — оставляю прежнюю"
            ));
            return Ok(old);
        }
        let mut sorted = choice.scores.clone();
        sorted.sort_by(|a, b| a.1.total_cmp(&b.1));
        let shown = sorted.iter().map(|(ep, t)| {
            let place = choice.colo(ep);
            let time = if *t < 99.0 {
                format!("{ep} {t:.2} с")
            } else {
                format!("{ep} ✗")
            };
            if place.is_empty() {
                time
            } else {
                format!("{time} ({place})")
            }
        });
        let shown = shown.collect::<Vec<_>>().join(", ");
        let colo = choice.colo(best);
        if pv::is_ru_colo(colo) {
            self.say(format!(
                "⚠ {name}: все точки входа WARP ведут в Cloudflare в России ({colo}) — через WARP сайты увидят российский адрес: \
                 YouTube может требовать вход, медиа Telegram — не грузиться"
            ));
        }
        if *best != old || saved["colo"] != colo {
            let place = if colo.is_empty() {
                String::new()
            } else {
                format!(" — точка Cloudflare {colo}")
            };
            self.say(format!("{name}: WARP через {best}{place} (замер: {shown})"));
        }
        let at = now();
        let scores: serde_json::Map<String, Value> = choice
            .scores
            .iter()
            .map(|(k, v)| (k.clone(), json!(v)))
            .collect();
        let added = self.warp_added(name, ssh, warp, best);
        self.state.update(name, json!({"warp_endpoint": {"endpoint": best, "at": at, "scores": scores, "colo": colo, "added_ms": added}}))?;
        Ok(best.clone())
    }

    /// The delay WARP adds on this server (shown on the route map); None if it could not be measured: a figure for the map
    /// never fails the WARP setup.
    fn warp_added(&self, name: &str, ssh: &dyn Shell, warp: &Value, endpoint: &str) -> Option<i64> {
        let ms = pv::warp_added_ms(ssh, warp, endpoint).ok().flatten()?;
        self.say(format!("{name}: WARP добавляет к задержке около {ms} мс"));
        Some(ms)
    }

    /// WARP on one server stopped passing traffic: choose its entry point again (abroad, measured now) and restart its Xray,
    /// then check it with real traffic. Same identity, no new registration.
    pub fn fix_warp(&self, name: &str) -> Result<String> {
        let node = if name == self.cfg.master.name {
            None
        } else {
            Some(self.cfg.node(name)?)
        };
        self.state.drop_key(name, "warp_endpoint")?;
        {
            let m = self.master()?;
            match node {
                None => self.ensure_master_warp(&m)?,
                Some(n) => {
                    if let Some(warning) = self.ensure_node_warp(&m, n, false)? {
                        self.say(format!("⚠ {warning}"));
                    }
                }
            }
        }
        crate::panel::sleep(6.0);
        let probe = self.probe_warp()?;
        // the map shows the latest check: without this one it would stay red until the next round
        self.history().add_warp(&probe)?;
        match probe.nodes.get(name).copied().flatten() {
            Some(ms) => Ok(format!("Готово: WARP на {name} работает ({ms} мс через главный сервер)")),
            None => bail!("{name}: WARP всё ещё не пропускает трафик — попробуйте «Перенастроить все серверы»"),
        }
    }
}
