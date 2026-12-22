//! Checks with real traffic, run from the master: every link of a subscription, and WARP on each server.
use super::{parallel, public_sub_port, sub_path, Fleet, Master};
use crate::{
    config::NodeConfig,
    panel::{is_panel_error, Panel},
    reconcile::Report,
    util::{cut, median, round_i, sh, Loose},
    xrayconf as xc,
};
use anyhow::{bail, Result};
use indexmap::IndexMap;
use serde_json::{json, Value};
use std::collections::HashMap;

/// Where a link of the subscription goes: address, port, protocol. Ports repeat across servers.
type Spot = (String, u16, &'static str);

fn proto(v: &Value) -> &'static str {
    if v["protocol"] == "hysteria" {
        "hysteria"
    } else {
        "vless"
    }
}

fn spot(outbound: &Value) -> Spot {
    let st = &outbound["settings"];
    let first = |k: &str| st.arr(k).first();
    let h = first("vnext").or_else(|| first("servers")).unwrap_or(st);
    (h.s("address"), super::port(&h["port"]), proto(outbound))
}

/// What a probe of the ways into the servers found.
#[derive(Debug, Clone, Default)]
pub struct WarpProbe {
    /// server: delay through its WARP, ms, or None if it failed. Servers without a WARP entry are left out.
    pub nodes: IndexMap<String, Option<i64>>,
    /// server: what WARP adds, ms.
    pub added: IndexMap<String, i64>,
    /// Each server's own Reality entry, checked the same way. When it fails while the server is up, the borrowed masking
    /// site has usually died (see `heal_reality`).
    pub reality: IndexMap<String, Option<i64>>,
}

/// The faster of two tries (the first one through a fresh path pays for the handshakes).
fn best(panel: &Panel, outbound: &Value, tag: String) -> Result<Option<i64>> {
    let mut o = outbound.clone();
    o["tag"] = json!(tag);
    let mut best: Option<i64> = None;
    for _ in 0..2 {
        match panel.test_outbound(&o) {
            Ok(r) if r.b("success") => {
                best = Some(best.map_or(r.i("delay"), |b| b.min(r.i("delay"))))
            }
            Err(e) if !is_panel_error(&e) => return Err(e),
            _ => {}
        }
    }
    Ok(best)
}

impl Fleet {
    /// Every entry of the panel by the places its links may point to.
    fn spots(&self, m: &Master) -> Result<Vec<(Spot, Value)>> {
        let master = &self.cfg.master;
        let tls = self.cfg.tls_for(master);
        // reserve links come from 3x-ui hosts
        let hub: Vec<String> = [&master.host]
            .into_iter()
            .chain(&tls.domain)
            .chain(&tls.reserve_domains)
            .cloned()
            .collect();
        let node_host = |n: &Value| {
            let own = self
                .cfg
                .nodes
                .iter()
                .find(|c| n["name"] == c.name)
                .map(|c| c.host.clone());
            (n.i("id"), own.unwrap_or_else(|| n.s("address")))
        };
        let hosts: HashMap<i64, String> = m.nodes()?.iter().map(node_host).collect();
        let mut out = vec![];
        for i in m.inbounds()? {
            let at: Vec<String> = if i.b("nodeId") {
                hosts.get(&i.i("nodeId")).cloned().into_iter().collect()
            } else {
                hub.iter().cloned().chain([i.s("shareAddr")]).collect()
            };
            for h in at {
                out.push(((h, super::port(&i["port"]), proto(&i)), i.clone()));
            }
        }
        Ok(out)
    }

    fn parse_subscription(
        &self,
        panel: &Panel,
        s: &Value,
        host: &str,
        sub_id: &str,
    ) -> Result<Vec<Value>> {
        let url = format!(
            "https://{host}:{}{}{sub_id}",
            public_sub_port(s),
            sub_path(s)
        );
        let parsed = panel.post_form("/xray/outbound-subs/parse", &[("url", &url)])?;
        let list = if parsed.is_object() {
            &parsed["outbounds"]
        } else {
            &parsed
        };
        Ok(list.as_array().cloned().unwrap_or_default())
    }

    /// Real traffic through every link of one user's subscription (the service user's by default), run from the master.
    pub fn check_links(&self, email: Option<&str>) -> Result<Report> {
        let mut report = Report::default();
        let m = self.master()?;
        let check = &self.cfg.clients.check_email;
        let mut clients = m.clients()?;
        if email.is_none() && !clients.iter().any(|c| c["email"] == *check) {
            // made by `apply`; created here too, so the check never borrows a real user's subscription
            self.reconciler(&m, false, self.log.clone())
                .ensure_users()?;
            clients = m.clients()?;
        }
        clients.retain(|c| c.b("subId") && c["email"] != self.cfg.clients.bridge_email);
        let mut user = clients
            .iter()
            .find(|c| c["email"] == email.unwrap_or(check));
        if user.is_none() && email.is_none() {
            user = clients.iter().find(|c| c["email"] != *check);
            if let Some(u) = user {
                self.say(format!(
                    "⚠ служебного клиента {check} нет — проверяю по подписке {}",
                    u.s("email")
                ));
            }
        }
        let Some(user) = user else {
            bail!("нет ни одного пользователя с подпиской")
        };
        let s = m.settings()?;
        let tls = self.cfg.tls_for(&self.cfg.master);
        let hosts = tls
            .domain
            .iter()
            .chain(&tls.reserve_domains)
            .chain([&self.cfg.master.host])
            .filter(|h| !h.is_empty());
        let (mut outs, mut last) = (None, String::from("None"));
        for host in hosts {
            // the domain may still point at the old server right after a move
            match self.parse_subscription(&m, &s, host, &user.s("subId")) {
                Ok(list) => {
                    outs = Some(list);
                    break;
                }
                Err(e) if is_panel_error(&e) => last = format!("{e:#}"),
                Err(e) => return Err(e),
            }
        }
        let Some(outs) = outs else {
            bail!("главный сервер не смог прочитать подписку: {last}")
        };
        let names: HashMap<Spot, String> = self
            .spots(&m)?
            .into_iter()
            .map(|(at, i)| (at, i.s("remark")))
            .collect();
        let whose = if user["email"] == *check {
            "служебной подписки".into()
        } else {
            format!("пользователя {}", user.s("email"))
        };
        self.say(format!(
            "проверяю {} подключений {whose} с главного сервера (из сети главного сервера; домашние сети и мобильные операторы могут вести себя иначе)",
            outs.len()
        ));
        for (n, mut o) in outs.into_iter().enumerate() {
            let at = spot(&o);
            o["tag"] = json!(format!("check-{n}"));
            let mut result = json!({});
            for _ in 0..2 {
                result = match m.test_outbound(&o) {
                    Ok(r) => r,
                    Err(e) if is_panel_error(&e) => json!({"error": format!("{e:#}")}),
                    Err(e) => return Err(e),
                };
                if result.b("success") {
                    break;
                }
            }
            let known = names.get(&at).filter(|r| !r.is_empty());
            let mut label = known
                .cloned()
                .unwrap_or_else(|| format!("{}:{}", at.0, at.1));
            if known.is_some() && tls.reserve_domains.contains(&at.0) {
                label += " · резерв";
            }
            if result.b("success") {
                let eg = &result["egress"];
                let or = |k: &str| if eg.b(k) { eg.s(k) } else { "?".into() };
                self.say(format!(
                    "  ✅ {label} — {} мс, выход {} ({})",
                    result.i("delay"),
                    or("ipv4"),
                    or("country")
                ));
            } else {
                let why = if result.b("error") {
                    result.s("error")
                } else {
                    "нет ответа".into()
                };
                let msg = format!("{label} — не работает: {}", cut(&why, 100));
                self.say(format!("  ❌ {msg}"));
                report.warnings.push(msg);
            }
        }
        Ok(report)
    }

    /// Does WARP work on each server right now? Real traffic from the master through each server's WARP entry (the service
    /// user's subscription, like the link check).
    ///
    /// Alongside, the same request through an entry of the same server without WARP (same protocol, same way in: direct for
    /// the server's WARP entry, via the master for the one via the master): the difference is what WARP adds.
    pub fn probe_warp(&self) -> Result<WarpProbe> {
        // (protocol, number in the subscription, outbound)
        type Entry = (&'static str, usize, Value);
        // the plain entries of the same server and the same way in, for each WARP way in
        const BASE: [(&str, [&str; 3]); 2] = [
            ("warp", ["direct", "xhttp", "hy2"]),
            ("rwarp", ["cascade", "rxh", "rhy2"]),
        ];
        let mut got = WarpProbe::default();
        {
            let m = self.master()?;
            let check = &self.cfg.clients.check_email;
            let clients = m.clients()?;
            let Some(user) = clients
                .iter()
                .find(|c| c["email"] == *check && c.b("subId"))
            else {
                return Ok(got);
            };
            let s = m.settings()?;
            let tls = self.cfg.tls_for(&self.cfg.master);
            let outs = match self.parse_subscription(
                &m,
                &s,
                tls.own_domain().unwrap_or(&self.cfg.master.host),
                &user.s("subId"),
            ) {
                Ok(o) => o,
                Err(e) if is_panel_error(&e) => return Ok(got),
                Err(e) => return Err(e),
            };
            // The server's own WARP entry (master → server → Cloudflare); if that one is hidden from subscriptions, the entry
            // via the master → WARP tells the same about the server's WARP.
            let mut entry_at: HashMap<Spot, (String, String)> = HashMap::new();
            for (at, i) in self.spots(&m)? {
                let tag = i.s("tag");
                if let Some((kind, name)) = xc::inbound_kind(&tag) {
                    entry_at.insert(at, (kind.to_owned(), name.to_owned()));
                }
            }
            let mut found: IndexMap<String, HashMap<String, Vec<Entry>>> = IndexMap::new();
            for (n, o) in outs.into_iter().enumerate() {
                if let Some((kind, name)) = entry_at.get(&spot(&o)) {
                    found
                        .entry(name.clone())
                        .or_default()
                        .entry(kind.clone())
                        .or_default()
                        .push((proto(&o), n, o));
                }
            }
            for (name, kinds) in &found {
                // the server's own Reality entry; if the subscription has none (hidden), «via RU · XHTTP» reaches the server
                // through the same Reality entry, so it tells the same
                let own = ["direct", "xhttp", "rxh", "cascade"]
                    .iter()
                    .filter_map(|k| kinds.get(*k))
                    .flatten()
                    .find(|e| e.0 == "vless");
                if let Some((_, n, o)) = own {
                    got.reality
                        .insert(name.clone(), best(&m, o, format!("reality-probe-{n}"))?);
                }
            }
            for (name, kinds) in &found {
                for (way, base) in BASE {
                    let Some((proto, n, o)) = kinds.get(way).and_then(|v| v.first()) else {
                        continue;
                    };
                    if got.nodes.get(name).copied().flatten().is_some() {
                        continue;
                    }
                    let ms = best(&m, o, format!("warp-probe-{n}"))?;
                    got.nodes.insert(name.clone(), ms);
                    let Some(ms) = ms else { continue };
                    let mut plain: Vec<&Entry> = base
                        .iter()
                        .filter_map(|k| kinds.get(*k))
                        .flatten()
                        .collect();
                    plain.sort_by_key(|e| e.0 != *proto); // the same protocol first
                    if let Some((_, n, o)) = plain.first() {
                        if let Some(b) = best(&m, o, format!("warp-base-{n}"))? {
                            got.added.insert(name.clone(), (ms - b).max(0));
                        }
                    }
                }
            }
        }
        // The figure shown is the ping from each server to its Cloudflare entry point — the WARP leg itself, measured like
        // every other leg of the map and steady; the traffic difference above (noisier) only fills in where that ping does not
        // answer.
        let mut servers: Vec<NodeConfig> = self
            .cfg
            .nodes
            .iter()
            .filter(|n| got.nodes.contains_key(&n.name))
            .cloned()
            .collect();
        if got.nodes.contains_key(&self.cfg.master.name) {
            servers.push(self.cfg.local_node()); // the master's own WARP (master.warp / master.vpn)
        }
        got.added.extend(self.warp_pings(&servers));
        Ok(got)
    }

    /// Ping from each server to the Cloudflare entry point its WARP uses, ms, in parallel over SSH. Servers whose entry is
    /// not known yet or that get no ping reply are left out.
    fn warp_pings(&self, nodes: &[NodeConfig]) -> Vec<(String, i64)> {
        let me = self.clone();
        let one = move |node: NodeConfig| -> Option<(String, i64)> {
            let ep = me.state.get(&node.name, "warp_endpoint").s("endpoint");
            let ip = ep.rsplit_once(':').map_or(ep.as_str(), |x| x.0);
            if ip.is_empty() {
                return None;
            }
            // Cloudflare answers pings with spikes (1–30 ms on a 2 ms path): the median of ten, not the mean
            let script = format!(
                "ping -c 10 -i 0.2 -W 1 {} 2>/dev/null | grep -o 'time=[0-9.]*' | cut -d= -f2",
                sh(ip)
            );
            let out = me.ssh(&node).and_then(|s| s.ask_for(&script, 25)).ok()?; // no SSH or no ping: the difference stays
            let times: Vec<f64> = out
                .split_whitespace()
                .filter_map(|t| t.parse().ok())
                .collect();
            (times.len() >= 3)
                .then(|| Some((node.name, round_i(median(&times)?).max(0))))
                .flatten()
        };
        parallel(nodes, 30.0, one, |_| None)
            .into_iter()
            .flatten()
            .collect()
    }
}
