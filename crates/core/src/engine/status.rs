//! What the servers say right now, and the samples for the history.
use super::{parallel, Fleet, Master};
use crate::{
    history::{self, History, HEALTH_EVERY, TRAFFIC_EVERY},
    panel::is_panel_error,
    reconcile::flatten_nodes,
    util::{median, now, now_i, round_i, sh, Loose},
};
use anyhow::Result;
use indexmap::IndexMap;
use serde_json::{json, Map, Value};
use std::{collections::HashMap, sync::Arc};

#[derive(Debug, Clone, Default)]
pub struct NetworkStatus {
    pub nodes: Vec<Value>,
    pub inbounds: Vec<Value>,
    pub master: Value,
    /// `{"online": [email…], "lastOnline": {email: ms}}`, deduped across nodes.
    pub activity: Value,
    pub subscriptions: Option<IndexMap<String, String>>,
    /// Master → node, ms, measured on the master.
    pub rtts: HashMap<String, i64>,
}

/// Lines `<node> ping <avg ms>` or `<node> tcp <seconds> <seconds> …` → {node: ms}.
pub fn parse_master_rtts(out: &str) -> HashMap<String, i64> {
    let mut got = HashMap::new();
    for line in out.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        let [name, kind, values @ ..] = &parts[..] else {
            continue;
        };
        let plain = |v: &&&str| v.chars().all(|c| c.is_ascii_digit() || c == '.');
        let nums: Vec<f64> = values
            .iter()
            .filter(plain)
            .filter_map(|v| v.parse().ok())
            .filter(|v| *v > 0.0)
            .collect();
        if let (Some(first), Some(mid)) = (nums.first(), median(&nums)) {
            got.insert(
                (*name).to_owned(),
                if *kind == "ping" {
                    round_i(*first)
                } else {
                    round_i(mid * 1000.0)
                },
            );
        }
    }
    got
}

impl Fleet {
    /// Nodes and entries from the master. With `with_subscriptions`, the users' links too, in the same SSH session: the
    /// «Refresh» button then costs one connection to the master, not two.
    pub fn status(&self, with_subscriptions: bool) -> Result<NetworkStatus> {
        let m = Arc::new(self.master()?);
        // RU → servers ping runs on the master meanwhile, over another channel of the same SSH connection
        let (me, panel) = (self.clone(), m.clone());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(me.master_rtts(&panel)));
        let on: Vec<Value> = m
            .nodes()?
            .into_iter()
            .filter(|n| n.get("enable").is_none_or(crate::util::truthy))
            .collect();
        let panel = m.clone();
        // refresh, do not show a stale heartbeat; an offline node must not hold the rest
        parallel(
            &on,
            10.0,
            move |n: Value| panel.probe_node(n.i("id")).is_ok(),
            |_| false,
        );
        let mut s = NetworkStatus {
            nodes: m.nodes()?,
            inbounds: m.inbounds()?,
            ..NetworkStatus::default()
        };
        let quiet = |r: Result<Value>, empty: Value| match r {
            Ok(v) if v.is_null() => Ok(empty),
            Err(e) if is_panel_error(&e) => Ok(empty),
            other => other,
        };
        s.master = quiet(m.status(), json!({}))?;
        // who is connected right now and when everyone was last seen
        let mut online = quiet(m.post("/clients/onlines"), json!([]))?.strs_of();
        online.sort();
        let last = quiet(m.post("/clients/lastOnline"), json!({}))?;
        s.activity = json!({"online": online, "lastOnline": last});
        if with_subscriptions {
            s.subscriptions = Some(self.subscriptions_on(&m)?);
        }
        s.rtts = rx
            .recv_timeout(std::time::Duration::from_secs(35))
            .unwrap_or_default();
        Ok(s)
    }

    /// RU master → each foreign server, ms, measured on the master over the SSH connection already open: ping (average of
    /// four), or the time to open a TCP connection for a server that ignores pings. The panel's own node latency is the time
    /// of an HTTP call to the node's panel, well above the network delay and jumpy.
    fn master_rtts(&self, m: &Master) -> HashMap<String, i64> {
        let Some(ssh) = m.ssh() else {
            return HashMap::new();
        };
        let mut lines = vec![];
        for n in &self.cfg.nodes {
            let d = self.cfg.direct_for(n, None);
            let port = if d.enabled {
                d.port.unwrap_or(443)
            } else {
                self.cfg.ssh_for(n).port()
            };
            let (name, host) = (sh(&n.name), sh(&n.host));
            lines.push(format!(
                "( p=$(ping -c 4 -i 0.2 -W 1 -q {host} 2>/dev/null | awk -F/ '/^(rtt|round-trip)/{{print $5}}'); \
                 if [ -n \"$p\" ]; then echo {name} ping $p; else echo {name} tcp $(for i in 1 2 3; do \
                 curl -s -o /dev/null -m 2 -w '%{{time_connect}} ' telnet://{host}:{port} </dev/null; done); fi ) &"
            ));
        }
        lines.push("wait".into());
        // a figure for the map: never fail the status over it
        ssh.ask_for(&lines.join("\n"), 30)
            .map(|out| parse_master_rtts(&out))
            .unwrap_or_default()
    }
}

trait Texts {
    fn strs_of(&self) -> Vec<String>;
}

impl Texts for Value {
    fn strs_of(&self) -> Vec<String> {
        self.as_array()
            .into_iter()
            .flatten()
            .map(crate::util::to_s)
            .collect()
    }
}

/// Take whatever samples are due. Returns what was recorded: `health`, `warp`, `traffic`, `reality-dead:<server>`,
/// `warp-dead:<server>`.
pub fn record(fleet: &Fleet, hist: &History) -> Result<Vec<String>> {
    let t = now();
    let due = |kind: &str, every: i64| t - hist.last(kind) >= every as f64 - 5.0;
    let mut done = vec![];
    // WARP on its own clock: due as soon as there is no check from the last 5 minutes — right after the app starts too, not
    // at the next health sample
    let (health, traffic, warp) = (
        due("health", HEALTH_EVERY),
        due("traffic", TRAFFIC_EVERY),
        due("warp", HEALTH_EVERY),
    );
    if health {
        let s = fleet.status(false)?;
        let mut row = history::health_sample(&s.nodes, &s.master);
        // the network delay measured on the master (ping), where it has one: the panel's figure is an HTTP call
        let mut unseen = vec![];
        let mut delays = Map::new();
        for (name, v) in row["n"].as_object().into_iter().flatten() {
            let ping = s.rtts.get(name);
            if !v.is_null() && ping.is_none() {
                unseen.push(name.clone());
            }
            delays.insert(
                name.clone(),
                if v.is_null() {
                    Value::Null
                } else {
                    ping.map_or(v.clone(), |p| json!(p))
                },
            );
        }
        row["n"] = Value::Object(delays);
        // the master is up and the node answers its panel, but the master's ping does not reach it: the way via RU is broken
        // (the map shows how long, see down_since)
        if !s.rtts.is_empty() && !unseen.is_empty() {
            unseen.sort();
            row["rd"] = json!(unseen);
        }
        hist.add("health", &row)?;
        done.push("health".into());
    }
    if warp {
        done.extend(record_warp(fleet, hist).unwrap_or_default()); // a gap in the WARP history, not in the rest
    }
    if traffic {
        let m = fleet.master()?;
        let names: HashMap<i64, String> = flatten_nodes(&m.nodes()?)
            .iter()
            .map(|n| (n.i("id"), n.s("name")))
            .collect();
        let row = history::traffic_sample(
            &m.clients_with_traffic()?,
            &m.inbounds()?,
            &names,
            &fleet.cfg.clients.service_emails(),
        );
        hist.add("traffic", &row)?;
        done.push("traffic".into());
    }
    Ok(done)
}

/// Does WARP carry traffic on each server, and what it adds.
fn record_warp(fleet: &Fleet, hist: &History) -> Result<Vec<String>> {
    let last = hist.last_warp().unwrap_or_default();
    let probe = fleet.probe_warp()?;
    hist.add(
        "warp",
        &json!({"t": now_i(), "w": probe.nodes, "wa": probe.added, "r": probe.reality}),
    )?;
    let mut done = vec!["warp".to_owned()];
    let failed_before = |was: &Value, name: &str| was.get(name).is_some_and(Value::is_null);
    // Reality failed twice in a row on a server: the caller may switch its masking site (heal_reality)
    let dead: Vec<&String> = probe
        .reality
        .iter()
        .filter(|(n, ms)| ms.is_none() && failed_before(&last.reality, n))
        .map(|x| x.0)
        .collect();
    done.extend(dead.iter().map(|n| format!("reality-dead:{n}")));
    // WARP failed twice in a row on a server that is otherwise fine: the caller may re-pick its entry (fix_warp)
    let warp = probe
        .nodes
        .iter()
        .filter(|(n, ms)| ms.is_none() && failed_before(&last.nodes, n) && !dead.contains(n));
    done.extend(warp.map(|(n, _)| format!("warp-dead:{n}")));
    Ok(done)
}
