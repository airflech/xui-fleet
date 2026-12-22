//! History of the network, kept on this computer: route health every 5 minutes, traffic counters every hour.
//!
//! Samples are taken by the running app, so the history has gaps while it is closed — the page says so. Health is measured
//! from the main server (wherever it is): latency master → node.
//!
//! Files, one folder per profile (keyed by its fleet.yaml path):
//! - `health.jsonl`   `{"t": epoch, "n": {node: latency_ms | null (down)}, "m": 1 | 0 (master Xray running)}`
//! - `warp.jsonl`     `{"t": epoch, "w": {node: ms | null}, "wa": {node: ms}}`: real traffic through the node's WARP from the
//!   master, and what WARP adds
//! - `traffic.jsonl`  `{"t": epoch, "u": {user: bytes total}, "r": {node: {"ru": bytes via RU, "d": bytes direct}}}`
//!
//! Counters are cumulative (as 3x-ui keeps them); per-day amounts are the differences between samples, and a counter that
//! went down (reset in the panel) counts from zero.
use crate::{
    engine::WarpProbe,
    profiles::app_dir,
    pyjson,
    util::{local, now, now_i, Loose},
    xrayconf as xc,
};
use anyhow::Result;
use indexmap::IndexMap;
use serde_json::{json, Map, Value};
use sha1::{Digest, Sha1};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs,
    io::Write,
    path::{Path, PathBuf},
};

pub const HEALTH_EVERY: i64 = 300;
pub const TRAFFIC_EVERY: i64 = 3600;
const KEEP_HEALTH_DAYS: i64 = 14;
const KEEP_TRAFFIC_DAYS: i64 = 120;
const DAY: f64 = 86400.0;
/// On the master, owned by a node: traffic RU → node.
const CASCADE_KINDS: [&str; 4] = ["cascade", "rhy2", "rxh", "rwarp"];
/// On the node itself.
const DIRECT_KINDS: [&str; 4] = ["direct", "xhttp", "hy2", "warp"];

/// The absolute path with links resolved, as Python's `Path.resolve()` spells it.
fn resolved(path: &Path) -> PathBuf {
    let real = |p: &Path| {
        let full = fs::canonicalize(p).ok()?;
        let text = full.to_string_lossy().into_owned();
        Some(
            match text
                .strip_prefix(r"\\?\")
                .filter(|t| !t.starts_with("UNC\\"))
            {
                Some(plain) => PathBuf::from(plain),
                None => full,
            },
        )
    };
    real(path)
        .or_else(|| {
            Some(
                real(
                    path.parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or(Path::new(".")),
                )?
                .join(path.file_name()?),
            )
        })
        .unwrap_or_else(|| std::path::absolute(path).unwrap_or_else(|_| path.to_owned()))
}

pub fn folder(config: &Path) -> PathBuf {
    let key = hex::encode(Sha1::digest(resolved(config).to_string_lossy().as_bytes()));
    app_dir().join("history").join(&key[..12])
}

fn append(path: &Path, row: &Value) -> Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    Ok(f.write_all(format!("{}\n", pyjson::compact(row)).as_bytes())?)
}

/// Rows not older than `since`; a line cut by a crash is skipped.
fn read(path: &Path, since: f64) -> Vec<Value> {
    let text = fs::read(path).unwrap_or_default();
    let rows = text
        .split(|b| *b == b'\n')
        .filter_map(|l| serde_json::from_slice::<Value>(l).ok());
    rows.filter(|r| r.is_object() && r.f("t") >= since)
        .collect()
}

/// Drop old lines about once a day: only when the oldest line is a day past the limit, so the file is rewritten once a day,
/// not on every sample once it holds a full period.
fn prune(path: &Path, keep_days: i64) -> Result<()> {
    let keep = keep_days as f64 * DAY;
    let rows = read(path, 0.0);
    if rows.first().is_none_or(|r| r.f("t") >= now() - keep - DAY) {
        return Ok(());
    }
    let since = now() - keep;
    let kept: String = rows
        .iter()
        .filter(|r| r.f("t") >= since)
        .map(|r| pyjson::compact(r) + "\n")
        .collect();
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, kept)?;
    Ok(fs::rename(&tmp, path)?)
}

// ---------------------------------------------------------------- taking samples
/// From the panel's own node probes (what the page shows live). The probe only says the node's panel answers; a route also
/// needs Xray running there, so a node with an Xray error counts as down.
pub fn health_sample(nodes: &[Value], master_status: &Value) -> Value {
    let mut n = Map::new();
    for node in nodes.iter().filter(|n| !n.has("enable") || n.b("enable")) {
        let ok = node["status"] == "online" && !node.b("xrayError");
        n.insert(
            node.s("name"),
            if ok {
                json!(node.i("latencyMs"))
            } else {
                Value::Null
            },
        );
    }
    json!({"t": now_i(), "n": n, "m": i32::from(master_status["xray"]["state"] == "running")})
}

pub fn traffic_sample(
    clients: &[Value],
    inbounds: &[Value],
    node_names: &HashMap<i64, String>,
    hidden: &HashSet<String>,
) -> Value {
    let mut users = Map::new();
    for c in clients {
        let email = c.s("email");
        if !email.is_empty() && !hidden.contains(&email) {
            users.insert(email, json!(c["traffic"].i("up") + c["traffic"].i("down")));
        }
    }
    let mut routes: IndexMap<String, [i64; 3]> = IndexMap::new(); // ru, d, rb
    for i in inbounds {
        let tag = i.s("tag");
        let Some((kind, name)) = xc::inbound_kind(&tag) else {
            continue;
        };
        let total = i.i("up") + i.i("down");
        if CASCADE_KINDS.contains(&kind) && !i.b("nodeId") {
            let r = routes.entry(name.to_owned()).or_default();
            r[0] += total;
            if kind != "rwarp" {
                r[2] += total; // this part reaches the node through its own entries (the bridge), see traffic()
            }
        } else if DIRECT_KINDS.contains(&kind) && i.b("nodeId") {
            routes
                .entry(
                    node_names
                        .get(&i.i("nodeId"))
                        .map_or(name, String::as_str)
                        .to_owned(),
                )
                .or_default()[1] += total;
        }
    }
    let routes: Map<String, Value> = routes
        .into_iter()
        .map(|(k, r)| (k, json!({"ru": r[0], "d": r[1], "rb": r[2]})))
        .collect();
    json!({"t": now_i(), "u": users, "r": routes})
}

/// The latest WARP check.
#[derive(Debug, Clone, Default)]
pub struct WarpCheck {
    pub at: Value,
    pub nodes: Value,
    pub added: Value,
    pub reality: Value,
}

fn round2(x: f64) -> f64 {
    (x * 100.0).round() / 100.0
}

/// (uptime %, median, 95th) of a series where `None` is a failure.
fn figures(seen: &[Option<i64>]) -> Value {
    let mut lat: Vec<i64> = seen.iter().flatten().copied().collect();
    lat.sort_unstable();
    let p95 = ((lat.len() as f64 * 0.95) as usize).min(lat.len().saturating_sub(1));
    json!({"uptime": round2(100.0 * lat.len() as f64 / seen.len() as f64), "median": lat.get(lat.len() / 2), "p95": lat.get(p95)})
}

fn names_of(rows: &[Value], key: &str) -> BTreeSet<String> {
    rows.iter()
        .filter_map(|r| r[key].as_object())
        .flat_map(|m| m.keys().cloned())
        .collect()
}

fn ms(v: &Value) -> Option<i64> {
    (!v.is_null()).then(|| crate::util::to_i(v))
}

#[derive(Debug, Clone)]
pub struct History {
    dir: PathBuf,
}

impl History {
    pub fn new(config: &Path) -> Self {
        Self {
            dir: folder(config),
        }
    }

    fn file(&self, kind: &str) -> PathBuf {
        self.dir.join(format!("{kind}.jsonl"))
    }

    /// `kind`: health, warp or traffic.
    pub fn add(&self, kind: &str, row: &Value) -> Result<()> {
        append(&self.file(kind), row)?;
        prune(
            &self.file(kind),
            if kind == "traffic" {
                KEEP_TRAFFIC_DAYS
            } else {
                KEEP_HEALTH_DAYS
            },
        )
    }

    /// When the last sample was taken, 0 if long ago.
    pub fn last(&self, kind: &str) -> f64 {
        read(&self.file(kind), now() - 2.0 * DAY)
            .last()
            .map_or(0.0, |r| r.f("t"))
    }

    pub fn add_warp(&self, probe: &WarpProbe) -> Result<()> {
        self.add(
            "warp",
            &json!({"t": now_i(), "w": probe.nodes, "wa": probe.added, "r": probe.reality}),
        )
    }

    /// The latest WARP check if it is recent. Checks live in warp.jsonl; older versions wrote them into health rows.
    pub fn last_warp(&self) -> Option<WarpCheck> {
        let since = now() - 3.0 * HEALTH_EVERY as f64;
        let mut rows = read(&self.file("warp"), since);
        rows.extend(
            read(&self.file("health"), since)
                .into_iter()
                .filter(|r| r.has("w")),
        );
        let mut best: Option<Value> = None;
        for r in rows {
            if best.as_ref().is_none_or(|b| r.f("t") > b.f("t")) {
                best = Some(r);
            }
        }
        let row = best?;
        let part = |k: &str| if row.b(k) { row[k].clone() } else { json!({}) };
        Some(WarpCheck {
            at: row["t"].clone(),
            nodes: part("w"),
            added: part("wa"),
            reality: part("r"),
        })
    }

    pub fn forget(&self) {
        for kind in ["health", "warp", "traffic"] {
            let _ = fs::remove_file(self.file(kind));
        }
    }

    // ------------------------------------------------------------ reading for the page
    /// Per node: latency series (null = route down), uptime % and median / 95th latency over the period. Long periods are
    /// thinned to about `points` per node, keeping the worst sample of each bucket.
    pub fn health(&self, hours: i64, points: usize) -> Value {
        let since = now() - hours as f64 * 3600.0;
        let rows = read(&self.file("health"), since);
        let step = (rows.len() / points).max(1);
        let mut nodes = Map::new();
        for name in names_of(&rows, "n") {
            let seen: Vec<(&Value, Option<i64>)> = rows
                .iter()
                .filter_map(|r| Some((&r["t"], ms(r["n"].get(&name)?))))
                .collect();
            let series: Vec<Value> = seen
                .chunks(step)
                .map(|c| {
                    let worst = c
                        .iter()
                        .map(|s| s.1)
                        .collect::<Option<Vec<_>>>()
                        .and_then(|v| v.into_iter().max());
                    json!([c.last().map(|s| s.0), worst])
                })
                .collect();
            let mut row = json!({"points": series});
            for (k, v) in figures(&seen.iter().map(|s| s.1).collect::<Vec<_>>())
                .as_object()
                .into_iter()
                .flatten()
            {
                row[k] = v.clone();
            }
            nodes.insert(name, row);
        }
        // WARP on each server (real traffic from the master every 5 minutes): the least steady way
        let checks = read(&self.file("warp"), since);
        let mut warp = Map::new();
        for name in names_of(&checks, "w") {
            let seen: Vec<Option<i64>> = checks
                .iter()
                .filter_map(|r| r["w"].get(&name).map(ms))
                .collect();
            warp.insert(name, figures(&seen));
        }
        let up: i64 = rows
            .iter()
            .map(|r| if r.has("m") { r.i("m") } else { 1 })
            .sum();
        let master = (!rows.is_empty()).then(|| round2(100.0 * up as f64 / rows.len() as f64));
        json!({"nodes": nodes, "warp": warp, "master": master, "from": rows.first().map(|r| &r["t"]), "samples": rows.len(), "every": HEALTH_EVERY})
    }

    /// What is down at the latest sample and since when (the first sample of the current failure): `{"node:<name>": t}` — the
    /// server itself, `{"ru:<name>": t}` — the master does not reach it, `{"master": t}`.
    pub fn down_since(&self, hours: i64) -> BTreeMap<String, i64> {
        let mut since: BTreeMap<String, i64> = BTreeMap::new();
        for r in read(&self.file("health"), now() - hours as f64 * 3600.0) {
            let mut down: BTreeSet<String> = r["n"]
                .as_object()
                .into_iter()
                .flatten()
                .filter(|(_, v)| v.is_null())
                .map(|(k, _)| format!("node:{k}"))
                .collect();
            down.extend(r.strs("rd").iter().map(|k| format!("ru:{k}")));
            if r.has("m") && r.i("m") == 0 {
                down.insert("master".into());
            }
            since.retain(|k, _| down.contains(k));
            for k in down {
                since.entry(k).or_insert(r.i("t"));
            }
        }
        since
    }

    /// Per day (local dates): bytes of every user and of every route (via RU / direct).
    pub fn traffic(&self, days: i64) -> Value {
        type Days = HashMap<String, i64>;
        let rows = read(&self.file("traffic"), now() - (days + 1) as f64 * DAY);
        let mut keys: Vec<String> = vec![];
        let mut users: IndexMap<String, Days> = IndexMap::new();
        let mut routes: IndexMap<String, [Days; 2]> = IndexMap::new(); // via RU, direct
        let grown = |now: i64, was: i64| if now >= was { now - was } else { now };
        for pair in rows.windows(2) {
            let (prev, cur) = (&pair[0], &pair[1]);
            let day = local(cur.f("t"), "%Y-%m-%d");
            if !keys.contains(&day) {
                keys.push(day.clone());
            }
            for (email, _) in cur["u"].as_object().into_iter().flatten() {
                // one that appeared in this sample: its earlier traffic is not "today's"
                if prev["u"].has(email) {
                    *users
                        .entry(email.clone())
                        .or_default()
                        .entry(day.clone())
                        .or_default() += grown(cur["u"].i(email), prev["u"].i(email));
                }
            }
            for (node, r) in cur["r"].as_object().into_iter().flatten() {
                let Some(p) = prev["r"].get(node) else {
                    continue;
                };
                let delta = |k: &str| grown(r.i(k), p.i(k));
                // Traffic via RU goes on to the node through the node's own entries (the bridge client), so the node counts it
                // once more: what is really direct is the rest. Older samples have no "rb" (the part without RU → WARP, which
                // uses a hidden entry of its own): all of "ru" then.
                let bridge = if r.has("rb") && p.has("rb") {
                    delta("rb")
                } else {
                    delta("ru")
                };
                let to = routes.entry(node.clone()).or_default();
                *to[0].entry(day.clone()).or_default() += delta("ru");
                *to[1].entry(day.clone()).or_default() += (delta("d") - bridge).max(0);
            }
        }
        let cutoff = local(now() - (days - 1) as f64 * DAY, "%Y-%m-%d");
        keys.retain(|d| *d >= cutoff);
        let line = |v: &Days| {
            keys.iter()
                .map(|d| v.get(d).copied().unwrap_or(0))
                .collect::<Vec<_>>()
        };
        let users: Map<String, Value> = users
            .iter()
            .map(|(k, v)| (k.clone(), json!(line(v))))
            .collect();
        let routes: Map<String, Value> = routes
            .iter()
            .map(|(k, v)| (k.clone(), json!({"ru": line(&v[0]), "d": line(&v[1])})))
            .collect();
        json!({"days": keys, "users": users, "routes": routes, "from": rows.first().map(|r| &r["t"]), "every": TRAFFIC_EVERY})
    }
}
