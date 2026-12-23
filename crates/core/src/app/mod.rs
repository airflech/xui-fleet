//! The application behind its window: the same engine as the command line, answering the page's requests.
mod api;
pub mod job;
mod loops;
pub mod reach;
pub mod updates;

use crate::{
    config::{self, FleetConfig, Server},
    engine::{Fleet, RemoveMaster},
    geo,
    history::{self, History},
    pool,
    profiles::{app_dir, Profiles},
    reconcile::Report,
    ssh::Connect,
    state::State,
    sync::Sync,
    util::{cut, no_log, now, round_i, squeeze, Log, Loose},
    xrayconf as xc, VERSION,
};
use anyhow::{bail, Result};
use job::Job;
use serde_json::{json, Map, Value};
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError},
    time::{Duration, Instant},
};

/// Puts a downloaded version in place and restarts the program.
pub type Install = Box<dyn FnOnce() -> Result<()> + Send>;

/// What only a program with a window can do.
pub trait Desktop: Send + std::marker::Sync {
    /// Show a folder or a web page with the system's own program.
    fn open(&self, target: &str) -> Result<()>;
    /// Ask where to save a file; `None` — the person changed their mind.
    fn save_as(&self, name: &str) -> Result<Option<PathBuf>>;
    /// Download a version and check its signature.
    fn download(&self, version: &str, log: &Log) -> Result<Install>;
    /// Nobody is looking at the window now: a good moment to restart.
    fn unattended(&self) -> bool;
}

pub struct App {
    profiles: Profiles,
    /// Held while the background sync works with a profile's files, and while a profile is switched or deleted.
    data_lock: Mutex<()>,
    pub job: Job,
    connect: Connect,
    /// The same for the page and the background checks: several reads in a row share one connection.
    reads: Connect,
    desktop: Box<dyn Desktop>,
    /// Legs seen down by the page's own checks (this computer → a server, RU → a server), since when: the map says how long a
    /// route has been broken; history (every 5 minutes) knows longer failures.
    seen_down: Mutex<HashMap<String, f64>>,
}

/// A line for the program's own log file.
pub fn note(text: &str) {
    use std::io::Write;
    let path = app_dir().join("xui-fleet.log");
    if fs::metadata(&path).is_ok_and(|m| m.len() > 1_000_000) {
        let _ = fs::rename(&path, path.with_extension("old.log"));
    }
    let _ = fs::create_dir_all(app_dir());
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(
            f,
            "{} {text}",
            crate::util::local(now(), "%Y-%m-%d %H:%M:%S")
        );
    }
}

impl App {
    /// `base` — fleet.yaml of the default profile; the others live in `profiles/<id>/` next to it.
    pub fn new(base: &Path, connect: Connect, desktop: Box<dyn Desktop>) -> Arc<Self> {
        Arc::new(Self {
            profiles: Profiles::new(base),
            data_lock: Mutex::default(),
            job: Job::load(),
            reads: pool::keep(connect.clone()),
            connect,
            desktop,
            seen_down: Mutex::default(),
        })
    }

    /// fleet.yaml of the active profile.
    pub fn path(&self) -> PathBuf {
        self.profiles.active_config()
    }

    fn scope(&self) -> String {
        self.path().display().to_string()
    }

    fn sync(&self) -> Sync {
        Sync::open(&self.path(), self.connect.clone())
    }

    fn hold_data(&self, wait: Duration) -> Option<MutexGuard<'_, ()>> {
        let until = Instant::now() + wait;
        loop {
            match self.data_lock.try_lock() {
                Ok(g) => return Some(g),
                Err(TryLockError::Poisoned(p)) => return Some(p.into_inner()),
                Err(TryLockError::WouldBlock) if Instant::now() >= until => return None,
                Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(100)),
            }
        }
    }

    pub fn fleet(&self, log: &Log) -> Result<Fleet> {
        self.open_fleet(log, &self.connect)
    }

    fn open_fleet(&self, log: &Log, connect: &Connect) -> Result<Fleet> {
        let mut fleet = Fleet::open(&self.path(), log.clone(), connect.clone())?;
        if self.job.running() {
            fleet.purpose = self.job.title(); // e.g. "Название сервера de-fra-2" becomes the backup's reason
        }
        Ok(fleet)
    }

    fn quiet_fleet(&self) -> Result<Fleet> {
        self.open_fleet(&no_log(), &self.reads)
    }

    fn state(&self) -> Result<State> {
        State::open(&crate::appbackup::state_path(&self.path()))
    }

    // ---- profiles -------------------------------------------------------
    fn profile_view(&self) -> Map<String, Value> {
        let items = self.profiles.list();
        let active = items
            .iter()
            .find(|p| p.b("active"))
            .or(items.first())
            .cloned()
            .unwrap_or_default();
        [
            ("profiles".to_owned(), json!(items)),
            ("profile".to_owned(), active),
        ]
        .into_iter()
        .collect()
    }

    /// Switch, create, rename or delete a profile. Never while an operation runs or sync is busy.
    fn profile_change(&self, action: &str, body: &Value) -> Result<Value> {
        if self.job.running() {
            bail!("дождитесь окончания текущей операции");
        }
        let Some(_held) = self.hold_data(Duration::from_secs(30)) else {
            bail!("идёт синхронизация данных — повторите через минуту")
        };
        let id = || api::required(body, "id");
        match action {
            "switch" => self.profiles.switch(&id()?)?,
            "create" => drop(self.profiles.create(&body.s("name"))?),
            "rename" => self.profiles.rename(&id()?, &body.s("name"))?,
            "remove" => {
                let id = id()?;
                let Some(item) = self.profiles.list().into_iter().find(|p| p["id"] == id) else {
                    bail!("такого профиля нет")
                };
                // The name typed by hand, as in GitHub's "delete repository": a click alone never wipes data.
                if squeeze(&body.s("confirm")).to_lowercase() != item.s("name").to_lowercase() {
                    bail!("для подтверждения введите название профиля точно");
                }
                let gone = self.profiles.config_path(&id);
                History::new(&gone).forget();
                self.profiles.remove(&id)?;
                Job::forget(Some(&gone.display().to_string()));
            }
            "wipe" => {
                if body.s("confirm").trim().to_lowercase() != "стереть" {
                    bail!("для подтверждения введите слово «стереть»");
                }
                self.profiles.wipe_all()?;
                Job::forget(None);
                let _ = fs::remove_dir_all(app_dir().join("history"));
                for log in ["xui-fleet.log", "xui-fleet.old.log"] {
                    let _ = fs::remove_file(app_dir().join(log));
                }
            }
            _ => bail!("неизвестная команда"),
        }
        if action != "rename" {
            self.job.clear(action == "wipe");
        }
        let mut out = self.profile_view();
        out.insert("ok".into(), json!(true));
        Ok(Value::Object(out))
    }

    // ---- read -----------------------------------------------------------
    fn version(&self) -> Value {
        let st = updates::Settings::load();
        let meta = self.sync().meta;
        let err = if self.path().exists() {
            meta.s("error")
        } else {
            String::new()
        };
        // `data` changes when a newer version of the data arrived from another computer
        json!({"app": VERSION, "data": meta.s("pulled_at"), "available": st.offer(), "autoUpdate": st.auto,
               "syncWaits": err.contains("обновлени") && err.contains("версией")})
    }

    fn overview(&self) -> Result<Value> {
        let mut out = Map::new();
        out.insert("configured".into(), json!(self.path().exists()));
        out.insert("job".into(), self.job.view());
        out.insert("app".into(), json!(VERSION));
        out.extend(self.profile_view());
        if self.path().exists() {
            out.extend(network(&self.quiet_fleet()?));
        }
        Ok(Value::Object(out))
    }

    /// Live node health and subscriptions straight from the master panel.
    fn live(&self) -> Result<Value> {
        if self.job.running() {
            return Ok(json!({"busy": true}));
        }
        let fleet = self.quiet_fleet()?;
        let cfg = &fleet.cfg;
        if !fleet.master_ready() {
            return Ok(json!({"ready": false}));
        }
        // This computer → servers is measured here meanwhile (it does not need the master)
        let (status, mut rtt) = std::thread::scope(|s| {
            let rtt = s.spawn(|| reach::route_rtts(cfg));
            (fleet.status(true), rtt.join().unwrap_or_default())
        });
        let s = status?;
        rtt["fromMaster"] = json!(s.rtts);
        let port_of = |tag: String| {
            s.inbounds
                .iter()
                .rfind(|i| i["tag"] == tag)
                .map(|i| i["port"].clone())
        };
        let row = |n: &Value| {
            let error = Some(n.s("lastError"))
                .filter(|e| !e.is_empty())
                .unwrap_or_else(|| n.s("xrayError"));
            let row = json!({
                "status": n["status"], "latency": n.i("latencyMs"), "panel": n.s("panelVersion"), "xray": n.s("xrayVersion"),
                "cpu": round_i(n.f("cpuPct")), "mem": round_i(n.f("memPct")), "clients": n.i("clientCount"), "online": n.i("onlineCount"),
                "cascadePort": port_of(xc::tag("cascade", &n.s("name"))), "error": cut(&error, 200),
            });
            (n.s("name"), row)
        };
        let rows: Map<String, Value> = s.nodes.iter().map(row).collect();
        let ms = &s.master;
        let pct = |k: &str| {
            Some(&ms[k])
                .filter(|d| d.b("total"))
                .map(|d| round_i(100.0 * d.f("current") / d.f("total")))
        };
        let master = json!({
            "xray": ms["xray"].s("state"), "xrayError": cut(&ms["xray"].s("errorMsg"), 200), "cpu": ms["cpu"].as_f64().map(round_i),
            "mem": pct("mem"), "disk": pct("disk"), "uptime": ms["uptime"], "panel": ms.s("panelVersion"), "ip": ms["publicIP"].s("ipv4"),
        });
        let users = s.subscriptions.unwrap_or_default();
        let hist = fleet.history();
        let domains = reach::domains(&cfg.tls_for(&cfg.master), &users);
        Ok(json!({
            "ready": true, "downSince": self.down_since(&rtt, &rows, &master, &hist), "warp": hist.last_warp().map_or(json!({}), |w| w.view()), "rtt": rtt,
            "routes": reach::real_routes(&cfg.master.name, &s.nodes, &s.inbounds), "nodes": rows, "users": users, "master": master,
            "online": s.activity["online"], "lastOnline": s.activity["lastOnline"], "domains": domains,
        }))
    }

    /// Since when each broken leg of the map is down: `{"master" | "node:<n>" | "ru:<n>" | "direct:<n>": epoch}`.
    ///
    /// The 5-minute history knows failures that began while the page was closed; what it has not sampled yet, and this
    /// computer's own reach (measured only here), comes from what this program saw.
    fn down_since(
        &self,
        rtt: &Value,
        nodes: &Map<String, Value>,
        master: &Value,
        hist: &History,
    ) -> Value {
        let mut down = vec![];
        let vpn = rtt.b("vpn");
        if (master.b("xray") && master["xray"] != "running") || (!vpn && rtt["master"].is_null()) {
            down.push("master".to_owned());
        }
        for (name, n) in nodes {
            if n["status"] != "online" {
                down.push(format!("node:{name}"));
                continue;
            }
            if rtt.b("fromMaster") && rtt["fromMaster"].get(name).is_none() {
                down.push(format!("ru:{name}"));
            }
            if !vpn && rtt["nodes"][name].is_null() {
                down.push(format!("direct:{name}"));
            }
        }
        let known = hist.down_since(72);
        let mut seen = self
            .seen_down
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        seen.retain(|k, _| down.contains(k));
        let since = |k: String| {
            let here = *seen.entry(k.clone()).or_insert_with(now) as i64;
            let at = known.get(&k).map_or(here, |t| here.min(*t));
            (k, json!(at))
        };
        Value::Object(down.into_iter().map(since).collect())
    }

    // ---- write ----------------------------------------------------------
    /// The first run: fleet.yaml with the master.
    fn setup(&self, body: &Value) -> Result<()> {
        let path = self.path();
        if path.exists() {
            bail!("сеть уже настроена");
        }
        let role = body.s("role"); // gateway: entry to the nodes | vpn: the server itself | both
        let gateway = role.is_empty() || role == "gateway";
        let mut master = json!({"name": api::required(body, "name")?, "host": api::required(body, "host")?, "vpn": !gateway, "cascades": role != "vpn"});
        if body.b("label") || gateway {
            master["label"] = json!(if body.b("label") {
                body.s("label")
            } else {
                "RU".into()
            });
        }
        master["tls"] = json!({"mode": if body.b("tls") { body.s("tls") } else { "ip".into() }});
        if master["tls"]["mode"] == "domain" {
            master["tls"]["domain"] = json!(api::required(body, "domain")?);
        }
        let password = api::login(body, &mut master, "введите пароль SSH")?;
        let mut doc = json!({"version": 1, "panel": {"version": config::PanelConfig::default().version}, "master": master, "nodes": [], "users": []});
        if body.b("user") {
            doc["users"] = json!([{"name": body["user"]}]);
        }
        FleetConfig::from_value(&doc)?;
        config::save_doc(&path, &doc)?;
        if let Some(p) = password {
            self.state()?
                .update(&master.s("name"), json!({"ssh_password": p}))?;
        }
        Ok(())
    }

    fn add_node(&self, body: &Value) -> Result<String> {
        let name = api::required(body, "name")?;
        let mut entry = json!({"name": name, "host": api::required(body, "host")?});
        if body.b("label") {
            entry["label"] = body["label"].clone();
        }
        if body.b("flag") && body["flag"] != "auto" {
            entry["flag"] = body["flag"].clone();
        }
        let password = api::login(body, &mut entry, "введите пароль SSH")?;
        if body.b("port") {
            entry["direct"] = json!({"port": api::whole(&body["port"], "port")?});
        }
        if body.b("noDirect") {
            entry["direct"]["enabled"] = json!(false);
        }
        if body.b("noCascade") {
            entry["cascade"] = json!({"enabled": false});
        }
        if body.b("panelAddress") {
            entry["panel_address"] = body["panelAddress"].clone();
        }
        if body.b("private") {
            entry["allow_private_address"] = json!(true);
        }
        config::append_node(&self.path(), entry)?;
        if let Some(p) = password {
            self.state()?.update(&name, json!({"ssh_password": p}))?;
        }
        Ok(name)
    }

    /// Change host/SSH login of a server. Returns the node name, or None for the master.
    fn set_access(&self, body: &Value) -> Result<Option<String>> {
        let (name, host) = (api::required(body, "name")?, api::required(body, "host")?);
        let fleet = self.quiet_fleet()?;
        let is_master = fleet.cfg.master.name == name;
        let old = if is_master {
            fleet.cfg.master.host.clone()
        } else {
            fleet.cfg.node(&name)?.host.clone()
        };
        let (ssh, password) = api::ssh_fields(body)?;
        let state = self.state()?;
        if !ssh.b("key") && password.is_none() && state.text(&name, "ssh_password").is_none() {
            bail!("введите пароль");
        }
        let by_key = ssh.b("key");
        config::update_server_access(&self.path(), &name, &host, ssh)?;
        if by_key {
            state.drop_key(&name, "ssh_password")?;
        } else if let Some(p) = password {
            state.update(&name, json!({"ssh_password": p}))?;
        }
        if host != old {
            state.drop_key(&name, "ssh_host_key")?; // a different machine has a different key
        }
        Ok((!is_master).then_some(name))
    }

    /// Delete the master: the whole network of this profile. The profile then shows the first-run screen.
    fn remove_master(&self, how: RemoveMaster, log: &Log) -> Result<Report> {
        let report = self.fleet(log)?.remove_master(how)?;
        let _held = self.hold_data(Duration::from_secs(120)); // the background sync must not bring the settings back
        self.profiles.forget_network(&self.profiles.active_id())?;
        log(
            "настройки сети и доступы стёрты с этого компьютера, бэкапы главного сервера сохранены"
                .into(),
        );
        Ok(report)
    }

    /// A message to the administrator in Telegram; when it is unreachable, the log and the history still have it.
    fn tell(&self, text: &str) {
        if let Err(e) = self
            .quiet_fleet()
            .and_then(|f| f.notify_admin(&cut(text, 3500)))
        {
            note(&format!("telegram: {e:#}"));
        }
    }
}

fn or_auto(flag: Option<&str>) -> &str {
    flag.filter(|f| !f.is_empty()).unwrap_or("auto")
}

/// The rent of a server for the page.
fn billing(server: &dyn Server) -> Value {
    server.billing().map_or(Value::Null, |b| json!({"paidUntil": b.paid_until, "months": b.months, "note": b.note, "days": b.days_left()}))
}

/// When the newest master backup was made (0: none). Only file times — the overview is asked often.
fn last_backup(fleet: &Fleet) -> u64 {
    let time = |p: PathBuf| {
        fs::metadata(p)
            .ok()?
            .modified()
            .ok()?
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|d| d.as_secs())
    };
    crate::backup::files_in(&fleet.backup_dir())
        .into_iter()
        .filter_map(time)
        .max()
        .unwrap_or(0)
}

/// The configured network as the page shows it, without asking the servers.
fn network(fleet: &Fleet) -> Map<String, Value> {
    let (cfg, state) = (&fleet.cfg, &fleet.state);
    let given = |v: &Option<String>| v.clone().filter(|v| !v.is_empty());
    let access = |server: &dyn Server| {
        let ssh = cfg.ssh_for(server);
        let key = given(&ssh.key);
        let password = state.text(server.name(), "ssh_password").is_some()
            || given(&ssh.password).or(given(&ssh.password_env)).is_some();
        json!({"sshUser": ssh.user(), "sshPort": ssh.port(), "auth": if key.is_some() { "key" } else { "password" }, "sshKey": key.unwrap_or_default(),
               "hasPassword": password})
    };
    let text = |name: &str, key: &str| state.text(name, key).unwrap_or_default();
    let labels = geo::display_labels(&cfg.nodes, &fleet.countries());
    let node = |n: &config::NodeConfig| {
        let d = cfg.direct_for(n, None);
        json!({
            "name": n.name, "host": n.host, "label": n.label.as_deref().unwrap_or(""), "display": labels[&n.name], "flag": or_auto(n.flag.as_deref()),
            "country": text(&n.name, "country"), "hide": n.hide, "direct": d.port.filter(|_| d.enabled), "cascade": cfg.cascade_for(n).enabled,
            "warp": cfg.set_for(n).warp && !n.hide.iter().any(|h| h == "warp"), "realitySwitched": state.get(&n.name, "reality_switched"),
            // what WARP adds to each round trip from this server (measured daily), ms or None
            "warpMs": state.get(&n.name, "warp_endpoint")["added_ms"], "prepared": state.text(&n.name, "api_token").is_some(), "access": access(n),
            "billing": billing(n),
        })
    };
    let m = &cfg.master;
    let tls = cfg.tls_for(m);
    let st = &cfg.defaults.set;
    let template = [
        ("через RU (XHTTP)", st.cascade_xhttp),
        ("через RU (Hysteria2)", st.cascade_hysteria2),
        ("через RU (TCP)", st.cascade_tcp),
        ("через RU → WARP", st.cascade_warp && st.warp),
        ("XHTTP", st.xhttp),
        ("Hysteria2", st.hysteria2),
        (
            "напрямую (TCP)",
            cfg.defaults.direct.enabled.unwrap_or(true),
        ),
        ("WARP", st.warp),
    ];
    let template: Vec<&str> = template.iter().filter(|x| x.1).map(|x| x.0).collect();
    let extras = ["маскировка под соседний сайт", "свой WARP", "сайт-витрина"];
    let mut telegram = json!(cfg.notify.telegram);
    telegram["bot"] = json!(text(&m.name, "tg_bot"));
    telegram["connected"] = json!(state.text(&m.name, "tg_token").is_some());
    let presets: Vec<Value> =
        config::DIRECT_PRESETS.iter().map(|(id, title, hint, entries)| json!({"title": title, "hint": hint, "entries": entries, "id": id})).collect();
    let mut countries: Vec<_> = geo::COUNTRIES
        .iter()
        .map(|(iso, name)| (*iso, geo::flag(iso), *name))
        .collect();
    countries.sort_by_key(|c| c.2);
    let country = state.text(&m.name, "country");
    let out = json!({
        "nodes": cfg.nodes.iter().map(node).collect::<Vec<_>>(), "template": template,
        "templateExtras": extras[..if cfg.defaults.hardening.cover_site { 3 } else { 2 }], "groups": cfg.groups, "countries": countries,
        "version": cfg.panel.version,
        "master": {
            "name": m.name, "host": m.host, "label": m.label, "tls": tls.mode, "domain": tls.domain().unwrap_or(""), "reserveDomains": tls.reserve_domains,
            "addressMode": tls.address_mode, "allowedApps": cfg.clients.allowed_apps, "telegramProxy": cfg.telegram_proxy.enabled,
            "vpnName": cfg.clients.vpn_name, "supportUrl": cfg.clients.support_url, "announce": cfg.clients.announce, "telegram": telegram,
            "routing": {"extraDirect": cfg.routing.extra_direct, "sets": cfg.routing.direct_sets, "ruOnMaster": cfg.routing.ru_direct_on_master,
                        "clientProfile": cfg.routing.client_profile, "presets": presets},
            "access": access(m), "vpn": m.vpn, "cascades": m.cascades, "warp": m.warp, "labelText": m.label, "flag": or_auto(m.flag.as_deref()), "hide": m.hide,
            "country": country.as_deref().unwrap_or(""), "display": geo::display_label(&m.name, Some(&m.label), m.flag.as_deref(), country.as_deref()),
            "prepared": state.text(&m.name, "api_token").is_some(), "billing": billing(m), "lastBackup": last_backup(fleet),
        },
    });
    match out {
        Value::Object(o) => o,
        _ => Map::new(),
    }
}

impl history::WarpCheck {
    fn view(&self) -> Value {
        json!({"at": self.at, "nodes": self.nodes, "added": self.added, "reality": self.reality})
    }
}
