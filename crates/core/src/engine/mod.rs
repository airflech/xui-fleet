//! Orchestration: provision servers over SSH, then reconcile the master panel.
mod domains;
mod gate;
mod inbounds;
mod links;
mod master;
mod status;
mod telegram;
mod users;
mod warp;

pub use links::WarpProbe;
pub use master::RemoveMaster;
pub use status::{parse_master_rtts, record, NetworkStatus};

use crate::{
    backup::{self, BackupInfo},
    config::{self, FleetConfig, NodeConfig, Server},
    geo, history,
    panel::Panel,
    profiles::backup_dir,
    provision as pv,
    reconcile::{Access, NodeAccess, Reconciler, Report},
    ssh::{Connect, Shell, Target, Tunnel},
    state::State,
    util::{cut, len, no_log, now, Log, Loose},
    xrayconf as xc,
};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    ops::Deref,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex, MutexGuard, PoisonError,
    },
    time::{Duration, Instant},
};

/// A restore point before every change; a series of quick edits shares one (hours).
const BEFORE_CHANGE_HOURS: f64 = 0.25;
const NEIGHBOR_RECHECK: f64 = 24.0 * 3600.0;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The first line of an error, not longer than 160 characters.
fn short(e: &anyhow::Error) -> String {
    let text = format!("{e:#}");
    let line = text.trim().lines().next().unwrap_or("ошибка").to_owned();
    if len(&line) <= 160 {
        line
    } else {
        cut(&line, 157) + "…"
    }
}

/// Run `work` over items at the same time (8 at most); one slow or dead server never holds up the others.
///
/// Results keep the input order. An item that does not finish within `limit` seconds gets `late(item)`; its thread ends in
/// the background.
pub fn parallel<T, R>(
    items: &[T],
    limit: f64,
    work: impl Fn(T) -> R + Send + Sync + 'static,
    late: impl Fn(&T) -> R,
) -> Vec<R>
where
    T: Clone + Send + 'static,
    R: Send + 'static,
{
    let queue: Arc<Mutex<VecDeque<(usize, T)>>> =
        Arc::new(Mutex::new(items.iter().cloned().enumerate().collect()));
    let work = Arc::new(work);
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    for _ in 0..items.len().min(8) {
        let (queue, work, stop, tx) = (queue.clone(), work.clone(), stop.clone(), tx.clone());
        std::thread::spawn(move || loop {
            let next = lock(&queue).pop_front();
            let Some((i, item)) = next.filter(|_| !stop.load(Ordering::Relaxed)) else {
                break;
            };
            if tx.send((i, work(item))).is_err() {
                break;
            }
        });
    }
    drop(tx);
    let deadline = Instant::now() + Duration::from_secs_f64(limit);
    let mut out: Vec<Option<R>> = items.iter().map(|_| None).collect();
    while out.iter().any(Option::is_none) {
        match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok((i, r)) => out[i] = Some(r),
            Err(_) => break,
        }
    }
    stop.store(true, Ordering::Relaxed);
    out.into_iter()
        .zip(items)
        .map(|(r, item)| r.unwrap_or_else(|| late(item)))
        .collect()
}

/// The port users fetch subscriptions on. Behind the app gate (nginx) 3x-ui itself listens on 127.0.0.1 and the public
/// address is its subURI.
pub fn public_sub_port(s: &Value) -> u16 {
    let uri = s.s("subURI");
    if s["subListen"] == "127.0.0.1" {
        let host = uri
            .split_once("://")
            .map_or("", |x| x.1)
            .split('/')
            .next()
            .unwrap_or("");
        if let Some(port) = host
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse().ok())
            .filter(|p| *p != 0)
        {
            return port;
        }
    }
    u16::try_from(s.i("subPort"))
        .ok()
        .filter(|p| *p != 0)
        .unwrap_or(2096)
}

/// `subPath`, as the panel defaults it.
fn sub_path(s: &Value) -> String {
    if s.has("subPath") {
        s.s("subPath")
    } else {
        "/sub/".into()
    }
}

fn port(v: &Value) -> u16 {
    u16::try_from(crate::util::to_i(v)).unwrap_or(0)
}

/// The master's panel, and the SSH session it is reached through (none with `master.api_url`).
pub struct Master {
    pub panel: Panel,
    _tunnel: Option<Tunnel>, // closed before the session
    ssh: Option<Box<dyn Shell>>,
}

impl Master {
    pub fn ssh(&self) -> Option<&dyn Shell> {
        self.ssh.as_deref()
    }
}

impl Deref for Master {
    type Target = Panel;
    fn deref(&self) -> &Panel {
        &self.panel
    }
}

/// Everything the program does with one profile. Copies share the state, the log and the notes about WARP.
#[derive(Clone)]
pub struct Fleet {
    pub config_path: PathBuf,
    pub cfg: FleetConfig,
    pub state: State,
    pub log: Log,
    /// What the user started (shown as the reason of the automatic backup).
    pub purpose: String,
    connect: Connect,
    /// Servers whose every WARP entry was slow or silent at the last measurement.
    warp_bad: Arc<Mutex<HashSet<String>>>,
    /// Servers whose WARP was just measured with their own identity: the test process takes over the identity's session at
    /// Cloudflare and the running Xray does not get it back by itself — it must be restarted.
    warp_measured: Arc<Mutex<HashSet<String>>>,
}

impl Fleet {
    pub fn open(config_path: &Path, log: Log, connect: Connect) -> Result<Self> {
        Ok(Self {
            config_path: config_path.to_owned(),
            cfg: config::load_config(config_path)?,
            state: State::open(&crate::appbackup::state_path(config_path))?,
            log,
            purpose: String::new(),
            connect,
            warp_bad: Arc::default(),
            warp_measured: Arc::default(),
        })
    }

    pub(crate) fn say(&self, line: impl Into<String>) {
        (self.log)(line.into());
    }

    pub fn reload(&mut self) -> Result<()> {
        self.cfg = config::load_config(&self.config_path)?;
        Ok(())
    }

    // ---- what is known about the servers --------------------------------
    pub fn countries(&self) -> HashMap<String, String> {
        let all = self.cfg.servers();
        all.iter()
            .filter_map(|s| Some((s.name().to_owned(), self.state.text(s.name(), "country")?)))
            .collect()
    }

    /// Node name -> (ip:443, server name) of the real site its Reality entries borrow the handshake from.
    pub fn neighbors(&self) -> HashMap<String, (String, String)> {
        let of = |n: &NodeConfig| {
            let nb = self.state.get(&n.name, "reality_neighbor");
            (nb.b("ip") && nb.b("name")).then(|| {
                (
                    n.name.clone(),
                    (format!("{}:443", nb.s("ip")), nb.s("name")),
                )
            })
        };
        self.cfg.nodes.iter().filter_map(of).collect()
    }

    /// Node name -> share of test connections RU -> node that opened at the last check (1.0 = stable).
    pub fn health(&self) -> HashMap<String, f64> {
        let mut out = HashMap::new();
        for n in &self.cfg.nodes {
            let link = self.state.get(&n.name, "ru_link");
            let mut score = if link.b("of") {
                link.f("ok") / link.f("of")
            } else {
                1.0
            };
            let hist = self.state.get(&n.name, "cascade_hist");
            if let Some(h) = hist.as_array().filter(|h| !h.is_empty()) {
                // share of the last RU -> node traffic checks that passed
                score *=
                    h.iter().filter(|v| crate::util::truthy(v)).count() as f64 / h.len() as f64;
            }
            if score < 1.0 || link.b("of") {
                out.insert(n.name.clone(), score);
            }
        }
        out
    }

    /// Order of servers the subscription would use (stable ones first), to see if it changed.
    fn ranking(&self, health: &HashMap<String, f64>) -> Vec<&str> {
        let score = |n: &str| health.get(n).copied().unwrap_or(1.0);
        let mut names: Vec<&str> = self.cfg.nodes.iter().map(|n| n.name.as_str()).collect();
        names.sort_by(|a, b| {
            let (x, y) = (score(a), score(b));
            (x < 1.0)
                .cmp(&(y < 1.0))
                .then(if x < 1.0 {
                    y.total_cmp(&x)
                } else {
                    std::cmp::Ordering::Equal
                })
                .then(a.cmp(b))
        });
        names
    }

    pub(crate) fn reconciler<'a>(
        &'a self,
        panel: &'a Panel,
        dry: bool,
        log: Log,
    ) -> Reconciler<'a> {
        let mut rec = Reconciler::new(panel, &self.cfg, dry, log);
        rec.countries = self.countries();
        rec.neighbors = self.neighbors();
        rec.health = self.health();
        rec
    }

    // ---- connections ----------------------------------------------------
    pub fn target(&self, server: &dyn Server) -> Target {
        let mut cfg = self.cfg.ssh_for(server);
        let given = |v: &Option<String>| v.as_ref().is_some_and(|v| !v.is_empty());
        if !given(&cfg.key) && !given(&cfg.password) && !given(&cfg.password_env) {
            if let Some(saved) = self.state.text(server.name(), "ssh_password") {
                cfg.password = Some(saved); // entered in the window
            }
        }
        let master = &self.cfg.master;
        // Any other server that does not answer from this computer (its address blocked by the home provider, say) is
        // reached through the master instead: the master can almost always see its own servers.
        let direct = master.api_url.as_ref().is_some_and(|u| !u.is_empty());
        let jump =
            (server.name() != master.name && !master.host.is_empty() && !direct).then(|| {
                let me = self.clone();
                Arc::new(move || me.target(&me.cfg.master)) as crate::ssh::Jump
            });
        Target {
            name: server.name().into(),
            host: server.host().into(),
            cfg,
            state: self.state.clone(),
            jump,
            note: Some(self.log.clone()),
        }
    }

    pub fn ssh(&self, server: &dyn Server) -> Result<Box<dyn Shell>> {
        (self.connect)(&self.target(server))
    }

    /// An API client for the master, prepared first when asked. `wait` — how long the panel may take to answer, seconds.
    pub fn open_master(&self, provision: bool, wait: u64) -> Result<Master> {
        let master = &self.cfg.master;
        let m = if let Some(url) = master.api_url.as_ref().filter(|u| !u.is_empty()) {
            // direct mode: no SSH (local testbeds)
            let env = std::env::var("XUI_FLEET_MASTER_TOKEN")
                .ok()
                .filter(|t| !t.is_empty());
            let token = env
                .or_else(|| self.state.text(&master.name, "api_token"))
                .context("master.api_url задан, но нет токена: XUI_FLEET_MASTER_TOKEN")?;
            Master {
                panel: Panel::new(url, &token),
                _tunnel: None,
                ssh: None,
            }
        } else {
            let ssh = self.ssh(master)?;
            let (scheme, remote, base, token) = if provision {
                let i = pv::provision(
                    &self.cfg,
                    master,
                    pv::Role::Master,
                    &*ssh,
                    &self.state,
                    &self.log,
                )?;
                (
                    i.scheme.clone(),
                    i.port,
                    i.base_path.clone(),
                    i.token().to_owned(),
                )
            } else {
                let st = self.state.server(&master.name);
                if !st.b("api_token") || !st.b("panel_port") {
                    bail!(
                        "мастер {} ещё не подготовлен: выполните «Применить» (`xui-fleet apply`)",
                        master.name
                    );
                }
                (
                    st.s("scheme"),
                    port(&st["panel_port"]),
                    st.s("base_path"),
                    st.s("api_token"),
                )
            };
            let tunnel = ssh.forward(remote)?;
            let panel = Panel::new(
                &format!("{scheme}://127.0.0.1:{}{base}", tunnel.port),
                &token,
            );
            Master {
                panel,
                _tunnel: Some(tunnel),
                ssh: Some(ssh),
            }
        };
        m.wait_ready(wait)?;
        Ok(m)
    }

    /// The master as it was prepared before.
    pub fn master(&self) -> Result<Master> {
        self.open_master(false, 90)
    }

    // ---- node provisioning ----------------------------------------------
    fn access_from_state(&self, node: &NodeConfig) -> Option<NodeAccess> {
        let st = self.state.server(&node.name);
        (st.b("api_token") && st.b("panel_port")).then(|| {
            let mut a = access(
                node,
                &st.s("scheme"),
                port(&st["panel_port"]),
                &st.s("base_path"),
                &st.s("api_token"),
                &st.s("cert_pin"),
                false,
            );
            a.direct_port = Some(port(&st["direct_port"])).filter(|p| *p != 0);
            a
        })
    }

    fn known_access(&self, nodes: &[NodeConfig]) -> Access {
        nodes
            .iter()
            .filter_map(|n| Some((n.name.clone(), self.access_from_state(n)?)))
            .collect()
    }

    /// Where the server is, asked once (`again` — every time).
    fn detect_country(&self, name: &str, ssh: &dyn Shell, again: bool, said: &str) -> Result<()> {
        let known = self.state.text(name, "country");
        if known.is_some() && !again {
            return Ok(());
        }
        let found = ssh.ask(geo::DETECT_SCRIPT)?.trim().to_owned();
        if len(&found) == 2 && known.as_ref() != Some(&found) {
            self.state.update(name, json!({"country": found}))?;
            self.say(format!("{said} находится в стране {found}"));
        }
        Ok(())
    }

    /// What the master's own entries need (master.vpn): busy ports, its cert, country, a neighbor site.
    fn master_facts(&self, ssh: &dyn Shell) -> Result<NodeAccess> {
        let m = &self.cfg.master;
        let facts = pv::node_facts(ssh)?;
        self.detect_country(&m.name, ssh, false, "главный сервер")?;
        if self.cfg.tls_for(m).mode != "domain" {
            if let Err(e) = self.ensure_neighbor(&self.cfg.local_node(), ssh) {
                self.say(format!(
                    "⚠ главный сервер: не удалось подобрать сайт для маскировки: {e:#}"
                ));
            }
        }
        let mut a = NodeAccess {
            scheme: "https".into(),
            address: m.host.clone(),
            ..NodeAccess::default()
        };
        put_facts(&mut a, facts);
        Ok(a)
    }

    /// Find (once) and re-check (daily) a same-subnet site for the node's Reality entries.
    fn ensure_neighbor(&self, node: &NodeConfig, ssh: &dyn Shell) -> Result<()> {
        if self.names_target(node) {
            return Ok(()); // the config names the target itself
        }
        let name = &node.name;
        let nb = self.state.get(name, "reality_neighbor");
        let site = nb.s("name");
        if now() - nb.f("checked") < NEIGHBOR_RECHECK {
            return Ok(()); // checked, or scanned with nothing suitable found, recently
        }
        let checked = |mut nb: Value| {
            nb["checked"] = json!(now());
            json!({"reality_neighbor": nb})
        };
        if nb.b("ip") && pv::neighbor_alive(ssh, &nb.s("ip"), &site)? {
            return self.state.update(name, checked(nb));
        }
        self.say(format!(
            "{name}: ищу в подсети сервера настоящий сайт для маскировки Reality (до минуты)…"
        ));
        if let Some((ip, found)) = pv::find_reality_neighbor(ssh, &[])? {
            if nb.b("ip") {
                self.say(format!(
                    "{name}: прежний сайт {site} больше не отвечает как нужно"
                ));
            }
            self.say(format!("{name}: подключения будут выглядеть как обращения к {found} ({ip}) — сайту в той же подсети"));
            self.state.update(
                name,
                json!({"reality_neighbor": {"ip": ip, "name": found, "checked": now()}}),
            )
        } else if nb.b("ip") {
            // The site is gone and the subnet has no other: keeping it would leave every Reality entry of the server dead.
            // The default masking always answers; the subnet is scanned again in a day.
            let fallback = node
                .direct
                .reality
                .resolved()
                .1
                .first()
                .cloned()
                .unwrap_or_default();
            self.say(format!(
                "{name}: сайт маскировки {site} больше не отвечает, а другого подходящего в подсети нет — перехожу на маскировку по умолчанию ({fallback})"
            ));
            self.state.update(
                name,
                json!({"reality_neighbor": {"checked": now(), "gone": site}}),
            )
        } else {
            self.say(format!(
                "{name}: подходящего сайта в подсети нет — оставляю маскировку по умолчанию"
            ));
            self.state.update(name, checked(nb))
        }
    }

    /// The config states the Reality target itself.
    fn names_target(&self, node: &NodeConfig) -> bool {
        let given = |r: &config::RealityConfig| {
            r.target.as_ref().is_some_and(|t| !t.is_empty())
                || r.server_names.as_ref().is_some_and(|n| !n.is_empty())
        };
        given(&node.direct.reality) || given(&self.cfg.defaults.direct.reality)
    }

    fn provision_node(&self, node: &NodeConfig) -> Result<NodeAccess> {
        let name = &node.name;
        let ssh = self.ssh(node)?;
        let ssh = &*ssh;
        let nz = |p: Option<u16>| p.filter(|p| *p != 0);
        let role = pv::Role::Node {
            master_ip: Some(self.cfg.master.host.as_str()).filter(|h| !h.is_empty()),
            open_ports: &[],
        };
        let info = pv::provision(&self.cfg, node, role, ssh, &self.state, &self.log)?;
        let own = nz(node.direct.port);
        let wanted = own
            .or(nz(self.cfg.direct_for(node, None).port))
            .unwrap_or(443);
        let known = nz(Some(port(&self.state.get(name, "direct_port"))));
        let direct = match own {
            Some(p) => p,
            None => pv::pick_direct_port(ssh, wanted, known)?,
        };
        if direct != wanted && Some(direct) != known {
            self.say(format!("{name}: порт {wanted} уже занят на сервере — подключение сервиса будет на порту {direct}"));
        }
        self.state.update(name, json!({"direct_port": direct}))?;
        if pv::open_port(ssh, direct, "tcp")? {
            self.say(format!("{name}: открыл порт {direct}/tcp в ufw"));
        }
        let facts = pv::node_facts(ssh)?;
        self.detect_country(name, ssh, true, &format!("{name}: сервер"))?;
        if self.cfg.defaults.hardening.cover_site {
            if let Err(e) = self.cover_site(node, ssh) {
                self.say(format!(
                    "⚠ {name}: сайт-витрину поставить не удалось: {e:#}"
                )); // must never block provisioning
            }
        }
        if let Err(e) = self.ensure_neighbor(node, ssh) {
            self.say(format!(
                "⚠ {name}: не удалось подобрать сайт для маскировки: {e:#}"
            ));
        }
        let mut a = access(
            node,
            &info.scheme,
            info.port,
            &info.base_path,
            info.token(),
            &info.cert_pin,
            info.api_token.is_some(),
        );
        a.direct_port = Some(direct);
        put_facts(&mut a, facts);
        Ok(a)
    }

    fn cover_site(&self, node: &NodeConfig, ssh: &dyn Shell) -> Result<()> {
        let name = &node.name;
        if !ssh
            .ask("ss -Hltnp 'sport = :80' | grep -v nginx | head -1")?
            .trim()
            .is_empty()
        {
            self.say(format!(
                "{name}: порт 80 занят другой программой — сайт-витрину не ставлю"
            ));
        } else if pv::ensure_site(ssh, &[], None, &node.host)? {
            pv::open_port(ssh, 80, "tcp")?;
            self.say(format!("{name}: сайт-витрина на http://{}/", node.host));
        }
        Ok(())
    }

    /// Test from the RU master that each node panel answers TCP; filtered IPs fail here, not in 3x-ui.
    fn check_reachability(
        &self,
        m: &Arc<Master>,
        access: &[(String, NodeAccess)],
        failed: &mut Vec<String>,
    ) -> Result<Vec<String>> {
        let mut warnings = vec![];
        if m.ssh().is_none() {
            return Ok(warnings);
        }
        // Several SSH channels on the master connection run at once; each node costs ~6 s at worst, not the sum.
        let panel = m.clone();
        let tries = move |(_, a): (String, NodeAccess)| {
            panel
                .ssh()
                .map_or(Ok(0), |ssh| pv::reachable_from(ssh, &a.address, a.port, 6))
        };
        let master = &self.cfg.master;
        for ((name, acc), ok) in access.iter().zip(parallel(access, 40.0, tries, |_| Ok(0))) {
            let ok = ok?;
            self.state
                .update(name, json!({"ru_link": {"ok": ok, "of": 6, "at": now()}}))?;
            let address = &acc.address;
            if ok == 0 {
                self.say(format!(
                    "[ошибка] {name}: с главного сервера {} не открывается ни одно соединение к {address}:{} (0 из 6), хотя сам сервер в порядке. \
                     Скорее всего, IP {address} фильтруется по пути от главного сервера: через него не будет работать ни управление, ни каскад. \
                     Нужен другой IP или другой зарубежный сервер.",
                    master.host, acc.port
                ));
                failed.push(name.clone());
            } else if ok < 6 {
                let label = if master.label.is_empty() {
                    "главный"
                } else {
                    master.label.trim()
                };
                warnings.push(format!(
                    "{name}: связь {label} → {address} нестабильна ({ok} из 6 соединений) — возможна фильтрация IP в России, каскад может работать с перебоями"
                ));
                self.say(format!("⚠ {}", warnings[warnings.len() - 1]));
            }
        }
        Ok(warnings)
    }

    /// One broken server must not stop the rest: (ready, names of the failed).
    fn provision_nodes(&self, nodes: &[NodeConfig]) -> (Access, Vec<String>) {
        let (mut ready, mut failed) = (Access::new(), vec![]);
        let me = self.clone();
        let done = parallel(
            nodes,
            24.0 * 3600.0,
            move |n| me.provision_node(&n),
            |n| Err(anyhow!("{}: настройка прервалась", n.name)),
        );
        for (n, result) in nodes.iter().zip(done) {
            match result {
                Ok(a) => {
                    ready.insert(n.name.clone(), a);
                }
                Err(e) => {
                    let text = format!("{e:#}");
                    let prefix = if text.starts_with(&format!("{}:", n.name)) {
                        String::new()
                    } else {
                        format!("{}: ", n.name)
                    };
                    self.say(format!("[ошибка] {prefix}{text}"));
                    failed.push(n.name.clone());
                }
            }
        }
        (ready, failed)
    }

    // ---- commands -------------------------------------------------------
    /// Bring everything to what fleet.yaml says. `only` — these servers; `provision: false` — no SSH to the servers, just
    /// the master's panel.
    pub fn apply(
        &self,
        only: Option<&HashSet<String>>,
        dry_run: bool,
        provision: bool,
    ) -> Result<Report> {
        for name in only.into_iter().flatten() {
            self.cfg.node(name)?; // fail early on typos
        }
        let chosen = |n: &&NodeConfig| n.enabled && only.is_none_or(|o| o.contains(&n.name));
        let nodes: Vec<NodeConfig> = self.cfg.nodes.iter().filter(chosen).cloned().collect();
        if dry_run {
            return self.plan(&nodes);
        }
        self.backup_before(&format!("перед: {}", self.reason(only)));
        let master = &self.cfg.master;
        let m = Arc::new(self.open_master(provision, 90)?);
        let (mut access, mut failed) = if provision {
            self.provision_nodes(&nodes)
        } else {
            (self.known_access(&nodes), vec![])
        };
        if let Some(ssh) = m.ssh() {
            self.master_site(ssh)?;
        }
        let registered: HashSet<String> = m.nodes()?.iter().map(|n| n.s("name")).collect();
        let fresh = |n: &NodeConfig| {
            access
                .get(&n.name)
                .filter(|a| a.token_fresh || !registered.contains(&n.name))
                .map(|a| (n.name.clone(), a.clone()))
        };
        let fresh: Vec<_> = nodes.iter().filter_map(fresh).collect();
        let mut net_warnings = self.check_reachability(&m, &fresh, &mut failed)?;
        access.retain(|name, _| !failed.contains(name));
        let hosts_entries = master.vpn || master.warp;
        if let Some(ssh) = m.ssh().filter(|_| hosts_entries) {
            access.insert(master.name.clone(), self.master_facts(ssh)?);
        }
        let healthy = (only.is_some() || !failed.is_empty()).then(|| {
            nodes
                .iter()
                .map(|n| n.name.clone())
                .filter(|n| !failed.contains(n))
                .collect::<HashSet<_>>()
        });
        let used = self.health();
        let mut report = self
            .reconciler(&m, false, self.log.clone())
            .run(&access, healthy.as_ref())?;
        if let Some(ssh) = m.ssh() {
            match self.ensure_sub_gate(&m, ssh) {
                Ok(change) => report.changes.extend(change),
                // subscriptions keep working without the gate (it rolls itself back)
                Err(e) => report.warnings.push(format!(
                    "мастер: фильтр приложений для подписки не применён: {e:#}"
                )),
            }
        }
        for (name, ok) in &report.cascade_ok {
            let hist = self.state.get(name, "cascade_hist");
            let mut hist = hist.as_array().cloned().unwrap_or_default();
            hist.push(json!(ok));
            self.state.update(
                name,
                json!({"cascade_hist": hist[hist.len().saturating_sub(6)..]}),
            )?;
        }
        if self.ranking(&self.health()) != self.ranking(&used) {
            // a server turned out (un)stable: reorder the subscription right away
            self.say("мастер: меняю порядок подключений в подписке по результатам проверки");
            let again = self
                .reconciler(&m, false, self.log.clone())
                .run(&Access::new(), healthy.as_ref())?;
            report.changes.extend(again.changes);
        }
        net_warnings.append(&mut report.warnings);
        report.warnings = net_warnings;
        self.open_fleet_ports(&m, &access)?;
        if (master.vpn && self.cfg.defaults.set.warp) || master.warp {
            if let Err(e) = self.ensure_master_warp(&m) {
                report
                    .warnings
                    .push(format!("мастер: WARP не настроен: {e:#}")); // an extra; the rest of the run stands
            }
        }
        let has_warp = |n: &&NodeConfig| {
            let set = self.cfg.set_for(n);
            !failed.contains(&n.name) && (set.warp || set.cascade_warp)
        };
        let warp_nodes: Vec<NodeConfig> = nodes.iter().filter(has_warp).cloned().collect();
        let (me, panel) = (self.clone(), m.clone());
        let work = move |n: NodeConfig| me.ensure_node_warp(&panel, &n, false);
        for warning in parallel(&warp_nodes, 180.0, work, |n| {
            Ok(Some(format!("{}: WARP не успел настроиться", n.name)))
        }) {
            report.warnings.extend(warning?);
        }
        report.failed.extend(failed);
        Ok(report)
    }

    fn reason(&self, only: Option<&HashSet<String>>) -> String {
        if !self.purpose.is_empty() {
            return self.purpose.clone();
        }
        let mut names: Vec<&str> = only.into_iter().flatten().map(String::as_str).collect();
        names.sort_unstable();
        if names.is_empty() {
            "применением настроек".into()
        } else {
            format!("изменением {}", names.join(", "))
        }
    }

    fn master_site(&self, ssh: &dyn Shell) -> Result<()> {
        let m = &self.cfg.master;
        let tls = self.cfg.tls_for(m);
        let Some(domain) = tls.own_domain() else {
            return Ok(());
        };
        if pv::ensure_site(
            ssh,
            &with_reserves(domain, &tls.reserve_domains),
            Some((domain, Some(m.decoy_port))),
            "",
        )? {
            pv::open_port(ssh, 80, "tcp")?;
            pv::open_port(ssh, 443, "tcp")?;
            let names: Vec<&str> = std::iter::once(domain)
                .chain(tls.reserve_domains.iter().map(String::as_str))
                .collect();
            self.say(format!(
                "мастер: сайт-витрина {} обновлён (80/443 и маскировка Reality)",
                names.join(", ")
            ));
        }
        Ok(())
    }

    /// Entries created on a server with an active ufw must be reachable.
    fn open_fleet_ports(&self, m: &Master, access: &Access) -> Result<()> {
        let ids: HashMap<String, i64> = m
            .nodes()?
            .iter()
            .map(|n| (n.s("name"), n.i("id")))
            .collect();
        let entries: Vec<Value> = m
            .inbounds()?
            .into_iter()
            .filter(|i| i.s("tag").starts_with(xc::PREFIX))
            .collect();
        let place = |i: &Value| {
            (
                port(&i["port"]),
                if i["protocol"] == "hysteria" {
                    "udp"
                } else {
                    "tcp"
                },
            )
        };
        if let Some(ssh) = m.ssh() {
            for i in entries.iter().filter(|i| !i.b("nodeId")) {
                let (port, proto) = place(i);
                if pv::open_port(ssh, port, proto)? {
                    self.say(format!("мастер: открыл порт {port} в ufw"));
                }
            }
        }
        for name in access.keys() {
            let id = ids.get(name).copied().unwrap_or(-1);
            let ports: std::collections::BTreeSet<(u16, &str)> = entries
                .iter()
                .filter(|i| i.b("nodeId") && i.i("nodeId") == id)
                .map(place)
                .collect();
            if ports.is_empty() {
                continue;
            }
            let open = || -> Result<()> {
                let ssh = self.ssh(self.cfg.node(name)?)?;
                for (port, proto) in &ports {
                    if pv::open_port(&*ssh, *port, proto)? {
                        self.say(format!("{name}: открыл порт {port}/{proto} в ufw"));
                    }
                }
                Ok(())
            };
            if let Err(e) = open() {
                self.say(format!("⚠ {name}: не удалось проверить ufw: {e:#}")); // the entries exist; must not fail the run
            }
        }
        Ok(())
    }

    pub fn master_ready(&self) -> bool {
        self.cfg
            .master
            .api_url
            .as_ref()
            .is_some_and(|u| !u.is_empty())
            || self
                .state
                .text(&self.cfg.master.name, "api_token")
                .is_some()
    }

    /// Read-only preview: SSH facts for every server, then a dry reconcile.
    fn plan(&self, nodes: &[NodeConfig]) -> Result<Report> {
        let ready = self.master_ready();
        let new: Vec<&NodeConfig> = nodes
            .iter()
            .filter(|n| self.access_from_state(n).is_none())
            .collect();
        let master: Option<&dyn Server> = (!ready).then_some(&self.cfg.master);
        let mut report = Report::default();
        for server in master
            .into_iter()
            .chain(new.iter().map(|n| *n as &dyn Server))
        {
            let name = server.name();
            match self.ssh(server).and_then(|ssh| pv::facts(&*ssh)) {
                Ok(f) => {
                    let get = |k: &str| f.get(k).map_or("None", String::as_str);
                    let what = match f.get("xui").filter(|v| !v.is_empty()) {
                        Some(v) => format!("3x-ui {v} уже установлен, будет подключён"),
                        None => format!("будет установлен 3x-ui {}", self.cfg.panel.version),
                    };
                    self.say(format!(
                        "[dry-run] {name}: SSH ок ({}, {}), {what}",
                        get("os"),
                        get("arch")
                    ));
                    report.changes.push(format!("{name}: {what}"));
                }
                Err(e) => {
                    self.say(format!("[dry-run] {name}: SSH недоступен — {e:#}"));
                    report
                        .warnings
                        .push(format!("{name}: SSH недоступен — {e:#}"));
                }
            }
        }
        if !ready {
            report.warnings.push(
                "мастер ещё не подготовлен: план по панели появится после первого apply".into(),
            );
            return Ok(report);
        }
        let mut pending: Vec<&str> = new.iter().map(|n| n.name.as_str()).collect();
        let scope = nodes
            .iter()
            .map(|n| n.name.clone())
            .filter(|n| !pending.contains(&n.as_str()))
            .collect();
        let m = self.master()?;
        let mut dry = self
            .reconciler(&m, true, self.log.clone())
            .run(&self.known_access(nodes), Some(&scope))?;
        report.changes.append(&mut dry.changes);
        report.warnings.append(&mut dry.warnings);
        (dry.changes, dry.warnings) = (report.changes, report.warnings);
        pending.sort_unstable();
        for name in pending {
            dry.changes.push(format!(
                "{name}: регистрация на мастере, inbound-ы и каскад"
            ));
            self.say(format!(
                "[dry-run] {name}: после установки — регистрация на мастере, inbound-ы и каскад"
            ));
        }
        Ok(dry)
    }

    /// What differs between fleet.yaml and the servers right now — read-only and quiet, for the page's status ("all set" /
    /// "N to fix"). Only the master panel is asked; servers never prepared are listed as to do, without SSH (that is what
    /// fixing them does).
    pub fn drift(&self) -> Result<Value> {
        if !self.master_ready() {
            return Ok(json!({"changes": ["главный сервер ещё не настроен"], "warnings": []}));
        }
        let nodes: Vec<NodeConfig> = self
            .cfg
            .nodes
            .iter()
            .filter(|n| n.enabled)
            .cloned()
            .collect();
        let access = self.known_access(&nodes);
        let m = self.master()?;
        let scope = access.keys().cloned().collect();
        let dry = self
            .reconciler(&m, true, no_log())
            .run(&access, Some(&scope))?;
        let gate = self.sub_gate_drift(&m.settings()?);
        let pending = nodes.iter().filter(|n| !access.contains_key(&n.name));
        let mut changes: Vec<String> = pending
            .map(|n| {
                format!(
                    "{}: сервер ещё не подключён — установить и подключить",
                    n.name
                )
            })
            .collect();
        changes.extend(dry.changes);
        changes.extend(gate);
        Ok(json!({"changes": changes, "warnings": dry.warnings}))
    }

    // ---- masking --------------------------------------------------------
    /// New disguise for one server's entries, when they started to get blocked: new Reality keys and short id on its VLESS
    /// entries, a new salamander password on its Hysteria2 ones, and — if the subnet has one — a different real site to look
    /// like. Users only need to refresh the subscription; nothing else changes.
    pub fn rotate_masking(&mut self, name: &str, new_site: bool) -> Result<String> {
        use crate::util::random_hex;
        let node = if name == self.cfg.master.name {
            None
        } else {
            Some(self.cfg.node(name)?.clone())
        };
        self.backup_always(&format!("перед сменой маскировки {name}"));
        let mut done = vec![];
        if let Some(node) = node.as_ref().filter(|_| new_site) {
            if self.names_target(node) {
                self.say(format!(
                    "{name}: сайт для маскировки задан в настройках — его не меняю"
                ));
            } else {
                let old = self.state.get(name, "reality_neighbor");
                self.say(format!(
                    "{name}: ищу в подсети другой сайт для маскировки (до минуты)…"
                ));
                let except: Vec<String> = Some(old.s("ip"))
                    .filter(|x| !x.is_empty())
                    .into_iter()
                    .collect();
                if let Some((ip, site)) = pv::find_reality_neighbor(&*self.ssh(node)?, &except)? {
                    self.state.update(
                        name,
                        json!({"reality_neighbor": {"ip": ip, "name": site, "checked": now()}}),
                    )?;
                    let was = if old.b("name") {
                        old.s("name")
                    } else {
                        "по умолчанию".into()
                    };
                    done.push(format!("сайт для маскировки: {was} → {site}"));
                } else {
                    self.say(format!("{name}: другого подходящего сайта в подсети нет — сайт оставляю, меняю ключи"));
                }
            }
        }
        {
            let m = self.master()?;
            let id = match &node {
                None => 0,
                Some(_) => crate::reconcile::flatten_nodes(&m.nodes()?)
                    .iter()
                    .find(|n| n["name"] == name)
                    .map(|n| n.i("id"))
                    .with_context(|| {
                        format!("сервер {name} не подключён к главной панели — сначала «Исправить»")
                    })?,
            };
            let (mut keys_n, mut obfs_n) = (0, 0);
            for mut inb in m.inbounds()? {
                let tag = inb.s("tag");
                let Some((kind, _)) = xc::inbound_kind(&tag) else {
                    continue;
                };
                if (kind == "warpup" && node.is_none()) || inb.i("nodeId") != id {
                    continue;
                }
                let stream = &mut inb["streamSettings"];
                if stream["security"] == "reality" {
                    let keys = m.new_x25519()?;
                    let r = &mut stream["realitySettings"];
                    r["privateKey"] = keys["privateKey"].clone();
                    r["settings"]["publicKey"] = keys["publicKey"].clone();
                    r["shortIds"] = json!([random_hex(8)]);
                    keys_n += 1;
                } else if inb["protocol"] == "hysteria" {
                    for mask in inb
                        .pointer_mut("/streamSettings/finalmask/udp")
                        .and_then(Value::as_array_mut)
                        .into_iter()
                        .flatten()
                    {
                        if mask["type"] == "salamander" {
                            mask["settings"]["password"] = json!(random_hex(8));
                            obfs_n += 1;
                        }
                    }
                } else {
                    continue;
                }
                m.update_inbound(inb.i("id"), &inb)?;
            }
            if keys_n > 0 {
                done.push(format!("новые ключи Reality у {keys_n} подключений"));
            }
            if obfs_n > 0 {
                done.push(format!(
                    "новый пароль обфускации у {obfs_n} подключений Hysteria2"
                ));
            }
        }
        for line in &done {
            self.say(format!("{name}: {line}"));
        }
        // The node's site goes into its entries, the master's cascades pick up the new keys.
        self.reload()?;
        self.apply(node.map(|n| HashSet::from([n.name])).as_ref(), false, false)?;
        if done.is_empty() {
            return Ok("Менять было нечего".into());
        }
        Ok(format!(
            "Маскировка {name} сменена: {}. Пользователям нужно обновить подписку (в Happ — потянуть список вниз); подключения других серверов не изменились.",
            done.join("; ")
        ))
    }

    /// A server's Reality entries stopped answering: if the real site they borrow the handshake from is gone, take another
    /// site of the same subnet and reconfigure that server (its entries and the master's cascades). Keys stay; only the site
    /// name in the links changes, so apps pick it up with the next subscription update.
    pub fn heal_reality(&self, name: &str) -> Result<String> {
        let node = self.cfg.node(name)?;
        let old = self.state.get(name, "reality_neighbor");
        let (ip, site) = (old.s("ip"), old.s("name"));
        if ip.is_empty() {
            return Ok(format!(
                "{name}: сайт для маскировки задан в настройках или не выбирался — менять нечего"
            ));
        }
        {
            let ssh = self.ssh(node)?;
            if pv::neighbor_alive(&*ssh, &ip, &site)? {
                return Ok(format!(
                    "{name}: сайт маскировки {site} отвечает — причина сбоя в другом"
                ));
            }
            self.say(format!(
                "{name}: сайт маскировки {site} не отвечает — ищу другой в подсети"
            ));
            let mut stale = old;
            stale["checked"] = json!(0);
            self.state
                .update(name, json!({"reality_neighbor": stale}))?;
            self.ensure_neighbor(node, &*ssh)?;
        }
        let new = self.state.get(name, "reality_neighbor");
        if new.s("ip") == ip {
            bail!("{name}: сайт маскировки {site} не отвечает, но поиск снова выбрал его — попробуйте «Сменить маскировку»");
        }
        // no other site in the subnet: ensure_neighbor dropped the dead one, the entries take the default masking
        let fallback = || {
            node.direct
                .reality
                .merged(&self.cfg.defaults.direct.reality)
                .resolved()
                .1
                .first()
                .cloned()
                .unwrap_or_default()
        };
        let to = if new.b("name") {
            new.s("name")
        } else {
            fallback()
        };
        self.apply(Some(&HashSet::from([name.to_owned()])), false, false)?;
        self.state.update(
            name,
            json!({"reality_switched": {"from": site, "to": to, "at": now()}}),
        )?;
        let how = if new.b("ip") {
            ""
        } else {
            " — подходящего сайта в подсети не осталось, это маскировка по умолчанию"
        };
        Ok(format!(
            "Готово: подключения {name} теперь маскируются под {to}{how} (прежний сайт {site} пропал). Приложения подхватят это при обновлении подписки"
        ))
    }

    // ---- backups --------------------------------------------------------
    pub fn backup_dir(&self) -> PathBuf {
        backup_dir(&self.config_path)
    }

    pub fn backups(&self) -> Vec<BackupInfo> {
        backup::list_backups(&self.backup_dir())
    }

    /// Database exported by the panel + the files it depends on, kept on this computer.
    pub fn backup_master(&self, reason: &str) -> Result<BackupInfo> {
        let m = self.master()?;
        let db = m.download("/server/getDb")?;
        let settings = m.settings()?;
        let mut files = backup::Files::new();
        if let Some(ssh) = m.ssh() {
            let mut wanted: std::collections::BTreeSet<String> =
                ["webCertFile", "webKeyFile", "subCertFile", "subKeyFile"]
                    .iter()
                    .map(|k| settings.s(k))
                    .collect();
            wanted.extend([
                "/etc/x-ui/node_token_key.json".into(),
                "/etc/default/x-ui".into(),
            ]);
            for remote in wanted.into_iter().filter(|p| !p.is_empty()) {
                let out = ssh.ask(&format!("[ -f {remote} ] && base64 -w0 {remote} || true"))?;
                if !out.trim().is_empty() {
                    files.insert(remote, crate::util::unb64(&out)?);
                }
            }
        }
        drop(m);
        let c = backup::db_summary(&db)?;
        let master = &self.cfg.master;
        let st = self.state.server(&master.name);
        let mut names: Vec<&String> = files.keys().collect();
        names.sort();
        let meta = json!({"created": now(), "reason": reason, "name": master.name, "host": master.host,
                          "domain": self.cfg.tls_for(master).domain().unwrap_or(""), "panel_port": st["panel_port"], "base_path": st["base_path"],
                          "xui_version": self.cfg.panel.version, "counts": {"inbounds": c.inbounds, "clients": c.clients, "nodes": c.nodes}, "files": names});
        let path = backup::write_bundle(&self.backup_dir(), &db, &files, &meta)?;
        let file = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        self.say(format!(
            "бэкап главного сервера: {file} — подключений {}, клиентов {}, нод {}, файлов {}",
            c.inbounds,
            c.clients,
            c.nodes,
            files.len()
        ));
        self.backups()
            .into_iter()
            .next()
            .context("бэкап не сохранился")
    }

    /// A restore point before a change to the master, unless one was made in the last 15 minutes (a series of edits shares
    /// one).
    pub fn backup_before(&self, reason: &str) {
        self.restore_point(reason, BEFORE_CHANGE_HOURS);
    }

    /// The same before deletions and resets: every time.
    pub fn backup_always(&self, reason: &str) {
        self.restore_point(reason, 0.0);
    }

    fn restore_point(&self, reason: &str, max_age_hours: f64) {
        let master = &self.cfg.master;
        if self.state.text(&master.name, "api_token").is_some()
            && master.api_url.as_ref().is_none_or(String::is_empty)
        {
            self.auto_backup(max_age_hours, reason);
        }
    }

    /// Before changes and on start: a fresh backup unless a recent one exists. Never blocks the work.
    pub fn auto_backup(&self, max_age_hours: f64, reason: &str) {
        if self
            .backups()
            .first()
            .is_some_and(|b| now() - b.created < max_age_hours * 3600.0)
        {
            return;
        }
        if let Err(e) = self.backup_master(reason) {
            self.say(format!("⚠ автоматический бэкап не удался: {e:#}"));
        }
    }

    /// Nodes first, the master last: a node must never be older than its master. Server -> its version or the error.
    pub fn upgrade(&self, only: Option<&HashSet<String>>) -> Vec<(String, String)> {
        let pick = |name: &str| only.is_none_or(|o| o.contains(name));
        let nodes: Vec<NodeConfig> = self
            .cfg
            .nodes
            .iter()
            .filter(|n| n.enabled && pick(&n.name))
            .cloned()
            .collect();
        let me = self.clone();
        let done = parallel(
            &nodes,
            1800.0,
            move |n| me.upgrade_one(&n),
            |_| "ошибка: не уложился в 30 минут".into(),
        );
        let mut out: Vec<(String, String)> =
            nodes.iter().map(|n| n.name.clone()).zip(done).collect();
        if pick(&self.cfg.master.name) {
            out.push((
                self.cfg.master.name.clone(),
                self.upgrade_one(&self.cfg.master),
            ));
        }
        out
    }

    fn upgrade_one(&self, server: &dyn Server) -> String {
        let version = &self.cfg.panel.version;
        let run = || {
            let ssh = self.ssh(server)?;
            self.say(format!("{}: обновляю до {version}", server.name()));
            pv::upgrade(&*ssh, version)
        };
        run().unwrap_or_else(|e: anyhow::Error| format!("ошибка: {e:#}"))
    }

    /// History of this profile.
    pub fn history(&self) -> history::History {
        history::History::new(&self.config_path)
    }
}

/// The main domain, then the reserve ones.
fn with_reserves(domain: &str, reserves: &[String]) -> Vec<String> {
    std::iter::once(domain.to_owned())
        .chain(reserves.iter().filter(|d| *d != domain).cloned())
        .collect()
}

fn access(
    node: &NodeConfig,
    scheme: &str,
    port: u16,
    base: &str,
    token: &str,
    pin: &str,
    fresh: bool,
) -> NodeAccess {
    NodeAccess {
        scheme: scheme.into(),
        address: node
            .panel_address
            .clone()
            .filter(|a| !a.is_empty())
            .unwrap_or_else(|| node.host.clone()),
        port,
        base_path: base.into(),
        api_token: token.into(),
        token_fresh: fresh,
        tls_verify_mode: if scheme == "https" && !pin.is_empty() {
            "pin"
        } else {
            "verify"
        }
        .into(),
        pinned_cert_sha256: pin.into(),
        allow_private_address: node.allow_private_address,
        ..NodeAccess::default()
    }
}

fn put_facts(a: &mut NodeAccess, f: pv::NodeFacts) {
    (a.busy_tcp, a.busy_udp) = (f.busy_tcp, f.busy_udp);
    (a.cert_pem, a.key_pem, a.cert_pin_hex) = (f.cert_pem, f.key_pem, f.cert_pin_hex);
}

fn date_of_ms(ms: i64) -> String {
    crate::util::local(ms as f64 / 1000.0, "%d.%m.%Y")
}
