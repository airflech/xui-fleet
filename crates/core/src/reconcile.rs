//! Bring the master panel to the state described by the config (idempotent).
use crate::{
    config::{Entry, FleetConfig, NodeConfig},
    geo,
    panel::{is_panel_error, sleep, Panel, PanelError},
    util::{now_i, random_hex, squeeze, to_s, truthy, unb64, Log, Loose},
    xrayconf::{self as xc, HysteriaCert, Place, Profile, Reality, Wanted},
};
use anyhow::Result;
use indexmap::IndexMap;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::LazyLock,
    time::{Duration, Instant},
};

/// How the master reaches a provisioned node panel.
#[derive(Debug, Clone, Default)]
pub struct NodeAccess {
    pub scheme: String,
    pub address: String,
    pub port: u16,
    pub base_path: String,
    /// "" — not known in this run: the master keeps the one it has.
    pub api_token: String,
    /// Minted in this run: must be pushed to the master.
    pub token_fresh: bool,
    pub tls_verify_mode: String,
    pub pinned_cert_sha256: String,
    pub allow_private_address: bool,
    /// Free port picked on the node (443 may be taken).
    pub direct_port: Option<u16>,
    // Filled during provisioning, needed only to create the XHTTP/Hysteria2 entries.
    pub busy_tcp: BTreeSet<u16>,
    pub busy_udp: BTreeSet<u16>,
    pub cert_pem: String,
    pub key_pem: String,
    pub cert_pin_hex: String,
}

pub type Access = BTreeMap<String, NodeAccess>;

#[derive(Debug, Clone, Default)]
pub struct Report {
    pub changes: Vec<String>,
    pub warnings: Vec<String>,
    pub subscriptions: IndexMap<String, String>,
    /// Servers that could not be prepared.
    pub failed: Vec<String>,
    /// node -> RU -> node carried real traffic.
    pub cascade_ok: IndexMap<String, bool>,
}

/// Node id of the master itself (master.vpn): its entries have no nodeId.
pub const LOCAL: i64 = 0;

/// 3x-ui's default remarkTemplate.
const STOCK_REMARK: &str = "{{INBOUND}}-{{EMAIL}}|📊{{TRAFFIC_LEFT}}|⏳{{DAYS_LEFT}}D";
const STOCK_EXPIRED: &str = "⛔ {{EMAIL}} | Expired: {{EXPIRE_DATE}}";
const STOCK_DEPLETED: &str = "🚫 {{EMAIL}} | Traffic Depleted | {{TRAFFIC_USED}}/{{TRAFFIC_TOTAL}}";
const VISION: &str = "xtls-rprx-vision";
/// Seconds a freshly added node gets to receive its clients.
const VERIFY_WAIT: u64 = 60;
const HOST_TAGS: [(&str, &str); 2] = [("main", "xui-fleet-main"), ("reserve", "xui-fleet-reserve")];

/// Subscription order inside a server. Best first, from Wi-Fi measurements in Russia (autumn 2026): protected XHTTP survives
/// the TCP "freeze", entering via RU works where foreign IPs are filtered, Hysteria2 needs UDP, plain TCP is the most
/// fragile, WARP is for sites that block VPN/hosting addresses.
const KIND_RANK: [&str; 8] = [
    "rxh", "xhttp", "rhy2", "hy2", "cascade", "direct", "rwarp", "warp",
];

type ByTag = IndexMap<String, Value>;
type ByServer = IndexMap<String, Vec<i64>>;
type Ports = BTreeSet<u16>;

pub struct Reconciler<'a> {
    pub panel: &'a Panel,
    pub cfg: &'a FleetConfig,
    pub dry: bool,
    pub log: Log,
    /// Node name -> ISO code detected from its IP.
    pub countries: HashMap<String, String>,
    /// Node name -> (ip:443, name) of a real site in its subnet.
    pub neighbors: HashMap<String, (String, String)>,
    /// Node name -> share of RU -> node connections that opened (1.0 = stable).
    pub health: HashMap<String, f64>,
    pub report: Report,
    labels: Option<HashMap<String, String>>,
    positions: Option<HashMap<String, (i64, i64)>>,
    reserved: Option<Ports>,
    direct_ports: HashMap<String, u16>,
    /// Entries of the master created in this run (a dry run does not find them on the panel).
    fresh: HashSet<String>,
}

fn port_of(inbound: &Value) -> u16 {
    u16::try_from(inbound.i("port")).unwrap_or(0)
}

fn is_hysteria(inbound: &Value) -> bool {
    inbound["protocol"] == "hysteria"
}

fn first_free(first: &[u16], taken: &Ports) -> Result<u16> {
    let mut all = first.iter().copied().chain((20443..60000).step_by(1000));
    all.find(|p| !taken.contains(p))
        .ok_or_else(|| PanelError("на ноде не нашлось свободного порта".into()).into())
}

const HY2_PORTS: [u16; 5] = [443, 8443, 2053, 2083, 9443];
const XHTTP_PORTS: [u16; 6] = [8443, 2053, 2083, 2087, 9443, 10443];

fn free_port(range: (i64, i64), used: &Ports) -> Result<u16> {
    // 443 looks like any HTTPS site
    let mut all = std::iter::once(443)
        .chain(range.0..=range.1)
        .filter_map(|p| u16::try_from(p).ok());
    all.find(|p| !used.contains(p)).ok_or_else(|| {
        PanelError(format!(
            "в диапазоне master.cascade_ports [{}, {}] не осталось свободных портов",
            range.0, range.1
        ))
        .into()
    })
}

impl<'a> Reconciler<'a> {
    pub fn new(panel: &'a Panel, cfg: &'a FleetConfig, dry: bool, log: Log) -> Self {
        Self {
            panel,
            cfg,
            dry,
            log,
            countries: HashMap::new(),
            neighbors: HashMap::new(),
            health: HashMap::new(),
            report: Report::default(),
            labels: None,
            positions: None,
            reserved: None,
            direct_ports: HashMap::new(),
            fresh: HashSet::new(),
        }
    }

    // ---- helpers --------------------------------------------------------
    /// Report a change and make it (a dry run only reports).
    fn change<T>(
        &mut self,
        message: String,
        make: impl FnOnce(&Panel) -> Result<T>,
    ) -> Result<Option<T>> {
        (self.log)(format!(
            "{}{message}",
            if self.dry { "[dry-run] " } else { "" }
        ));
        self.report.changes.push(message);
        if self.dry {
            Ok(None)
        } else {
            make(self.panel).map(Some)
        }
    }

    fn warn(&mut self, message: String) {
        self.report.warnings.push(message);
    }

    fn by_tag(&self) -> Result<ByTag> {
        Ok(self
            .panel
            .inbounds()?
            .into_iter()
            .map(|i| (i.s("tag"), i))
            .collect())
    }

    fn delete(&mut self, message: String, inbound: &Value) -> Result<()> {
        let id = inbound.i("id");
        self.change(message, |p| p.delete_inbound(id)).map(drop)
    }

    fn update(&mut self, message: String, inbound: &Value, new: &Value) -> Result<()> {
        let id = inbound.i("id");
        self.change(message, |p| p.update_inbound(id, new))
            .map(drop)
    }

    /// The master's domain with a certificate of its own, if it has one.
    fn domain(&self) -> Option<String> {
        self.cfg
            .tls_for(&self.cfg.master)
            .own_domain()
            .map(str::to_owned)
    }

    /// The master's own name in entry names and messages ("через RU" only when it is called RU).
    fn hub(&self) -> String {
        let label = self.cfg.master.label.trim();
        if label.is_empty() {
            "главный".into()
        } else {
            label.into()
        }
    }

    fn master_names(&self) -> Vec<String> {
        let tls = self.cfg.tls_for(&self.cfg.master);
        let Some(main) = tls.domain() else {
            return vec![];
        };
        std::iter::once(main)
            .chain(
                tls.reserve_domains
                    .iter()
                    .map(String::as_str)
                    .filter(|d| *d != main),
            )
            .map(str::to_owned)
            .collect()
    }

    fn direct(&self, node: &NodeConfig) -> Entry {
        if let Some(domain) = self.domain().filter(|_| node.name == self.cfg.master.name) {
            // The master's own entries "steal" its own domain: the nginx site behind it is real.
            return self.cfg.direct_for(
                node,
                Some((
                    &format!("127.0.0.1:{}", self.cfg.master.decoy_port),
                    &domain,
                )),
            );
        }
        self.cfg.direct_for(
            node,
            self.neighbors
                .get(&node.name)
                .map(|(a, b)| (a.as_str(), b.as_str())),
        )
    }

    /// A fresh ML-KEM-768 + X25519 pair for VLESS Encryption, from the panel's own generator.
    fn vless_enc(&self) -> Result<Value> {
        if self.dry {
            return Ok(json!({"decryption": "<new>", "encryption": "<new>"}));
        }
        let data = self.panel.get("/server/getNewVlessEnc")?;
        match data.arr("auths").iter().find(|a| a["id"] == "mlkem768") {
            Some(a) => Ok(json!({"decryption": a["decryption"], "encryption": a["encryption"]})),
            None => Err(PanelError(
                "панель не выдала ключи VLESS Encryption (нужен 3x-ui v3.10+)".into(),
            )
            .into()),
        }
    }

    /// The masking site of an entry with a new key pair.
    fn reality(
        &self,
        (target, server_names, fingerprint): (String, Vec<String>, String),
    ) -> Result<Reality> {
        let keys = if self.dry {
            json!({"privateKey": "<new>", "publicKey": "<new>"})
        } else {
            self.panel.new_x25519()?
        };
        Ok(Reality {
            target,
            server_names,
            fingerprint,
            private_key: keys.s("privateKey"),
            public_key: keys.s("publicKey"),
        })
    }

    /// Keep an existing node-hosted VLESS entry in line: name, order, SNI/fingerprint and, for XHTTP, VLESS Encryption +
    /// XMUX. Port, keys and path are kept.
    fn refresh_entry(
        &mut self,
        node: &NodeConfig,
        cur: &Value,
        remark: &str,
        sort_index: i64,
        hidden: bool,
        protect: bool,
    ) -> Result<()> {
        if cur["protocol"] != "vless" {
            return self.sync_remark(cur, remark, sort_index, hidden);
        }
        let (target, server_names, fingerprint) = self.direct(node).reality.resolved();
        let want = Wanted {
            remark: remark.into(),
            port: port_of(cur),
            target,
            server_names,
            exclude_from_sub: hidden,
            sort_index,
            fingerprint,
            ..Wanted::default()
        };
        let update = xc::inbound_drift(cur, &want);
        let base = update.as_ref().unwrap_or(cur);
        let hardened = if protect
            && (!xc::is_protected(base) || !base["streamSettings"]["xhttpSettings"].b("xmux"))
        {
            xc::harden_xhttp(base, Some(&self.vless_enc()?))
        } else {
            None
        };
        let mut what: Vec<String> = update.iter().map(|u| what_changed(cur, u)).collect();
        let relink = hardened.is_some() || what.iter().any(|w| w != ONLY_ORDER);
        if hardened.is_some() {
            what.push("включаю VLESS Encryption + XMUX".into());
        }
        let Some(new) = hardened.or(update) else {
            return Ok(());
        };
        let tail = if relink {
            " — пользователям нужно обновить подписку"
        } else {
            ""
        };
        self.update(
            format!(
                "{}: обновляю «{remark}» ({}){tail}",
                node.name,
                what.join("; ")
            ),
            cur,
            &new,
        )
    }

    /// Certificate for a Hysteria2 entry, the name in it and the address in the links: a node's own cert pinned in the links;
    /// on the master with a domain, the domain's Let's Encrypt cert (no pin needed).
    fn hy2_cert(
        &self,
        node: &NodeConfig,
        node_id: i64,
        acc: Option<&NodeAccess>,
    ) -> Option<(HysteriaCert, String, String)> {
        if let Some(d) = self.domain().filter(|_| node_id == LOCAL) {
            return Some((domain_cert(&d), d.clone(), d));
        }
        let acc = acc.filter(|a| !a.cert_pem.is_empty() && !a.cert_pin_hex.is_empty())?;
        let cert = HysteriaCert {
            cert_pem: acc.cert_pem.clone(),
            key_pem: acc.key_pem.clone(),
            pin_hex: acc.cert_pin_hex.clone(),
            ..HysteriaCert::default()
        };
        Some((cert, node.host.clone(), String::new()))
    }

    /// TCP and UDP ports already used on a server (the master included).
    fn taken(
        &mut self,
        by_tag: &ByTag,
        node_id: i64,
        acc: Option<&NodeAccess>,
    ) -> Result<(Ports, Ports)> {
        let on = |hy: bool| {
            by_tag
                .values()
                .filter(move |i| i.i("nodeId") == node_id && is_hysteria(i) == hy)
                .map(port_of)
        };
        let (mut tcp, mut udp): (Ports, Ports) = (on(false).collect(), on(true).collect());
        if let Some(a) = acc {
            tcp.extend(&a.busy_tcp);
            udp.extend(&a.busy_udp);
        }
        if node_id == LOCAL {
            tcp.extend(self.master_reserved()?);
            tcp.extend(self.cascade_ports());
        }
        Ok((tcp, udp))
    }

    /// Ports the config gives to cascades.
    fn cascade_ports(&self) -> Vec<u16> {
        self.cfg
            .nodes
            .iter()
            .filter_map(|n| n.cascade.port)
            .filter(|p| *p != 0)
            .collect()
    }

    /// master.vpn switched off: remove the master's own entries (cascades are kept).
    fn drop_local_entries(&mut self) -> Result<()> {
        let name = &self.cfg.master.name;
        let mut own = vec![
            xc::tag("direct", name),
            xc::tag("xhttp", name),
            xc::tag("hy2", name),
        ];
        if !self.cfg.master.warp {
            own.push(xc::tag("warp", name));
        }
        for (tag, inbound) in self.by_tag()? {
            if own.contains(&tag) && !inbound.b("nodeId") {
                self.delete(
                    format!(
                        "мастер больше не VPN-сервер: удаляю «{}»",
                        inbound.s("remark")
                    ),
                    &inbound,
                )?;
            }
        }
        Ok(())
    }

    /// TCP ports on the master that no inbound may take: Xray would fail to start and take every entry down with it (the
    /// nginx decoy, the panel, the subscription server, SSH, ACME).
    fn master_reserved(&mut self) -> Result<Ports> {
        if let Some(r) = &self.reserved {
            return Ok(r.clone());
        }
        let s = self.panel.settings()?;
        let mut r = Ports::from([22, 80, self.cfg.master.decoy_port]);
        r.extend(
            ["webPort", "subPort"]
                .iter()
                .filter_map(|k| u16::try_from(s.i(k)).ok())
                .filter(|p| *p != 0),
        );
        // behind the app gate nginx holds the public subscription port
        r.extend(url::Url::parse(&s.s("subURI")).ok().and_then(|u| u.port()));
        if self.cfg.defaults.hardening.cover_site
            && self.cfg.tls_for(&self.cfg.master).mode == "domain"
        {
            r.insert(443); // the cover website (nginx) owns 443 on a master with a domain
        }
        self.reserved = Some(r.clone());
        Ok(r)
    }

    /// Subscription order: grouped by country (in config order), inside a country the servers with a stable link first, and
    /// for each server its best connections first (see KIND_RANK).
    fn sort(&mut self, node: &NodeConfig, kind: &str) -> i64 {
        if self.positions.is_none() {
            let nodes = self.servers();
            let labels = geo::display_labels(&nodes, &self.countries);
            let mut groups: IndexMap<String, Vec<&NodeConfig>> = IndexMap::new();
            for n in &nodes {
                let iso = geo::iso_of_flag(&labels[&n.name]);
                groups
                    .entry(if iso.is_empty() { n.name.clone() } else { iso })
                    .or_default()
                    .push(n);
            }
            let health = |n: &NodeConfig| self.health.get(&n.name).copied().unwrap_or(1.0);
            let mut positions = HashMap::new();
            for (g, members) in (0..).zip(groups.values_mut()) {
                members.sort_by(|a, b| {
                    health(b)
                        .min(1.0)
                        .total_cmp(&health(a).min(1.0))
                        .then(health(b).total_cmp(&health(a)))
                });
                positions.extend(
                    (0..)
                        .zip(members.iter())
                        .map(|(k, n)| (n.name.clone(), (g, k))),
                );
            }
            self.positions = Some(positions);
        }
        let (g, k) = self
            .positions
            .as_ref()
            .and_then(|p| p.get(&node.name))
            .copied()
            .unwrap_or((99, 0));
        1 + g * 1000
            + k * 100
            + KIND_RANK
                .iter()
                .zip(0..)
                .find(|(x, _)| **x == kind)
                .map_or(0, |x| x.1)
    }

    /// Every server that gives users connections: the master itself first (master.vpn), then the nodes.
    fn servers(&self) -> Vec<NodeConfig> {
        let own = self.cfg.master.vpn.then(|| self.cfg.local_node());
        own.into_iter()
            .chain(self.cfg.nodes.iter().cloned())
            .collect()
    }

    fn label(&mut self, node: &NodeConfig) -> String {
        if self.labels.is_none() {
            self.labels = Some(geo::display_labels(&self.servers(), &self.countries));
        }
        let known = self
            .labels
            .as_ref()
            .and_then(|l| l.get(&node.name))
            .filter(|l| !l.is_empty())
            .cloned();
        let country = self.countries.get(&node.name).map(String::as_str);
        known.unwrap_or_else(|| {
            geo::display_label(
                &node.name,
                node.label.as_deref(),
                node.flag.as_deref(),
                country,
            )
        })
    }

    // ---- entry point ----------------------------------------------------
    /// `access` holds the nodes provisioned in this run; `only` limits the scope.
    pub fn run(mut self, access: &Access, only: Option<&HashSet<String>>) -> Result<Report> {
        let cfg = self.cfg;
        let master = &cfg.master;
        let nodes: Vec<NodeConfig> = cfg
            .nodes
            .iter()
            .filter(|n| n.enabled && only.is_none_or(|o| o.contains(&n.name)))
            .cloned()
            .collect();
        self.direct_ports = access
            .iter()
            .filter_map(|(k, a)| Some((k.clone(), a.direct_port.filter(|p| *p != 0)?)))
            .collect();
        let node_ids = self.ensure_nodes(&nodes, access)?;
        // master.vpn: the master gets the same connection set as a node, hosted on itself.
        let mine = only.is_none_or(|o| o.contains(&master.name));
        let own = |on: bool| (on && mine).then(|| cfg.local_node());
        let local: Vec<NodeConfig> = own(master.vpn)
            .into_iter()
            .chain(nodes.iter().cloned())
            .collect();
        // master.warp without vpn: only its WARP entry (users → the master → Cloudflare WARP)
        let warp: Vec<NodeConfig> = own(master.vpn || master.warp)
            .into_iter()
            .chain(nodes.iter().cloned())
            .collect();
        let mut entry_ids = node_ids.clone();
        if warp.len() > nodes.len() {
            entry_ids.insert(master.name.clone(), LOCAL);
        }
        let mut direct = self.ensure_direct_inbounds(&local, &entry_ids)?;
        self.ensure_extra_inbounds(&local, &entry_ids, access)?;
        self.ensure_warp_inbounds(&warp, &entry_ids, access)?;
        if !master.vpn {
            self.drop_local_entries()?;
        }
        direct.remove(&master.name);
        let bridge_id = self.ensure_bridge(&nodes, &direct)?;
        let cascade = self.ensure_cascade_inbounds(&nodes)?;
        self.ensure_cascade_hy2(&nodes)?;
        self.ensure_cascade_xhttp(&nodes)?;
        self.ensure_master_hosts()?;
        self.ensure_routes(&direct, &cascade, bridge_id.as_deref())?;
        self.ensure_users()?;
        self.ensure_telegram_proxy()?;
        self.ensure_subscription_settings()?;
        self.collect_subscriptions()?;
        self.sync_node_tags(&node_ids)?;
        self.check_orphans()?;
        self.check_master_xray()?;
        self.verify_nodes(&node_ids)?;
        self.verify_cascades(&nodes)?;
        Ok(self.report)
    }

    /// Xray on the master must be up after our changes. If one of our inbounds keeps it from starting (a port taken by
    /// another program), remove that inbound and say so loudly.
    fn check_master_xray(&mut self) -> Result<()> {
        static BUSY: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"listen (?:TCP|UDP) on (\d+)|:(\d+): bind").expect("regex")
        });
        if self.dry || self.report.changes.is_empty() {
            return Ok(());
        }
        let (mut state, mut error) = (String::new(), String::new());
        for _ in 0..3 {
            for _ in 0..6 {
                let Ok(status) = self.panel.status() else {
                    return Ok(());
                }; // status is best effort
                state = status["xray"].s("state");
                error = status["xray"].s("errorMsg");
                if state == "running" {
                    return Ok(());
                }
                sleep(2.0);
            }
            let ports: Vec<u16> = BUSY
                .captures_iter(&error)
                .filter_map(|c| c.get(1).or(c.get(2))?.as_str().parse().ok())
                .collect();
            let culprit: Vec<Value> = self
                .panel
                .inbounds()?
                .into_iter()
                .filter(|i| {
                    !i.b("nodeId")
                        && i.s("tag").starts_with(xc::PREFIX)
                        && ports.contains(&port_of(i))
                })
                .collect();
            if culprit.is_empty() {
                break;
            }
            for i in culprit {
                let (remark, port) = (i.s("remark"), i.i("port"));
                (self.log)(format!("⚠ мастер: Xray не запускается — порт {port} занят другой программой; убираю «{remark}»"));
                self.panel.delete_inbound(i.i("id"))?;
                self.warn(format!("мастер: подключение «{remark}» убрано — его порт {port} занят на сервере другой программой"));
            }
            self.panel.restart_xray()?;
        }
        let state = if state.is_empty() {
            "нет ответа".into()
        } else {
            state
        };
        self.warn(format!(
            "мастер: Xray не запущен ({state}): {}",
            crate::util::cut(&error, 300)
        ));
        Ok(())
    }

    /// Probe RU → node through each cascade outbound; a fresh node needs a few seconds to sync.
    fn verify_cascades(&mut self, nodes: &[NodeConfig]) -> Result<()> {
        if self.dry {
            return Ok(());
        }
        let template = self.panel.xray_template()?;
        let hub = self.hub();
        for name in nodes
            .iter()
            .filter(|n| self.cfg.cascade_for(n).enabled)
            .map(|n| &n.name)
        {
            let tag = xc::out_tag(name);
            let Some(outbound) = template
                .arr("outbounds")
                .iter()
                .rev()
                .find(|o| o["tag"] == tag)
            else {
                continue;
            };
            // Both a deadline and a number of tries: the tries end the wait where no time passes (tests).
            let deadline = Instant::now() + Duration::from_secs(VERIFY_WAIT);
            let mut result = Value::Null;
            for _ in 0..=VERIFY_WAIT / 5 {
                result = match self.panel.test_outbound(outbound) {
                    Err(e) if is_panel_error(&e) => json!({"error": e.to_string()}),
                    other => other?,
                };
                if result.b("success") || Instant::now() >= deadline {
                    break;
                }
                sleep(5.0);
            }
            self.report
                .cascade_ok
                .insert(name.clone(), result.b("success"));
            if result.b("success") {
                let egress = &result["egress"];
                let out = if egress.b("ipv4") {
                    format!(", выход {} ({})", egress.s("ipv4"), egress.s("country"))
                } else {
                    String::new()
                };
                (self.log)(format!(
                    "{name}: каскад {hub} → {name} работает ({} мс{out})",
                    result.s("delay")
                ));
            } else {
                let why = if result.b("error") {
                    result.s("error")
                } else {
                    "нет ответа".into()
                };
                self.warn(format!(
                    "{name}: каскад {hub} → {name} не прошёл проверку: {why}"
                ));
            }
        }
        Ok(())
    }

    /// Fail loudly when the master cannot actually reach a node it should manage.
    fn verify_nodes(&mut self, node_ids: &IndexMap<String, i64>) -> Result<()> {
        if self.dry {
            return Ok(());
        }
        for id in node_ids.values() {
            match self.panel.probe_node(*id) {
                Err(e) if !is_panel_error(&e) => return Err(e),
                _ => {} // the status below carries the reason
            }
        }
        for node in flatten_nodes(&self.panel.nodes()?) {
            if node_ids.contains_key(&node.s("name"))
                && !node.b("transitive")
                && node["status"] != "online"
            {
                let why = if node.b("lastError") {
                    node.s("lastError")
                } else {
                    node.s("status")
                };
                self.warn(format!(
                    "{}: мастер не достучался до панели ноды ({why}) — проверьте порт {} и firewall",
                    node.s("name"), node.s("port")
                ));
            }
        }
        Ok(())
    }

    // ---- nodes ----------------------------------------------------------
    /// The inbounds each node hosts, by the node's id.
    fn hosted(&self) -> Result<HashMap<i64, BTreeSet<String>>> {
        let mut out: HashMap<i64, BTreeSet<String>> = HashMap::new();
        for i in self.panel.inbounds()?.iter().filter(|i| i.b("nodeId")) {
            out.entry(i.i("nodeId")).or_default().insert(i.s("tag"));
        }
        Ok(out)
    }

    fn ensure_nodes(
        &mut self,
        nodes: &[NodeConfig],
        access: &Access,
    ) -> Result<IndexMap<String, i64>> {
        let existing: HashMap<String, Value> = flatten_nodes(&self.panel.nodes()?)
            .into_iter()
            .filter(|n| !n.b("transitive"))
            .map(|n| (n.s("name"), n))
            .collect();
        let hosted = self.hosted()?;
        let mut ids = IndexMap::new();
        for node in nodes {
            let (name, acc) = (&node.name, access.get(&node.name));
            let Some(cur) = existing.get(name) else {
                let Some(acc) = acc.filter(|a| !a.api_token.is_empty()) else {
                    self.warn(format!("{name}: нода не зарегистрирована на мастере и не подготовлена в этом запуске"));
                    continue;
                };
                let payload = node_payload(node, acc, &BTreeSet::new());
                let made = self.change(
                    format!(
                        "мастер: регистрирую ноду {name} ({}:{})",
                        acc.address, acc.port
                    ),
                    |p| p.add_node(&payload),
                )?;
                if let Some(n) = made.filter(truthy) {
                    ids.insert(name.clone(), n.i("id"));
                }
                continue;
            };
            let id = cur.i("id");
            ids.insert(name.clone(), id);
            let mut tags = hosted.get(&id).cloned().unwrap_or_default();
            tags.insert(xc::tag("direct", name));
            let tags_differ = !cur.strs("inboundTags").iter().eq(&tags);
            let Some(acc) = acc else {
                if tags_differ {
                    // Inbounds placed on this node (e.g. imported from a backup) must stay in its sync set.
                    self.sync_tags(name, id, &tags)?;
                }
                continue;
            };
            let or = |key: &str, default: &str| {
                if cur.b(key) {
                    cur.s(key)
                } else {
                    default.to_owned()
                }
            };
            let drift = cur["address"] != acc.address
                || port_of(cur) != acc.port
                || or("basePath", "/") != acc.base_path
                || cur["scheme"] != acc.scheme
                || or("tlsVerifyMode", "verify") != acc.tls_verify_mode
                || cur["inboundSyncMode"] != "selected"
                || tags_differ
                || cur.s("pinnedCertSha256") != acc.pinned_cert_sha256
                || !cur.b("enable")
                || acc.token_fresh;
            if drift {
                let payload = node_payload(node, acc, &tags);
                self.change(
                    format!("мастер: обновляю параметры подключения к ноде {name}"),
                    |p| p.update_node(id, &payload),
                )?;
            }
        }
        Ok(ids)
    }

    /// The node's record with a new list of inbounds to sync; apiToken omitted keeps the stored token.
    fn sync_tags(&mut self, name: &str, id: i64, tags: &BTreeSet<String>) -> Result<()> {
        const KEEP: [&str; 11] = [
            "name",
            "remark",
            "scheme",
            "address",
            "port",
            "basePath",
            "enable",
            "allowPrivateAddress",
            "tlsVerifyMode",
            "pinnedCertSha256",
            "outboundTag",
        ];
        self.change(
            format!("мастер: обновляю список синхронизируемых подключений ноды {name}"),
            |p| {
                let cur = flatten_nodes(&p.nodes()?)
                    .into_iter()
                    .find(|n| n.i("id") == id)
                    .unwrap_or_default();
                let mut payload: Map<String, Value> = KEEP
                    .iter()
                    .filter(|k| !cur[**k].is_null())
                    .map(|k| ((*k).to_owned(), cur[*k].clone()))
                    .collect();
                payload.insert("inboundSyncMode".into(), json!("selected"));
                payload.insert("inboundTags".into(), json!(tags));
                p.update_node(id, &payload.into())
            },
        )
        .map(drop)
    }

    // ---- inbounds -------------------------------------------------------
    /// One Reality inbound on every node: the user-facing entry and the cascade upstream.
    fn ensure_direct_inbounds(
        &mut self,
        nodes: &[NodeConfig],
        node_ids: &IndexMap<String, i64>,
    ) -> Result<HashMap<String, Value>> {
        let mut result = HashMap::new();
        let by_tag = self.by_tag()?;
        for node in nodes {
            let name = &node.name;
            let direct = self.direct(node);
            let Some(&node_id) = node_ids
                .get(name)
                .filter(|_| direct.enabled || self.cfg.cascade_for(node).enabled)
            else {
                continue;
            };
            let tag = xc::tag("direct", name);
            let (target, names, fp) = direct.reality.resolved();
            let cur = by_tag.get(&tag);
            // An explicit port in the config wins; otherwise keep what already works, then the free one found.
            let choices = [
                node.direct.port,
                cur.map(port_of),
                self.direct_ports.get(name).copied(),
                direct.port,
            ];
            let mut port = choices
                .into_iter()
                .flatten()
                .find(|p| *p != 0)
                .unwrap_or(443);
            if node_id == LOCAL && cur.is_none() {
                port = first_free(
                    &[443, 8443, 2053, 2083, 2087, 9443],
                    &self.taken(&by_tag, LOCAL, None)?.0,
                )?;
            }
            let want = Wanted {
                remark: xc::remark("direct", &self.label(node), ""),
                port,
                target: target.clone(),
                server_names: names.clone(),
                exclude_from_sub: !direct.enabled || node.hide.iter().any(|h| h == "direct"),
                sort_index: self.sort(node, "direct"),
                share_addr: String::new(),
                fingerprint: fp.clone(),
            };
            let Some(cur) = cur else {
                let profile = Profile::by_name(&direct.profile)?;
                let reality = self.reality((target, names, fp))?;
                let enc = if profile == Profile::XhttpEnc {
                    Some(self.vless_enc()?)
                } else {
                    None
                };
                let payload = xc::build_inbound(
                    &place(&tag, &want, node_id),
                    profile,
                    &reality,
                    true,
                    enc.as_ref(),
                )?;
                let sni = &reality.server_names[0];
                let made = self.change(
                    format!("{name}: создаю inbound {tag} (:{port}, SNI {sni})"),
                    |p| p.add_inbound(&payload),
                )?;
                if let Some(x) = made.filter(truthy) {
                    result.insert(name.clone(), x);
                }
                continue;
            };
            if cur.i("nodeId") != node_id {
                self.warn(format!(
                    "{tag}: inbound привязан к другой ноде (nodeId={}), пропускаю",
                    cur.s("nodeId")
                ));
                continue;
            }
            let update = xc::inbound_drift(cur, &want);
            if let Some(u) = &update {
                self.update(
                    format!(
                        "{name}: обновляю «{}» ({})",
                        want.remark,
                        what_changed(cur, u)
                    ),
                    cur,
                    u,
                )?;
            }
            result.insert(name.clone(), update.unwrap_or_else(|| cur.clone()));
        }
        Ok(result)
    }

    /// An XHTTP entry on a node (also the TCP variant of the WARP entry).
    fn xhttp_payload(
        &mut self,
        node: &NodeConfig,
        node_id: i64,
        kind: &str,
        port: u16,
        protect: bool,
    ) -> Result<(Value, String)> {
        let site = self.direct(node).reality.resolved();
        let place = Place {
            tag: xc::tag(kind, &node.name),
            remark: xc::remark(kind, &self.label(node), ""),
            port,
            node_id: on_node(node_id),
            sort_index: self.sort(node, kind),
            exclude_from_sub: node.hide.iter().any(|h| h == kind),
            share_addr: String::new(),
        };
        let reality = self.reality(site)?;
        let enc = if protect {
            Some(self.vless_enc()?)
        } else {
            None
        };
        let profile = if protect {
            Profile::XhttpEnc
        } else {
            Profile::Xhttp
        };
        Ok((
            xc::build_inbound(&place, profile, &reality, true, enc.as_ref())?,
            reality.server_names[0].clone(),
        ))
    }

    fn hysteria_payload(
        &mut self,
        node: &NodeConfig,
        node_id: i64,
        kind: &str,
        port: u16,
        cert: &(HysteriaCert, String, String),
    ) -> Value {
        let place = Place {
            tag: xc::tag(kind, &node.name),
            remark: xc::remark(kind, &self.label(node), ""),
            port,
            node_id: on_node(node_id),
            sort_index: self.sort(node, kind),
            exclude_from_sub: node.hide.iter().any(|h| h == kind),
            share_addr: cert.2.clone(),
        };
        xc::build_hysteria_inbound(&place, &cert.1, &cert.0)
    }

    /// XHTTP and Hysteria2 on every node, so each node offers the same set of entries.
    fn ensure_extra_inbounds(
        &mut self,
        nodes: &[NodeConfig],
        node_ids: &IndexMap<String, i64>,
        access: &Access,
    ) -> Result<()> {
        let by_tag = self.by_tag()?;
        for node in nodes {
            let name = &node.name;
            let Some(&node_id) = node_ids.get(name) else {
                continue;
            };
            let wanted = self.cfg.set_for(node);
            let acc = access.get(name);
            let (tcp, udp) = self.taken(&by_tag, node_id, acc)?;
            let label = self.label(node);
            let hidden = |kind: &str| node.hide.iter().any(|h| h == kind);

            let tag = xc::tag("xhttp", name);
            match (wanted.xhttp, by_tag.get(&tag)) {
                (false, None) => {}
                (false, Some(cur)) => self.delete(
                    format!("{name}: XHTTP выключен в настройках, удаляю {tag}"),
                    cur,
                )?,
                (true, None) if acc.is_none() => {
                    self.warn(format!(
                        "{name}: XHTTP будет создан при следующем «Применить» с доступом к серверу"
                    ));
                }
                (true, None) => {
                    let port = first_free(&XHTTP_PORTS, &tcp)?;
                    let protect = wanted.xhttp_encryption;
                    let (payload, sni) =
                        self.xhttp_payload(node, node_id, "xhttp", port, protect)?;
                    let plus = if protect { " + VLESS Encryption" } else { "" };
                    self.change(
                        format!("{name}: создаю XHTTP{plus} ({port}/tcp, SNI {sni})"),
                        |p| p.add_inbound(&payload),
                    )?;
                }
                (true, Some(cur)) => {
                    let sort = self.sort(node, "xhttp");
                    self.refresh_entry(
                        node,
                        cur,
                        &xc::remark("xhttp", &label, ""),
                        sort,
                        hidden("xhttp"),
                        wanted.xhttp_encryption,
                    )?;
                }
            }

            let tag = xc::tag("hy2", name);
            match (wanted.hysteria2, by_tag.get(&tag)) {
                (false, None) => {}
                (false, Some(cur)) => self.delete(format!("{name}: Hysteria2 выключен в настройках, удаляю {tag}"), cur)?,
                (true, None) => match self.hy2_cert(node, node_id, acc) {
                    None => self.warn(format!("{name}: Hysteria2 будет создан при следующем «Применить» с доступом к серверу")),
                    Some(cert) => {
                        let port = first_free(&HY2_PORTS, &udp)?;
                        let payload = self.hysteria_payload(node, node_id, "hy2", port, &cert);
                        self.change(format!("{name}: создаю Hysteria2 ({port}/udp, сертификат ноды закреплён в ссылке)"), |p| p.add_inbound(&payload))?;
                    }
                },
                (true, Some(cur)) => {
                    let sort = self.sort(node, "hy2");
                    self.sync_remark(cur, &xc::remark("hy2", &label, ""), sort, hidden("hy2"))?;
                }
            }
        }
        Ok(())
    }

    /// WARP entry for users plus a hidden upstream the master uses for RU -> node -> WARP.
    fn ensure_warp_inbounds(
        &mut self,
        nodes: &[NodeConfig],
        node_ids: &IndexMap<String, i64>,
        access: &Access,
    ) -> Result<()> {
        let by_tag = self.by_tag()?;
        let hub = self.hub();
        for node in nodes {
            let name = &node.name;
            let Some(&node_id) = node_ids.get(name) else {
                continue;
            };
            let want = self.cfg.set_for(node);
            let acc = access.get(name);
            let (mut tcp, udp) = self.taken(&by_tag, node_id, acc)?;
            let label = self.label(node);
            let hy2 = want.warp_transport == "hy2";

            let tag = xc::tag("warp", name);
            // the master's WARP entry exists by master.warp on its own, whatever the template says
            let on = want.warp || (node_id == LOCAL && self.cfg.master.warp);
            let cert = self.hy2_cert(node, node_id, acc).filter(|_| hy2);
            match by_tag.get(&tag) {
                None if !on => {}
                Some(cur) if !on => {
                    self.delete(format!("{name}: WARP выключен, удаляю {tag}"), cur)?
                }
                Some(cur) => {
                    let (sort, hidden) = (
                        self.sort(node, "warp"),
                        node.hide.iter().any(|h| h == "warp"),
                    );
                    self.refresh_entry(
                        node,
                        cur,
                        &xc::remark("warp", &label, ""),
                        sort,
                        hidden,
                        want.xhttp_encryption,
                    )?;
                }
                None if acc.is_none() || (hy2 && cert.is_none()) => {
                    (self.log)(format!("{name}: WARP-подключение будет создано при «Применить» с доступом к серверу"));
                }
                None => {
                    let (payload, what) = if let Some(cert) = &cert {
                        let port = first_free(&[&[443][..], &XHTTP_PORTS].concat(), &udp)?;
                        (
                            self.hysteria_payload(node, node_id, "warp", port, cert),
                            format!("{port}/udp, Hysteria2"),
                        )
                    } else {
                        let port = first_free(&XHTTP_PORTS, &tcp)?;
                        tcp.insert(port);
                        (
                            self.xhttp_payload(node, node_id, "warp", port, want.xhttp_encryption)?
                                .0,
                            format!("{port}/tcp, XHTTP"),
                        )
                    };
                    self.change(
                        format!("{name}: создаю WARP-подключение ({what})"),
                        |p| p.add_inbound(&payload),
                    )?;
                }
            }

            let tag = xc::tag("warpup", name);
            let needed =
                want.cascade_warp && self.cfg.cascade_for(node).enabled && node_id != LOCAL;
            match by_tag.get(&tag) {
                None if !needed => {}
                Some(cur) if !needed => self.delete(
                    format!("{name}: цепочка {hub} → WARP выключена, удаляю {tag}"),
                    cur,
                )?,
                Some(cur) => self.refresh_entry(node, cur, &cur.s("remark"), 9001, true, false)?,
                None => {
                    let port = first_free(&XHTTP_PORTS, &tcp)?;
                    let place = Place {
                        tag,
                        port,
                        node_id: on_node(node_id),
                        sort_index: 9001,
                        exclude_from_sub: true,
                        remark: format!("{label} · служебный вход {hub} → WARP"),
                        share_addr: String::new(),
                    };
                    let reality = self.reality(self.direct(node).reality.resolved())?;
                    let payload = xc::build_inbound(&place, Profile::Tcp, &reality, true, None)?;
                    self.change(
                        format!(
                            "{name}: создаю служебный вход для цепочки {hub} → WARP ({port}/tcp)"
                        ),
                        |p| p.add_inbound(&payload),
                    )?;
                }
            }
        }
        Ok(())
    }

    /// Keep each node's sync list equal to the inbounds it hosts, including ones created in this run.
    fn sync_node_tags(&mut self, node_ids: &IndexMap<String, i64>) -> Result<()> {
        if self.dry {
            return Ok(());
        }
        let hosted = self.hosted()?;
        for node in flatten_nodes(&self.panel.nodes()?) {
            let (id, name) = (node.i("id"), node.s("name"));
            if node.b("transitive") || !node_ids.values().any(|x| *x == id) {
                continue;
            }
            let mut tags = hosted.get(&id).cloned().unwrap_or_default();
            tags.insert(xc::tag("direct", &name));
            if !node.strs("inboundTags").iter().eq(&tags) {
                self.sync_tags(&name, id, &tags)?;
            }
        }
        Ok(())
    }

    fn sync_remark(
        &mut self,
        cur: &Value,
        remark: &str,
        sort_index: i64,
        hidden: bool,
    ) -> Result<()> {
        let (order, was_hidden) = (cur.i("subSortIndex"), cur.b("excludeFromSub"));
        if cur["remark"] == remark
            && (if order == 0 { 1 } else { order }) == sort_index
            && was_hidden == hidden
        {
            return Ok(());
        }
        let mut updated = xc::clean(cur);
        updated["remark"] = json!(remark);
        updated["subSortIndex"] = json!(sort_index);
        updated["excludeFromSub"] = json!(hidden);
        let what = match (hidden, was_hidden) {
            (true, false) => "скрываю из подписки",
            (false, true) => "возвращаю в подписку",
            _ if cur["remark"] != remark => "обновляю название",
            _ => "меняю порядок в подписке:",
        };
        self.update(format!("{what} «{remark}»"), cur, &updated)
    }

    /// Hysteria2 entries on the master for each node (plain and → WARP), sharing the node's cascade exit.
    fn ensure_cascade_hy2(&mut self, nodes: &[NodeConfig]) -> Result<()> {
        self.fresh.clear();
        let by_tag = self.by_tag()?;
        let mut udp: Ports = by_tag
            .values()
            .filter(|i| !i.b("nodeId") && is_hysteria(i))
            .map(port_of)
            .collect();
        let hub = self.hub();
        for node in nodes {
            let set = self.cfg.set_for(node);
            for (kind, hide_key, enabled) in [
                ("rhy2", "cascade_hy2", set.cascade_hysteria2),
                ("rwarp", "cascade_warp", set.cascade_warp),
            ] {
                let name = &node.name;
                let tag = xc::tag(kind, name);
                let cur = by_tag.get(&tag);
                if !(enabled && self.cfg.cascade_for(node).enabled) {
                    if let Some(cur) = cur {
                        self.delete(format!("мастер: удаляю {tag}"), cur)?;
                    }
                    continue;
                }
                let place = Place {
                    tag: tag.clone(),
                    remark: xc::remark(kind, &self.label(node), &hub),
                    sort_index: self.sort(node, kind),
                    exclude_from_sub: node.hide.iter().any(|h| h == hide_key),
                    ..Place::default()
                };
                if let Some(cur) = cur {
                    if !self.sync_master_domain(cur)? {
                        self.sync_remark(
                            cur,
                            &place.remark,
                            place.sort_index,
                            place.exclude_from_sub,
                        )?;
                    }
                    continue;
                }
                let Some(domain) = self.domain() else {
                    (self.log)(format!("{name}: для каскада по Hysteria2 нужен домен главного сервера (кнопка «Домен подписки»)"));
                    continue;
                };
                let port = first_free(&HY2_PORTS, &udp)?;
                udp.insert(port);
                let payload = xc::build_hysteria_inbound(
                    &Place {
                        port,
                        share_addr: domain.clone(),
                        ..place
                    },
                    &domain,
                    &domain_cert(&domain),
                );
                let what = if kind == "rwarp" {
                    format!("цепочку {hub} → {name} → WARP")
                } else {
                    "каскад по Hysteria2".into()
                };
                self.change(
                    format!("мастер: создаю {what} {tag} ({port}/udp)"),
                    |p| p.add_inbound(&payload),
                )?;
                self.fresh.insert(tag);
            }
        }
        Ok(())
    }

    /// Protected XHTTP entry on the master for each node (TCP twin of the Hysteria2 cascade).
    ///
    /// Reality "steals" the master's own domain (nginx decoy on 127.0.0.1), the payload is wrapped in VLESS Encryption and
    /// multiplexed with XMUX; traffic leaves through the node's cascade exit.
    fn ensure_cascade_xhttp(&mut self, nodes: &[NodeConfig]) -> Result<()> {
        let by_tag = self.by_tag()?;
        let mut tcp: Ports = by_tag
            .values()
            .filter(|i| !i.b("nodeId") && !is_hysteria(i))
            .map(port_of)
            .collect();
        tcp.extend(self.cascade_ports());
        tcp.extend(self.master_reserved()?);
        let hub = self.hub();
        for node in nodes {
            let name = &node.name;
            let tag = xc::tag("rxh", name);
            let cur = by_tag.get(&tag);
            if !(self.cfg.set_for(node).cascade_xhttp && self.cfg.cascade_for(node).enabled) {
                if let Some(cur) = cur {
                    self.delete(
                        format!("мастер: каскад по XHTTP для {name} выключен, удаляю {tag}"),
                        cur,
                    )?;
                }
                continue;
            }
            let place = Place {
                tag: tag.clone(),
                remark: xc::remark("rxh", &self.label(node), &hub),
                sort_index: self.sort(node, "rxh"),
                exclude_from_sub: node.hide.iter().any(|h| h == "cascade_xhttp"),
                ..Place::default()
            };
            if let Some(cur) = cur {
                if !self.sync_master_domain(cur)? {
                    self.sync_remark(cur, &place.remark, place.sort_index, place.exclude_from_sub)?;
                }
                continue;
            }
            let Some(domain) = self.domain() else {
                (self.log)(format!("{name}: для каскада по XHTTP нужен домен главного сервера (кнопка «Домен подписки»)"));
                continue;
            };
            let port = first_free(&[2053, 2083, 2087, 2096, 9443, 10443], &tcp)?;
            tcp.insert(port);
            let reality = self.reality((
                format!("127.0.0.1:{}", self.cfg.master.decoy_port),
                self.master_names(),
                "firefox".into(),
            ))?;
            let enc = self.vless_enc()?;
            let payload = xc::build_inbound(
                &Place {
                    port,
                    share_addr: domain,
                    ..place
                },
                Profile::XhttpEnc,
                &reality,
                false,
                Some(&enc),
            )?;
            self.change(
                format!(
                    "мастер: создаю каскад по XHTTP + VLESS Encryption {tag} ({port}/tcp → {name})"
                ),
                |p| p.add_inbound(&payload),
            )?;
            self.fresh.insert(tag);
        }
        Ok(())
    }

    /// A master entry made for another domain (after a switch to the reserve one): move its link address, Reality SNI or
    /// Hysteria2 certificate to the current domain. Keys stay, so a subscription refresh is enough.
    fn sync_master_domain(&mut self, cur: &Value) -> Result<bool> {
        let Some(d) = self.domain() else {
            return Ok(false);
        };
        let names = self.master_names();
        let reality = &cur["streamSettings"]["realitySettings"];
        if cur["shareAddr"] == d && (!truthy(reality) || reality.strs("serverNames") == names) {
            return Ok(false);
        }
        let mut updated = xc::clean(cur);
        updated["shareAddrStrategy"] = json!("custom");
        updated["shareAddr"] = json!(d);
        let security = updated["streamSettings"].s("security");
        if security == "reality" {
            // Every domain of the master: links on the reserve domain (3x-ui hosts) carry its name as SNI.
            updated["streamSettings"]["realitySettings"]["serverNames"] = json!(names);
        } else if security == "tls" {
            let tls = &mut updated["streamSettings"]["tlsSettings"];
            tls["serverName"] = json!(d);
            for c in tls["certificates"]
                .as_array_mut()
                .into_iter()
                .flatten()
                .filter(|c| c.b("certificateFile"))
            {
                let files = domain_cert(&d);
                c["certificateFile"] = json!(files.cert_file);
                c["keyFile"] = json!(files.key_file);
            }
        }
        self.update(
            format!("мастер: «{}» переходит на домен {d}", cur.s("remark")),
            cur,
            &updated,
        )?;
        Ok(true)
    }

    /// Addresses of the entries via the master in subscriptions, through 3x-ui hosts.
    ///
    /// Two host groups cover every such entry: the main domain and the reserve one. Which are on is tls.address_mode — so
    /// switching to the reserve domain is just turning hosts on, the entries and their keys stay as they are, and switching
    /// back is as quick.
    fn ensure_master_hosts(&mut self) -> Result<()> {
        let rows = match self.panel.get("/hosts/list") {
            Err(e) if is_panel_error(&e) => return Ok(()), // an older 3x-ui without hosts
            other => other?,
        };
        let tls = self.cfg.tls_for(&self.cfg.master);
        let kinds = ["cascade", "rxh", "rhy2", "rwarp"].map(|k| xc::tag(k, ""));
        let mut ids: Vec<i64> = self
            .panel
            .inbounds()?
            .iter()
            .filter(|i| !i.b("nodeId") && kinds.iter().any(|k| i.s("tag").starts_with(k)))
            .map(|i| i.i("id"))
            .collect();
        ids.sort_unstable();
        let main = tls.own_domain().unwrap_or("");
        let reserve = tls
            .reserve_domains
            .iter()
            .find(|d| *d != main)
            .map_or("", String::as_str);
        let wanted = !main.is_empty() && !reserve.is_empty() && !ids.is_empty();
        let hub = self.hub();
        for ((kind, host_tag), order) in HOST_TAGS.into_iter().zip(0..) {
            let have: Vec<&Value> = rows
                .as_array()
                .into_iter()
                .flatten()
                .filter(|r| r.strs("tags").iter().any(|t| t == host_tag))
                .collect();
            let gid = have.first().map(|r| r["groupId"].clone());
            if !wanted {
                if let Some(g) = gid.filter(truthy) {
                    self.change(
                        format!("мастер: убираю хосты «{kind}»"),
                        |p| p.post_json(&format!("/hosts/del/{}", to_s(&g)), &json!({})),
                    )?;
                }
                continue;
            }
            let (address, remark, disabled) = if kind == "main" {
                (main, " · основной", tls.address_mode != "both")
            } else {
                (reserve, " · резерв", tls.address_mode == "main")
            };
            let mut payload = json!({
                "inboundIds": ids, "hosts": [address], "remark": remark, "isDisabled": disabled, "security": "same", "sni": address,
                "tags": [host_tag], "sortOrder": order,
            });
            // the panel lists one object per group (hosts[] + inboundIds[]); older builds listed a row per inbound and address
            let mut have_ids = BTreeSet::new();
            let mut have_addrs = BTreeSet::new();
            let mut groups = BTreeSet::new();
            for r in &have {
                if r.b("inboundIds") {
                    have_ids.extend(r.arr("inboundIds").iter().map(crate::util::to_i));
                } else if r.has("inboundId") {
                    have_ids.insert(r.i("inboundId"));
                }
                if r.b("hosts") {
                    have_addrs.extend(r.strs("hosts"));
                } else if r.b("address") {
                    have_addrs.insert(r.s("address"));
                }
                groups.insert(r.s("groupId"));
            }
            let same = groups.len() == 1
                && have_ids.into_iter().eq(ids.iter().copied())
                && have_addrs.into_iter().eq([address])
                && have.iter().all(|r| {
                    r.b("isDisabled") == disabled && r["sni"] == address && r["remark"] == remark
                });
            let own = gid.as_ref().map(to_s).unwrap_or_default();
            for extra in groups.into_iter().filter(|g| *g != own) {
                self.change(
                    format!("мастер: убираю лишнюю копию хостов «{kind}»"),
                    |p| p.post_json(&format!("/hosts/del/{extra}"), &json!({})),
                )?;
            }
            if same {
                continue;
            }
            let state = if disabled {
                "выключены"
            } else {
                "включены"
            };
            if let Some(g) = gid.filter(truthy) {
                payload["groupId"] = g;
                self.change(
                    format!("мастер: хосты {address} для подключений через {hub} — {state}"),
                    |p| p.post_json(&format!("/hosts/update/{own}"), &payload),
                )?;
            } else {
                self.change(
                    format!("мастер: создаю хосты {address} для подключений через {hub} ({state})"),
                    |p| p.post_json("/hosts/add", &payload),
                )?;
            }
        }
        Ok(())
    }

    /// One local inbound on the master per node; its traffic is chained to that node.
    fn ensure_cascade_inbounds(&mut self, nodes: &[NodeConfig]) -> Result<HashSet<String>> {
        let mut result = HashSet::new();
        let by_tag = self.by_tag()?;
        let mut local: Ports = by_tag
            .values()
            .filter(|i| !i.b("nodeId"))
            .map(port_of)
            .collect();
        let services = self.master_reserved()?;
        let mut reserved = services.clone();
        reserved.extend(self.cascade_ports());
        let hub = self.hub();
        for node in nodes {
            let name = &node.name;
            let cascade = self.cfg.cascade_for(node);
            let tag = xc::tag("cascade", name);
            let cur = by_tag.get(&tag);
            if !cascade.enabled || !self.cfg.set_for(node).cascade_tcp {
                if let Some(cur) = cur {
                    self.delete(
                        format!("мастер: TCP-каскад для {name} выключен, удаляю inbound {tag}"),
                        cur,
                    )?;
                }
                continue;
            }
            let (target, names, fp) = cascade.reality.resolved();
            let port = match cascade.port.filter(|p| *p != 0).or(cur.map(port_of)) {
                Some(p) => p,
                None => free_port(
                    self.cfg.master.cascade_ports,
                    &local.union(&reserved).copied().collect(),
                )?,
            };
            if cur.is_none() && services.contains(&port) {
                self.warn(format!("{name}: порт {port} на мастере занят службой (панель, подписка или сайт-заглушка), пропускаю"));
                continue;
            }
            if cur.is_none() && local.contains(&port) {
                self.warn(format!(
                    "{name}: порт каскада {port} на мастере уже занят другим inbound, пропускаю"
                ));
                continue;
            }
            local.insert(port);
            let tls = self.cfg.tls_for(&self.cfg.master);
            let want = Wanted {
                remark: xc::remark("cascade", &self.label(node), &hub),
                port,
                target: target.clone(),
                server_names: names.clone(),
                exclude_from_sub: node.hide.iter().any(|h| h == "cascade"),
                sort_index: self.sort(node, "cascade"),
                share_addr: tls.domain().unwrap_or(&self.cfg.master.host).to_owned(),
                fingerprint: String::new(),
            };
            let Some(cur) = cur else {
                let reality = self.reality((target, names, fp))?;
                let payload = xc::build_inbound(
                    &place(&tag, &want, LOCAL),
                    Profile::by_name(&cascade.profile)?,
                    &reality,
                    false,
                    None,
                )?;
                let made = self.change(
                    format!("мастер: создаю каскадный inbound {tag} (:{port} → {name})"),
                    |p| p.add_inbound(&payload),
                )?;
                if made.is_some_and(|x| truthy(&x)) {
                    result.insert(name.clone());
                }
                continue;
            };
            if let Some(u) = xc::inbound_drift(cur, &want) {
                self.update(format!("мастер: обновляю каскадный inbound {tag}"), cur, &u)?;
            }
            result.insert(name.clone());
        }
        Ok(result)
    }

    // ---- cascade wiring -------------------------------------------------
    /// Service client the master authenticates with on every cascade upstream; its id.
    fn ensure_bridge(
        &mut self,
        nodes: &[NodeConfig],
        direct: &HashMap<String, Value>,
    ) -> Result<Option<String>> {
        let live = self.by_tag()?;
        let cascaded = || nodes.iter().filter(|n| self.cfg.cascade_for(n).enabled);
        let mut wanted: Vec<i64> = cascaded()
            .filter_map(|n| direct.get(&n.name))
            .map(|i| i.i("id"))
            .collect();
        wanted.extend(
            nodes
                .iter()
                .filter_map(|n| live.get(&xc::tag("warpup", &n.name)))
                .map(|i| i.i("id")),
        );
        // The node's own Hysteria2 entry carries «via RU · Hysteria2» on its own leg (see ensure_routes).
        wanted.extend(
            cascaded()
                .filter_map(|n| live.get(&xc::tag("hy2", &n.name)))
                .filter(|i| i.b("nodeId"))
                .map(|i| i.i("id")),
        );
        let email = self.cfg.clients.bridge_email.clone();
        let mut cur = self.panel.client(&email)?;
        if wanted.is_empty() {
            return Ok(client_uuid(&cur));
        }
        if truthy(&cur) {
            let has = client_inbounds(&cur);
            let missing: Vec<i64> = wanted.into_iter().filter(|i| !has.contains(i)).collect();
            if !missing.is_empty() {
                self.change(
                    format!("мастер: подключаю {email} к новым нодам"),
                    |p| p.attach_clients(std::slice::from_ref(&email), &missing),
                )?;
            }
        } else {
            let client = json!({
                "email": email, "flow": VISION, "enable": true, "subId": random_hex(8), "comment": "xui-fleet: мост RU → нода, не удалять",
            });
            self.change(
                format!("мастер: создаю служебного клиента {email} для каскада"),
                |p| p.add_client(&client, &wanted),
            )?;
            cur = if self.dry {
                Value::Null
            } else {
                self.panel.client(&email)?
            };
        }
        Ok(client_uuid(&cur))
    }

    /// A real request through the outbound, run by the master's own Xray (a few tries). A dry run (the «is everything
    /// applied?» check) sends no traffic: it keeps what the last real run chose — `in_use`, the leg is already in the
    /// master's config — so a leg that does not pass is not reported as a pending change forever.
    fn leg_works(&self, outbound: &Value, in_use: bool) -> bool {
        if self.dry {
            return in_use;
        }
        let mut probe = outbound.clone();
        probe["tag"] = json!("fleet-leg-test");
        let mut why = String::new();
        for attempt in 0..3 {
            if attempt > 0 {
                sleep(4.0); // a server that has just restarted its entry needs a few seconds
            }
            match self.panel.test_outbound(&probe) {
                Ok(got) if got.b("success") => return true,
                Ok(got) => {
                    why = ["msg", "error", "httpStatus"]
                        .iter()
                        .find(|k| got.b(k))
                        .map_or(String::new(), |k| got.s(k))
                }
                Err(e) => why = e.to_string(),
            }
        }
        if !why.is_empty() {
            (self.log)(format!(
                "проверка Hysteria2 до {}: {}",
                outbound["settings"].s("address"),
                crate::util::cut(&why, 160)
            ));
        }
        false
    }

    fn ensure_routes(
        &mut self,
        direct: &HashMap<String, Value>,
        cascade: &HashSet<String>,
        bridge_id: Option<&str>,
    ) -> Result<()> {
        let template = self.panel.xray_template()?;
        // Start from what is already routed so a partial run (--only) keeps other nodes.
        let mut routes: BTreeMap<String, Value> = BTreeMap::new();
        let existing: HashMap<String, &Value> = template
            .arr("outbounds")
            .iter()
            .map(|o| (o.s("tag"), o))
            .collect();
        // Reading is safe in a dry run too; entries a dry run would create are in `fresh`.
        let live = self.by_tag()?;
        let hub = self.hub();
        let cfg = self.cfg;
        for node in cfg
            .nodes
            .iter()
            .filter(|n| n.enabled && cfg.cascade_for(n).enabled)
        {
            let name = &node.name;
            let address = node
                .panel_address
                .as_deref()
                .filter(|a| !a.is_empty())
                .unwrap_or(&node.host);
            // One exit per node; every RU entry for that node (VLESS, Hysteria2) is routed to it.
            let o_tag = xc::out_tag(name);
            let out = match (direct.get(name), bridge_id) {
                (Some(upstream), Some(id)) => {
                    let network = upstream["streamSettings"].s("network");
                    let flow = if network.is_empty() || network == "tcp" {
                        VISION
                    } else {
                        ""
                    };
                    xc::outbound_for_inbound(upstream, &o_tag, address, id, flow)?
                }
                _ => match existing.get(&o_tag) {
                    Some(o) => (*o).clone(),
                    None => continue,
                },
            };
            let exists = |tag: &str| live.contains_key(tag) || self.fresh.contains(tag);
            let in_tag = xc::tag("cascade", name);
            if cascade.contains(name) || exists(&in_tag) {
                routes.insert(in_tag, out.clone());
            }
            for tag in [xc::tag("rhy2", name), xc::tag("rxh", name)] {
                if exists(&tag) {
                    routes.insert(tag, out.clone());
                }
            }
            // RU -> node -> WARP: its own exit, dialing the node's hidden WARP upstream.
            let warp_tag = xc::tag("out-warp", name);
            let warp_out = match (live.get(&xc::tag("warpup", name)), bridge_id) {
                (Some(up), Some(id)) => Some(xc::outbound_for_inbound(
                    up, &warp_tag, address, id, VISION,
                )?),
                _ => existing.get(&warp_tag).map(|o| (*o).clone()),
            };
            let rw = xc::tag("rwarp", name);
            if let Some(o) = warp_out.filter(|_| exists(&rw)) {
                routes.insert(rw, o);
            }
            // «via RU · Hysteria2» goes on to the node over the node's own Hysteria2 entry, not over its Reality entry: two
            // independent legs, so a dead masking site (or a Reality block) leaves this way working. The bridge's password is
            // the one the node's entry holds (the panel makes it when the bridge is attached), and the leg is switched only
            // after a real request through it from the master succeeds: UDP to some ports (443 above all — it looks like QUIC)
            // is cut on the way out of Russia, and then Reality stays.
            let rh = xc::tag("rhy2", name);
            // An entry switched off in «Входящие» has nothing listening: no leg to try (and nothing to warn about).
            let Some(hy) = live
                .get(&xc::tag("hy2", name))
                .filter(|h| h.b("nodeId") && (h.b("enable") || !h.has("enable")))
            else {
                continue;
            };
            let auth = hy["settings"]
                .arr("clients")
                .iter()
                .find(|c| c["email"] == cfg.clients.bridge_email && c.b("auth"))
                .map(|c| c.s("auth"));
            let Some(auth) = auth.filter(|_| routes.contains_key(&rh)) else {
                continue;
            };
            let leg_tag = xc::tag("out-hy2", name);
            let leg = xc::hy2_outbound_for_inbound(hy, &leg_tag, address, &auth);
            if self.leg_works(&leg, existing.contains_key(&leg_tag)) {
                routes.insert(rh, leg);
            } else if !self.dry {
                self.warn(format!(
                    "{name}: Hysteria2 от главного сервера до сервера не проходит (порт {}/udp) — «через {hub} · Hysteria2» идёт к нему через Reality",
                    hy.i("port")
                ));
            }
        }
        let merged = self.merged(&template, &routes);
        if merged != template {
            let ru = if cfg.routing.ru_direct_on_master && !routes.is_empty() {
                ", российские сайты — напрямую с мастера"
            } else {
                ""
            };
            self.change(
                format!(
                    "мастер{ru}: обновляю outbounds и маршруты каскада ({} шт.), перезапускаю Xray",
                    routes.len()
                ),
                |p| save_template(p, &merged),
            )?;
        }
        Ok(())
    }

    fn merged(&self, template: &Value, routes: &BTreeMap<String, Value>) -> Value {
        let (r, telegram) = (
            &self.cfg.routing,
            self.cfg.notify.telegram.enabled || self.cfg.telegram_proxy.enabled,
        );
        xc::merge_template(
            template,
            routes,
            r.ru_direct_on_master,
            &r.direct_all(),
            telegram,
        )
    }

    // ---- clients --------------------------------------------------------
    /// The entries users get, per server they lead to (the cascades «via RU» belong to the node they end on).
    pub fn facing_by_server(&self) -> Result<ByServer> {
        let by_tag = self.by_tag()?;
        let master = &self.cfg.master;
        let id = |kind: &str, name: &str| by_tag.get(&xc::tag(kind, name)).map(|i| i.i("id"));
        let mut out = ByServer::new();
        for node in self.servers().iter().filter(|n| n.enabled) {
            let ids = out.entry(node.name.clone()).or_default();
            ids.extend(id("direct", &node.name).filter(|_| self.direct(node).enabled));
            ids.extend(id("cascade", &node.name).filter(|_| self.cfg.cascade_for(node).enabled));
            ids.extend(
                ["xhttp", "hy2", "rhy2", "rxh", "warp", "rwarp"]
                    .iter()
                    .filter_map(|k| id(k, &node.name)),
            );
        }
        if let Some(own) = by_tag
            .get(&xc::tag("warp", &master.name))
            .filter(|i| master.warp && !master.vpn && !i.b("nodeId"))
        {
            out.entry(master.name.clone())
                .or_default()
                .push(own.i("id")); // master.warp: every user gets it too
        }
        out.retain(|_, ids| !ids.is_empty());
        Ok(out)
    }

    /// The entries a member of the group gets; None — no restriction (no group, an unknown one, or «all servers»). A group
    /// whose servers give nothing now (switched off, being set up) is not a reason to cut its members off.
    pub fn wanted_for(&self, group: &str, by_server: &ByServer) -> Option<BTreeSet<i64>> {
        let g = self
            .cfg
            .group(group)
            .filter(|g| !group.is_empty() && !g.servers.is_empty())?;
        let ids: BTreeSet<i64> = g
            .servers
            .iter()
            .filter_map(|s| by_server.get(s))
            .flatten()
            .copied()
            .collect();
        (!ids.is_empty()).then_some(ids)
    }

    /// One user right after their group changed: attach what the group gives, detach what it does not.
    pub fn sync_client(&mut self, client: &Value, by_server: &ByServer) -> Result<()> {
        let email = client.s("email");
        if self.cfg.clients.is_service(&email) {
            return Ok(());
        }
        let facing: BTreeSet<i64> = by_server.values().flatten().copied().collect();
        let attached: BTreeSet<i64> = client
            .arr("inboundIds")
            .iter()
            .map(crate::util::to_i)
            .collect();
        let want = self
            .wanted_for(&client.s("group"), by_server)
            .unwrap_or_else(|| facing.clone());
        let missing: Vec<i64> = want.difference(&attached).copied().collect();
        let extra: Vec<i64> = attached
            .intersection(&facing)
            .filter(|i| !want.contains(i))
            .copied()
            .collect();
        let who = [email];
        if !missing.is_empty() {
            self.change(
                format!("мастер: {} — подключаю {} входящих", who[0], missing.len()),
                |p| p.attach_clients(&who, &missing),
            )?;
        }
        if !extra.is_empty() {
            let message = format!(
                "мастер: {} — по группе «{}» убираю {} входящих",
                who[0],
                client.s("group"),
                extra.len()
            );
            self.change(message, |p| p.detach_clients(&who, &extra))?;
        }
        Ok(())
    }

    pub(crate) fn ensure_users(&mut self) -> Result<()> {
        let by_server = self.facing_by_server()?;
        let facing: Vec<i64> = by_server.values().flatten().copied().collect();
        if facing.is_empty() {
            return Ok(());
        }
        let cfg = self.cfg;
        let (bridge, check) = (&cfg.clients.bridge_email, &cfg.clients.check_email);
        let mut clients: IndexMap<String, Value> = self
            .panel
            .clients()?
            .iter()
            .map(client_view)
            .map(|c| (c.s("email"), c))
            .collect();
        if !clients.contains_key(check) {
            let payload = json!({
                "email": check, "flow": VISION, "enable": true, "subId": random_hex(8), "comment": "служебный: проверка подключений xui-fleet",
            });
            self.change(
                format!("мастер: создаю служебного клиента {check} для проверки подключений"),
                |p| p.add_client(&payload, &facing),
            )?;
            clients.insert(check.clone(), json!({"email": check, "inboundIds": facing}));
        }
        for user in &cfg.users {
            if clients.contains_key(&user.name) {
                continue;
            }
            let payload = json!({
                "email": user.name, "flow": VISION, "enable": true, "subId": random_hex(8), "comment": user.comment,
                "totalGB": (user.total_gb * 1024f64.powi(3)) as i64, "limitIp": user.limit_ip,
            });
            self.change(
                format!("мастер: создаю пользователя {}", user.name),
                |p| p.add_client(&payload, &facing),
            )?;
            clients.insert(
                user.name.clone(),
                json!({"email": user.name, "inboundIds": facing}),
            );
        }
        let all: BTreeSet<i64> = facing.iter().copied().collect();
        let mut groups: IndexMap<Vec<i64>, Vec<String>> = IndexMap::new();
        for (email, client) in &clients {
            let attached: BTreeSet<i64> = client
                .arr("inboundIds")
                .iter()
                .map(crate::util::to_i)
                .collect();
            let declared = email == check || cfg.users.iter().any(|u| u.name == *email);
            if email == bridge
                || !(declared || (cfg.clients.sync_all && !attached.is_disjoint(&all)))
            {
                continue;
            }
            if email != check && self.wanted_for(&client.s("group"), &by_server).is_some() {
                // a member of a group with its own servers: exactly those
                self.sync_client(client, &by_server)?;
                continue;
            }
            let missing: Vec<i64> = all.difference(&attached).copied().collect();
            if !missing.is_empty() {
                groups.entry(missing).or_default().push(email.clone());
            }
        }
        for (missing, emails) in groups {
            let message = format!(
                "мастер: подключаю {} клиент(ов) к {} новым inbound",
                emails.len(),
                missing.len()
            );
            self.change(message, |p| p.attach_clients(&emails, &missing))?;
        }
        Ok(())
    }

    // ---- the Telegram proxy (MTProto) ----------------------------------
    /// What the proxy entry is: FakeTLS under the master's own domain; what is not a client of the proxy goes to the master's
    /// site (nginx on 443) — a stranger sees that site; Telegram is reached through the cascades.
    pub fn mtproto_settings(&self) -> Value {
        let tls = self.cfg.tls_for(&self.cfg.master);
        let mut out = json!({
            "fakeTlsDomain": tls.domain().unwrap_or("www.cloudflare.com"), "routeThroughXray": true, "routeXrayPort": xc::MTPROTO_ROUTE_PORT,
            "outboundTag": xc::TG_TAG,
        });
        if tls.domain().is_some() && self.cfg.defaults.hardening.cover_site {
            out["domainFronting"] = json!({"ip": "127.0.0.1", "port": 443});
        }
        out
    }

    fn ensure_telegram_proxy(&mut self) -> Result<()> {
        let tp = &self.cfg.telegram_proxy;
        let cur = self.by_tag()?.shift_remove(xc::MTPROTO_TAG);
        if !tp.enabled || self.cfg.nodes.is_empty() {
            if let Some(cur) = cur {
                self.delete("мастер: убираю прокси для Telegram".into(), &cur)?;
            } else if tp.enabled {
                self.warn("прокси для Telegram: нужен хотя бы один зарубежный сервер — через него прокси ходит в Telegram".into());
            }
            return Ok(());
        }
        let want = self.mtproto_settings();
        let cur = if let Some(cur) = cur {
            let settings = &cur["settings"];
            let fits = want
                .as_object()
                .into_iter()
                .flatten()
                .all(|(k, v)| subset(&settings[k], v));
            if !fits || (tp.port != 0 && port_of(&cur) != tp.port) || !cur.b("excludeFromSub") {
                let mut update = xc::clean(&cur);
                if !update["settings"].is_object() {
                    update["settings"] = json!({});
                }
                for (k, v) in want.as_object().into_iter().flatten() {
                    match (update["settings"][k].as_object_mut(), v.as_object()) {
                        (Some(old), Some(new)) => old.extend(new.clone()),
                        _ => update["settings"][k] = v.clone(),
                    }
                }
                update["excludeFromSub"] = json!(true);
                if tp.port != 0 {
                    update["port"] = json!(tp.port);
                }
                self.update("мастер: обновляю прокси для Telegram".into(), &cur, &update)?;
            }
            cur
        } else {
            let mut used: Ports = self
                .panel
                .inbounds()?
                .iter()
                .filter(|i| !i.b("nodeId"))
                .map(port_of)
                .collect();
            used.extend(self.master_reserved()?);
            used.insert(443);
            let port = if tp.port == 0 {
                free_port(self.cfg.master.cascade_ports, &used)?
            } else {
                tp.port
            };
            let mut settings = want;
            settings["clients"] = json!([]);
            // Happ cannot use it: not in subscriptions
            let payload = json!({
                "enable": true, "remark": "Telegram-прокси", "listen": "", "port": port, "protocol": "mtproto", "tag": xc::MTPROTO_TAG,
                "expiryTime": 0, "total": 0, "excludeFromSub": true, "settings": settings, "streamSettings": {}, "sniffing": {},
            });
            match self
                .change(
                    format!("мастер: создаю прокси для Telegram (:{port})"),
                    |p| p.add_inbound(&payload),
                )?
                .filter(truthy)
            {
                Some(made) => made,
                None => return Ok(()),
            }
        };
        // every user gets their own key (the panel makes it on attach); the bridge does not need one, the check client gets
        // one so the live check can test the proxy without touching real users
        let id = cur.i("id");
        let missing: Vec<String> = self
            .panel
            .clients()?
            .iter()
            .map(client_view)
            .filter(|c| {
                let on = client_inbounds(c);
                c.b("email")
                    && c["email"] != self.cfg.clients.bridge_email
                    && !on.is_empty()
                    && !on.contains(&id)
            })
            .map(|c| c.s("email"))
            .collect();
        if !missing.is_empty() {
            self.change(
                format!(
                    "мастер: даю прокси для Telegram {} пользовател(ям)",
                    missing.len()
                ),
                |p| p.attach_clients(&missing, &[id]),
            )?;
        }
        Ok(())
    }

    // ---- subscription ---------------------------------------------------
    pub(crate) fn ensure_subscription_settings(&mut self) -> Result<()> {
        let mut s = self.panel.settings()?;
        let mut changed: Vec<String> = vec![];
        let clients = &self.cfg.clients;
        let mode = self.cfg.tls_for(&self.cfg.master).address_mode;
        if !s.b("subEnable") {
            s["subEnable"] = json!(true);
            changed.push("включаю сервер подписок".into());
        }
        if s.b("webCertFile") && !s.b("subCertFile") {
            s["subCertFile"] = s["webCertFile"].clone();
            s["subKeyFile"] = s["webKeyFile"].clone();
            changed.push("включаю HTTPS для подписок (сертификат панели)".into());
        }
        let template = s.s("remarkTemplate");
        if mode != "main" && !template.is_empty() && !template.contains("{{HOST}}") {
            // Links of the reserve/main hosts must be told apart: put the host's name right after the entry's.
            let with_host = template.replacen("{{INBOUND}}", "{{INBOUND}}{{HOST}}", 1);
            s["remarkTemplate"] = json!(if with_host == template {
                template + "{{HOST}}"
            } else {
                with_host
            });
            changed.push(
                "в именах подключений появится пометка основного или резервного адреса".into(),
            );
        }
        // 3x-ui's stock template glues the account name to an entry («UK · основной-Main-Денис-phone»): users see an internal
        // name in the app. Drop it from the stock template; a template written in the panel by hand stays.
        let template = s.s("remarkTemplate");
        if template == STOCK_REMARK
            || template == STOCK_REMARK.replacen("{{INBOUND}}", "{{INBOUND}}{{HOST}}", 1)
        {
            s["remarkTemplate"] = json!(template.replace("-{{EMAIL}}", ""));
            changed.push("в названиях подключений больше нет имени учётной записи".into());
        }
        let r = &self.cfg.routing;
        let rules = s.s("subRoutingRules");
        if r.client_profile {
            let link = xc::happ_routing_link(&r.direct_all(), xc::PROFILE_NAME);
            if !s.b("subEnableRouting") || rules != link {
                s["subEnableRouting"] = json!(true);
                s["subRoutingRules"] = json!(link);
                changed.push("подписка передаёт Happ профиль «RU напрямую»".into());
            }
        } else if rules
            .strip_prefix("happ://routing/onadd/")
            .and_then(|b| unb64(b).ok())
            .is_some_and(|b| String::from_utf8_lossy(&b).contains(xc::PROFILE_NAME))
        {
            s["subEnableRouting"] = json!(false);
            s["subRoutingRules"] = json!("");
            changed.push("убираю профиль «RU напрямую» из подписки".into());
        }
        self.ensure_incy_profile(&mut s, &mut changed);
        // An empty value in the config: one set in the panel itself stays.
        let mut own = |s: &mut Value, key: &str, value: &str, what: String| {
            if !value.is_empty() && s.s(key) != value {
                s[key] = json!(value);
                changed.push(what);
            }
        };
        own(
            &mut s,
            "subTitle",
            &clients.vpn_name,
            format!("название VPN в приложениях — «{}»", clients.vpn_name),
        );
        own(
            &mut s,
            "subSupportUrl",
            &clients.support_url,
            "кнопка «Поддержка» в приложениях".into(),
        );
        // What a person sees in the app when the subscription ends: in Russian and with what to do, instead of 3x-ui's English
        // defaults; a reminder from Happ beforehand; its «renew» button leads to support. Texts someone wrote in the panel
        // themselves are left alone — only the stock ones are replaced.
        let mut translated = false;
        for (key, stock, ours) in [
            ("subExpiredTemplate", STOCK_EXPIRED, "⛔ Подписка закончилась {{EXPIRE_DATE}} — напишите администратору, чтобы продлить"),
            ("subTrafficDepletedTemplate", STOCK_DEPLETED, "🚫 Трафик закончился ({{TRAFFIC_USED}} из {{TRAFFIC_TOTAL}}) — напишите администратору"),
        ] {
            let now = s.s(key);
            if now.is_empty() || now == stock {
                s[key] = json!(ours);
                translated = true;
            }
        }
        if translated {
            changed.push("сообщения об окончании подписки — по-русски".into());
        }
        if !clients.announce.is_empty() && s.s("subAnnounce") != clients.announce {
            s["subAnnounce"] = json!(clients.announce);
            changed.push("объявление в приложениях".into());
        }
        // The second one is Happ's banner «подписка заканчивается через N дней» (3 days before and after the end, with the
        // renew button). 3x-ui sends every Happ header above only with «Happ auto-detect» on; without it they were set but
        // never reached the app. It adds nothing else of note: the fields left empty send nothing, and its own default asks
        // Happ to lock the local proxy with a password.
        for (key, what) in [
            (
                "subHappNotificationExpire",
                "Happ напоминает об окончании подписки",
            ),
            (
                "subHappSubExpire",
                "Happ показывает, сколько дней осталось до конца подписки",
            ),
            (
                "subHappAutoDetect",
                "подписка передаёт Happ напоминания о сроке",
            ),
        ] {
            if s.has(key) && s[key] != true {
                s[key] = json!(true);
                changed.push(what.into());
            }
        }
        if !clients.support_url.is_empty()
            && s.has("subHappSubExpireButtonLink")
            && !s.b("subHappSubExpireButtonLink")
        {
            s["subHappSubExpireButtonLink"] = json!(clients.support_url);
            changed.push("кнопка продления в Happ ведёт в поддержку".into());
        }
        // With «main and reserve» every entry via the master comes twice. The list reads better with all the main ones first
        // (by country, best first), then the reserve copies, then the direct entries — 3x-ui's «hosts first».
        if s.has("subHostSortMode") {
            let both = mode == "both";
            let hosts_first = s["subHostSortMode"] == "hosts-first";
            if both != hosts_first {
                s["subHostSortMode"] = json!(if both { "hosts-first" } else { "inbound-first" });
                let what = if both {
                    "в подписке сначала основные подключения, резервные копии ниже"
                } else {
                    "обычный порядок подключений в подписке"
                };
                changed.push(what.into());
            }
        }
        self.ensure_telegram(&mut s, &mut changed);
        if s.i("subUpdates") == 12 {
            // 3x-ui's default: changes reach people within 4 hours, not 12
            s["subUpdates"] = json!(4);
            changed.push("приложения обновляют подписку раз в 4 часа".into());
        }
        if !changed.is_empty() {
            self.change(
                format!("мастер: {}, перезапускаю панель", changed.join(", ")),
                |p| {
                    p.update_settings(&s)?;
                    p.restart_panel()?;
                    sleep(4.0);
                    p.wait_ready(90)
                },
            )?;
        }
        Ok(())
    }

    /// Alerts from the bot built into the master's 3x-ui (it runs there around the clock). Its way to Telegram is the local
    /// SOCKS entry over the cascades (Telegram is blocked from Russia). The token is set once by the app's «connect» step: the
    /// panel never shows it back and keeps it when the field comes empty. A bot someone set up in the panel by hand is left
    /// alone while xui-fleet's alerts are off.
    fn ensure_telegram(&mut self, s: &mut Value, changed: &mut Vec<String>) {
        let tg = &self.cfg.notify.telegram;
        let want = if tg.enabled {
            if !s.b("hasTgBotToken") && !tg.chat_id.is_empty() && !self.dry {
                // (while connecting: no token yet)
                self.report.warnings.push("уведомления в Telegram включены, но у бота нет токена — подключите бота заново".into());
            }
            json!({
                "tgBotEnable": s.b("hasTgBotToken"), "tgBotProxy": xc::TG_PROXY, "tgBotChatId": tg.chat_id, "tgLang": "ru-RU",
                "tgEnabledEvents": tg.panel_events(), "tgRunTime": format!("@{}", tg.report), "tgBotBackup": tg.backup,
                "expireDiff": tg.expire_days, "trafficDiff": tg.traffic_gb,
            })
        } else if s["tgBotProxy"] == xc::TG_PROXY {
            json!({"tgBotEnable": false, "tgBotProxy": ""})
        } else {
            return;
        };
        let (mut any, mut switched) = (false, false);
        for (k, v) in want.as_object().into_iter().flatten() {
            if s[k] != *v {
                s[k] = v.clone();
                any = true;
                switched |= k == "tgBotEnable";
            }
        }
        if switched {
            changed.push(format!(
                "уведомления в Telegram {}",
                if want.b("tgBotEnable") {
                    "включены"
                } else {
                    "выключены"
                }
            ));
        } else if any {
            changed.push("обновляю уведомления в Telegram".into());
        }
    }

    /// The same «RU напрямую» profile for INCY: 3x-ui sends it to INCY in the subscription body (its own fields, Happ's header
    /// is not passed to INCY). Its LastUpdated only moves when the rules change, since INCY takes a new version of a profile
    /// only when that time grows.
    fn ensure_incy_profile(&self, s: &mut Value, changed: &mut Vec<String>) {
        let r = &self.cfg.routing;
        let cur = s.s("subIncyRoutingRules");
        let old = if cur.starts_with("incy://") {
            xc::profile_from_link(&cur)
        } else {
            None
        };
        if r.client_profile {
            let link = |stamp| xc::incy_routing_link(&r.direct_all(), xc::PROFILE_NAME, stamp);
            let kept = link(old.map_or(0, |o| o.i("LastUpdated")));
            let same = kept == cur;
            if !same || !switch_on(&s["subIncyEnableRouting"]) {
                s["subIncyEnableRouting"] = json!(true);
                s["subIncyRoutingRules"] = json!(if same { kept } else { link(now_i()) });
                changed.push("подписка передаёт INCY профиль «RU напрямую»".into());
            }
        } else if old.is_some_and(|o| o["Name"] == xc::PROFILE_NAME) {
            s["subIncyEnableRouting"] = json!(false);
            s["subIncyRoutingRules"] = json!("");
            changed.push("убираю профиль «RU напрямую» из подписки INCY".into());
        }
    }

    pub fn subscription_base(&self) -> Result<String> {
        subscription_base(self.panel, self.cfg)
    }

    pub(crate) fn collect_subscriptions(&mut self) -> Result<()> {
        let base = self.subscription_base()?;
        if base.starts_with("http://") {
            self.warn(
                "подписки отдаются по HTTP без шифрования: задайте master.tls (domain или ip)"
                    .into(),
            );
        }
        for client in self.panel.clients()?.iter().map(client_view) {
            let email = client.s("email");
            if !self.cfg.clients.is_service(&email) && client.b("subId") {
                self.report
                    .subscriptions
                    .insert(email, base.clone() + &client.s("subId"));
            }
        }
        Ok(())
    }

    // ---- hygiene --------------------------------------------------------
    fn check_orphans(&mut self) -> Result<()> {
        let master = &self.cfg.master;
        // master.warp: the master's own WARP entry is meant to be there (it is not a node)
        let own_warp = xc::tag("warp", &master.name);
        for tag in self
            .by_tag()?
            .keys()
            .filter(|t| !(master.warp && **t == own_warp))
        {
            let Some((kind, name)) = xc::inbound_kind(tag).filter(|k| k.0 != "rxh") else {
                continue;
            };
            let _ = kind;
            if !(self.cfg.nodes.iter().any(|n| n.name == name)
                || (master.vpn && master.name == name))
            {
                self.warn(format!("на мастере остался {tag}, но ноды нет в конфиге: `xui-fleet node remove {name}`"));
            }
        }
        Ok(())
    }

    /// Tear down everything the fleet created for a node (works by tag).
    pub fn remove_node(&mut self, name: &str) -> Result<()> {
        let by_tag = self.by_tag()?;
        let template = self.panel.xray_template()?;
        let out = xc::out_tag("");
        let mut routes = BTreeMap::new();
        for o in template
            .arr("outbounds")
            .iter()
            .filter(|o| o.s("tag").starts_with(&out))
        {
            for r in template["routing"]
                .arr("rules")
                .iter()
                .filter(|r| r["outboundTag"] == o["tag"] && r.b("inboundTag"))
            {
                routes.insert(to_s(&r["inboundTag"][0]), o.clone());
            }
        }
        for kind in ["cascade", "rhy2", "rwarp", "rxh"] {
            routes.remove(&xc::tag(kind, name));
        }
        let merged = self.merged(&template, &routes);
        if merged != template {
            self.change(
                format!("мастер: убираю outbound и маршрут каскада для {name}"),
                |p| save_template(p, &merged),
            )?;
        }
        let tags = [
            "cascade", "rhy2", "rwarp", "rxh", "xhttp", "hy2", "warp", "warpup", "direct",
        ]
        .map(|k| xc::tag(k, name));
        for tag in &tags {
            if let Some(i) = by_tag.get(tag) {
                self.delete(format!("мастер: удаляю inbound {tag}"), i)?;
            }
        }
        let node_ids: Vec<i64> = flatten_nodes(&self.panel.nodes()?)
            .iter()
            .filter(|n| n["name"] == name && !n.b("transitive"))
            .map(|n| n.i("id"))
            .collect();
        for id in &node_ids {
            self.change(format!("мастер: удаляю ноду {name}"), |p| {
                p.delete_node(*id)
            })?;
        }
        if self.dry {
            return Ok(());
        }
        // A node still online can report its own inbounds back to the master between the two steps above, and the master
        // imports them again (seen on 3x-ui 3.11). Check again and remove what came back.
        for _ in 0..3 {
            let mut back = self.panel.inbounds()?;
            back.retain(|i| {
                tags.contains(&i.s("tag")) || (i.b("nodeId") && node_ids.contains(&i.i("nodeId")))
            });
            if back.is_empty() {
                return Ok(());
            }
            for i in back {
                self.delete(
                    format!("мастер: удаляю вернувшийся inbound {}", i.s("tag")),
                    &i,
                )?;
            }
            sleep(2.0);
        }
        self.warn(format!("мастер: подключения ноды {name} возвращаются после удаления — удалите их во вкладке «Входящие» панели"));
        Ok(())
    }
}

// ---- module helpers -----------------------------------------------------
pub fn save_template(panel: &Panel, template: &Value) -> Result<()> {
    panel.save_xray_template(template)?;
    panel.restart_xray()
}

pub fn subscription_base(panel: &Panel, cfg: &FleetConfig) -> Result<String> {
    let s = panel.settings()?;
    if s.b("subURI") {
        return Ok(s.s("subURI"));
    }
    let tls = cfg.tls_for(&cfg.master);
    let host = if s.b("subDomain") {
        s.s("subDomain")
    } else {
        tls.domain().unwrap_or(&cfg.master.host).to_owned()
    };
    let or = |key: &str, default: &str| {
        if s.has(key) {
            s.s(key)
        } else {
            default.to_owned()
        }
    };
    let scheme = if s.b("subCertFile") { "https" } else { "http" };
    Ok(format!(
        "{scheme}://{host}:{}{}",
        or("subPort", "2096"),
        or("subPath", "/sub/")
    ))
}

fn on_node(node_id: i64) -> Option<i64> {
    (node_id != LOCAL).then_some(node_id)
}

fn place(tag: &str, w: &Wanted, node_id: i64) -> Place {
    Place {
        tag: tag.into(),
        remark: w.remark.clone(),
        port: w.port,
        node_id: on_node(node_id),
        sort_index: w.sort_index,
        share_addr: w.share_addr.clone(),
        exclude_from_sub: w.exclude_from_sub,
    }
}

/// The Let's Encrypt certificate of one of the master's domains.
fn domain_cert(domain: &str) -> HysteriaCert {
    HysteriaCert {
        cert_file: format!("/root/cert/{domain}/fullchain.pem"),
        key_file: format!("/root/cert/{domain}/privkey.pem"),
        ..HysteriaCert::default()
    }
}

fn node_payload(node: &NodeConfig, acc: &NodeAccess, tags: &BTreeSet<String>) -> Value {
    let mut all = tags.clone();
    all.insert(xc::tag("direct", &node.name));
    let mut payload = json!({
        "name": node.name,
        "remark": node.label.as_deref().unwrap_or(""),
        "scheme": acc.scheme,
        "address": acc.address,
        "port": acc.port,
        "basePath": acc.base_path,
        "enable": true,
        "allowPrivateAddress": acc.allow_private_address,
        "tlsVerifyMode": acc.tls_verify_mode,
        "pinnedCertSha256": acc.pinned_cert_sha256,
        // Never adopt the node's own inbounds: on a live server they belong to its owner.
        "inboundSyncMode": "selected",
        "inboundTags": all,
    });
    if !acc.api_token.is_empty() {
        payload["apiToken"] = json!(acc.api_token);
    }
    payload
}

pub fn flatten_nodes(nodes: &[Value]) -> Vec<Value> {
    nodes
        .iter()
        .flat_map(|n| std::iter::once(n.clone()).chain(flatten_nodes(n.arr("children"))))
        .collect()
}

/// clients/* endpoints wrap the record as {client, inboundIds}; flatten it.
pub fn client_view(entry: &Value) -> Value {
    if !entry["client"].is_object() {
        return entry.clone();
    }
    let mut view = entry["client"].clone();
    view["inboundIds"] = json!(entry.arr("inboundIds"));
    view
}

pub fn client_uuid(entry: &Value) -> Option<String> {
    client_view(entry)["uuid"].as_str().map(str::to_owned)
}

pub fn client_inbounds(entry: &Value) -> Vec<i64> {
    client_view(entry)
        .arr("inboundIds")
        .iter()
        .map(crate::util::to_i)
        .collect()
}

/// Every field of `b` has the same value in `a` (the panel may add fields of its own: proxyProtocol: false…).
fn subset(a: &Value, b: &Value) -> bool {
    match (a.as_object(), b.as_object()) {
        (Some(a), Some(b)) => b.iter().all(|(k, v)| a.get(k) == Some(v)),
        _ => a == b,
    }
}

/// 3x-ui keeps some switches as booleans and some as "true"/"1" strings.
fn switch_on(v: &Value) -> bool {
    ["true", "1", "yes", "on"].contains(&squeeze(&to_s(v)).to_lowercase().as_str())
}

const ONLY_ORDER: &str = "порядок в подписке";

fn what_changed(cur: &Value, new: &Value) -> String {
    let (a, b) = (
        &cur["streamSettings"]["realitySettings"],
        &new["streamSettings"]["realitySettings"],
    );
    let mut parts = vec![];
    if a["serverNames"] != b["serverNames"] || a["target"] != b["target"] {
        parts.push(format!(
            "SNI {}",
            b.strs("serverNames").first().map_or("?", String::as_str)
        ));
    }
    if a["settings"]["fingerprint"] != b["settings"]["fingerprint"] {
        parts.push(format!("отпечаток {}", b["settings"].s("fingerprint")));
    }
    if cur["remark"] != new["remark"] {
        parts.push("название".into());
    }
    if cur.b("excludeFromSub") != new.b("excludeFromSub") {
        parts.push("видимость в подписке".into());
    }
    if cur.i("port") != new.i("port") {
        parts.push(format!("порт {}", new.i("port")));
    }
    if parts.is_empty() {
        ONLY_ORDER.into()
    } else {
        parts.join(", ")
    }
}
