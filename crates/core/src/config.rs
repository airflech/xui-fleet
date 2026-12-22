//! Desired state of the fleet: one YAML file, checked on every read and before every write.
use crate::{
    util::{self, len, squeeze, truthy, Loose},
    yaml,
};
use anyhow::{anyhow, bail, Context, Result};
use jiff::{civil::Date, ToSpan};
use regex::Regex;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::{collections::HashSet, fs, path::Path, sync::LazyLock};

macro_rules! re {
    ($name:ident, $re:expr) => {
        static $name: LazyLock<Regex> = LazyLock::new(|| Regex::new($re).unwrap());
    };
}

/// Numbers and switches written as text (`port: "22"`, `enabled: "yes"`) are fine, as they were in the Python version.
mod lax {
    use serde::{de::Error, Deserialize, Deserializer};
    use serde_json::Value;

    fn int_of(v: &Value) -> Option<i64> {
        match v {
            Value::Number(n) => n
                .as_i64()
                .or_else(|| n.as_f64().filter(|f| f.fract() == 0.0).map(|f| f as i64)),
            Value::String(s) => s.trim().parse().ok(),
            _ => None,
        }
    }
    pub fn int<'d, T: TryFrom<i64>, D: Deserializer<'d>>(d: D) -> Result<T, D::Error> {
        let v = Value::deserialize(d)?;
        int_of(&v)
            .and_then(|n| T::try_from(n).ok())
            .ok_or_else(|| D::Error::custom(format!("нужно целое число, а здесь {v}")))
    }
    pub fn opt_int<'d, T: TryFrom<i64>, D: Deserializer<'d>>(d: D) -> Result<Option<T>, D::Error> {
        let v = Value::deserialize(d)?;
        if v.is_null() {
            return Ok(None);
        }
        int_of(&v)
            .and_then(|n| T::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| D::Error::custom(format!("нужно целое число, а здесь {v}")))
    }
    fn bool_of(v: &Value) -> Option<bool> {
        match v {
            Value::Bool(b) => Some(*b),
            Value::Number(n) => match n.as_f64() {
                Some(0.0) => Some(false),
                Some(1.0) => Some(true),
                _ => None,
            },
            Value::String(s) => match s.to_lowercase().as_str() {
                "true" | "yes" | "on" | "1" | "y" | "t" => Some(true),
                "false" | "no" | "off" | "0" | "n" | "f" => Some(false),
                _ => None,
            },
            _ => None,
        }
    }
    pub fn boolean<'d, D: Deserializer<'d>>(d: D) -> Result<bool, D::Error> {
        let v = Value::deserialize(d)?;
        bool_of(&v).ok_or_else(|| D::Error::custom(format!("нужно true или false, а здесь {v}")))
    }
    pub fn opt_bool<'d, D: Deserializer<'d>>(d: D) -> Result<Option<bool>, D::Error> {
        let v = Value::deserialize(d)?;
        if v.is_null() {
            return Ok(None);
        }
        bool_of(&v)
            .map(Some)
            .ok_or_else(|| D::Error::custom(format!("нужно true или false, а здесь {v}")))
    }
    pub fn float<'d, D: Deserializer<'d>>(d: D) -> Result<f64, D::Error> {
        let v = Value::deserialize(d)?;
        let n = match &v {
            Value::Number(n) => n.as_f64(),
            Value::String(s) => s.trim().parse().ok(),
            _ => None,
        };
        n.ok_or_else(|| D::Error::custom(format!("нужно число, а здесь {v}")))
    }
    /// A bare `nodes:` key in YAML is an empty list.
    pub fn list<'d, T: Deserialize<'d>, D: Deserializer<'d>>(d: D) -> Result<Vec<T>, D::Error> {
        Ok(Option::<Vec<T>>::deserialize(d)?.unwrap_or_default())
    }
}

type Check = std::result::Result<(), String>;

fn at(place: &str, r: Check) -> Check {
    r.map_err(|e| format!("{place}: {e}"))
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SshConfig {
    pub user: Option<String>,
    #[serde(deserialize_with = "lax::opt_int")]
    pub port: Option<u16>,
    /// Path to a private key.
    pub key: Option<String>,
    pub key_passphrase_env: Option<String>,
    /// Name of the environment variable holding the password.
    pub password_env: Option<String>,
    /// Inline password (discouraged).
    pub password: Option<String>,
}

impl SshConfig {
    pub fn merged(&self, base: &Self) -> Self {
        let pick = |a: &Option<String>, b: &Option<String>| a.clone().or_else(|| b.clone());
        Self {
            user: pick(&self.user, &base.user),
            port: self.port.or(base.port),
            key: pick(&self.key, &base.key),
            key_passphrase_env: pick(&self.key_passphrase_env, &base.key_passphrase_env),
            password_env: pick(&self.password_env, &base.password_env),
            password: pick(&self.password, &base.password),
        }
    }

    pub fn resolve_password(&self) -> Result<Option<String>> {
        match self.password_env.as_deref().filter(|s| !s.is_empty()) {
            None => Ok(self.password.clone()),
            Some(name) => match std::env::var(name) {
                Ok(v) if !v.is_empty() => Ok(Some(v)),
                _ => bail!("переменная окружения {name} с SSH-паролем не задана"),
            },
        }
    }

    pub fn user(&self) -> &str {
        self.user
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("root")
    }

    pub fn port(&self) -> u16 {
        self.port.filter(|p| *p != 0).unwrap_or(22)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TlsConfig {
    /// selfsigned: own cert, the master pins its SHA-256 (best for nodes);
    /// ip / domain: Let's Encrypt via the 3x-ui installer (needs port 80); none: plain HTTP (only for testing).
    pub mode: String,
    pub domain: Option<String>,
    /// Spare domains on the same master, in the same certificate: subscriptions open on them too, and if the main
    /// domain is blocked the master switches to one of them (users keep a ready reserve link).
    pub reserve_domains: Vec<String>,
    /// Which address the entries via the master carry in subscriptions (3x-ui "hosts"): main — the main domain,
    /// both — two links per entry (main + reserve), reserve — only the reserve domain (main one blocked).
    pub address_mode: String,
    pub email: Option<String>,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self::mode("selfsigned")
    }
}

impl TlsConfig {
    pub fn mode(mode: &str) -> Self {
        Self {
            mode: mode.into(),
            domain: None,
            reserve_domains: vec![],
            address_mode: "main".into(),
            email: None,
        }
    }

    fn check(&self) -> Check {
        if !["main", "both", "reserve"].contains(&self.address_mode.as_str()) {
            return Err("tls.address_mode: main | both | reserve".into());
        }
        if !["selfsigned", "ip", "domain", "none"].contains(&self.mode.as_str()) {
            return Err("tls.mode: selfsigned | ip | domain | none".into());
        }
        if self.mode == "domain" && self.domain().is_none() {
            return Err("tls.mode=domain требует tls.domain".into());
        }
        Ok(())
    }

    pub fn domain(&self) -> Option<&str> {
        self.domain.as_deref().filter(|d| !d.is_empty())
    }

    /// The domain when certificates are issued for a domain.
    pub fn own_domain(&self) -> Option<&str> {
        if self.mode == "domain" {
            self.domain()
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RealityConfig {
    /// host:port the handshake is borrowed from.
    pub target: Option<String>,
    pub server_names: Option<Vec<String>>,
    pub fingerprint: Option<String>,
}

impl RealityConfig {
    pub fn merged(&self, base: &Self) -> Self {
        Self {
            target: self.target.clone().or_else(|| base.target.clone()),
            server_names: self
                .server_names
                .clone()
                .or_else(|| base.server_names.clone()),
            fingerprint: self
                .fingerprint
                .clone()
                .or_else(|| base.fingerprint.clone()),
        }
    }

    /// Nothing about the site is stated.
    fn open(&self) -> bool {
        self.target.as_deref().is_none_or(str::is_empty)
            && self
                .server_names
                .as_deref()
                .is_none_or(<[String]>::is_empty)
    }

    /// Target, server names, fingerprint — with defaults filled in.
    pub fn resolved(&self) -> (String, Vec<String>, String) {
        let mut target = self
            .target
            .clone()
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| "www.microsoft.com:443".into());
        if !target.contains(':') {
            target.push_str(":443");
        }
        let names = self.server_names.clone().filter(|n| !n.is_empty());
        let names = names.unwrap_or_else(|| {
            vec![target
                .rsplit_once(':')
                .map_or(target.as_str(), |x| x.0)
                .to_owned()]
        });
        // firefox: in Russia (autumn 2026) the chrome fingerprint gets VLESS frozen noticeably more often.
        (
            target,
            names,
            self.fingerprint
                .clone()
                .filter(|f| !f.is_empty())
                .unwrap_or_else(|| "firefox".into()),
        )
    }
}

/// An entry of a server. `direct` — on the foreign node itself: client → node (enabled=false hides it from users; it
/// still exists as the cascade upstream). `cascade` — on the RU master, chained to the node: client → RU → node
/// (its port is on the master, allocated by itself when empty).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct EntryConfig {
    #[serde(deserialize_with = "lax::opt_bool")]
    pub enabled: Option<bool>,
    #[serde(deserialize_with = "lax::opt_int")]
    pub port: Option<u16>,
    pub profile: Option<String>,
    pub reality: RealityConfig,
}

/// An entry with every default filled in.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub enabled: bool,
    pub port: Option<u16>,
    pub profile: String,
    pub reality: RealityConfig,
}

const PROFILE: &str = "vless-reality-tcp";

pub const HIDEABLE: [&str; 8] = [
    "cascade",
    "cascade_hy2",
    "cascade_warp",
    "cascade_xhttp",
    "direct",
    "hy2",
    "warp",
    "xhttp",
];

macro_rules! connection_set {
    ($($(#[$doc:meta])* $field:ident),* $(,)?) => {
        /// Which extra connections every node gets besides direct TCP and the cascade.
        #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
        #[serde(deny_unknown_fields, default)]
        pub struct SetConfig {
            $($(#[$doc])* #[serde(deserialize_with = "lax::boolean")] pub $field: bool,)*
            /// hy2 | xhttp — how the user reaches the node's WARP entry.
            pub warp_transport: String,
        }

        impl Default for SetConfig {
            fn default() -> Self {
                Self { $($field: true,)* warp_transport: "hy2".into() }
            }
        }

        /// A server's own set: only the fields stated here override the template.
        #[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
        #[serde(deny_unknown_fields, default)]
        pub struct SetOverride {
            $(#[serde(deserialize_with = "lax::opt_bool", skip_serializing_if = "Option::is_none")] pub $field: Option<bool>,)*
            #[serde(skip_serializing_if = "Option::is_none")]
            pub warp_transport: Option<String>,
        }

        impl SetOverride {
            pub fn over(&self, base: &SetConfig) -> SetConfig {
                SetConfig { $($field: self.$field.unwrap_or(base.$field),)*
                    warp_transport: self.warp_transport.clone().unwrap_or_else(|| base.warp_transport.clone()) }
            }
        }
    };
}

connection_set! {
    /// VLESS Reality over XHTTP: survives networks that freeze long TCP sessions.
    xhttp,
    /// XHTTP entries carry VLESS Encryption (ML-KEM-768 + X25519) + Vision + XMUX: the TLS payload no longer looks like
    /// TLS-in-TLS, which is what the freezing heuristics key on. Tested from a Russian home network on a frozen hosting
    /// IP: TCP Reality stalls after ~20 KB, this runs at 70–130 Mbit/s.
    xhttp_encryption,
    /// The same protected XHTTP as an entry on the RU master (self-steal of its own domain), routed to the node: the TCP
    /// alternative to the Hysteria2 cascade for networks that block or throttle UDP.
    cascade_xhttp,
    /// QUIC/UDP backup; some networks throttle UDP, others are faster with it.
    hysteria2,
    /// Hysteria2 entry on the RU master too: TSPU freezes VPN-over-TCP to some hosting ranges, UDP passes.
    cascade_hysteria2,
    /// VLESS/TCP entry on the master; off keeps only the Hysteria2 entry (same exit to the node).
    cascade_tcp,
    /// Exit through Cloudflare WARP: directly to the node, and RU → node → WARP (Hysteria2 entry on the master).
    warp,
    cascade_warp,
}

fn check_transport(v: &str) -> Check {
    if ["hy2", "xhttp"].contains(&v) {
        Ok(())
    } else {
        Err("warp_transport: hy2 | xhttp".into())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct HardeningConfig {
    #[serde(deserialize_with = "lax::boolean")]
    pub bbr: bool,
    /// ufw: ssh + proxy ports open, node panel only for the master.
    #[serde(deserialize_with = "lax::boolean")]
    pub firewall: bool,
    /// An ordinary company website on every server (fictional brand per domain/IP): a domain or IP that opens nothing
    /// looks odd. Master: 80 + 443 (and the Reality target); nodes: 80 when it is free.
    #[serde(deserialize_with = "lax::boolean")]
    pub cover_site: bool,
}

impl Default for HardeningConfig {
    fn default() -> Self {
        Self {
            bbr: true,
            firewall: false,
            cover_site: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Defaults {
    pub ssh: SshConfig,
    pub direct: EntryConfig,
    pub cascade: EntryConfig,
    pub hardening: HardeningConfig,
    pub set: SetConfig,
}

impl Default for Defaults {
    fn default() -> Self {
        let entry = |port| EntryConfig {
            enabled: Some(true),
            port,
            profile: Some(PROFILE.into()),
            ..EntryConfig::default()
        };
        Self {
            ssh: SshConfig {
                user: Some("root".into()),
                port: Some(22),
                ..SshConfig::default()
            },
            direct: entry(Some(443)),
            cascade: entry(None),
            hardening: HardeningConfig::default(),
            set: SetConfig::default(),
        }
    }
}

fn one() -> i64 {
    1
}

/// When the server's rent is paid until, and for how long one payment lasts — for the reminders.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Billing {
    /// YYYY-MM-DD.
    pub paid_until: String,
    #[serde(default = "one", deserialize_with = "lax::int")]
    pub months: i64,
    /// E.g. «Aeza, 5 €».
    #[serde(default)]
    pub note: String,
}

impl Billing {
    fn check(&mut self) -> Check {
        let date: Date = self
            .paid_until
            .trim()
            .parse()
            .map_err(|_| "оплачен до: дата в виде ГГГГ-ММ-ДД".to_owned())?;
        self.paid_until = date.to_string();
        if !(1..=36).contains(&self.months) {
            return Err("срок оплаты: от 1 до 36 месяцев".into());
        }
        if len(&self.note) > 60 {
            return Err("заметка об оплате: не длиннее 60 символов".into());
        }
        self.note = squeeze(&self.note);
        Ok(())
    }

    fn date(&self) -> Date {
        self.paid_until.parse().unwrap_or_default()
    }

    pub fn days_left(&self) -> i64 {
        self.days_left_from(util::today())
    }

    pub fn days_left_from(&self, today: Date) -> i64 {
        (self.date() - today).get_days().into()
    }

    /// The date after one more payment: the same day, `months` later (the 31st becomes the month's last day).
    pub fn extended(&self) -> String {
        self.date().saturating_add(self.months.months()).to_string()
    }
}

re!(NAME, r"^[a-z0-9][a-z0-9-]{0,30}$");

fn check_name(name: &str) -> Check {
    if NAME.is_match(name) {
        Ok(())
    } else {
        Err("имя: латиница в нижнем регистре, цифры и дефис (до 31 символа)".into())
    }
}

fn ru() -> String {
    "RU".into()
}
fn yes() -> bool {
    true
}
fn cascade_ports() -> (i64, i64) {
    (8443, 8543)
}
fn decoy() -> u16 {
    8444
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MasterConfig {
    pub name: String,
    /// IP or DNS name used for SSH and in share links.
    pub host: String,
    #[serde(default)]
    pub ssh: SshConfig,
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    /// Only used for a fresh install.
    #[serde(default, deserialize_with = "lax::opt_int")]
    pub panel_port: Option<u16>,
    #[serde(default)]
    pub hardening: Option<HardeningConfig>,
    /// Rent of the server: reminders before it runs out.
    #[serde(default)]
    pub billing: Option<Billing>,
    #[serde(default = "cascade_ports")]
    pub cascade_ports: (i64, i64),
    /// Local HTTPS site (nginx, h2, the domain's real cert) that Reality on the master impersonates.
    #[serde(default = "decoy", deserialize_with = "lax::int")]
    pub decoy_port: u16,
    #[serde(default = "ru")]
    pub label: String,
    /// Like a node's: None/"auto" = by IP, "none", or an ISO code.
    #[serde(default)]
    pub flag: Option<String>,
    /// Roles. vpn: the master is a VPN server itself — users get its own connection set (the template), traffic leaves
    /// from the master. cascades: entries on the master that lead to the foreign nodes. A single-server setup is
    /// vpn: true with no nodes.
    #[serde(default, deserialize_with = "lax::boolean")]
    pub vpn: bool,
    #[serde(default = "yes", deserialize_with = "lax::boolean")]
    pub cascades: bool,
    /// One entry on the master whose traffic leaves through Cloudflare WARP from the master itself — without the whole
    /// VPN role (vpn already includes it when the template has WARP).
    #[serde(default, deserialize_with = "lax::boolean")]
    pub warp: bool,
    /// Own entries left out of subscriptions (like a node's).
    #[serde(default)]
    pub hide: Vec<String>,
    /// Its own connection set when vpn (like a node's): only the fields stated here override defaults.set.
    #[serde(default)]
    pub set: Option<SetOverride>,
    #[serde(default)]
    pub direct: EntryConfig,
    /// Direct panel URL instead of the SSH tunnel (tests).
    #[serde(default)]
    pub api_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    pub name: String,
    pub host: String,
    #[serde(default)]
    pub ssh: SshConfig,
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    #[serde(default, deserialize_with = "lax::opt_int")]
    pub panel_port: Option<u16>,
    #[serde(default)]
    pub hardening: Option<HardeningConfig>,
    #[serde(default)]
    pub billing: Option<Billing>,
    /// Shown in client apps, e.g. "Germany".
    #[serde(default)]
    pub label: Option<String>,
    /// Country flag in front of the label: None/"auto" = by server IP, "none", or an ISO code like "DE".
    #[serde(default)]
    pub flag: Option<String>,
    /// Entries kept working but left out of subscriptions (see [`HIDEABLE`]).
    #[serde(default)]
    pub hide: Vec<String>,
    #[serde(default)]
    pub direct: EntryConfig,
    #[serde(default)]
    pub cascade: EntryConfig,
    #[serde(default = "yes", deserialize_with = "lax::boolean")]
    pub enabled: bool,
    #[serde(default)]
    pub set: Option<SetOverride>,
    /// Overrides for how the master reaches the node panel (tests / NAT).
    #[serde(default)]
    pub panel_address: Option<String>,
    #[serde(default, deserialize_with = "lax::boolean")]
    pub allow_private_address: bool,
}

/// What the master and a node have in common.
pub trait Server {
    fn name(&self) -> &str;
    fn host(&self) -> &str;
    fn ssh(&self) -> &SshConfig;
    fn tls(&self) -> Option<&TlsConfig>;
    fn panel_port(&self) -> Option<u16>;
    fn hardening(&self) -> Option<&HardeningConfig>;
    fn billing(&self) -> Option<&Billing>;
    fn is_master(&self) -> bool;
}

macro_rules! server {
    ($t:ty, $master:expr) => {
        impl Server for $t {
            fn name(&self) -> &str {
                &self.name
            }
            fn host(&self) -> &str {
                &self.host
            }
            fn ssh(&self) -> &SshConfig {
                &self.ssh
            }
            fn tls(&self) -> Option<&TlsConfig> {
                self.tls.as_ref()
            }
            fn panel_port(&self) -> Option<u16> {
                self.panel_port
            }
            fn hardening(&self) -> Option<&HardeningConfig> {
                self.hardening.as_ref()
            }
            fn billing(&self) -> Option<&Billing> {
                self.billing.as_ref()
            }
            fn is_master(&self) -> bool {
                $master
            }
        }
    };
}
server!(MasterConfig, true);
server!(NodeConfig, false);

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserConfig {
    /// Becomes the client e-mail in 3x-ui.
    pub name: String,
    #[serde(default)]
    pub comment: String,
    /// 0 = unlimited.
    #[serde(default, deserialize_with = "lax::float")]
    pub total_gb: f64,
    #[serde(default, deserialize_with = "lax::int")]
    pub limit_ip: i64,
}

re!(USER, r"^[\w.@-]{1,64}$"); // \w is Unicode: «Мама-phone» is a fine name

/// Refuse a user name the panel or the apps would not take.
pub fn check_user_name(name: &str) -> Result<()> {
    if USER.is_match(name) {
        Ok(())
    } else {
        bail!("имя пользователя: буквы (любые), цифры, . _ @ -, без пробелов")
    }
}

fn never() -> String {
    "never".into()
}

/// A group of users («Семья», «Друзья»): which servers its members get, and the limits a new member starts with.
/// Membership is the panel's own client field «group» (set in the user card), like the other limits.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserGroup {
    pub name: String,
    /// Server names; empty — every server.
    #[serde(default)]
    pub servers: Vec<String>,
    #[serde(default, deserialize_with = "lax::float")]
    pub total_gb: f64,
    #[serde(default = "never")]
    pub traffic_reset: String,
    #[serde(default = "one", deserialize_with = "lax::int")]
    pub reset_day: i64,
    #[serde(default, deserialize_with = "lax::int")]
    pub devices: i64,
    #[serde(default, deserialize_with = "lax::int")]
    pub ips: i64,
}

impl UserGroup {
    fn check(&mut self) -> Check {
        self.name = squeeze(&self.name);
        if !(1..=30).contains(&len(&self.name)) {
            return Err("название группы: от 1 до 30 символов".into());
        }
        let name = &self.name;
        if !(0.0..=100_000.0).contains(&self.total_gb) {
            return Err(format!(
                "группа «{name}»: лимит трафика — от 0 до 100 000 ГБ"
            ));
        }
        if !["never", "daily", "weekly", "monthly"].contains(&self.traffic_reset.as_str()) {
            return Err(format!(
                "группа «{name}»: сброс трафика — never | daily | weekly | monthly"
            ));
        }
        if !(1..=31).contains(&self.reset_day) {
            return Err(format!("группа «{name}»: день сброса — от 1 до 31"));
        }
        if !(0..=1000).contains(&self.devices) || !(0..=1000).contains(&self.ips) {
            return Err(format!("группа «{name}»: устройства и IP — от 0 до 1000"));
        }
        Ok(())
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut g: Self = read(v)?;
        g.check().map_err(|e| anyhow!(e))?;
        Ok(g)
    }
}

/// Apps that can be the only ones allowed to fetch subscriptions: name → how its User-Agent is recognised (the same
/// patterns 3x-ui itself uses to detect them) and its title.
pub const APPS: [(&str, &str, &str); 2] =
    [("happ", r"\bhapp\b", "Happ"), ("incy", r"\bincy\b", "INCY")];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ClientsConfig {
    /// Attach every client that already lives on a fleet inbound to all fleet inbounds, so users created in the panel UI
    /// get new nodes automatically.
    #[serde(deserialize_with = "lax::boolean")]
    pub sync_all: bool,
    pub bridge_email: String,
    /// Service user whose subscription the link check uses, so test traffic from the master never lands in a real user's
    /// devices, IPs and "last connected".
    pub check_email: String,
    /// Apps allowed to fetch subscriptions (by User-Agent, through nginx on the master); empty — any app. Other apps get a
    /// placeholder subscription that says the app is not supported, browsers a page.
    pub allowed_apps: Vec<String>,
    /// The VPN's name in the apps (subscription title, 3x-ui subTitle → Profile-Title). Empty: the apps show whatever
    /// they pick themselves (usually the address or the subscription id).
    pub vpn_name: String,
    /// Where users ask for help: a Telegram contact (@name, t.me/…) or any https link. Apps show it as a «Support» button
    /// (3x-ui subSupportUrl → support-url); the invitation and the subscription page mention it too.
    pub support_url: String,
    /// A note every user sees in the app (3x-ui subAnnounce → the «announce» header: Happ, INCY and others show it), e.g.
    /// «Плановые работы в субботу». Empty: a text set in the panel itself stays.
    pub announce: String,
}

impl Default for ClientsConfig {
    fn default() -> Self {
        Self {
            sync_all: true,
            bridge_email: "fleet-bridge".into(),
            check_email: "fleet-check".into(),
            allowed_apps: vec![],
            vpn_name: String::new(),
            support_url: String::new(),
            announce: String::new(),
        }
    }
}

impl ClientsConfig {
    fn check(&mut self) -> Check {
        self.announce = normalize_announce(&self.announce).map_err(|e| e.to_string())?;
        self.support_url = normalize_support(&self.support_url).map_err(|e| e.to_string())?;
        self.vpn_name = squeeze(&self.vpn_name);
        if len(&self.vpn_name) > 40 {
            return Err("clients.vpn_name: не длиннее 40 символов".into());
        }
        let mut apps: Vec<String> = vec![];
        let mut bad = vec![];
        for a in self
            .allowed_apps
            .iter()
            .map(|a| a.trim().to_lowercase())
            .filter(|a| !a.is_empty())
        {
            if !APPS.iter().any(|x| x.0 == a) {
                bad.push(a);
            } else if !apps.contains(&a) {
                apps.push(a);
            }
        }
        if !bad.is_empty() {
            return Err(format!(
                "clients.allowed_apps: {} — допустимо happ, incy",
                bad.join(", ")
            ));
        }
        self.allowed_apps = apps;
        Ok(())
    }

    pub fn service_emails(&self) -> HashSet<String> {
        [self.bridge_email.clone(), self.check_email.clone()].into()
    }

    pub fn is_service(&self, email: &str) -> bool {
        email == self.bridge_email || email == self.check_email
    }
}

pub fn normalize_announce(text: &str) -> Result<String> {
    let v = text
        .trim()
        .lines()
        .map(squeeze)
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_owned();
    if len(&v) > 200 {
        bail!("объявление: не длиннее 200 символов — больше приложения не показывают");
    }
    Ok(v)
}

re!(TG_NAME, r"^@?[A-Za-z][A-Za-z0-9_]{3,31}$");
re!(
    TG_LINK,
    r"^(?:https?://)?(?:t|telegram)\.me/([A-Za-z0-9_+/-]{2,64})$"
);
re!(HTTPS, r#"^https://[^\s"'<>$\\]{4,200}$"#);

/// @name or t.me/name → <https://t.me/name>; https://… as is; empty stays empty. Anything else is refused.
pub fn normalize_support(v: &str) -> Result<String> {
    let v = v.trim();
    if v.is_empty() {
        return Ok(String::new());
    }
    if TG_NAME.is_match(v) {
        return Ok(format!("https://t.me/{}", v.trim_start_matches('@')));
    }
    if let Some(m) = TG_LINK.captures(v) {
        return Ok(format!("https://t.me/{}", &m[1]));
    }
    if HTTPS.is_match(v) {
        return Ok(v.to_owned());
    }
    bail!("ссылка на поддержку: @имя в Telegram, t.me/… или адрес https://…")
}

/// A named set of «Сайты напрямую» (Steam, a bank, work…): switched on and off as one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectSet {
    pub name: String,
    #[serde(default)]
    pub note: String,
    #[serde(default = "yes", deserialize_with = "lax::boolean")]
    pub enabled: bool,
    #[serde(default)]
    pub entries: Vec<String>,
}

/// Russian traffic never needs the VPN: banks, Gosuslugi, marketplaces work better (or only) from a Russian address, and
/// it saves the foreign servers' bandwidth.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RoutingConfig {
    /// Entries on the RU master: Russian sites leave from the master itself instead of going abroad.
    #[serde(deserialize_with = "lax::boolean")]
    pub ru_direct_on_master: bool,
    /// Subscription pushes a routing profile to Happ (and INCY): Russian sites bypass the VPN on the device.
    #[serde(deserialize_with = "lax::boolean")]
    pub client_profile: bool,
    /// Extra destinations to send directly from both, e.g. "domain:example.com", "geosite:apple", "geoip:by".
    pub extra_direct: Vec<String>,
    /// Named sets of the same kind of lines; the switched-on ones go direct together with `extra_direct`.
    pub direct_sets: Vec<DirectSet>,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            ru_direct_on_master: true,
            client_profile: true,
            extra_direct: vec![],
            direct_sets: vec![],
        }
    }
}

impl RoutingConfig {
    /// Everything that goes direct besides the Russian sites: own lines, then the switched-on sets.
    pub fn direct_all(&self) -> Vec<String> {
        let mut out: Vec<String> = vec![];
        let sets = self
            .direct_sets
            .iter()
            .filter(|s| s.enabled)
            .flat_map(|s| &s.entries);
        for e in self.extra_direct.iter().chain(sets) {
            if !out.contains(e) {
                out.push(e.clone());
            }
        }
        out
    }
}

/// What the Telegram bot of the master's 3x-ui reports, as friendly groups → 3x-ui's event names.
pub const TG_EVENTS: [(&str, &[&str]); 4] = [
    ("servers", &["node.down", "node.up", "xray.crash"]), // a node gone or back, Xray on the master crashed
    ("cascades", &["outbound.down", "outbound.up"]), // an exit of the master (a cascade, WARP) stopped / works again
    ("load", &["cpu.high", "memory.high"]),          // the master's CPU or memory over 80 %
    ("logins", &["login.attempt"]),                  // someone logged in to the panel (or tried)
];

/// Alerts from the bot built into the master's 3x-ui: it runs on the server around the clock, this computer may be off.
/// The token is a secret and lives in the app's state, not here.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TelegramNotify {
    #[serde(deserialize_with = "lax::boolean")]
    pub enabled: bool,
    /// Who gets the alerts: Telegram IDs, comma-separated («-100…» — a group).
    pub chat_id: String,
    pub events: Vec<String>,
    /// daily | weekly: servers, traffic, who runs out soon.
    pub report: String,
    /// The master's database attached to the daily report.
    #[serde(deserialize_with = "lax::boolean")]
    pub backup: bool,
    /// «Subscription ends in N days» (0 — off).
    #[serde(deserialize_with = "lax::int")]
    pub expire_days: i64,
    /// «N GB of the quota left» (0 — off).
    #[serde(deserialize_with = "lax::int")]
    pub traffic_gb: i64,
}

impl Default for TelegramNotify {
    fn default() -> Self {
        Self {
            enabled: false,
            chat_id: String::new(),
            events: ["servers", "cascades", "load"].map(Into::into).into(),
            report: "daily".into(),
            backup: false,
            expire_days: 3,
            traffic_gb: 1,
        }
    }
}

re!(CHAT_IDS, r"^-?\d{3,20}(:\d+)?(,-?\d{3,20}(:\d+)?)*$");

impl TelegramNotify {
    fn check(&mut self) -> Check {
        self.chat_id = self
            .chat_id
            .split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .collect::<Vec<_>>()
            .join(",");
        if !self.chat_id.is_empty() && !CHAT_IDS.is_match(&self.chat_id) {
            return Err(
                "Telegram ID — число (у группы начинается с -100), несколько — через запятую"
                    .into(),
            );
        }
        let known = |e: &str| TG_EVENTS.iter().any(|x| x.0 == e);
        let bad: Vec<&str> = self
            .events
            .iter()
            .map(String::as_str)
            .filter(|e| !known(e))
            .collect();
        if !bad.is_empty() {
            return Err(format!("неизвестные события: {}", bad.join(", ")));
        }
        self.events = TG_EVENTS
            .iter()
            .filter(|x| self.events.iter().any(|e| e == x.0))
            .map(|x| x.0.to_owned())
            .collect();
        if !["daily", "weekly"].contains(&self.report.as_str()) {
            return Err("отчёт в Telegram: daily | weekly".into());
        }
        if !(0..=60).contains(&self.expire_days) {
            return Err("предупреждать об окончании подписки: от 0 до 60 дней".into());
        }
        if !(0..=10_000).contains(&self.traffic_gb) {
            return Err("предупреждать об остатке трафика: от 0 до 10000 ГБ".into());
        }
        Ok(())
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut t: Self = read(v)?;
        t.check().map_err(|e| anyhow!(e))?;
        Ok(t)
    }

    pub fn panel_events(&self) -> String {
        let of = |g: &String| TG_EVENTS.iter().find(|x| x.0 == g).map_or(&[][..], |x| x.1);
        self.events
            .iter()
            .flat_map(of)
            .copied()
            .collect::<Vec<_>>()
            .join(",")
    }
}

/// An `MTProto` proxy on the master (3x-ui's mtg): Telegram works without a VPN app — one tap on a link. It reaches
/// Telegram through the cascades (blocked from Russia); a stranger probing the port sees the master's own site.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TelegramProxy {
    #[serde(deserialize_with = "lax::boolean")]
    pub enabled: bool,
    /// 0 — a free one of `master.cascade_ports`.
    #[serde(deserialize_with = "lax::int")]
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct NotifyConfig {
    pub telegram: TelegramNotify,
}

pub const PANEL_VERSION: &str = "v3.11.0";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PanelConfig {
    /// Pinned 3x-ui release, identical on every server.
    pub version: String,
}

impl Default for PanelConfig {
    fn default() -> Self {
        Self {
            version: PANEL_VERSION.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetConfig {
    #[serde(default = "one", deserialize_with = "lax::int")]
    pub version: i64,
    #[serde(default)]
    pub panel: PanelConfig,
    #[serde(default)]
    pub defaults: Defaults,
    pub master: MasterConfig,
    #[serde(default, deserialize_with = "lax::list")]
    pub nodes: Vec<NodeConfig>,
    #[serde(default, deserialize_with = "lax::list")]
    pub users: Vec<UserConfig>,
    #[serde(default)]
    pub clients: ClientsConfig,
    #[serde(default)]
    pub routing: RoutingConfig,
    #[serde(default)]
    pub notify: NotifyConfig,
    #[serde(default)]
    pub groups: Vec<UserGroup>,
    #[serde(default)]
    pub telegram_proxy: TelegramProxy,
}

re!(UNKNOWN, r"^unknown field `([^`]*)`");
re!(MISSING, r"^missing field `([^`]*)`");
re!(TYPE, r"^invalid type: (.*), expected (.*?)(?: at line.*)?$");
re!(PANEL_V, r"^v\d+\.\d+\.\d+$");

/// Read a part of the settings; what is wrong is said in Russian, with the place.
fn read<T: DeserializeOwned>(v: &Value) -> Result<T> {
    serde_path_to_error::deserialize(v).map_err(|e| {
        let (place, msg) = (e.path().to_string(), e.inner().to_string());
        let what = if let Some(m) = UNKNOWN.captures(&msg) {
            format!("неизвестное поле «{}»", &m[1])
        } else if let Some(m) = MISSING.captures(&msg) {
            format!("не заполнено поле «{}»", &m[1])
        } else if let Some(m) = TYPE.captures(&msg) {
            format!("неверное значение ({})", &m[1])
        } else {
            msg
        };
        if place == "." {
            anyhow!("{what}")
        } else {
            anyhow!("{place}: {what}")
        }
    })
}

impl FleetConfig {
    pub fn from_value(v: &Value) -> Result<Self> {
        let empty = json!({});
        let mut cfg: Self = read(if v.is_null() { &empty } else { v })
            .context("ошибка в настройках (fleet.yaml)")?;
        cfg.check().map_err(|e| anyhow!(e))?;
        Ok(cfg)
    }

    fn check(&mut self) -> Check {
        if !PANEL_V.is_match(&self.panel.version) {
            return Err("panel.version в формате v3.11.0".into());
        }
        check_transport(&self.defaults.set.warp_transport)?;
        let m = &mut self.master;
        at("master", check_name(&m.name))?;
        if !(0 < m.cascade_ports.0
            && m.cascade_ports.0 <= m.cascade_ports.1
            && m.cascade_ports.1 < 65536)
        {
            return Err("cascade_ports: [начало, конец]".into());
        }
        if let Some(t) = &m.tls {
            t.check()?;
        }
        if let Some(b) = &mut m.billing {
            at(&m.name, b.check())?;
        }
        if let Some(t) = m.set.as_ref().and_then(|s| s.warp_transport.as_ref()) {
            check_transport(t)?;
        }
        for n in &mut self.nodes {
            check_name(&n.name).map_err(|e| format!("сервер «{}»: {e}", n.name))?;
            let mut bad: Vec<&str> = n
                .hide
                .iter()
                .map(String::as_str)
                .filter(|h| !HIDEABLE.contains(h))
                .collect();
            bad.sort_unstable();
            bad.dedup();
            if !bad.is_empty() {
                return Err(format!(
                    "hide: неизвестные подключения {}; доступны {}",
                    bad.join(", "),
                    HIDEABLE.join(", ")
                ));
            }
            if let Some(t) = &n.tls {
                at(&n.name, t.check())?;
            }
            if let Some(b) = &mut n.billing {
                at(&n.name, b.check())?;
            }
            if let Some(t) = n.set.as_ref().and_then(|s| s.warp_transport.as_ref()) {
                at(&n.name, check_transport(t))?;
            }
        }
        for u in &self.users {
            check_user_name(&u.name).map_err(|e| e.to_string())?;
        }
        self.clients.check()?;
        self.notify.telegram.check()?;
        for g in &mut self.groups {
            g.check()?;
        }
        self.check_groups()?;
        self.check_unique()
    }

    fn check_groups(&self) -> Check {
        let names: HashSet<String> = self.groups.iter().map(|g| g.name.to_lowercase()).collect();
        if names.len() != self.groups.len() {
            return Err("группы: названия повторяются".into());
        }
        let known = |s: &str| s == self.master.name || self.nodes.iter().any(|n| n.name == s);
        for g in &self.groups {
            let bad: Vec<&str> = g
                .servers
                .iter()
                .map(String::as_str)
                .filter(|s| !known(s))
                .collect();
            if !bad.is_empty() {
                return Err(format!(
                    "группа «{}»: нет серверов {}",
                    g.name,
                    bad.join(", ")
                ));
            }
        }
        Ok(())
    }

    fn check_unique(&self) -> Check {
        let mut seen = HashSet::from([self.master.name.as_str()]);
        let mut dup: Vec<&str> = self
            .nodes
            .iter()
            .map(|n| n.name.as_str())
            .filter(|n| !seen.insert(n))
            .collect();
        dup.sort_unstable();
        dup.dedup();
        if !dup.is_empty() {
            return Err(format!("повторяющиеся имена серверов: {}", dup.join(", ")));
        }
        let mut ports: Vec<(u16, &str)> = vec![];
        for n in &self.nodes {
            if let Some(p) = n.cascade.port.filter(|p| *p != 0) {
                if let Some((_, other)) = ports.iter().find(|x| x.0 == p) {
                    return Err(format!(
                        "cascade.port {p} задан и у {other}, и у {}",
                        n.name
                    ));
                }
                ports.push((p, &n.name));
            }
        }
        Ok(())
    }

    // ---- resolved views -------------------------------------------------
    pub fn group(&self, name: &str) -> Option<&UserGroup> {
        let want = name.trim().to_lowercase();
        self.groups.iter().find(|g| g.name.to_lowercase() == want)
    }

    /// The master, then the nodes.
    pub fn servers(&self) -> Vec<&dyn Server> {
        let mut out: Vec<&dyn Server> = vec![&self.master];
        out.extend(self.nodes.iter().map(|n| n as &dyn Server));
        out
    }

    pub fn server(&self, name: &str) -> Option<&dyn Server> {
        self.servers().into_iter().find(|s| s.name() == name)
    }

    pub fn ssh_for(&self, server: &dyn Server) -> SshConfig {
        server.ssh().merged(&self.defaults.ssh)
    }

    pub fn hardening_for(&self, server: &dyn Server) -> HardeningConfig {
        server
            .hardening()
            .unwrap_or(&self.defaults.hardening)
            .clone()
    }

    pub fn tls_for(&self, server: &dyn Server) -> TlsConfig {
        // The master serves subscriptions to client apps, so it needs a publicly trusted cert; nodes only talk to the
        // master, which pins their cert.
        server.tls().cloned().unwrap_or_else(|| {
            TlsConfig::mode(if server.is_master() {
                "ip"
            } else {
                "selfsigned"
            })
        })
    }

    /// `neighbor` — (host:port, server name) of a real site in the node's subnet, used when the config does not name a
    /// Reality target itself.
    pub fn direct_for(&self, node: &NodeConfig, neighbor: Option<(&str, &str)>) -> Entry {
        let (d, b) = (&node.direct, &self.defaults.direct);
        let mut reality = d.reality.merged(&b.reality);
        if let Some((target, name)) = neighbor.filter(|_| reality.open()) {
            reality = RealityConfig {
                target: Some(target.into()),
                server_names: Some(vec![name.into()]),
                fingerprint: reality.fingerprint,
            };
        }
        let nz = |p: Option<u16>| p.filter(|p| *p != 0);
        Entry {
            enabled: d.enabled.or(b.enabled).unwrap_or(false),
            port: nz(d.port).or(nz(b.port)).or(Some(443)),
            profile: profile(d, b),
            reality,
        }
    }

    pub fn cascade_for(&self, node: &NodeConfig) -> Entry {
        let (c, b) = (&node.cascade, &self.defaults.cascade);
        if !self.master.cascades {
            return Entry {
                enabled: false,
                port: None,
                profile: profile(b, b),
                reality: RealityConfig::default(),
            };
        }
        let mut reality = c.reality.merged(&b.reality);
        if reality.open() {
            let tls = self.tls_for(&self.master);
            let (target, names) = if let Some(domain) = tls.own_domain() {
                // "Steal from yourself": the SNI is our own domain, which really resolves to this IP and serves a real h2
                // site with a valid cert, so SNI/IP checks and active probes see nothing odd.
                let mut names = vec![domain.to_owned()];
                names.extend(tls.reserve_domains.iter().filter(|d| *d != domain).cloned());
                (format!("127.0.0.1:{}", self.master.decoy_port), names)
            } else {
                ("ya.ru:443".to_owned(), vec!["ya.ru".to_owned()])
            };
            reality = RealityConfig {
                target: Some(target),
                server_names: Some(names),
                fingerprint: reality.fingerprint,
            };
        }
        Entry {
            enabled: c.enabled.or(b.enabled).unwrap_or(false),
            port: c.port.filter(|p| *p != 0),
            profile: profile(c, b),
            reality,
        }
    }

    /// The master as a server with its own connection set (`master.vpn`). Same name as the master.
    pub fn local_node(&self) -> NodeConfig {
        let m = &self.master;
        let tls = self.tls_for(m);
        NodeConfig {
            name: m.name.clone(),
            host: tls.own_domain().unwrap_or(&m.host).to_owned(),
            ssh: m.ssh.clone(),
            tls: None,
            panel_port: None,
            hardening: None,
            billing: None,
            label: Some(m.label.clone()),
            flag: m.flag.clone(),
            hide: m.hide.clone(),
            direct: m.direct.clone(),
            cascade: EntryConfig::default(),
            enabled: true,
            set: m.set.clone(),
            panel_address: None,
            allow_private_address: false,
        }
    }

    /// The connection set every node gets (`defaults.set` — the template), with only the fields a node states itself
    /// overridden. A new server therefore gets exactly what the others have.
    pub fn set_for(&self, node: &NodeConfig) -> SetConfig {
        node.set
            .as_ref()
            .map_or_else(|| self.defaults.set.clone(), |s| s.over(&self.defaults.set))
    }

    pub fn node(&self, name: &str) -> Result<&NodeConfig> {
        self.nodes
            .iter()
            .find(|n| n.name == name)
            .ok_or_else(|| anyhow!("нода {name} не найдена в конфиге"))
    }
}

fn profile(own: &EntryConfig, base: &EntryConfig) -> String {
    let given = |e: &EntryConfig| e.profile.clone().filter(|p| !p.is_empty());
    given(own)
        .or_else(|| given(base))
        .unwrap_or_else(|| PROFILE.into())
}

// ---------------------------------------------------------------- «Сайты напрямую»
/// Ready-made sets. Domains only where a name is known; games reach their servers by address, so CS2 carries Valve's own
/// networks (AS32590, announced IPv4 prefixes, 2026-11). (id, title, hint, entries)
pub const DIRECT_PRESETS: [(&str, &str, &str, &[&str]); 2] = [
    (
        "steam",
        "Steam",
        "магазин, библиотека, сообщество, загрузка игр",
        &[
            "domain:steampowered.com",
            "domain:steamcommunity.com",
            "domain:steamstatic.com",
            "domain:steamcontent.com",
            "domain:steamserver.net",
            "domain:steamgames.com",
            "domain:steamusercontent.com",
            "domain:steam-chat.com",
            "domain:valvesoftware.com",
        ],
    ),
    (
        "cs2",
        "CS2 и игровые серверы Valve",
        "матчи CS2, Dota 2 и других игр Valve",
        &[
            "domain:counter-strike.net",
            "45.121.184.0/24",
            "103.10.124.0/23",
            "103.28.54.0/24",
            "146.66.152.0/24",
            "146.66.155.0/24",
            "155.133.224.0/21",
            "155.133.236.0/22",
            "155.133.240.0/23",
            "155.133.244.0/24",
            "155.133.246.0/24",
            "155.133.248.0/22",
            "155.133.252.0/24",
            "155.133.254.0/23",
            "162.254.192.0/21",
            "185.25.180.0/24",
            "185.25.182.0/23",
            "192.69.96.0/22",
            "205.196.6.0/24",
            "208.64.200.0/22",
            "208.78.164.0/22",
        ],
    ),
];

/// "10.1.2.3/8" → "10.0.0.0/8"; an address alone → /32 or /128. None: not a network.
fn network(v: &str) -> Option<String> {
    let (addr, mask) = v.split_once('/').map_or((v, None), |(a, m)| (a, Some(m)));
    let ip: std::net::IpAddr = addr.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let bits: u32 = match mask {
        None => max,
        Some(m) if m.bytes().all(|b| b.is_ascii_digit()) => m.parse().ok()?,
        Some(m) => {
            // 255.255.255.0 or a host mask 0.0.0.255
            let raw = u32::from(
                m.parse::<std::net::Ipv4Addr>()
                    .ok()
                    .filter(|_| ip.is_ipv4())?,
            );
            let raw = if raw & 0x8000_0000 == 0 && raw != 0 {
                !raw
            } else {
                raw
            };
            (raw.leading_ones() + raw.trailing_zeros() == 32 || raw == u32::MAX)
                .then_some(raw.leading_ones())?
        }
    };
    if bits > max {
        return None;
    }
    let net = match ip {
        std::net::IpAddr::V4(a) => {
            std::net::Ipv4Addr::from(u32::from(a) & u32::MAX.checked_shl(32 - bits).unwrap_or(0))
                .to_string()
        }
        std::net::IpAddr::V6(a) => {
            std::net::Ipv6Addr::from(u128::from(a) & u128::MAX.checked_shl(128 - bits).unwrap_or(0))
                .to_string()
        }
    };
    Some(format!("{net}/{bits}"))
}

re!(SCHEME, r"^[a-z][a-z0-9+.-]*://");
re!(
    SITE,
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$"
);

/// One line of «Сайты напрямую» in the form Xray and the apps read: a site (steampowered.com, a link or domain:/full: as
/// is), an address or a network (1.2.3.4, 10.0.0.0/8, IPv6). Categories (geosite:, geoip:) are refused here: a name
/// missing from the geo files of Xray or of the app stops the whole connection.
pub fn normalize_direct_entry(value: &str) -> Result<String> {
    let v = value.trim();
    let low = v.to_lowercase();
    if low.starts_with("geosite:") || low.starts_with("geoip:") {
        bail!("«{v}»: категории geosite/geoip не принимаются — если такой нет в базе сервера или приложения, VPN перестанет работать. Укажите сайты или сети");
    }
    if let Some(net) = network(v) {
        return Ok(net);
    }
    let (kind, rest) = match low.split_once(':') {
        Some((k @ ("domain" | "full"), rest)) => (k, rest.trim()),
        _ => ("domain", low.as_str()),
    };
    let host = SCHEME.replace(rest, "");
    let host = host
        .split(['/', '?', ':'])
        .next()
        .unwrap_or("")
        .trim_matches('.');
    let host = host.strip_prefix("*.").unwrap_or(host);
    let host =
        idna::domain_to_ascii(host).map_err(|_| anyhow!("«{v}»: не похоже на сайт или сеть"))?; // сайт.рф → xn--…
    if !SITE.is_match(&host) {
        bail!("«{v}»: не похоже на сайт или сеть — пример: steampowered.com, 155.133.224.0/21");
    }
    Ok(format!("{kind}:{host}"))
}

/// Every line checked and written the same way; empty lines and repeats dropped, the order kept. Lines already in the
/// settings (`keep`, e.g. a geosite: written into fleet.yaml by hand) stay as they are.
pub fn normalize_direct(entries: &[String], keep: &[String]) -> Result<Vec<String>> {
    let mut out: Vec<String> = vec![];
    for line in entries {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let entry = if keep.iter().any(|k| k == line) {
            line.to_owned()
        } else {
            normalize_direct_entry(line)?
        };
        if !out.contains(&entry) {
            out.push(entry);
        }
    }
    if out.len() > 1000 {
        bail!("слишком длинный список: не больше 1000 строк");
    }
    Ok(out)
}

/// The sets as the page sends them: a name (unique, up to 40 letters), a note, on/off and checked lines.
pub fn normalize_direct_sets(sets: &[Value], keep: &[String]) -> Result<Vec<Value>> {
    let mut out = vec![];
    let mut seen = HashSet::new();
    for raw in sets {
        if !raw.is_object() {
            bail!("набор: неверный формат");
        }
        let name = squeeze(&raw.s("name"));
        if name.is_empty() {
            bail!("у набора должно быть название");
        }
        if len(&name) > 40 {
            bail!(
                "название набора «{}…» длиннее 40 букв",
                util::cut(&name, 40)
            );
        }
        if !seen.insert(name.to_lowercase()) {
            bail!("два набора с названием «{name}» — переименуйте один");
        }
        let lines = match &raw["entries"] {
            Value::String(s) => s.lines().map(str::to_owned).collect(),
            _ => raw.strs("entries"),
        };
        let entries = normalize_direct(&lines, keep).map_err(|e| anyhow!("набор «{name}»: {e}"))?;
        if entries.is_empty() {
            bail!("набор «{name}» пустой — добавьте сайты или сети или удалите набор");
        }
        let mut item = json!({"name": name, "enabled": raw.get("enabled").is_none_or(truthy), "entries": entries});
        let note = util::cut(&squeeze(&raw.s("note")), 120);
        if !note.is_empty() {
            item["note"] = json!(note);
        }
        out.push(item);
    }
    Ok(out)
}

// ---------------------------------------------------------------- the file
pub fn load_config(path: &Path) -> Result<FleetConfig> {
    FleetConfig::from_value(&load_doc(path)?)
}

/// The file as a document (an empty file is an empty object).
pub fn load_doc(path: &Path) -> Result<Value> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("не удалось прочитать {}", path.display()))?;
    let doc = yaml::parse(&text)?;
    Ok(if truthy(&doc) { doc } else { json!({}) })
}

/// Never writes a config we cannot read back. The file is replaced in one step.
pub fn save_doc(path: &Path, doc: &Value) -> Result<()> {
    FleetConfig::from_value(doc)?;
    write_text(path, &yaml::dump(doc))
}

pub fn write_text(path: &Path, text: &str) -> Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, text).with_context(|| format!("не удалось записать {}", path.display()))?;
    fs::rename(&tmp, path).with_context(|| format!("не удалось записать {}", path.display()))
}

fn edit<T>(path: &Path, change: impl FnOnce(&mut Value) -> Result<T>) -> Result<T> {
    let mut doc = load_doc(path)?;
    let out = change(&mut doc)?;
    save_doc(path, &doc)?;
    Ok(out)
}

/// An object under `key`, made when it is missing or empty.
fn child<'a>(v: &'a mut Value, key: &str) -> &'a mut Map<String, Value> {
    if !v[key].is_object() {
        v[key] = json!({});
    }
    v[key].as_object_mut().expect("just made")
}

/// Set a key, or remove it when `value` is empty.
fn put(m: &mut Map<String, Value>, key: &str, value: Value) {
    if truthy(&value) {
        m.insert(key.into(), value);
    } else {
        m.shift_remove(key);
    }
}

/// Change one section; an emptied one is dropped from the file.
fn section(path: &Path, key: &str, change: impl FnOnce(&mut Map<String, Value>)) -> Result<()> {
    edit(path, |doc| {
        change(child(doc, key));
        if !truthy(&doc[key]) {
            doc.as_object_mut().expect("document").shift_remove(key);
        }
        Ok(())
    })
}

fn server_entry<'a>(doc: &'a mut Value, name: &str) -> Result<&'a mut Value> {
    let is = |v: &Value| v["name"] == name;
    if is(&doc["master"]) {
        return Ok(&mut doc["master"]);
    }
    let node = doc
        .get_mut("nodes")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
        .find(|n| is(n));
    node.ok_or_else(|| anyhow!("сервер {name} не найден в настройках"))
}

fn differs(checked: &Value, default: &Value, always: &str) -> Value {
    let it = checked.as_object().into_iter().flatten();
    Value::Object(
        it.filter(|(k, v)| *k == always || **v != default[k.as_str()])
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    )
}

pub fn set_support_url(path: &Path, url: &str) -> Result<()> {
    let url = normalize_support(url)?;
    section(path, "clients", |c| put(c, "support_url", json!(url)))
}

pub fn set_announce(path: &Path, text: &str) -> Result<()> {
    let text = normalize_announce(text)?;
    section(path, "clients", |c| put(c, "announce", json!(text)))
}

pub fn set_vpn_name(path: &Path, name: &str) -> Result<()> {
    section(path, "clients", |c| {
        put(c, "vpn_name", json!(squeeze(name)))
    })
}

pub fn set_allowed_apps(path: &Path, apps: &[&str]) -> Result<()> {
    section(path, "clients", |c| put(c, "allowed_apps", json!(apps)))
}

pub fn set_telegram_proxy(path: &Path, enabled: bool) -> Result<()> {
    section(path, "telegram_proxy", |t| {
        put(t, "enabled", json!(enabled))
    })
}

/// What the document would hold after changing «Сайты напрямую»; `None`: nothing changes.
fn with_direct(doc: &Value, entries: &[String], sets: &[Value]) -> Result<Option<Value>> {
    let routing = doc["routing"].as_object().cloned().unwrap_or_default();
    let old = Value::Object(routing.clone());
    let own = old.strs("extra_direct");
    let mut keep = own.clone();
    keep.extend(
        old.arr("direct_sets")
            .iter()
            .flat_map(|s| s.strs("entries")),
    );
    let mut entries = normalize_direct(entries, &keep)?;
    let sets = normalize_direct_sets(sets, &keep)?;
    let sorted = |v: &[String]| {
        let mut v = v.to_vec();
        v.sort();
        v
    };
    if sorted(&entries) == sorted(&own) {
        entries = own; // only the order differs: nothing to restart
    }
    let mut new: Map<String, Value> = routing
        .into_iter()
        .filter(|(k, _)| k != "extra_direct" && k != "direct_sets")
        .collect();
    put(&mut new, "extra_direct", json!(entries));
    put(&mut new, "direct_sets", json!(sets));
    let new = Value::Object(new);
    if new == old {
        return Ok(None);
    }
    let mut doc = doc.clone();
    put(
        doc.as_object_mut().context("настройки пусты")?,
        "routing",
        new,
    );
    Ok(Some(doc))
}

/// Own lines and the sets of «Сайты напрямую» into fleet.yaml. False: nothing changed.
pub fn set_direct(path: &Path, entries: &[String], sets: &[Value]) -> Result<bool> {
    match with_direct(&load_doc(path)?, entries, sets)? {
        None => Ok(false),
        Some(doc) => save_doc(path, &doc).map(|()| true),
    }
}

/// The routing settings after such a change, without writing anything; `None`: nothing changes.
pub fn try_direct(
    path: &Path,
    entries: &[String],
    sets: &[Value],
) -> Result<Option<RoutingConfig>> {
    let doc = with_direct(&load_doc(path)?, entries, sets)?;
    doc.map(|d| FleetConfig::from_value(&d).map(|c| c.routing))
        .transpose()
}

/// Change the Telegram alerts in fleet.yaml; only the given fields (an object, `null` = not given), the rest stays.
pub fn set_telegram(path: &Path, fields: &Value) -> Result<TelegramNotify> {
    edit(path, |doc| {
        let tg = with_fields(&doc["notify"]["telegram"], fields);
        let checked = TelegramNotify::from_value(&tg)?;
        let kept = differs(
            &json!(checked),
            &json!(TelegramNotify::default()),
            "enabled",
        );
        child(doc, "notify").insert("telegram".into(), kept);
        Ok(checked)
    })
}

/// `base` with the non-null `fields` laid over it.
pub fn with_fields(base: &Value, fields: &Value) -> Value {
    let mut out = base.as_object().cloned().unwrap_or_default();
    out.extend(
        fields
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(_, v)| !v.is_null())
            .map(|(k, v)| (k.clone(), v.clone())),
    );
    Value::Object(out)
}

fn push_items(doc: &mut Value, key: &str, item: Value) {
    match doc[key].as_array_mut() {
        Some(list) => list.push(item),
        None => doc[key] = json!([item]),
    }
}

/// Add a node entry. Works on the parsed document, so any YAML layout of the file is fine.
pub fn append_node(path: &Path, node: Value) -> Result<()> {
    edit(path, |doc| {
        if doc.arr("nodes").iter().any(|n| n["name"] == node["name"]) {
            bail!("сервер с именем {} уже есть", node.s("name"));
        }
        push_items(doc, "nodes", node);
        Ok(())
    })
}

fn remove_named(path: &Path, key: &str, name: &str) -> Result<bool> {
    let mut doc = load_doc(path)?;
    let Some(list) = doc.get_mut(key).and_then(Value::as_array_mut) else {
        return Ok(false);
    };
    let before = list.len();
    list.retain(|x| x["name"] != name);
    if list.len() == before {
        return Ok(false);
    }
    save_doc(path, &doc).map(|()| true)
}

pub fn remove_node_entry(path: &Path, name: &str) -> Result<bool> {
    remove_named(path, "nodes", name)
}

/// Drop a user from fleet.yaml, so `apply` does not create it again.
pub fn remove_user_entry(path: &Path, name: &str) -> Result<bool> {
    remove_named(path, "users", name)
}

/// What turning off one kind of xui-fleet connection means in fleet.yaml (see `inbound_kind`).
pub fn connection_switch(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "xhttp" => "xhttp",
        "hy2" => "hysteria2",
        "warp" => "warp",
        "rhy2" => "cascade_hysteria2",
        "rxh" => "cascade_xhttp",
        "rwarp" => "cascade_warp",
        "cascade" => "cascade_tcp",
        _ => return None,
    })
}

/// Turn one kind of connection off for one server, so `apply` removes it and never brings it back. The direct entry is
/// only hidden: the cascades of that server lead through it.
pub fn disable_connection(path: &Path, server: &str, kind: &str) -> Result<()> {
    edit(path, |doc| {
        let entry = server_entry(doc, server)?;
        if kind == "direct" {
            child(entry, "direct").insert("enabled".into(), json!(false));
        } else if let Some(key) = connection_switch(kind) {
            child(entry, "set").insert(key.into(), json!(false));
        } else {
            bail!("это служебное подключение — его нельзя удалить отдельно");
        }
        Ok(())
    })
}

/// A port written in fleet.yaml wins over the live one: keep it in step when the port is changed by hand.
pub fn set_direct_port(path: &Path, server: &str, port: u16) -> Result<bool> {
    let mut doc = load_doc(path)?;
    let Ok(entry) = server_entry(&mut doc, server) else {
        return Ok(false);
    };
    if !entry["direct"].b("port") {
        return Ok(false);
    }
    entry["direct"]["port"] = json!(port);
    save_doc(path, &doc).map(|()| true)
}

/// Keep a user listed in fleet.yaml in step with the panel (it seeds the user if the panel loses it).
pub fn update_user_entry(path: &Path, name: &str, comment: &str, total_gb: f64) -> Result<bool> {
    let mut doc = load_doc(path)?;
    let entry = doc
        .get_mut("users")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
        .find(|u| u["name"] == name);
    let Some(entry) = entry.and_then(Value::as_object_mut) else {
        return Ok(false);
    };
    put(entry, "comment", json!(comment));
    put(entry, "total_gb", json!(total_gb));
    save_doc(path, &doc).map(|()| true)
}

/// Replace host and SSH settings of the master or a node.
pub fn update_server_access(path: &Path, name: &str, host: &str, ssh: Value) -> Result<()> {
    edit(path, |doc| {
        let entry = server_entry(doc, name)?
            .as_object_mut()
            .context("сервер описан неверно")?;
        entry.insert("host".into(), json!(host));
        put(entry, "ssh", ssh);
        Ok(())
    })
}

pub fn set_master_domain(path: &Path, domain: &str, reserves: Option<&[String]>) -> Result<()> {
    edit(path, |doc| {
        child(doc, "master");
        let tls = child(&mut doc["master"], "tls");
        let old = tls.get("domain").cloned().unwrap_or(Value::Null);
        tls.insert("mode".into(), json!("domain"));
        tls.insert("domain".into(), json!(domain));
        if let Some(list) = reserves {
            let mut uniq: Vec<&String> = vec![];
            for d in list.iter().filter(|d| *d != domain) {
                if !uniq.contains(&d) {
                    uniq.push(d);
                }
            }
            put(tls, "reserve_domains", json!(uniq));
        }
        // "Only the reserve domain" means the main one is blocked. Once the reserve became the main domain (the old,
        // blocked one is now the reserve) or no reserve is left, keeping that mode would send every link to the blocked
        // domain or to none: links go back to the main domain. "Both" without a reserve is just "main".
        let mode = tls
            .get("address_mode")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let has_reserve = tls.get("reserve_domains").is_some_and(truthy);
        if (mode == "reserve" && old != domain)
            || (["reserve", "both"].contains(&mode.as_str()) && !has_reserve)
        {
            tls.shift_remove("address_mode");
        }
        Ok(())
    })
}

/// Roles of the master and how its entries are named; `None` leaves a setting as it is.
#[derive(Debug, Default, Clone)]
pub struct MasterRole {
    pub vpn: bool,
    pub cascades: bool,
    pub label: Option<String>,
    pub flag: Option<String>,
    pub hide: Option<Vec<String>>,
    pub warp: Option<bool>,
}

pub fn set_master_role(path: &Path, role: &MasterRole) -> Result<()> {
    edit(path, |doc| {
        let m = child(doc, "master");
        m.insert("vpn".into(), json!(role.vpn));
        m.insert("cascades".into(), json!(role.cascades));
        if let Some(w) = role.warp {
            put(m, "warp", json!(w));
        }
        if let Some(l) = &role.label {
            put(m, "label", json!(l.trim()));
        }
        if let Some(f) = &role.flag {
            put(m, "flag", json!(if f == "auto" { "" } else { f }));
        }
        if let Some(h) = &role.hide {
            put(m, "hide", json!(h));
        }
        Ok(())
    })
}

pub fn set_address_mode(path: &Path, mode: &str) -> Result<()> {
    edit(path, |doc| {
        child(doc, "master");
        put(
            child(&mut doc["master"], "tls"),
            "address_mode",
            json!(if mode == "main" { "" } else { mode }),
        );
        Ok(())
    })
}

/// Name and flag shown in client apps; empty values fall back to the detected country.
pub fn set_node_label(
    path: &Path,
    name: &str,
    label: &str,
    flag: &str,
    hide: Option<Vec<String>>,
) -> Result<()> {
    edit(path, |doc| {
        let node = doc
            .get_mut("nodes")
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
            .find(|n| n["name"] == name);
        let node = node
            .and_then(Value::as_object_mut)
            .ok_or_else(|| anyhow!("нода {name} не найдена в конфиге"))?;
        for (key, value) in [("label", label.trim()), ("flag", flag.trim())] {
            put(
                node,
                key,
                json!(if value.to_lowercase() == "auto" {
                    ""
                } else {
                    value
                }),
            );
        }
        if let Some(mut h) = hide {
            h.sort();
            h.dedup();
            put(node, "hide", json!(h));
        }
        Ok(())
    })
}

/// Replace the user groups; only non-default fields are written.
pub fn set_groups(path: &Path, groups: &[Value]) -> Result<Vec<UserGroup>> {
    let parsed = groups
        .iter()
        .map(UserGroup::from_value)
        .collect::<Result<Vec<_>>>()?;
    let default = json!(UserGroup::from_value(&json!({"name": "x"}))?);
    let rows: Vec<Value> = parsed
        .iter()
        .map(|g| differs(&json!(g), &default, "name"))
        .collect();
    edit(path, |doc| {
        put(
            doc.as_object_mut().context("настройки пусты")?,
            "groups",
            json!(rows),
        );
        Ok(parsed)
    })
}

/// The rent of a server (the master or a node); an empty date forgets it.
pub fn set_billing(
    path: &Path,
    name: &str,
    paid_until: &str,
    months: i64,
    note: &str,
) -> Result<Option<Billing>> {
    edit(path, |doc| {
        let server = server_entry(doc, name)?
            .as_object_mut()
            .context("сервер описан неверно")?;
        if paid_until.trim().is_empty() {
            server.shift_remove("billing");
            return Ok(None);
        }
        let mut b = Billing {
            paid_until: paid_until.into(),
            months,
            note: note.into(),
        };
        b.check().map_err(|e| anyhow!(e))?;
        server.insert(
            "billing".into(),
            differs(&json!(b), &json!({"months": 1, "note": ""}), "paid_until"),
        );
        Ok(Some(b))
    })
}

pub fn set_master_host(path: &Path, host: &str, ssh: Value) -> Result<()> {
    edit(path, |doc| {
        let m = child(doc, "master");
        m.insert("host".into(), json!(host));
        if truthy(&ssh) {
            m.insert("ssh".into(), ssh);
        }
        Ok(())
    })
}
