//! Turn a bare VPS into a ready 3x-ui panel over SSH. Every step is idempotent.
use crate::{
    config::{FleetConfig, Server, TlsConfig, APPS},
    pyjson, site,
    ssh::{exports, Shell},
    state::State,
    util::{b64, fill, median, round_i, unb64, Log},
};
use anyhow::{bail, Result};
use rand::seq::IndexedRandom;
use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::IpAddr,
    sync::LazyLock,
};

pub const XUI: &str = "/usr/local/x-ui/x-ui";
pub const CERT_DIR: &str = "/etc/x-ui/fleet-cert";
/// Admin token the tool itself uses on the master.
pub const MASTER_TOKEN: &str = "xui-fleet";
/// Token the master uses to drive a node.
pub const NODE_TOKEN: &str = "xui-fleet-master";
/// The x-ui CLI talks to the DB directly; PostgreSQL installs keep the DSN here.
pub const ENV: &str = "set -a; [ -f /etc/default/x-ui ] && . /etc/default/x-ui; set +a\n";

macro_rules! regex {
    ($re:expr) => {{
        static RE: LazyLock<Regex> = LazyLock::new(|| Regex::new($re).expect("regex"));
        &*RE
    }};
}

#[derive(Debug, Clone, Default)]
pub struct PanelInfo {
    pub scheme: String,
    pub port: u16,
    pub base_path: String,
    /// Set only when freshly minted in this run.
    pub api_token: Option<String>,
    pub stored_token: Option<String>,
    /// base64 SHA-256 of the self-signed leaf ("" for CA-issued certs).
    pub cert_pin: String,
    pub version: String,
    pub installed_now: bool,
}

impl PanelInfo {
    pub fn token(&self) -> &str {
        self.api_token
            .as_deref()
            .or(self.stored_token.as_deref())
            .unwrap_or("")
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role<'a> {
    Master,
    /// `master_ip` — the only address the node's panel answers to; `open_ports` — ports of the node's connections.
    Node {
        master_ip: Option<&'a str>,
        open_ports: &'a [u16],
    },
}

pub fn provision(
    cfg: &FleetConfig,
    server: &dyn Server,
    role: Role,
    ssh: &dyn Shell,
    state: &State,
    log: &Log,
) -> Result<PanelInfo> {
    let name = server.name();
    let found = facts(ssh)?;
    let fact = |k: &str| found.get(k).map_or("", String::as_str);
    if fact("init") != "systemd" {
        let init = if fact("init").is_empty() {
            "неизвестно"
        } else {
            fact("init")
        };
        bail!("{name}: нужен Linux с systemd (обнаружено: {init})");
    }
    let tls = cfg.tls_for(server);
    let hardening = cfg.hardening_for(server);
    let want = &cfg.panel.version;

    let mut installed_now = false;
    if fact("xui").is_empty() {
        log(format!(
            "{name}: устанавливаю 3x-ui {want} ({}, {})",
            fact("os"),
            fact("arch")
        ));
        install(ssh, want, server, &tls)?;
        installed_now = true;
    } else if fact("xui").trim_start_matches('v') != want.trim_start_matches('v') {
        log(format!("{name}: уже установлен 3x-ui {} (в конфиге {want}) — версию не трогаю, обновить: `xui-fleet upgrade`", fact("xui")));
    }
    if hardening.bbr {
        ssh.attempt(BBR)?;
    }

    let mut cert = cert_path(ssh)?;
    if cert.is_empty() && tls.mode != "none" {
        if installed_now && (tls.mode == "ip" || tls.mode == "domain") {
            log(format!("{name}: Let's Encrypt не выдал сертификат (нужен открытый порт 80) — ставлю самоподписанный"));
        } else if !installed_now {
            log(format!(
                "{name}: у панели нет сертификата — ставлю самоподписанный"
            ));
        }
        selfsigned(ssh, server.host())?;
        cert = cert_path(ssh)?;
    }
    let pin = if cert.starts_with(CERT_DIR) {
        ssh.run(&format!("openssl x509 -in {CERT_DIR}/panel.crt -outform der | openssl dgst -sha256 -binary | base64"))?.trim().to_owned()
    } else {
        String::new()
    };

    let (port, base_path) = settings(ssh)?;
    let scheme = if cert.is_empty() { "http" } else { "https" };
    let stored = state.text(name, "api_token");
    let base = format!("{scheme}://127.0.0.1:{port}{base_path}");
    let mut fresh = None;
    let works = match &stored {
        Some(t) => token_works(ssh, &base, t)?,
        None => false,
    };
    if !works {
        let token = if role == Role::Master {
            log(format!("{name}: выпускаю API-токен (admin)"));
            mint_token(ssh, MASTER_TOKEN, "admin")?
        } else {
            mint_node_token(ssh, log)?
        };
        state.update(name, json!({"api_token": token}))?;
        if !wait_token(ssh, &base, &token)? {
            bail!(
                "{name}: панель не принимает новый API-токен — проверьте `systemctl status x-ui`"
            );
        }
        fresh = Some(token);
    }
    if let (
        true,
        Role::Node {
            master_ip,
            open_ports,
        },
    ) = (hardening.firewall, role)
    {
        firewall(ssh, cfg.ssh_for(server).port(), port, master_ip, open_ports)?;
    }
    state.update(
        name,
        json!({"scheme": scheme, "panel_port": port, "base_path": base_path, "cert_pin": pin}),
    )?;
    Ok(PanelInfo {
        scheme: scheme.into(),
        port,
        base_path,
        stored_token: if fresh.is_none() { stored } else { None },
        api_token: fresh,
        cert_pin: pin,
        version: version(ssh)?,
        installed_now,
    })
}

// ---- steps --------------------------------------------------------------
pub fn facts(ssh: &dyn Shell) -> Result<HashMap<String, String>> {
    let out = ssh.run(&fill(
        r#". /etc/os-release 2>/dev/null; echo "os=${ID:-unknown} ${VERSION_ID:-}"
echo "arch=$(uname -m)"
echo "init=$(ps -p 1 -o comm= 2>/dev/null | tr -d " ")"
[ -x @XUI@ ] && echo "xui=$(@XUI@ -v 2>/dev/null | tail -1)"
true"#,
        &[("XUI", XUI)],
    ))?;
    Ok(out
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect())
}

/// The installed 3x-ui version, "" when there is none.
pub fn version(ssh: &dyn Shell) -> Result<String> {
    Ok(facts(ssh)?.remove("xui").unwrap_or_default())
}

pub(crate) fn install(
    ssh: &dyn Shell,
    version: &str,
    server: &dyn Server,
    tls: &TlsConfig,
) -> Result<()> {
    let port = server
        .panel_port()
        .filter(|p| *p != 0)
        .map(|p| p.to_string());
    let mut env = vec![
        ("XUI_NONINTERACTIVE", "1"),
        ("XUI_SSL_MODE", "none"),
        ("XUI_VERSION", version),
        ("DEBIAN_FRONTEND", "noninteractive"),
    ];
    if let Some(p) = &port {
        env.push(("XUI_PANEL_PORT", p));
    }
    if tls.mode == "ip" && is_ip(server.host()) {
        env[1].1 = "ip"; // a name instead of an IP: fall back to self-signed
    } else if tls.mode == "domain" {
        env[1].1 = "domain";
        env.push(("XUI_DOMAIN", tls.domain.as_deref().unwrap_or("")));
    }
    if let Some(e) = tls.email.as_deref().filter(|e| !e.is_empty()) {
        env.push(("XUI_ACME_EMAIL", e));
    }
    ssh.run_env(
        &fill(
            r#"set -e
if ! command -v curl >/dev/null || ! command -v openssl >/dev/null || ! command -v tar >/dev/null; then
  if command -v apt-get >/dev/null; then apt-get update -qq && apt-get install -y -qq curl openssl tar ca-certificates >/dev/null
  elif command -v dnf >/dev/null; then dnf install -y -q curl openssl tar ca-certificates
  elif command -v yum >/dev/null; then yum install -y -q curl openssl tar ca-certificates
  elif command -v apk >/dev/null; then apk add --no-cache curl openssl tar ca-certificates bash
  fi
fi
tmp=$(mktemp)
curl -fsSL --retry 3 --retry-delay 2 "https://raw.githubusercontent.com/MHSanaei/3x-ui/${XUI_VERSION}/install.sh" -o "$tmp"
bash "$tmp" "${XUI_VERSION}" </dev/null
rm -f "$tmp"
[ -x @XUI@ ]
systemctl enable x-ui >/dev/null 2>&1 || true
systemctl is-active --quiet x-ui || systemctl restart x-ui
"#,
            &[("XUI", XUI)],
        ),
        &env,
        1800,
    )?;
    Ok(())
}

const BBR: &str = r#"if [ "$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)" != bbr ]; then
  printf "net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n" > /etc/sysctl.d/99-xui-fleet.conf
  sysctl --system >/dev/null 2>&1 || true
fi"#;

pub(crate) fn cert_path(ssh: &dyn Shell) -> Result<String> {
    let out = ssh.ask(&format!(
        "{ENV}{XUI} setting -getCert true 2>/dev/null | grep 'cert:' | head -1"
    ))?;
    Ok(out.split_once(':').map_or("", |x| x.1).trim().to_owned())
}

fn selfsigned(ssh: &dyn Shell, host: &str) -> Result<()> {
    let san = format!("{}:{host}", if is_ip(host) { "IP" } else { "DNS" });
    let script = fill(
        r#"set -e
mkdir -p @D@ && chmod 700 @D@
if [ ! -s @D@/panel.crt ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 -subj "/CN=$FLEET_HOST" -addext "subjectAltName=$FLEET_SAN" -keyout @D@/panel.key -out @D@/panel.crt 2>/dev/null
  chmod 600 @D@/panel.key
fi
@ENV@@XUI@ cert -webCert @D@/panel.crt -webCertKey @D@/panel.key >/dev/null
systemctl restart x-ui
"#,
        &[("D", CERT_DIR), ("ENV", ENV), ("XUI", XUI)],
    );
    ssh.run_env(&script, &[("FLEET_HOST", host), ("FLEET_SAN", &san)], 900)?;
    Ok(())
}

/// The last `n` characters.
fn tail(text: &str, n: usize) -> &str {
    text.char_indices()
        .rev()
        .nth(n.saturating_sub(1))
        .map_or(text, |(i, _)| &text[i..])
}

pub(crate) fn settings(ssh: &dyn Shell) -> Result<(u16, String)> {
    let out = ssh.run(&format!("{ENV}{XUI} setting -show true 2>/dev/null"))?;
    let Some(port) = regex!(r"(?m)^port:\s*(\d+)")
        .captures(&out)
        .and_then(|c| c[1].parse().ok())
    else {
        bail!(
            "{}: не удалось прочитать настройки панели:\n{}",
            ssh.name(),
            tail(&out, 400)
        );
    };
    let base = regex!(r"(?m)^webBasePath:\s*(\S+)")
        .captures(&out)
        .map_or(String::new(), |c| c[1].trim_matches('/').to_owned());
    Ok((
        port,
        if base.is_empty() {
            "/".into()
        } else {
            format!("/{base}/")
        },
    ))
}

/// node-admin (3x-ui >= 3.11) also lets the master update the node; older panels only know node-sync.
fn mint_node_token(ssh: &dyn Shell, log: &Log) -> Result<String> {
    log(format!("{}: выпускаю API-токен (node-admin)", ssh.name()));
    match mint_token(ssh, NODE_TOKEN, "node-admin") {
        Err(e) if e.to_string().contains("scope must be") => {}
        done => return done,
    }
    log(format!(
        "{}: эта версия 3x-ui не знает node-admin — выпускаю токен node-sync. Нода будет работать; обновить её: кнопка «Обновить 3x-ui»",
        ssh.name()
    ));
    mint_token(ssh, NODE_TOKEN, "node-sync")
}

pub(crate) fn mint_token(ssh: &dyn Shell, name: &str, scope: &str) -> Result<String> {
    let out = ssh.run(&format!(
        "{ENV}{XUI} setting -getApiToken -tokenName {name} -tokenScope {scope}"
    ))?;
    match regex!(r"apiToken:\s*(\S+)").captures(&out) {
        Some(c) => Ok(c[1].to_owned()),
        None => bail!(
            "{}: панель не выдала API-токен:\n{}",
            ssh.name(),
            tail(&out, 400)
        ),
    }
}

/// The token goes through stdin (curl -K -), never through the process list.
fn token_works(ssh: &dyn Shell, base: &str, token: &str) -> Result<bool> {
    let script = format!(
        "curl -ksS -o /dev/null -w '%{{http_code}}' --max-time 10 -K - <<'XUIFLEET'\n\
         url = \"{base}panel/api/server/status\"\nheader = \"Authorization: Bearer {token}\"\nXUIFLEET\n"
    );
    Ok(ssh.ask(&script)?.trim() == "200")
}

pub(crate) fn wait_token(ssh: &dyn Shell, base: &str, token: &str) -> Result<bool> {
    for _ in 0..20 {
        if token_works(ssh, base, token)? {
            return Ok(true);
        }
        ssh.attempt("sleep 2")?;
    }
    Ok(false)
}

fn firewall(
    ssh: &dyn Shell,
    ssh_port: u16,
    panel_port: u16,
    master_ip: Option<&str>,
    ports: &[u16],
) -> Result<()> {
    let mut rules = vec![format!("ufw allow {ssh_port}/tcp >/dev/null")];
    rules.extend(ports.iter().map(|p| format!("ufw allow {p} >/dev/null")));
    rules.push(match master_ip.filter(|ip| is_ip(ip)) {
        Some(ip) => format!("ufw allow from {ip} to any port {panel_port} proto tcp >/dev/null"),
        None => format!("ufw allow {panel_port}/tcp >/dev/null"),
    });
    ssh.run(&fill(
        "set -e\n\
         command -v ufw >/dev/null || { command -v apt-get >/dev/null && apt-get install -y -qq ufw >/dev/null; }\n\
         command -v ufw >/dev/null || { echo 'ufw недоступен на этой ОС' >&2; exit 1; }\n\
         @RULES@\nufw --force enable >/dev/null\n",
        &[("RULES", &rules.join("\n"))],
    ))?;
    Ok(())
}

/// Move an existing panel to the pinned release with the official updater.
pub fn upgrade(ssh: &dyn Shell, to: &str) -> Result<String> {
    ssh.run_env(
        r#"set -e
tmp=$(mktemp)
curl -fsSL --retry 3 "https://raw.githubusercontent.com/MHSanaei/3x-ui/${XUI_UPDATE_TAG}/update.sh" -o "$tmp"
bash "$tmp" </dev/null
rm -f "$tmp"
systemctl is-active --quiet x-ui || systemctl restart x-ui
"#,
        &[("XUI_NONINTERACTIVE", "1"), ("XUI_UPDATE_TAG", to)],
        1800,
    )?;
    version(ssh)
}

pub fn is_ip(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok()
}

/// A port nothing listens on yet (TCP or UDP), so an existing server keeps all its inbounds. `keep` — ours from an earlier
/// run: xray listening on it is expected.
pub fn pick_direct_port(ssh: &dyn Shell, wanted: u16, keep: Option<u16>) -> Result<u16> {
    if let Some(port) = keep.filter(|p| *p != 0) {
        return Ok(port);
    }
    let mut candidates = vec![
        wanted, 8443, 2083, 2087, 9443, 10443, 20443, 30443, 40443, 50443,
    ];
    let range: Vec<u16> = (20000..60000).collect();
    candidates.extend(range.sample(&mut rand::rng(), 20));
    let probe = candidates
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(" ");
    // Connecting to the port catches listeners even where ss/netstat are missing.
    let out = ssh.ask(&fill(
        r#"{ ss -Htuln 2>/dev/null | awk '{print $5}'; netstat -tuln 2>/dev/null | awk 'NR>2{print $4}'; } | sed 's/.*://' | sort -un; for p in @P@; do timeout 1 bash -c "echo > /dev/tcp/127.0.0.1/$p" 2>/dev/null && echo $p; done"#,
        &[("P", &probe)],
    ))?;
    let busy: BTreeSet<u16> = out
        .split_whitespace()
        .filter_map(|p| p.parse().ok())
        .collect();
    match candidates.into_iter().find(|p| !busy.contains(p)) {
        Some(p) => Ok(p),
        None => bail!("{}: не нашёл свободного порта для подключения", ssh.name()),
    }
}

/// Allow a port in ufw when ufw is active. Returns true if a rule was added.
pub fn open_port(ssh: &dyn Shell, port: u16, proto: &str) -> Result<bool> {
    let out = ssh.ask(&fill(
        r"if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q 'Status: active'; then   ufw status | grep -qE '^@P@(/@T@)?[[:space:]]+ALLOW' && echo present || { ufw allow @P@/@T@ >/dev/null && echo added; }; else echo inactive; fi",
        &[("P", &port.to_string()), ("T", proto)],
    ))?;
    Ok(out.trim().ends_with("added"))
}

/// How many of `tries` TCP connects from this server to host:port succeed.
pub fn reachable_from(ssh: &dyn Shell, host: &str, port: u16, tries: u32) -> Result<u32> {
    let out = ssh.ask(&format!(
        "n=0; for i in $(seq {tries}); do timeout 3 bash -c 'echo > /dev/tcp/{host}/{port}' 2>/dev/null && n=$((n+1)); sleep 0.3; done; echo $n"
    ))?;
    Ok(out.trim().parse().unwrap_or(0))
}

/// A records as the internet sees them (Cloudflare DoH), not the server's own cache.
pub fn resolve_public(ssh: &dyn Shell, domain: &str) -> Result<Vec<String>> {
    let out = ssh.ask(&format!("curl -s -m 8 -H 'accept: application/dns-json' 'https://1.1.1.1/dns-query?name={domain}&type=A'"))?;
    let reply: Value = serde_json::from_str(&out).unwrap_or_default();
    let answers = reply["Answer"].as_array().cloned().unwrap_or_default();
    Ok(answers
        .iter()
        .filter(|a| a["type"] == 1)
        .filter_map(|a| a["data"].as_str().map(str::to_owned))
        .collect())
}

/// Names in their first order, without repeats and empty ones.
fn unique<'a>(names: impl IntoIterator<Item = &'a str>) -> Vec<&'a str> {
    let mut out: Vec<&str> = vec![];
    for n in names {
        if !n.is_empty() && !out.contains(&n) {
            out.push(n);
        }
    }
    out
}

pub struct CertFiles {
    pub cert: String,
    pub key: String,
}

impl CertFiles {
    fn of(domain: &str) -> Self {
        Self {
            cert: format!("/root/cert/{domain}/fullchain.pem"),
            key: format!("/root/cert/{domain}/privkey.pem"),
        }
    }
}

/// Let's Encrypt via acme.sh (standalone on :80); renewals restart x-ui by themselves.
///
/// `extra` — more names in the same certificate (reserve domains); it is re-issued when the set changes.
pub fn issue_domain_cert(
    ssh: &dyn Shell,
    domain: &str,
    email: &str,
    extra: &[String],
) -> Result<CertFiles> {
    let mut names = unique(std::iter::once(domain).chain(extra.iter().map(String::as_str)));
    let args = names
        .iter()
        .map(|n| format!("-d {n}"))
        .collect::<Vec<_>>()
        .join(" ");
    names.sort_unstable();
    // nginx serves the cover site on :80 once it is set up; then the challenge goes through it.
    let script = fill(
        r#"set -e
[ -x ~/.acme.sh/acme.sh ] || curl -fsSL https://get.acme.sh | sh -s email=${FLEET_EMAIL:-admin@$FLEET_DOMAIN} >/dev/null
command -v socat >/dev/null || { command -v apt-get >/dev/null && apt-get install -y -qq socat >/dev/null; }
~/.acme.sh/acme.sh --set-default-ca --server letsencrypt >/dev/null
have=$(openssl x509 -in @D@/fullchain.pem -noout -ext subjectAltName 2>/dev/null | tr ',' '\n' | sed -n 's/.*DNS:\([^ ]*\).*/\1/p' | sort | tr '\n' ' ' | sed 's/ $//')
if ss -Hltnp 'sport = :80' | grep -q nginx; then mkdir -p @W@; MODE='-w @W@'; else MODE='--standalone --httpport 80'; fi
if ! ~/.acme.sh/acme.sh --list | awk 'NR>1{print $1}' | grep -qx "$FLEET_DOMAIN"; then
  ~/.acme.sh/acme.sh --issue @ARGS@ $MODE 2>&1 | tail -5
elif [ "$have" != "@WANT@" ]; then
  ~/.acme.sh/acme.sh --issue @ARGS@ $MODE --force 2>&1 | tail -5
fi
mkdir -p @D@
~/.acme.sh/acme.sh --installcert -d "$FLEET_DOMAIN" --key-file @D@/privkey.pem --fullchain-file @D@/fullchain.pem --reloadcmd 'systemctl restart x-ui' >/dev/null
chmod 600 @D@/privkey.pem
openssl x509 -in @D@/fullchain.pem -noout -subject -enddate
"#,
        &[
            ("D", &format!("/root/cert/{domain}")),
            ("W", ACME_WEBROOT),
            ("ARGS", &args),
            ("WANT", &names.join(" ")),
        ],
    );
    ssh.run_env(
        &script,
        &[("FLEET_DOMAIN", domain), ("FLEET_EMAIL", email)],
        300,
    )?;
    Ok(CertFiles::of(domain))
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PanelLogin {
    pub username: Option<String>,
    pub password: Option<String>,
    pub valid: bool,
}

/// Login saved by the installer, checked against the live panel (the owner may have changed it).
pub fn panel_login(
    ssh: &dyn Shell,
    scheme: &str,
    port: i64,
    base_path: &str,
) -> Result<PanelLogin> {
    // 3x-ui v3 guards /login with a session CSRF token. Credentials reach curl on stdin, never through the process list.
    let out = ssh.ask(&fill(
        r#"f=/etc/x-ui/install-result.env; [ -f $f ] || { echo NOFILE; exit 0; }
. $f
printf 'U=%s\nP=%s\n' "$XUI_USERNAME" "$XUI_PASSWORD"
jar=$(mktemp); trap 'rm -f $jar' EXIT
tok=$(curl -ks -m 10 -c $jar -b $jar '@BASE@csrf-token' | sed -n 's/.*"obj":"\([^"]*\)".*/\1/p')
enc() { python3 -c 'import sys,urllib.parse;print(urllib.parse.quote(sys.stdin.read(),safe=""),end="")'; }
printf 'username=%s&password=%s' "$(printf %s "$XUI_USERNAME" | enc)" "$(printf %s "$XUI_PASSWORD" | enc)" | curl -ks -m 10 -c $jar -b $jar -X POST --data-binary @- -H "X-CSRF-Token: $tok" -H 'Content-Type: application/x-www-form-urlencoded' '@BASE@login' | grep -o '"success":[a-z]*' | sed 's/^/R=/'
"#,
        &[("BASE", &format!("{scheme}://127.0.0.1:{port}{base_path}"))],
    ))?;
    if out.contains("NOFILE") {
        return Ok(PanelLogin::default());
    }
    let value = |key: &str| {
        out.lines()
            .rev()
            .find_map(|l| l.strip_prefix(key))
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
    };
    Ok(PanelLogin {
        username: value("U="),
        password: value("P="),
        valid: value("R=").as_deref() == Some(r#""success":true"#),
    })
}

/// New random password for the panel login; the installer's credentials file is kept in sync.
pub fn set_panel_password(ssh: &dyn Shell, username: &str) -> Result<String> {
    let letters: Vec<u8> = (b'a'..=b'z')
        .chain(b'A'..=b'Z')
        .chain(b'0'..=b'9')
        .collect();
    let password: String = (0..16)
        .filter_map(|_| letters.choose(&mut rand::rng()))
        .map(|c| char::from(*c))
        .collect();
    let script = fill(
        r#"@ENV@@XUI@ setting -username "$FLEET_U" -password "$FLEET_P" >/dev/null
f=/etc/x-ui/install-result.env; touch $f; chmod 600 $f
grep -v -E '^XUI_(USERNAME|PASSWORD)=' $f > $f.tmp || true
printf 'XUI_USERNAME=%q\nXUI_PASSWORD=%q\n' "$FLEET_U" "$FLEET_P" >> $f.tmp && mv $f.tmp $f && chmod 600 $f
systemctl restart x-ui
"#,
        &[("ENV", ENV), ("XUI", XUI)],
    );
    ssh.run_env(
        &script,
        &[("FLEET_U", username), ("FLEET_P", &password)],
        900,
    )?;
    Ok(password)
}

pub const DECOY_ROOT: &str = "/var/www/xui-fleet";
pub const ACME_WEBROOT: &str = "/var/www/acme";

/// nginx with a cover website. Every domain gets its own fictional brand (see site.rs); a visit by IP gets one too. With
/// `tls` — the certificate's domain and the local port answering Reality probes (self-steal) — also HTTPS on 443; without
/// it, port 80 only (nodes, whose 443 belongs to Reality). Returns true if anything changed.
pub fn ensure_site(
    ssh: &dyn Shell,
    domains: &[String],
    tls: Option<(&str, Option<u16>)>,
    ip: &str,
) -> Result<bool> {
    let domains = unique(domains.iter().map(String::as_str));
    let front = if ip.is_empty() {
        domains.first().copied().unwrap_or("server")
    } else {
        ip
    };
    let mut pages = vec![(format!("{DECOY_ROOT}/_default"), site::render(front))];
    pages.extend(
        domains
            .iter()
            .map(|d| (format!("{DECOY_ROOT}/{d}"), site::render(d))),
    );
    let roots: String = domains
        .iter()
        .map(|d| format!("    {d} {DECOY_ROOT}/{d};\n"))
        .collect();
    let secure: String = if tls.is_some() {
        domains.iter().map(|d| format!("    {d} 1;\n")).collect()
    } else {
        String::new()
    };
    let mut conf = fill(
        r"map $host $xf_root {
    hostnames;
    default @ROOT@/_default;
@ROOTS@}
map $host $xf_tls {
    default 0;
@SECURE@}
server {
    listen 80 default_server;
    server_name _;
    server_tokens off;
    location ^~ /.well-known/acme-challenge/ { root @W@; default_type text/plain; }
    location / {
        if ($xf_tls) { return 301 https://$host$request_uri; }
        root $xf_root;
        try_files $uri /index.html;
    }
}
",
        &[
            ("ROOTS", &roots),
            ("ROOT", DECOY_ROOT),
            ("SECURE", &secure),
            ("W", ACME_WEBROOT),
        ],
    );
    let mut renew = String::new();
    if let Some((cert_domain, decoy_port)) = tls {
        let files = CertFiles::of(cert_domain);
        let decoy = decoy_port.map_or(String::new(), |p| {
            format!("    listen 127.0.0.1:{p} ssl http2;\n")
        });
        let values = [
            ("C", cert_domain),
            ("CERT", &files.cert),
            ("KEY", &files.key),
            ("DECOY", &decoy),
            ("W", ACME_WEBROOT),
        ];
        conf += &fill(
            r"server {
    listen 443 ssl http2 default_server;
@DECOY@    server_name @NAMES@;
    ssl_certificate @CERT@;
    ssl_certificate_key @KEY@;
    ssl_protocols TLSv1.2 TLSv1.3;
    server_tokens off;
    root $xf_root;
    location / { try_files $uri /index.html; }
}
",
            &[&values[..], &[("NAMES", &domains.join(" "))]].concat(),
        );
        // Renewals go through nginx (webroot) now that it owns :80, and reload it afterwards.
        renew = fill(
            r#"for c in ~/.acme.sh/*/*.conf; do case $c in *account.conf|*ca.conf|*.csr.conf) continue;; esac
  grep -q "^Le_Webroot='no'" $c && sed -i "s|^Le_Webroot='no'|Le_Webroot='@W@'|" $c && changed=1
done
if [ -x ~/.acme.sh/acme.sh ] && ~/.acme.sh/acme.sh --list | awk 'NR>1{print $1}' | grep -qx @C@; then
  ~/.acme.sh/acme.sh --installcert -d @C@ --key-file @KEY@ --fullchain-file @CERT@ --reloadcmd 'systemctl restart x-ui; systemctl reload nginx' >/dev/null
fi
"#,
            &values,
        );
    }
    let writes: String = pages
        .iter()
        .map(|(r, html)| {
            format!(
                "mkdir -p {r}\necho {} | base64 -d > {r}/index.html.new\n",
                b64(html.as_bytes())
            )
        })
        .collect();
    let files = pages
        .iter()
        .map(|(r, _)| format!("{r}/index.html"))
        .collect::<Vec<_>>()
        .join(" ")
        + " /etc/nginx/conf.d/xui-fleet-decoy.conf";
    // The stock package starts a default site on :80 and may report an error while doing so (Debian 13); what matters is
    // that nginx ends up installed. {root}/index.html is the old single page. A config nginx rejects must never stay in
    // place: the Reality entries depend on this nginx.
    let out = ssh.run_for(
        &fill(
            r#"set -e
if ! command -v nginx >/dev/null; then
  if command -v apt-get >/dev/null; then DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nginx-light >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nginx >/dev/null 2>&1 || dpkg --configure -a >/dev/null 2>&1 || true;   elif command -v dnf >/dev/null; then dnf install -y -q nginx || true; fi
fi
command -v nginx >/dev/null || { echo 'не удалось установить nginx' >&2; exit 1; }
rm -f /etc/nginx/sites-enabled/default
mkdir -p @ROOT@ @W@ /etc/nginx/conf.d
rm -f @ROOT@/index.html
@WRITES@cat > /etc/nginx/conf.d/xui-fleet-decoy.conf.new <<'XUIFLEETCONF'
@CONF@XUIFLEETCONF
changed=0
for f in @FILES@; do
  if ! cmp -s $f.new $f; then [ -f $f ] && cp -p $f $f.bak; mv $f.new $f; changed=1; else rm -f $f.new; fi
done
if ! nginx -t >/dev/null 2>&1; then nginx -t || true
  for f in @FILES@; do if [ -f $f.bak ]; then mv $f.bak $f; else rm -f $f; fi; done; exit 1; fi
for f in @FILES@; do rm -f $f.bak; done
systemctl enable nginx >/dev/null 2>&1 || true
if [ $changed = 1 ] || ! systemctl is-active --quiet nginx; then systemctl restart nginx; fi
@RENEW@echo changed=$changed
"#,
            &[("ROOT", DECOY_ROOT), ("W", ACME_WEBROOT), ("FILES", &files), ("RENEW", &renew), ("CONF", &conf), ("WRITES", &writes)],
        ),
        600,
    )?;
    Ok(out.contains("changed=1"))
}

// ---- subscriptions only for chosen apps ------------------------------------
// nginx takes the public subscription port; 3x-ui moves to 127.0.0.1:<internal>. A request whose User-Agent is one of the
// allowed apps (or that comes from the master itself — the link check) goes on to 3x-ui as before: the same links, HWID
// limits, headers. Any other app gets a placeholder subscription that says it is not supported (two dummy entries and an
// announcement), a browser gets a short page.
pub const SUBGATE_CONF: &str = "/etc/nginx/conf.d/xui-fleet-subgate.conf";
/// The page a browser gets lives in its own file: nginx limits the length of a `return` string (a few KB), and a page that
/// helps a newcomer is longer than that.
pub const SUBPAGE_DIR: &str = "/etc/nginx/xui-fleet-subpage";

pub(crate) fn app_names(apps: &[String]) -> String {
    let title = |a: &String| {
        APPS.iter()
            .find(|x| x.0 == a)
            .map_or(a.as_str(), |x| x.2)
            .to_owned()
    };
    let names: Vec<String> = apps.iter().map(title).collect();
    match names.split_last() {
        Some((last, [])) => last.clone(),
        Some((last, rest)) => format!("{} или {last}", rest.join(", ")),
        None => String::new(),
    }
}

/// (body, headers) for an app that is not allowed: a valid subscription whose only entries are notices, so the app shows
/// the reason in its server list instead of a bare error.
pub fn unsupported_subscription(apps: &[String]) -> (String, Vec<(&'static str, String)>) {
    let names = app_names(apps);
    let remarks = [
        "⛔ Это приложение не поддерживается".to_owned(),
        format!("Установите {names} и добавьте подписку заново"),
    ];
    let lines: Vec<String> = remarks
        .iter()
        .zip(1..)
        .map(|(r, k)| {
            format!("vless://00000000-0000-0000-0000-000000000000@127.0.0.1:{k}?encryption=none&security=none&type=tcp#{}", crate::panel::seg(r))
        })
        .collect();
    let enc = |t: String| format!("base64:{}", b64(t.as_bytes()));
    let headers = vec![
        ("profile-title", enc(format!("Только {names}"))),
        ("announce", enc(format!("Эта подписка работает только в приложениях {names}. Установите одно из них и добавьте ссылку заново."))),
        ("profile-update-interval", "1".into()),
    ];
    (b64(lines.join("\n").as_bytes()), headers)
}

/// The page a person sees when they open their subscription link in a browser — usually the first thing they do with the
/// link they were sent. Three steps: install the app, add the subscription (a button opens the app with this very address),
/// switch it on; the address can be copied for an app on another device. The page reads its own address from `location` in
/// the browser, so nothing personal is put in by nginx.
pub fn unsupported_page(apps: &[String], title: &str, support: &str) -> String {
    const SITES: [(&str, &str, &str, &str); 2] = [
        ("happ", "Happ", "https://www.happ.su", "happ://add/"),
        ("incy", "INCY", "https://incy.cc", "incy://import/"),
    ];
    let names = app_names(apps);
    let known = || apps.iter().filter_map(|a| SITES.iter().find(|s| s.0 == a));
    let short: String = crate::util::squeeze(title).chars().take(60).collect();
    let brand = site::escape(&short).replace(['$', '\\'], "");
    let brand = if brand.is_empty() { "VPN" } else { &brand };
    let install: String = known()
        .map(|s| {
            format!(
                "<a class='b o' href='{}' target='_blank' rel='noopener'>{}</a>",
                s.2, s.1
            )
        })
        .collect();
    let buttons: String = known()
        .map(|s| {
            format!(
                "<a class='b' data-scheme='{}' href='#'>Добавить в {}</a>",
                s.3, s.1
            )
        })
        .collect();
    let help = if support.starts_with("https://") {
        format!(
            "<p class='s'>Что-то не получается? <a href='{}'>Напишите в поддержку</a>.</p>",
            site::escape(support)
        )
    } else {
        String::new()
    };
    let css = include_str!("../assets/subpage.css");
    let js = include_str!("../assets/subpage.js");
    format!(
        "<!doctype html><html lang='ru'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>\
         <meta name='robots' content='noindex'><title>{brand} — подключение</title><style>{css}</style></head><body>\
         <h1>{brand}</h1><p class='lead'>Это ваша личная ссылка для подключения. Настройка займёт минуту.</p><ol>\
         <li><b>Установите приложение</b>Подписка работает в {names}.<br>{install}<div class='s' id='p'>Есть для iPhone, Android, Windows и Mac.</div></li>\
         <li><b>Добавьте подписку</b>Нажмите кнопку на этом же устройстве — приложение откроется и добавит подписку само.<br>{buttons}\
         <div class='s'>Приложение на другом устройстве или кнопка не сработала? Скопируйте ссылку и в приложении нажмите «+» → «Вставить из буфера».</div>\
         <button class='b o' id='c' type='button'>Скопировать ссылку</button><div class='u' id='u'></div></li>\
         <li><b>Включите VPN</b>Большой кнопкой в приложении. Подключения вверху списка — самые надёжные; если одно не открывает сайты, выберите \
         следующее той же страны. Российские сайты и приложения банков работают напрямую, без VPN.</li></ol>{help}\
         <details><summary>Подписка в приложении перестала обновляться?</summary><p>Например, основной адрес заблокировали. Откройте эту \
         страницу на телефоне и нажмите «Добавить» ещё раз — подписка добавится по этому адресу. Если в приложении после этого две подписки \
         с одинаковым названием, ту, что не обновляется, можно удалить.</p></details>\
         <script>{js}</script></body></html>"
    )
}

#[derive(Debug, Clone, Default)]
pub struct SubGate<'a> {
    pub public_port: u16,
    pub internal_port: u16,
    pub cert: &'a str,
    pub key: &'a str,
    pub apps: &'a [String],
    pub local_ips: &'a [String],
    pub ipv6: bool,
    /// The master's subscription domains, main first. With two or more, every subscription answer carries the user's own
    /// address on the other domain — `fallback-url` (Happ switches to it by itself when the main one stops answering) and
    /// `profile-web-page-url` (a button in the app, INCY included, that opens a page on the other domain with «add to the
    /// app» buttons).
    pub domains: &'a [String],
    /// The domain the master moved away from («switch to reserve»). Answers fetched through it carry `new-url` with the same
    /// address on the main domain: INCY then moves the saved subscription there itself (Happ honours it only with a Provider
    /// ID). Other domains never get it, so a copy added from the reserve page is never pulled back to a domain that may be
    /// blocked.
    pub moved_from: &'a str,
}

pub fn sub_gate_conf(g: &SubGate) -> String {
    let (port, tls) = (g.public_port, !g.cert.is_empty() && !g.key.is_empty());
    // No backslashes in nginx regexes (\b is easy to break by quoting): a word boundary written out.
    let known = g
        .apps
        .iter()
        .filter(|a| APPS.iter().any(|x| x.0 == a.as_str()));
    let ua: String = known
        .map(|a| format!("    ~*(^|[^a-z0-9]){}([^a-z0-9]|$) 1;\n", regex::escape(a)))
        .collect();
    let local: String = unique(
        ["127.0.0.1", "::1"]
            .into_iter()
            .chain(g.local_ips.iter().map(String::as_str)),
    )
    .iter()
    .map(|ip| format!("    {ip} 1;\n"))
    .collect();
    let (body, headers) = unsupported_subscription(g.apps);
    let names = unique(g.domains.iter().map(String::as_str));
    let scheme = if tls { "https" } else { "http" };
    // Only a plain path (letters, digits, / _ -) is echoed back: never a query or anything HTML could read.
    let mut maps = String::from("map $request_uri $xf_sub_path {\n    default \"\";\n    \"~^(?<xfp>/[A-Za-z0-9/_-]{1,300})$\" $xfp;\n}\n");
    let mut extra = String::new();
    if names.len() > 1 {
        // Each domain points at the next one (main → reserve → … → main).
        let alt: String = names
            .iter()
            .zip(names.iter().cycle().skip(1))
            .map(|(d, next)| format!("    {d} {next};\n"))
            .collect();
        maps += &format!(
            "map $host $xf_sub_alt {{\n    hostnames;\n    default \"\";\n{alt}}}\n\
             map $xf_sub_alt $xf_sub_alt_base {{\n    \"\" \"\";\n    default \"{scheme}://$xf_sub_alt:{port}\";\n}}\n\
             map $xf_sub_alt_base$xf_sub_path $xf_sub_fallback {{\n    default \"\";\n    \"~^https?://[^/]+/.\" $xf_sub_alt_base$xf_sub_path;\n}}\n"
        );
        extra += "        add_header fallback-url $xf_sub_fallback always;\n        add_header profile-web-page-url $xf_sub_fallback always;\n";
    }
    let moved = g.moved_from;
    if !moved.is_empty() && names.contains(&moved) && names[0] != moved {
        maps += &format!(
            "map $host $xf_sub_moved {{\n    hostnames;\n    default \"\";\n    {moved} \"{scheme}://{}:{port}\";\n}}\n\
             map $xf_sub_moved$xf_sub_path $xf_sub_new_url {{\n    default \"\";\n    \"~^https?://[^/]+/.\" $xf_sub_moved$xf_sub_path;\n}}\n",
            names[0]
        );
        extra += "        add_header new-url $xf_sub_new_url always;\n";
    }
    let ssl = if tls { " ssl" } else { "" };
    let mut listen = format!("    listen {port}{ssl};\n");
    if g.ipv6 {
        listen += &format!("    listen [::]:{port}{ssl};\n");
    }
    let hdrs: String = headers
        .iter()
        .map(|(k, v)| format!("        add_header {k} \"{v}\" always;\n"))
        .collect();
    let certs = if tls {
        format!("    ssl_certificate {};\n    ssl_certificate_key {};\n    ssl_protocols TLSv1.2 TLSv1.3;\n", g.cert, g.key)
    } else {
        String::new()
    };
    let upstream_ssl = if tls {
        "        proxy_ssl_server_name on;\n        proxy_ssl_name $host;\n        proxy_ssl_verify off;\n"
    } else {
        ""
    };
    fill(
        r#"# xui-fleet: subscriptions only for @APPS@ (other apps get a notice)
map $http_user_agent $xf_sub_app {
    default 0;
@UA@}
map $remote_addr $xf_sub_local {
    default 0;
@LOCAL@}
map $http_accept $xf_sub_page {
    default 0;
    ~*text/html 1;
}
map $xf_sub_app$xf_sub_local$xf_sub_page $xf_sub_deny {
    default "";
    000 app;
    001 page;
}
@MAPS@server {
@LISTEN@    server_name _;
    server_tokens off;
@CERTS@    error_page 418 = @xf_sub_app_denied;
    error_page 419 = @xf_sub_page_denied;
    location / {
        if ($xf_sub_deny = app) { return 418; }
        if ($xf_sub_deny = page) { return 419; }
        proxy_pass @SCHEME@://127.0.0.1:@INNER@;
@UPSTREAM@        proxy_set_header Host $http_host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto @SCHEME@;
        proxy_set_header X-Forwarded-Host $http_host;
        proxy_read_timeout 90s;
@EXTRA@    }
    location @xf_sub_app_denied {
        default_type text/plain;
@HEADERS@        return 200 "@BODY@";
    }
    location @xf_sub_page_denied {
        root @PAGES@;
        default_type text/html;
        charset utf-8;
        add_header Cache-Control "no-store" always;
        rewrite ^ /index.html break;
    }
}
"#,
        &[
            ("APPS", &g.apps.join(", ")),
            ("UA", &ua),
            ("LOCAL", &local),
            ("MAPS", &maps),
            ("LISTEN", &listen),
            ("CERTS", &certs),
            ("SCHEME", scheme),
            ("INNER", &g.internal_port.to_string()),
            ("UPSTREAM", upstream_ssl),
            ("EXTRA", &extra),
            ("HEADERS", &hdrs),
            ("BODY", &body),
            ("PAGES", SUBPAGE_DIR),
        ],
    )
}

pub struct SubGateFacts {
    pub ips: Vec<String>,
    pub ipv6: bool,
    pub free: u16,
}

/// The master's own addresses (the link check fetches the subscription from there), whether it has IPv6, and a free local
/// port for 3x-ui behind nginx.
pub fn sub_gate_facts(ssh: &dyn Shell, start: u16) -> Result<SubGateFacts> {
    let out = ssh.ask(
        "hostname -I 2>/dev/null | tr ' ' '\\n'; echo ---; [ -f /proc/net/if_inet6 ] && echo v6; echo ---; ss -Hltn | awk '{print $4}' | sed 's/.*://'",
    )?;
    let mut parts = out.split("---");
    let mut part = || parts.next().unwrap_or("");
    let ips = part().split_whitespace().map(str::to_owned).collect();
    let ipv6 = part().contains("v6");
    let taken: Vec<u16> = part()
        .split_whitespace()
        .filter_map(|p| p.parse().ok())
        .collect();
    let free = (start..start + 2000).find(|p| !taken.contains(p));
    Ok(SubGateFacts {
        ips,
        ipv6,
        free: free.unwrap_or(start),
    })
}

/// Put the gate config (and the browser page) in place if they differ, checked by nginx -t: a rejected config is taken back
/// and the previous one keeps working. Does not reload: the caller frees the public port first. Returns true if anything
/// changed.
pub fn write_sub_gate(ssh: &dyn Shell, conf: &str, page: &str) -> Result<bool> {
    let page_step = if page.is_empty() {
        String::new()
    } else {
        fill(
            "mkdir -p @D@\ncat > @D@/index.html.new <<'XUIFLEETPAGE'\n@PAGE@\nXUIFLEETPAGE\n\
             if cmp -s @D@/index.html.new @D@/index.html; then rm -f @D@/index.html.new; \
             else mv @D@/index.html.new @D@/index.html; chmod 644 @D@/index.html; echo page; fi\n",
            &[("D", SUBPAGE_DIR), ("PAGE", page)],
        )
    };
    let out = ssh.run_for(
        &fill(
            "set -e\nmkdir -p /etc/nginx/conf.d\n@PAGE_STEP@cat > @C@.new <<'XUIFLEETCONF'\n@CONF@XUIFLEETCONF\n\
             if cmp -s @C@.new @C@; then rm -f @C@.new; echo same; exit 0; fi\n\
             [ -f @C@ ] && cp -p @C@ @C@.bak || true\nmv @C@.new @C@\n\
             if ! nginx -t >/dev/null 2>&1; then nginx -t || true\n  \
             if [ -f @C@.bak ]; then mv @C@.bak @C@; else rm -f @C@; fi; exit 1; fi\nrm -f @C@.bak\necho changed\n",
            &[("C", SUBGATE_CONF), ("CONF", conf), ("PAGE_STEP", &page_step)],
        ),
        60,
    )?;
    Ok(out
        .split_whitespace()
        .any(|w| w == "changed" || w == "page"))
}

/// Reload nginx and tell whether it now listens on `port` (a reload that cannot bind only logs an error).
pub fn reload_nginx_on(ssh: &dyn Shell, port: u16) -> Result<bool> {
    let script = format!(
        "systemctl reload nginx 2>/dev/null || systemctl restart nginx; for i in 1 2 3 4 5 6 7 8 9 10; do \
         ss -Hltnp 'sport = :{port}' | grep -q nginx && {{ echo listening; exit 0; }}; sleep 1; done; echo missing"
    );
    Ok(ssh.ask_for(&script, 60)?.contains("listening"))
}

pub fn remove_sub_gate(ssh: &dyn Shell) -> Result<bool> {
    let script = format!(
        "rm -rf {SUBPAGE_DIR}; if [ -f {SUBGATE_CONF} ]; then rm -f {SUBGATE_CONF} {SUBGATE_CONF}.bak; \
         (systemctl reload nginx 2>/dev/null || systemctl restart nginx); echo removed; fi"
    );
    Ok(ssh.ask_for(&script, 60)?.contains("removed"))
}

#[derive(Debug, Clone, Default)]
pub struct NodeFacts {
    pub busy_tcp: BTreeSet<u16>,
    pub busy_udp: BTreeSet<u16>,
    pub cert_pem: String,
    pub key_pem: String,
    pub cert_pin_hex: String,
}

/// Ports in use (TCP/UDP, any process) and the panel certificate, for the extra entries.
pub fn node_facts(ssh: &dyn Shell) -> Result<NodeFacts> {
    let mut f = NodeFacts::default();
    for line in ssh.ask("ss -Htuln | awk '{print $1, $5}'")?.lines() {
        let (proto, addr) = line.split_once(' ').unwrap_or((line, ""));
        let Ok(port) = addr.rsplit(':').next().unwrap_or("").parse() else {
            continue;
        };
        if !addr.starts_with("127.") && !addr.starts_with("[::1]") {
            match proto {
                "tcp" => f.busy_tcp.insert(port),
                "udp" => f.busy_udp.insert(port),
                _ => continue,
            };
        }
    }
    let paths = ssh.ask(&format!(
        "{ENV}{XUI} setting -getCert true 2>/dev/null | sed -n 's/^cert: //p;s/^key: //p'"
    ))?;
    if let [cert, key] = paths.split_whitespace().collect::<Vec<_>>()[..] {
        f.cert_pem = ssh.ask(&format!("cat {cert}"))?;
        f.key_pem = ssh.ask(&format!("cat {key}"))?;
    }
    // The pin is over the leaf, i.e. the first PEM block of the chain.
    let leaf = f
        .cert_pem
        .split("-----END CERTIFICATE-----")
        .next()
        .unwrap_or("");
    let body: String = leaf.lines().filter(|l| !l.starts_with("-----")).collect();
    if !body.is_empty() {
        f.cert_pin_hex = hex::encode(Sha256::digest(unb64(&body)?));
    }
    Ok(f)
}

// ---- Reality "neighbor": borrow the TLS handshake from a real site in the node's own /24 ----
// A Reality entry that claims www.microsoft.com on a random VPS IP is easy to spot (the SNI does not belong to that
// network). A site hosted next door — same provider, same subnet, its name resolving to that address — looks like ordinary
// traffic to that hosting. Field reports from Russia (autumn 2026) single this out, together with a firefox fingerprint, as
// what keeps Reality from being "frozen".
const NEIGHBOR_SCRIPT: &str = include_str!("../assets/neighbor.sh");

/// Names that would make the borrowed handshake worse than a generic one: big brands (an obvious mismatch with a VPS subnet,
/// and some of them are throttled in Russia), wildcard-DNS services and names that look like someone else's proxy (those get
/// blocked by name).
const NEIGHBOR_BAD: [&str; 27] = [
    "google",
    "cloudflare",
    "github",
    "microsoft",
    "apple",
    "amazon",
    "aws",
    "akamai",
    "facebook",
    "instagram",
    "whatsapp",
    "telegram",
    "yandex",
    "vk.com",
    "sslip.io",
    "nip.io",
    "localhost",
    "vpn",
    "proxy",
    "xray",
    "v2ray",
    "tg.",
    "tun",
    "warp",
    "party",
    "hysteria",
    "reality",
];

/// Plain-looking names first; among them, the domain hosted most often in the subnet (a real hosting customer rather than a
/// one-off box), then the lowest address, so the choice is stable.
pub fn neighbor_rank(found: Vec<(String, String)>) -> Vec<(String, String)> {
    let bad = |n: &str| {
        let bare = n.replace(['.', '-'], "");
        let low = n.to_lowercase();
        NEIGHBOR_BAD.iter().any(|b| low.contains(b))
            || (!bare.is_empty() && bare.chars().all(|c| c.is_ascii_digit()))
    };
    let site = |n: &str| {
        n.rsplitn(3, '.')
            .take(2)
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let mut ok: Vec<_> = found.into_iter().filter(|(_, n)| !bad(n)).collect();
    let mut count: HashMap<Vec<String>, i32> = HashMap::new();
    for (_, n) in &ok {
        *count.entry(site(n)).or_default() += 1;
    }
    let address = |ip: &str| {
        ip.split('.')
            .map(|x| x.parse().unwrap_or(0))
            .collect::<Vec<u32>>()
    };
    ok.sort_by_cached_key(|(ip, n)| (-count[&site(n)], address(ip)));
    ok
}

/// (ip, server name) of the best neighbor site, or None when the subnet has none. `exclude`: IPs not to pick (changing the
/// masking asks for a different site).
pub fn find_reality_neighbor(
    ssh: &dyn Shell,
    exclude: &[String],
) -> Result<Option<(String, String)>> {
    let out = ssh.ask_for(NEIGHBOR_SCRIPT, 240)?;
    let found = out.lines().filter_map(|l| {
        let mut w = l.split_whitespace();
        Some((w.next()?.to_owned(), w.next()?.to_owned()))
    });
    Ok(neighbor_rank(found.collect())
        .into_iter()
        .find(|r| !exclude.contains(&r.0)))
}

pub fn neighbor_alive(ssh: &dyn Shell, ip: &str, name: &str) -> Result<bool> {
    let out = ssh.ask_for(&(exports(&[("CHECK_IP", ip)]) + NEIGHBOR_SCRIPT), 30)?;
    Ok(out.split_whitespace().nth(1) == Some(name))
}

/// Cloudflare WARP entry points (same service, different routes). From some networks one of them is 50x slower than another,
/// so each server measures them with its own WARP identity and keeps the best. Port 1701 is left out: from a server in Russia
/// WARP over it answered a short measurement and then stopped carrying traffic, twice (UDP on the L2TP port is evidently
/// filtered after a while).
pub const WARP_ENDPOINTS: [&str; 5] = [
    "188.114.96.1:2408",
    "162.159.192.1:2408",
    "162.159.192.1:500",
    "188.114.97.1:2408",
    "162.159.195.1:2408",
];

/// Cloudflare points of presence in Russia. WARP traffic that leaves Cloudflare there is Russian traffic: YouTube answers it
/// with a bot check (black video in the app), Telegram media stall — the same limits as without a VPN. From a server in
/// Moscow the fastest entry point is usually DME, so the choice must skip these.
pub const WARP_RU_COLOS: [&str; 29] = [
    "DME", "SVO", "VKO", "LED", "SVX", "KZN", "OVB", "KJA", "KHV", "VVO", "KUF", "ROV", "AER",
    "UFA", "KRR", "CEK", "PEE", "IKT", "TJM", "OMS", "MRV", "GOJ", "VOZ", "SGC", "KGD", "MMK",
    "ARH", "NBC", "STW",
];

pub fn is_ru_colo(colo: &str) -> bool {
    WARP_RU_COLOS.contains(&colo)
}

/// An xray config with one SOCKS port that leads into this WARP identity.
fn warp_probe(warp: &Value, endpoint: &str, port: u16) -> String {
    let mut o = warp.clone();
    o["tag"] = json!("t");
    if !endpoint.is_empty() {
        if !o["settings"]["peers"].is_array() {
            o["settings"]["peers"] = json!([{}]);
        }
        o["settings"]["peers"][0]["endpoint"] = json!(endpoint);
    }
    pyjson::ascii(&json!({
        "log": {"loglevel": "none"}, "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks"}], "outbounds": [o],
    }))
}

#[derive(Debug, Clone, Default)]
pub struct WarpChoice {
    /// "" when no entry works.
    pub endpoint: String,
    /// Seconds per request by endpoint; 99 — it does not work.
    pub scores: Vec<(String, f64)>,
    /// Where Cloudflare let the traffic out, by endpoint.
    pub colos: BTreeMap<String, String>,
}

impl WarpChoice {
    pub fn score(&self, endpoint: &str) -> f64 {
        self.scores
            .iter()
            .find(|s| s.0 == endpoint)
            .map_or(99.0, |s| s.1)
    }

    pub fn colo(&self, endpoint: &str) -> &str {
        self.colos.get(endpoint).map_or("", String::as_str)
    }
}

/// Fastest WARP endpoint from this server whose traffic leaves Cloudflare outside Russia: median of a few real HTTPS requests
/// through each, and Cloudflare's own answer where the traffic went (colo). Only when every working entry lands in Russia is
/// one of them taken (better than no WARP at all).
pub fn pick_warp_endpoint(
    ssh: &dyn Shell,
    warp: &Value,
    candidates: &[&str],
) -> Result<WarpChoice> {
    let mut r = WarpChoice::default();
    for ep in if candidates.is_empty() {
        &WARP_ENDPOINTS[..]
    } else {
        candidates
    } {
        let out = ssh.ask_for(
            &fill(
                r"cat > /tmp/xf-warp.json <<'XFEOF'
@CFG@
XFEOF
cd /usr/local/x-ui/bin && (./xray-linux-amd64 run -c /tmp/xf-warp.json >/dev/null 2>&1 & echo $! > /tmp/xf-warp.pid); sleep 2
for i in 1 2 3; do curl -s -m 6 -x socks5h://127.0.0.1:39996 -o /dev/null -w '%{http_code}:%{time_total} ' https://www.gstatic.com/generate_204; done
curl -s -m 6 -x socks5h://127.0.0.1:39996 https://www.cloudflare.com/cdn-cgi/trace | grep '^colo='
kill $(cat /tmp/xf-warp.pid) 2>/dev/null; rm -f /tmp/xf-warp.json /tmp/xf-warp.pid
",
                &[("CFG", &warp_probe(warp, ep, 39996))],
            ),
            60,
        )?;
        let times: Vec<f64> = out
            .split_whitespace()
            .filter_map(|x| x.strip_prefix("204:")?.parse().ok())
            .collect();
        let score = if times.len() >= 2 {
            median(&times).unwrap_or(99.0)
        } else {
            99.0
        };
        r.scores.push(((*ep).to_owned(), score));
        let colo = out
            .split_whitespace()
            .find_map(|x| x.strip_prefix("colo="))
            .unwrap_or("");
        r.colos.insert((*ep).to_owned(), colo.to_owned());
    }
    let working: Vec<_> = r.scores.iter().filter(|s| s.1 < 99.0).collect();
    let abroad: Vec<_> = working
        .iter()
        .copied()
        .filter(|s| !is_ru_colo(r.colo(&s.0)))
        .collect();
    let pool = if abroad.is_empty() { working } else { abroad };
    r.endpoint = pool
        .into_iter()
        .min_by(|a, b| a.1.total_cmp(&b.1))
        .map_or(String::new(), |s| s.0.clone());
    Ok(r)
}

/// How much WARP adds to every round trip from this server, in ms: an HTTPS handshake (TCP + TLS, two round trips) to the
/// same site through WARP and directly, medians of three; half the difference. None if either side failed.
pub fn warp_added_ms(ssh: &dyn Shell, warp: &Value, endpoint: &str) -> Result<Option<i64>> {
    let probe = |via: &str, tag: &str| {
        format!(
            "for i in 1 2 3 4; do curl -s -m 6 {via} -o /dev/null -w '{tag}:%{{http_code}}:%{{time_appconnect}} ' https://www.gstatic.com/generate_204; done\n"
        )
    };
    let out = ssh.ask_for(
        &fill(
            r"cat > /tmp/xf-warp2.json <<'XFEOF'
@CFG@
XFEOF
cd /usr/local/x-ui/bin && (./xray-linux-amd64 run -c /tmp/xf-warp2.json >/dev/null 2>&1 & echo $! > /tmp/xf-warp2.pid); sleep 2
@W@@D@kill $(cat /tmp/xf-warp2.pid) 2>/dev/null; rm -f /tmp/xf-warp2.json /tmp/xf-warp2.pid
",
            &[("W", &probe("-x socks5h://127.0.0.1:39995", "w")), ("D", &probe("", "d")), ("CFG", &warp_probe(warp, endpoint, 39995))],
        ),
        90,
    )?;
    let times = |tag: &str| {
        out.split_whitespace()
            .filter_map(|x| x.strip_prefix(tag)?.parse().ok())
            .collect::<Vec<f64>>()
    };
    let (w, d) = (times("w:204:"), times("d:204:"));
    // the first request through a fresh tunnel pays for the WireGuard handshake: leave it out
    let w = w.get(1..).unwrap_or(&[]);
    if w.len() < 2 || d.len() < 2 {
        return Ok(None);
    }
    Ok(median(w)
        .zip(median(&d))
        .map(|(w, d)| round_i((w - d) / 2.0 * 1000.0).max(0)))
}

// ---- removal ------------------------------------------------------------
const UNINSTALL: &str = include_str!("../assets/uninstall.sh");

/// Remove 3x-ui and what xui-fleet put on the server (cover site, its certificates, firewall rules of its ports, BBR file).
/// SSH access, other sites, nginx itself and unrelated firewall rules stay. Returns the log.
pub fn uninstall(
    ssh: &dyn Shell,
    ports: &[u16],
    domains: &[String],
    ssh_port: u16,
    sync_data: bool,
) -> Result<Vec<String>> {
    let ports: BTreeSet<u16> = ports
        .iter()
        .copied()
        .filter(|p| *p != 0 && *p != ssh_port)
        .collect();
    let domains: BTreeSet<&str> = domains
        .iter()
        .map(String::as_str)
        .filter(|d| regex!(r"^[A-Za-z0-9.-]{1,253}$").is_match(d))
        .collect();
    let env = exports(&[
        (
            "FLEET_PORTS",
            &ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(" "),
        ),
        (
            "FLEET_DOMAINS",
            &domains.into_iter().collect::<Vec<_>>().join(" "),
        ),
        ("FLEET_SSH_PORT", &ssh_port.to_string()),
        ("FLEET_SYNC", if sync_data { "1" } else { "0" }),
    ]);
    let out = ssh.ask_for(&(env + UNINSTALL), 300)?;
    Ok(out
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(str::to_owned)
        .collect())
}
