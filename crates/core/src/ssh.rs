//! SSH: run root scripts and tunnel to a remote local port.
use crate::{
    config::SshConfig,
    net,
    state::State,
    util::{b64, now, Log, Loose},
};
use anyhow::{Context, Result};
use russh::{
    client::{self, AuthResult, Handle, KeyboardInteractiveAuthResponse},
    keys::{
        agent::{client::AgentClient, AgentIdentity},
        load_secret_key, Algorithm, PrivateKeyWithHashAlg, PublicKeyOrCertificate,
    },
    ChannelMsg, Disconnect,
};
use serde_json::{json, Value};
use std::{
    borrow::Cow,
    future::Future,
    path::PathBuf,
    sync::{Arc, LazyLock, Mutex, PoisonError},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    runtime::Runtime,
    task::JoinHandle,
    time::timeout,
};

#[derive(Debug, thiserror::Error)]
pub enum SshError {
    #[error("{0}")]
    Other(String),
    /// Nothing answered on the way (timeout, refused, closed at once) — unlike a refused login or a changed key, another
    /// path to the same server may still work.
    #[error("{0}")]
    Unreachable(String),
}

fn other<T>(msg: String) -> Result<T> {
    Err(SshError::Other(msg).into())
}

fn unreachable(msg: String) -> anyhow::Error {
    SshError::Unreachable(msg).into()
}

pub fn is_unreachable(e: &anyhow::Error) -> bool {
    matches!(e.downcast_ref(), Some(SshError::Unreachable(_)))
}

pub fn is_ssh_error(e: &anyhow::Error) -> bool {
    e.downcast_ref::<SshError>().is_some()
}

/// The network loop of every SSH connection; the callers are ordinary blocking threads.
fn runtime() -> &'static Runtime {
    static RT: LazyLock<Runtime> = LazyLock::new(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio")
    });
    &RT
}

/// Trust on first use, then refuse a changed key (stored in the state file).
struct Pin {
    state: State,
    name: String,
    refused: Arc<Mutex<bool>>,
}

impl client::Handler for Pin {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, russh::Error> {
        let PublicKeyOrCertificate::PublicKey { key, .. } = key else {
            return Ok(false);
        };
        let seen = format!("{} {}", key.algorithm().as_str(), b64(&key.to_bytes()?));
        let saved = self.state.server(&self.name);
        let ok = match saved["ssh_host_key"].as_str() {
            None => self
                .state
                .update(&self.name, json!({"ssh_host_key": seen}))
                .is_ok(),
            Some(known) => known == seen || saved.strs("ssh_host_keys_extra").contains(&seen),
        };
        *self.refused.lock().unwrap_or_else(PoisonError::into_inner) = !ok;
        Ok(ok)
    }
}

/// How to get an SSH session to the master (not connected yet).
pub type Jump = Arc<dyn Fn() -> Target + Send + Sync>;

/// Opens the session: a real SSH connection, or a stand-in in the tests.
pub type Connect = Arc<dyn Fn(&Target) -> Result<Box<dyn Shell>> + Send + Sync>;

pub fn real() -> Connect {
    Arc::new(|t| Ok(Box::new(t.connect()?)))
}

/// A server to connect to. With `jump`, when this server does not answer from this computer (its address blocked by the
/// home provider, say) the connection goes master → server instead. `note` tells the log when the way in changes.
#[derive(Clone)]
pub struct Target {
    pub name: String,
    pub host: String,
    pub cfg: SshConfig,
    pub state: State,
    pub jump: Option<Jump>,
    pub note: Option<Log>,
}

/// Seconds before the direct path is tried again for a host that needed another one.
const ROUTE_RECHECK: f64 = 1800.0;

pub struct Ssh {
    pub name: String,
    pub via_master: bool,
    handle: Arc<Handle<Pin>>,
    sudo: bool,
    _jump: Option<Box<Ssh>>,
}

#[derive(Debug, Clone, Default)]
pub struct Output {
    pub code: i64,
    pub out: String,
    pub err: String,
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

fn home(path: &str) -> PathBuf {
    match path.strip_prefix("~/").or_else(|| path.strip_prefix("~\\")) {
        Some(rest) => std::env::home_dir().unwrap_or_default().join(rest),
        None => path.into(),
    }
}

impl Target {
    pub fn connect(&self) -> Result<Ssh> {
        self.connect_as(false)
    }

    /// Without `sudo` whatever the login is (for tests: this computer's own user).
    #[doc(hidden)]
    pub fn connect_plain(&self) -> Result<Ssh> {
        self.connect_as(true)
    }

    fn connect_as(&self, plain: bool) -> Result<Ssh> {
        let route = self.state.get(&self.name, "ssh_route");
        let was_master = route["via"] == "master";
        let recent = now() - route.f("at") < ROUTE_RECHECK;
        let remember = |via: &str| {
            self.state
                .update(&self.name, json!({"ssh_route": {"via": via, "at": now()}}))
        };
        let mut direct_failed = false;
        let mut found = None;
        if !(self.jump.is_some() && was_master && recent) {
            // With another way in, a silent direct path is given up sooner.
            match self.open(if self.jump.is_some() { 8 } else { 12 }, None) {
                Ok(h) => {
                    if self.jump.is_some() && was_master {
                        remember("direct")?;
                        self.say(format!(
                            "{}: снова доступен с этого компьютера напрямую",
                            self.name
                        ));
                    }
                    found = Some((h, None));
                }
                Err(e) if self.jump.is_some() && is_unreachable(&e) => direct_failed = true,
                Err(e) => return Err(e),
            }
        }
        let (handle, jump) = match found {
            Some(x) => x,
            None => match self.open_via_master(plain) {
                Ok((h, j)) => {
                    if direct_failed || !was_master {
                        remember("master")?;
                    }
                    if !was_master {
                        self.say(format!("{}: с этого компьютера недоступен по SSH — подключаюсь через главный сервер", self.name));
                    }
                    (h, Some(Box::new(j)))
                }
                Err(e) if is_unreachable(&e) && direct_failed => {
                    return Err(unreachable(format!(
                        "{}: сервер {}:{} недоступен по SSH ни с этого компьютера, ни через главный сервер ({e}). \
                         Проверьте, включён ли он, — например, в панели хостера.",
                        self.name, self.host, self.cfg.port()
                    )))
                }
                Err(e) if is_unreachable(&e) => {
                    // remembered way through the master is gone: try directly after all
                    let h = self.open(12, None)?;
                    remember("direct")?;
                    (h, None)
                }
                Err(e) => return Err(e),
            },
        };
        let mut ssh = Ssh {
            name: self.name.clone(),
            via_master: jump.is_some(),
            handle: Arc::new(handle),
            sudo: false,
            _jump: jump,
        };
        if self.cfg.user() != "root" && !plain {
            ssh.sudo = true;
            if ssh.attempt("true").map_or(true, |r| r.code != 0) {
                return other(format!(
                    "{}: пользователю {} нужен sudo без пароля (или подключайтесь как root)",
                    self.name,
                    self.cfg.user()
                ));
            }
        }
        Ok(ssh)
    }

    fn say(&self, text: String) {
        if let Some(note) = &self.note {
            note(text);
        }
    }

    /// SSH to this server through a tunnel from the master: master → server:port.
    fn open_via_master(&self, plain: bool) -> Result<(Handle<Pin>, Ssh)> {
        let jump = self.jump.as_ref().context("нет главного сервера")?()
            .connect_as(plain)
            .map_err(|e| unreachable(format!("главный сервер недоступен: {e}")))?;
        let port = self.cfg.port();
        let open = jump.handle.channel_open_direct_tcpip(
            self.host.clone(),
            u32::from(port),
            "127.0.0.1",
            0,
        );
        let why = match block(async { timeout(Duration::from_secs(15), open).await }) {
            Ok(Ok(ch)) => return Ok((self.open(12, Some(Box::new(ch.into_stream())))?, jump)),
            Ok(Err(e)) => e.to_string(),
            Err(_) => "нет ответа".into(),
        };
        Err(unreachable(format!(
            "с главного сервера {}:{port} тоже не отвечает ({why})",
            self.host
        )))
    }

    /// One SSH connection: directly (around a VPN on this computer when there is one) or over `stream`.
    fn open(&self, seconds: u64, stream: Option<Box<dyn Stream>>) -> Result<Handle<Pin>> {
        let (name, host, port) = (&self.name, &self.host, self.cfg.port());
        let password = self.cfg.resolve_password()?.filter(|p| !p.is_empty());
        let key_file = self.cfg.key.as_deref().filter(|k| !k.is_empty());
        if let Some(k) = key_file.filter(|k| !home(k).is_file()) {
            return other(format!("{name}: файл SSH-ключа не найден: {k}"));
        }
        let stream = match stream {
            Some(s) => s,
            None => {
                let tcp = self.tcp(Duration::from_secs(seconds)).map_err(|e| {
                    unreachable(format!("{name}: сервер {host}:{port} недоступен по SSH ({e}). Проверьте адрес и порт."))
                })?;
                tcp.set_nonblocking(true)?;
                let _guard = runtime().enter();
                Box::new(tokio::net::TcpStream::from_std(tcp)?)
            }
        };
        let refused = Arc::new(Mutex::new(false));
        let pin = Pin {
            state: self.state.clone(),
            name: name.clone(),
            refused: refused.clone(),
        };
        let config = Arc::new(self.client_config());
        runtime().block_on(async {
            let mut handle = match timeout(Duration::from_secs(20), client::connect_stream(config, stream, pin)).await {
                Ok(Ok(h)) => h,
                _ if *refused.lock().unwrap_or_else(PoisonError::into_inner) => {
                    return other(format!(
                        "{name}: SSH-ключ хоста изменился. Если сервер переустановлен — выполните `xui-fleet forget-host {name}` и повторите."
                    ))
                }
                Ok(Err(e @ (russh::Error::NoCommonAlgo { .. } | russh::Error::Kex | russh::Error::KexInit))) => {
                    return other(format!("{name}: не удалось подключиться по SSH к {host}: {e}"))
                }
                // The connection opened and closed at once: nothing answers there (a VPN on this computer accepts every
                // connection itself and then drops it), or the port is not SSH.
                _ => {
                    return Err(unreachable(format!(
                        "{name}: сервер {host}:{port} не ответил по SSH — соединение сразу закрылось. \
                         Проверьте адрес и порт SSH; сервер может быть ещё выключен или недоступен из вашей сети."
                    )))
                }
            };
            let login = self.login(&mut handle, key_file, password.as_deref());
            match timeout(Duration::from_secs(40), login).await {
                Ok(Ok(true)) => Ok(handle),
                Ok(Ok(false)) => {
                    let how = if password.is_some() { "пароль" } else { "ключ" };
                    other(format!(
                        "{name}: сервер {host} отклонил вход ({how}, пользователь {}). Проверьте логин и {how}; \
                         для root вход по паролю может быть запрещён в настройках SSH сервера.",
                        self.cfg.user()
                    ))
                }
                Ok(Err(e)) => other(format!("{name}: не удалось подключиться по SSH к {host}: {e}")),
                Err(_) => Err(unreachable(format!("{name}: сервер {host}:{port} не закончил вход по SSH — нет ответа"))),
            }
        })
    }

    /// The TCP connection. On macOS, around a running VPN when that works; which path worked is remembered: a host blocked
    /// on the direct path then costs nothing next time.
    fn tcp(&self, wait: Duration) -> Result<std::net::TcpStream> {
        let port = self.cfg.port();
        if let Some(iface) = net::physical_interface() {
            let route = self.state.get(&self.name, "ssh_route");
            if !(route["via"] == "default" && now() - route.f("at") < ROUTE_RECHECK) {
                let direct = net::connect(&self.host, port, Duration::from_secs(4), Some(&iface));
                let via = if direct.is_ok() { "direct" } else { "default" };
                if route["via"] != via || via == "default" {
                    self.state
                        .update(&self.name, json!({"ssh_route": {"via": via, "at": now()}}))?;
                }
                if direct.is_ok() {
                    return direct;
                }
            }
        }
        net::connect(&self.host, port, wait, None)
    }

    fn client_config(&self) -> client::Config {
        let mut config = client::Config {
            keepalive_interval: Some(Duration::from_secs(20)),
            keepalive_max: 9,
            nodelay: true,
            ..client::Config::default()
        };
        // A server has several host keys (ed25519, rsa…): ask for the type that is remembered first, so it proves the same
        // key as before whenever it still has it.
        if let Some(known) = self.state.text(&self.name, "ssh_host_key") {
            let kind = known.split(' ').next().unwrap_or("").to_owned();
            let same = |a: &Algorithm| {
                if a.clone().is_rsa() {
                    kind == "ssh-rsa"
                } else {
                    a.as_str() == kind
                }
            };
            let (mut first, rest): (Vec<_>, Vec<_>) =
                config.preferred.key.iter().cloned().partition(same);
            first.extend(rest);
            config.preferred.key = Cow::Owned(first);
        }
        config
    }

    async fn login(
        &self,
        handle: &mut Handle<Pin>,
        key_file: Option<&str>,
        password: Option<&str>,
    ) -> Result<bool> {
        let user = self.cfg.user();
        let mut files: Vec<(PathBuf, bool)> =
            key_file.map(|k| (home(k), true)).into_iter().collect();
        if key_file.is_none() && password.is_none() {
            files.extend(
                ["id_ed25519", "id_ecdsa", "id_rsa"].map(|n| (home(&format!("~/.ssh/{n}")), false)),
            );
        }
        let phrase = self
            .cfg
            .key_passphrase_env
            .as_ref()
            .and_then(|v| std::env::var(v).ok());
        for (path, asked) in files.into_iter().filter(|f| f.0.is_file()) {
            let key = match load_secret_key(&path, phrase.as_deref()) {
                Ok(k) => Arc::new(k),
                Err(e) if asked => anyhow::bail!("SSH-ключ {} не читается: {e}", path.display()),
                Err(_) => continue,
            };
            let hash = if key.algorithm().is_rsa() {
                handle.best_supported_rsa_hash().await?.flatten()
            } else {
                None
            };
            if handle
                .authenticate_publickey(user, PrivateKeyWithHashAlg::new(key, hash))
                .await?
                .success()
            {
                return Ok(true);
            }
        }
        if password.is_none() && login_with_agent(handle, user).await {
            return Ok(true);
        }
        let Some(password) = password else {
            return Ok(false);
        };
        match handle.authenticate_password(user, password).await? {
            AuthResult::Success => return Ok(true),
            AuthResult::Failure {
                remaining_methods, ..
            } if !remaining_methods.contains(&russh::MethodKind::KeyboardInteractive) => {
                return Ok(false)
            }
            AuthResult::Failure { .. } => {}
        }
        // some servers take the password only as an answer to their own question
        let mut step = handle
            .authenticate_keyboard_interactive_start(user, None)
            .await?;
        for _ in 0..5 {
            match step {
                KeyboardInteractiveAuthResponse::Success => return Ok(true),
                KeyboardInteractiveAuthResponse::Failure { .. } => return Ok(false),
                KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                    step = handle
                        .authenticate_keyboard_interactive_respond(
                            prompts.iter().map(|_| password.to_owned()).collect(),
                        )
                        .await?;
                }
            }
        }
        Ok(false)
    }
}

async fn login_with_agent(handle: &mut Handle<Pin>, user: &str) -> bool {
    #[cfg(unix)]
    let agent = AgentClient::connect_env().await;
    #[cfg(windows)]
    let agent = AgentClient::connect_named_pipe(r"\\.\pipe\openssh-ssh-agent").await;
    let Ok(mut agent) = agent else { return false };
    for id in agent.request_identities().await.unwrap_or_default() {
        let AgentIdentity::PublicKey { key, .. } = id else {
            continue;
        };
        let hash = if key.algorithm().is_rsa() {
            handle
                .best_supported_rsa_hash()
                .await
                .ok()
                .flatten()
                .flatten()
        } else {
            None
        };
        if handle
            .authenticate_publickey_with(user, key, hash, &mut agent)
            .await
            .is_ok_and(|r| r.success())
        {
            return true;
        }
    }
    false
}

/// `export K='v'` lines.
pub fn exports(env: &[(&str, &str)]) -> String {
    env.iter()
        .map(|(k, v)| format!("export {k}='{}'\n", v.replace('\'', "'\\''")))
        .collect()
}

fn block<T>(f: impl Future<Output = T>) -> T {
    runtime().block_on(f)
}

/// How long the server may stay silent, seconds.
const SILENCE: u64 = 900;

/// A server that runs scripts as root: a real one over SSH, or a stand-in in the tests.
pub trait Shell: Send + Sync {
    fn name(&self) -> &str;

    /// Run a bash script; the result whatever its exit code. `silence` — how long it may print nothing, seconds.
    fn exec(&self, script: &str, silence: u64) -> Result<Output>;

    /// Expose `127.0.0.1:remote_port` of the server on a local port, until the tunnel is dropped.
    fn forward(&self, remote_port: u16) -> Result<Tunnel>;

    /// The server still answers on this connection, so it can be used again (see pool.rs).
    fn alive(&self) -> bool {
        false
    }

    /// The script's result whatever its exit code.
    fn attempt(&self, script: &str) -> Result<Output> {
        self.exec(script, SILENCE)
    }

    /// What the script printed, whatever its exit code.
    fn ask(&self, script: &str) -> Result<String> {
        Ok(self.attempt(script)?.out)
    }

    fn ask_for(&self, script: &str, silence: u64) -> Result<String> {
        Ok(self.exec(script, silence)?.out)
    }

    /// What the script printed; a non-zero exit code is an error with the last lines it printed.
    fn run(&self, script: &str) -> Result<String> {
        self.run_env(script, &[], SILENCE)
    }

    fn run_for(&self, script: &str, silence: u64) -> Result<String> {
        self.run_env(script, &[], silence)
    }

    fn run_env(&self, script: &str, env: &[(&str, &str)], silence: u64) -> Result<String> {
        let r = self.exec(&format!("{}{script}", exports(env)), silence)?;
        if r.code != 0 {
            let text = if r.err.trim().is_empty() {
                r.out.trim()
            } else {
                r.err.trim()
            };
            let lines: Vec<&str> = text.lines().collect();
            let tail = lines[lines.len().saturating_sub(15)..].join("\n");
            return other(format!(
                "{}: команда завершилась с кодом {}:\n{tail}",
                self.name(),
                r.code
            ));
        }
        Ok(r.out)
    }
}

impl Shell for Ssh {
    fn name(&self) -> &str {
        &self.name
    }

    fn alive(&self) -> bool {
        // the ping also returns when the connection breaks under it: look again after it
        let answered =
            || block(async { timeout(Duration::from_secs(3), self.handle.send_ping()).await });
        !self.handle.is_closed() && matches!(answered(), Ok(Ok(()))) && !self.handle.is_closed()
    }

    /// The script travels over stdin, so no quoting games.
    fn exec(&self, script: &str, silence: u64) -> Result<Output> {
        let cmd = if self.sudo {
            "sudo -n bash -s"
        } else {
            "bash -s"
        };
        let wait = Duration::from_secs(silence);
        let lost = |e: russh::Error| {
            SshError::Unreachable(format!("{}: соединение SSH прервалось ({e})", self.name))
        };
        let silent = || SshError::Other(format!("{}: сервер не ответил за {silence} с", self.name));
        block(async {
            let ch = timeout(Duration::from_secs(60), self.handle.channel_open_session())
                .await
                .map_err(|_| silent())?
                .map_err(lost)?;
            ch.exec(true, cmd).await.map_err(lost)?;
            let (mut read, write) = ch.split();
            let input = format!("set -o pipefail\n{script}\n").into_bytes();
            // Sent alongside reading: a script larger than the window must not wait for output nobody reads.
            let sender = tokio::spawn(async move {
                let _ = write.data(&input[..]).await;
                let _ = write.eof().await;
                write
            });
            let (mut out, mut err, mut code) = (vec![], vec![], -1);
            loop {
                match timeout(wait, read.wait()).await.map_err(|_| silent())? {
                    None => break,
                    Some(ChannelMsg::Data { data }) => out.extend_from_slice(&data),
                    Some(ChannelMsg::ExtendedData { data, .. }) => err.extend_from_slice(&data),
                    Some(ChannelMsg::ExitStatus { exit_status }) => code = i64::from(exit_status),
                    Some(ChannelMsg::Failure) => {
                        return other(format!("{}: сервер не дал выполнить команду", self.name))
                    }
                    Some(_) => {}
                }
            }
            sender.abort();
            let text = |b: Vec<u8>| String::from_utf8_lossy(&b).into_owned();
            Ok(Output {
                code,
                out: text(out),
                err: text(err),
            })
        })
    }

    fn forward(&self, remote_port: u16) -> Result<Tunnel> {
        let handle = self.handle.clone();
        let listener = block(tokio::net::TcpListener::bind(("127.0.0.1", 0)))
            .context("не удалось открыть локальный порт для туннеля")?;
        let port = listener.local_addr()?.port();
        let task = runtime().spawn(async move {
            let mut links = tokio::task::JoinSet::new();
            while let Ok((mut local, from)) = listener.accept().await {
                // an answer in several pieces must not wait for acknowledgements
                let _ = local.set_nodelay(true);
                let handle = handle.clone();
                links.spawn(async move {
                    let open = handle.channel_open_direct_tcpip(
                        "127.0.0.1",
                        u32::from(remote_port),
                        "127.0.0.1",
                        u32::from(from.port()),
                    );
                    if let Ok(Ok(ch)) = timeout(Duration::from_secs(30), open).await {
                        let mut remote = ch.into_stream();
                        let _ = tokio::io::copy_bidirectional(&mut local, &mut remote).await;
                    }
                });
                while links.try_join_next().is_some() {}
            }
        });
        Ok(Tunnel {
            port,
            task: Some(task),
        })
    }
}

impl Drop for Ssh {
    fn drop(&mut self) {
        let handle = self.handle.clone();
        // a tunnel may outlive the session object only by mistake: the connection itself is closed here
        runtime().spawn(async move {
            let _ = handle.disconnect(Disconnect::ByApplication, "", "").await;
        });
    }
}

/// A forwarded port; closed when dropped.
pub struct Tunnel {
    pub port: u16,
    task: Option<JoinHandle<()>>,
}

impl Tunnel {
    /// A port that needs no tunnel (the service already listens on this computer).
    pub fn local(port: u16) -> Self {
        Self { port, task: None }
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        if let Some(t) = &self.task {
            t.abort();
        }
    }
}

/// What was remembered about the way in, for the tests.
pub fn route(state: &State, name: &str) -> Value {
    state.get(name, "ssh_route")
}
