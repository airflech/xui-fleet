//! Keep the application's data (fleet.yaml + state) the same on every computer, through one server.
//!
//! The data lives on a server the user picks (the master by default) in /root/.xui-fleet-sync, encrypted with a sync
//! password (the same format as a .xfleet copy) — it holds SSH passwords of every server, so a server that gets compromised
//! must not leak the others. Every version is numbered:
//!
//! ```text
//! meta.json            {"rev": 12, "hash": "...", "updated": 1794..., "os": "Windows"}  (plain, no secrets)
//! current.xfleet       the latest version
//! history/rev-N.xfleet the last 10 versions, so nothing is lost when two computers change things at once
//! ```
//!
//! A change here is pushed a few seconds later; a newer version on the server is pulled on start and every minute. When both
//! sides changed, they are merged.
use crate::{
    appbackup as ab, config,
    config::{FleetConfig, SshConfig},
    profiles::{backup_dir, data_dir},
    pyjson,
    ssh::{Connect, Shell, Target},
    state::State,
    util::{b64, cut, now, now_i, random_hex, unb64, write_private, Loose},
    yaml, VERSION,
};
use anyhow::{anyhow, bail, Result};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

/// The version of the program whose data format this one writes. Versions of one branch (0.19.x) read each other's data; the
/// Python editions of that branch do too, so they stay in sync with this one. Raise it only when the format changes.
pub const DATA_VERSION: &str = "0.19.16";
const KEEP: usize = 10;
/// Sent along when the sync server is not the master itself.
const MASTER_BACKUPS: usize = 3;

fn remote_dir() -> String {
    std::env::var("XUI_FLEET_SYNC_REMOTE").unwrap_or_else(|_| "/root/.xui-fleet-sync".into())
}

/// Major and minor of a version; (0, 0) when it is not one.
fn branch(version: &str) -> (u64, u64) {
    let mut parts = version
        .trim()
        .trim_start_matches('v')
        .split('.')
        .map(|p| p.parse().ok());
    match (parts.next().flatten(), parts.next().flatten()) {
        (Some(a), Some(b)) => (a, b),
        _ => (0, 0),
    }
}

fn from_newer(meta: &Value) -> bool {
    branch(&meta.s("app")) > branch(DATA_VERSION)
}

/// What is synced, as one fingerprint: the config and the portable part of the state.
pub fn content_hash(config: &Path) -> Result<String> {
    let mut h = Sha256::new();
    if config.exists() {
        h.update(fs::read(config)?);
    }
    let state = ab::state_path(config);
    if state.exists() {
        h.update(pyjson::sorted(&ab::portable_state(&state)?));
    }
    Ok(hex::encode(h.finalize())[..16].to_owned())
}

/// A list of things with names (servers, users) as a map by name.
fn by_name(v: &Value) -> Option<Value> {
    let items = v.as_array()?;
    let map: Option<Map<String, Value>> = items
        .iter()
        .map(|i| Some((i.get("name")?.as_str()?.to_owned(), i.clone())))
        .collect();
    map.map(Value::Object)
}

/// Three-way merge of the app data, like git: each side's change against the version both last saw.
///
/// Servers and users are matched by name, settings field by field. What only one side changed wins; something removed on one
/// side and left untouched on the other is removed; a field changed on both sides keeps this computer's value and is
/// reported in `conflicts`.
pub fn merge3(
    base: Option<&Value>,
    local: &Value,
    remote: &Value,
    path: &str,
    conflicts: &mut Vec<String>,
) -> Value {
    if local == remote || Some(remote) == base {
        return local.clone();
    }
    if Some(local) == base {
        return remote.clone();
    }
    let base_named = base.map(by_name);
    if let (Some(l), Some(r), None | Some(Some(_))) = (by_name(local), by_name(remote), &base_named)
    {
        let merged = merge3(base_named.flatten().as_ref(), &l, &r, path, conflicts);
        return merged
            .as_object()
            .map_or(merged.clone(), |m| m.values().cloned().collect());
    }
    if let (Value::Object(l), Value::Object(r)) = (local, remote) {
        let was = |k: &str| base.and_then(|b| b.as_object()?.get(k));
        let mut out = Map::new();
        for k in r.keys().chain(l.keys().filter(|k| !r.contains_key(*k))) {
            let here = if path.is_empty() {
                k.clone()
            } else {
                format!("{path}.{k}")
            };
            let v = match (l.get(k), r.get(k)) {
                (Some(a), Some(b)) => merge3(was(k), a, b, &here, conflicts),
                // gone on one side: remove when the other left it untouched; added there (or changed there): keep
                (Some(only), None) | (None, Some(only)) if was(k) != Some(only) => only.clone(),
                _ => continue,
            };
            out.insert(k.clone(), v);
        }
        return Value::Object(out);
    }
    conflicts.push(if path.is_empty() {
        "данные".into()
    } else {
        path.to_owned()
    });
    local.clone()
}

pub struct Sync {
    config: PathBuf,
    path: PathBuf,
    pub meta: Value,
    connect: Connect,
}

impl Sync {
    pub fn open(config: &Path, connect: Connect) -> Self {
        let path = data_dir(config).join("sync.json");
        let meta = fs::read(&path)
            .ok()
            .and_then(|t| serde_json::from_slice(&t).ok())
            .filter(Value::is_object);
        Self {
            config: config.to_owned(),
            path,
            meta: meta.unwrap_or_else(|| json!({})),
            connect,
        }
    }

    // ---- local settings -------------------------------------------------
    pub fn enabled(&self) -> bool {
        self.meta.b("server") && self.meta.b("password")
    }

    fn save(&self) -> Result<()> {
        write_private(&self.path, pyjson::pretty(&self.meta).as_bytes())
    }

    fn set(&mut self, fields: Value) -> Result<()> {
        if let (Some(m), Value::Object(f)) = (self.meta.as_object_mut(), fields) {
            m.extend(f);
        }
        self.save()
    }

    /// The sync server is one of the network under this name.
    pub fn remember_name(&mut self, name: &str) -> Result<()> {
        self.meta["server"]["name"] = json!(name);
        self.save()
    }

    pub fn status(&self) -> Value {
        let s = &self.meta["server"];
        let pending = self.enabled()
            && content_hash(&self.config).ok().as_deref() != self.meta["hash"].as_str();
        json!({"enabled": self.enabled(), "server": s.s("name"), "host": s.s("host"), "rev": self.meta.i("rev"), "syncedAt": self.meta["synced_at"],
               "app": VERSION, "error": self.meta.s("error"), "pending": pending})
    }

    pub fn configure(&mut self, server: &Value, password: &str) -> Result<()> {
        ab::check_password(password)?;
        self.meta = json!({"server": server, "password": password, "rev": 0, "hash": "", "device": random_hex(6)});
        self.save()
    }

    pub fn disable(&mut self) {
        self.meta = json!({});
        let _ = fs::remove_file(&self.path);
    }

    pub fn note_error(&mut self, error: &str) -> Result<()> {
        self.set(json!({"error": cut(error, 300)}))
    }

    // ---- server ---------------------------------------------------------
    fn ssh(&self) -> Result<Box<dyn Shell>> {
        let s = &self.meta["server"];
        let given = |v: String| (!v.is_empty()).then_some(v);
        let mut password = None;
        if self.config.exists() {
            // the server is one of ours: its current saved access wins
            password =
                State::open(&ab::state_path(&self.config))?.text(&s.s("name"), "ssh_password");
        }
        let host = s.s("host");
        let port = u16::try_from(s.i("port"))
            .ok()
            .filter(|p| *p != 0)
            .unwrap_or(22);
        let cfg = SshConfig {
            user: given(s.s("user")).or(Some("root".into())),
            port: Some(port),
            key: given(s.s("key")),
            password: password.or_else(|| given(s.s("ssh_password"))),
            ..SshConfig::default()
        };
        let keys = State::open(&self.path.with_file_name("sync-hostkeys.json"))?;
        // The key is remembered per address: a different server typed in by mistake must never be mistaken for this one (and
        // a mistyped attempt must not block the right address afterwards).
        let pin = format!("{host}:{port}");
        let file = keys.path.display().to_string();
        let target = Target {
            name: pin.clone(),
            host: host.clone(),
            cfg,
            state: keys,
            jump: None,
            note: None,
        };
        (self.connect)(&target).map_err(|e| {
            let mut msg = format!("{e:#}");
            if msg.contains("ключ хоста изменился") {
                msg = format!(
                    "сервер {host} предъявил не тот SSH-ключ, что при первом подключении. Если сервер переустанавливали — это нормально: \
                     удалите строку «{pin}» из файла {file}. Иначе не вводите на нём пароль."
                );
            }
            anyhow!("сервер синхронизации {host} недоступен: {msg}")
        })
    }

    /// Master backups travel only when the data is kept somewhere else than the master.
    fn with_backups(&self) -> usize {
        let elsewhere = config::load_config(&self.config)
            .is_ok_and(|c| c.master.host != self.meta["server"].s("host"));
        if elsewhere {
            MASTER_BACKUPS
        } else {
            0
        }
    }

    // ---- merging --------------------------------------------------------
    fn state_path(&self) -> PathBuf {
        ab::state_path(&self.config)
    }

    fn snapshot(&self) -> Result<Value> {
        let cfg = if self.config.exists() {
            config::load_doc(&self.config)?
        } else {
            json!({})
        };
        let state = if self.state_path().exists() {
            ab::portable_state(&self.state_path())?
        } else {
            json!({})
        };
        Ok(json!({"config": cfg, "state": state}))
    }

    fn base_path(&self) -> PathBuf {
        self.path.with_file_name("sync-base.json")
    }

    fn save_base(&self) -> Result<()> {
        write_private(
            &self.base_path(),
            pyjson::plain(&self.snapshot()?).as_bytes(),
        )
    }

    /// Combine the server's version (newer than the one we last saw) with this computer's changes.
    fn merge_with(&mut self, blob: &[u8]) -> Result<String> {
        let z = ab::read(blob, &self.meta.s("password"))?;
        let remote =
            json!({"config": z.config()?, "state": z.state()?.unwrap_or_else(|| json!({}))});
        let base: Option<Value> = fs::read(self.base_path())
            .ok()
            .and_then(|t| serde_json::from_slice(&t).ok());
        let mut conflicts = vec![];
        let mut merged = merge3(
            base.as_ref(),
            &self.snapshot()?,
            &remote,
            "",
            &mut conflicts,
        );
        FleetConfig::from_value(&merged["config"])?; // never write something the app cannot load
        let raw: Value = fs::read(self.state_path())
            .ok()
            .and_then(|t| serde_json::from_slice(&t).ok())
            .unwrap_or_default();
        ab::keep_machine_keys(&mut merged["state"], &raw);
        config::write_text(&self.config, &yaml::dump(&merged["config"]))?;
        write_private(
            &self.state_path(),
            pyjson::pretty(&merged["state"]).as_bytes(),
        )?;
        self.meta["pulled_at"] = json!(now());
        let mut note = " — объединено с изменениями другого компьютера".to_owned();
        if !conflicts.is_empty() {
            let short = |c: &String| {
                if c.starts_with("config.nodes") {
                    c.clone()
                } else {
                    c.split('.').next().unwrap_or("").to_owned()
                }
            };
            let names: BTreeSet<String> = conflicts.iter().map(short).collect();
            let names: Vec<String> = names.into_iter().take(5).collect();
            note += &format!(
                "; в обеих версиях менялось одно и то же ({}) — оставлено как здесь",
                names.join(", ")
            );
        }
        Ok(note)
    }

    // ---- operations -----------------------------------------------------
    /// Send this computer's data if it changed. Returns what happened (for the log).
    pub fn push(&mut self, force: bool) -> Result<String> {
        if !self.enabled() || !self.config.exists() {
            return Ok(String::new());
        }
        let mut hash = content_hash(&self.config)?;
        if self.meta["hash"] == hash && !force {
            return Ok(String::new());
        }
        let ssh = self.ssh()?;
        let remote = remote_meta(&*ssh)?;
        if from_newer(&remote) {
            // This program may not understand that data: keep the change here until it is updated.
            bail!(
                "данные на сервере записаны версией {}, а здесь {VERSION} — изменения этого компьютера сохранены и уйдут после обновления приложения",
                remote.s("app")
            );
        }
        let mut note = String::new();
        if remote.i("rev") > self.meta.i("rev")
            && remote["hash"] != self.meta["hash"]
            && remote["hash"] != hash
        {
            // Somebody changed things since we last synced: merge, never overwrite.
            note = self.merge_with(&unb64(&fetch(&*ssh)?)?)?;
            hash = content_hash(&self.config)?;
        }
        let blob = ab::export_bytes(
            &self.config,
            &backup_dir(&self.config),
            &self.meta.s("password"),
            Some(self.with_backups()),
        )?;
        let rev = remote.i("rev").max(self.meta.i("rev")) + 1;
        let system = if cfg!(windows) {
            "Windows"
        } else if cfg!(target_os = "macos") {
            "Darwin"
        } else {
            "Linux"
        };
        let meta = json!({"rev": rev, "hash": hash, "updated": now_i(), "os": system, "app": DATA_VERSION});
        let dir = remote_dir();
        let script = format!(
            "set -e\nmkdir -p {dir}/history && chmod 700 {dir}\n\
             base64 -d > {dir}/history/rev-{rev}.xfleet <<'XFSYNC'\n{}\nXFSYNC\n\
             cp {dir}/history/rev-{rev}.xfleet {dir}/current.xfleet.tmp && mv {dir}/current.xfleet.tmp {dir}/current.xfleet\n\
             cat > {dir}/meta.json.tmp <<'XFSYNC'\n{}\nXFSYNC\nmv {dir}/meta.json.tmp {dir}/meta.json\n\
             chmod 600 {dir}/current.xfleet {dir}/meta.json {dir}/history/*\n\
             ls -1t {dir}/history/rev-*.xfleet | tail -n +{} | xargs -r rm -f\n",
            b64(&blob),
            pyjson::ascii(&meta),
            KEEP + 1
        );
        ssh.run_for(&script, 300)?;
        self.set(json!({"rev": rev, "hash": hash, "synced_at": now_i(), "error": ""}))?;
        self.save_base()?;
        Ok(format!("синхронизация: отправлена версия {rev}{note}"))
    }

    /// Take a newer version from the server, if there is one. Returns what happened.
    pub fn pull(&mut self) -> Result<String> {
        if !self.enabled() {
            return Ok(String::new());
        }
        let hash = content_hash(&self.config)?;
        if self.meta.b("hash") && self.config.exists() && self.meta["hash"] != hash {
            return self.push(false); // this computer has changes too: push merges them with the server's version
        }
        let ssh = self.ssh()?;
        let remote = remote_meta(&*ssh)?;
        let rev = remote.i("rev");
        if rev == 0 {
            return Ok(String::new());
        }
        if from_newer(&remote) {
            // Written by a newer branch: an older one might not understand it. Update first.
            let error = format!(
                "данные записаны версией {} — ждут обновления приложения (сейчас {VERSION})",
                remote.s("app")
            );
            self.set(json!({"error": error}))?;
            return Ok(String::new());
        }
        let same = remote["hash"] == hash;
        if rev <= self.meta.i("rev") || same {
            if same {
                self.meta["hash"] = json!(hash);
                if !self.base_path().exists() {
                    self.save_base()?;
                }
            }
            self.set(
                json!({"rev": rev.max(self.meta.i("rev")), "synced_at": now_i(), "error": ""}),
            )?;
            return Ok(String::new());
        }
        let out = fetch(&*ssh)?;
        drop(ssh);
        if out.is_empty() {
            bail!("на сервере нет данных синхронизации");
        }
        ab::import_bytes(
            &unb64(&out)?,
            &self.meta.s("password"),
            &self.config,
            &backup_dir(&self.config),
            true,
            Some("before-sync"),
        )
        .map_err(|e| anyhow!("не удалось открыть данные с сервера: {e:#}"))?;
        self.set(json!({"rev": rev, "hash": content_hash(&self.config)?, "synced_at": now_i(), "error": "", "pulled_at": now()}))?;
        self.save_base()?;
        let from = if remote.b("os") {
            remote.s("os")
        } else {
            "другой компьютер".into()
        };
        Ok(format!("синхронизация: получена версия {rev} ({from})"))
    }

    /// Connect this computer to an existing sync: take the data from the server.
    pub fn join(&mut self, server: &Value, password: &str) -> Result<String> {
        self.configure(server, password)?;
        let found = remote_meta_of(self.ssh()).and_then(|remote| {
            if remote.i("rev") == 0 {
                bail!("на этом сервере ещё нет данных синхронизации — включите её на компьютере, где всё настроено");
            }
            self.pull()
        });
        match found {
            Ok(msg) if msg.is_empty() => Ok("данные уже совпадают".into()),
            Ok(msg) => Ok(msg),
            Err(e) => {
                self.disable();
                Err(e)
            }
        }
    }

    pub fn history(&self) -> Result<Vec<String>> {
        let out = self.ssh()?.ask(&format!(
            "ls -1t {}/history 2>/dev/null | head -{KEEP}",
            remote_dir()
        ))?;
        Ok(out.split_whitespace().map(str::to_owned).collect())
    }
}

fn remote_meta_of(ssh: Result<Box<dyn Shell>>) -> Result<Value> {
    remote_meta(&*ssh?)
}

fn remote_meta(ssh: &dyn Shell) -> Result<Value> {
    let out = ssh.ask(&format!(
        "cat {}/meta.json 2>/dev/null || echo '{{}}'",
        remote_dir()
    ))?;
    Ok(serde_json::from_str(out.trim())
        .ok()
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({})))
}

/// The latest version, base64.
fn fetch(ssh: &dyn Shell) -> Result<String> {
    Ok(ssh
        .ask_for(
            &format!("base64 < {}/current.xfleet | tr -d '\\n'", remote_dir()),
            300,
        )?
        .trim()
        .to_owned())
}
