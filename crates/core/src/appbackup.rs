//! Copy of the whole application to move it to another computer (any OS).
//!
//! One file, encrypted with a password the user chooses: it holds SSH passwords and API tokens. Inside: fleet.yaml, the
//! local state (tokens, host keys, measured settings) and the master backups, so the new computer can manage the servers —
//! and even rebuild the master — right away.
//!
//! Format: `XFLEET1` | salt(16) | nonce(12) | AES-256-GCM(zip). Key: scrypt(password, salt, n=2^15, r=8, p=1).
use crate::{
    backup,
    config::FleetConfig,
    pyjson,
    util::{chmod, len, local, now, now_i, random_bytes, write_private, Loose},
    yaml,
};
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::{Cursor, Read, Write},
    path::{Path, PathBuf},
};

const MAGIC: &[u8] = b"XFLEET1";
pub const SUFFIX: &str = ".xfleet";
/// Facts about *this* computer's network, not about the servers: re-learned on the new one.
pub const MACHINE_KEYS: [&str; 1] = ["ssh_route"];

fn cipher(password: &str, salt: &[u8]) -> Result<Aes256Gcm> {
    let mut key = [0u8; 32];
    let params = scrypt::Params::new(15, 8, 1).map_err(|e| anyhow!("{e}"))?;
    scrypt::scrypt(password.as_bytes(), salt, &params, &mut key).map_err(|e| anyhow!("{e}"))?;
    Aes256Gcm::new_from_slice(&key).map_err(|e| anyhow!("{e}"))
}

pub fn check_password(password: &str) -> Result<()> {
    if len(password) < 8 {
        bail!("пароль копии — не короче 8 символов");
    }
    Ok(())
}

fn seal(plain: &[u8], password: &str) -> Result<Vec<u8>> {
    let (salt, nonce) = (random_bytes(16), random_bytes(12));
    let n = Nonce::try_from(&nonce[..]).map_err(|e| anyhow!("{e}"))?;
    let body = cipher(password, &salt)?
        .encrypt(
            &n,
            Payload {
                msg: plain,
                aad: MAGIC,
            },
        )
        .map_err(|e| anyhow!("{e}"))?;
    Ok([MAGIC, &salt, &nonce, &body].concat())
}

pub fn state_path(config: &Path) -> PathBuf {
    config.with_file_name(".xui-fleet").join("state.json")
}

/// The copy as bytes. `max_backups` — how many of the newest master backups go along (all when `None`).
pub fn export_bytes(
    config: &Path,
    backup_dir: &Path,
    password: &str,
    max_backups: Option<usize>,
) -> Result<Vec<u8>> {
    check_password(password)?;
    if !config.exists() {
        bail!("нечего сохранять: приложение ещё не настроено");
    }
    let state = state_path(config);
    let mut backups = backup::files_in(backup_dir);
    backups.truncate(max_backups.unwrap_or(usize::MAX));
    backups.reverse();
    let name = |p: &PathBuf| {
        p.file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned()
    };
    let system = match std::env::consts::OS {
        "windows" => "Windows",
        "macos" => "Darwin",
        _ => "Linux",
    };
    let files: &[&str] = if state.exists() {
        &["fleet.yaml", "state.json"]
    } else {
        &["fleet.yaml"]
    };
    let manifest = json!({"format": 1, "created": now_i(), "from": system, "files": files, "master_backups": backups.iter().map(name).collect::<Vec<_>>()});
    let mut z = zip::ZipWriter::new(Cursor::new(vec![]));
    let mut add = |name: &str, data: &[u8]| -> Result<()> {
        z.start_file(
            name,
            zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated),
        )?;
        Ok(z.write_all(data)?)
    };
    add("manifest.json", pyjson::pretty(&manifest).as_bytes())?;
    add("fleet.yaml", &fs::read(config)?)?;
    if state.exists() {
        add(
            "state.json",
            pyjson::pretty(&portable_state(&state)?).as_bytes(),
        )?;
    }
    for b in &backups {
        add(&format!("backups/{}", name(b)), &fs::read(b)?)?;
    }
    seal(z.finish()?.get_ref(), password)
}

/// state.json without the facts about this computer's own network.
pub fn portable_state(path: &Path) -> Result<Value> {
    let text = fs::read_to_string(path)?;
    let mut state: Value = serde_json::from_str(&text)
        .with_context(|| format!("файл {} повреждён", path.display()))?;
    for (_, server) in state
        .get_mut("servers")
        .and_then(Value::as_object_mut)
        .into_iter()
        .flatten()
    {
        if let Some(m) = server.as_object_mut() {
            m.retain(|k, _| !MACHINE_KEYS.contains(&k.as_str()));
        }
    }
    Ok(state)
}

/// The files of an opened copy.
pub struct Copy(BTreeMap<String, Vec<u8>>);

impl Copy {
    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.0.get(name).map(Vec::as_slice)
    }

    pub fn config(&self) -> Result<Value> {
        let text = String::from_utf8_lossy(self.get("fleet.yaml").unwrap_or_default()).into_owned();
        let doc = yaml::parse(&text)?;
        Ok(if doc.is_object() { doc } else { json!({}) })
    }

    pub fn state(&self) -> Result<Option<Value>> {
        self.get("state.json")
            .map(serde_json::from_slice)
            .transpose()
            .context("в копии повреждён файл state.json")
    }

    fn backups(&self) -> impl Iterator<Item = (&str, &[u8])> {
        let safe = |n: &&str| n.ends_with(".tar.gz") && !n.contains(['/', '\\']);
        self.0.iter().filter_map(move |(k, v)| {
            Some((k.strip_prefix("backups/").filter(safe)?, v.as_slice()))
        })
    }
}

pub fn read(data: &[u8], password: &str) -> Result<Copy> {
    if !data.starts_with(MAGIC) || data.len() < MAGIC.len() + 28 {
        bail!("это не копия xui-fleet (файл .xfleet)");
    }
    let (salt, nonce, body) = (&data[7..23], &data[23..35], &data[35..]);
    let nonce = Nonce::try_from(nonce).map_err(|e| anyhow!("{e}"))?;
    let plain = cipher(password, salt)?.decrypt(
        &nonce,
        Payload {
            msg: body,
            aad: MAGIC,
        },
    );
    let plain = plain.map_err(|_| anyhow!("неверный пароль копии (или файл повреждён)"))?;
    let mut z = zip::ZipArchive::new(Cursor::new(plain))?;
    let mut files = BTreeMap::new();
    for i in 0..z.len() {
        let mut f = z.by_index(i)?;
        let mut data = vec![];
        f.read_to_end(&mut data)?;
        files.insert(f.name()?.into_owned(), data);
    }
    if !files.contains_key("fleet.yaml") {
        bail!("в копии нет fleet.yaml");
    }
    Ok(Copy(files))
}

/// What is inside, to show before restoring.
pub fn describe(data: &[u8], password: &str) -> Result<Value> {
    let z = read(data, password)?;
    let manifest: Value = z
        .get("manifest.json")
        .map(serde_json::from_slice)
        .transpose()?
        .unwrap_or_default();
    let cfg = z.config()?;
    Ok(
        json!({"created": manifest["created"], "from": manifest.s("from"), "master": cfg["master"].s("host"),
              "nodes": cfg.arr("nodes").iter().map(|n| n["name"].clone()).collect::<Vec<_>>(),
              "masterBackups": manifest.arr("master_backups").len()}),
    )
}

fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".");
    name.push(suffix);
    path.with_file_name(name)
}

/// Restore a copy here. The current settings (if any) are kept next to them as `*.before-import-<time>` (or
/// `*.<keep_suffix>`, overwritten each time — used by sync).
pub fn import_bytes(
    data: &[u8],
    password: &str,
    config: &Path,
    backup_dir: &Path,
    replace: bool,
    keep_suffix: Option<&str>,
) -> Result<Value> {
    let z = read(data, password)?;
    FleetConfig::from_value(&z.config()?)?; // never install a broken config
    let new_state = z.state()?;
    let state = state_path(config);
    if config.exists() && !replace {
        bail!("здесь уже есть настройки — подтвердите замену");
    }
    let stamp = format!("before-import-{}", local(now(), "%Y%m%d-%H%M%S"));
    let suffix = keep_suffix.unwrap_or(&stamp);
    // facts about this computer's network survive a restore
    let old: Value = fs::read(&state)
        .ok()
        .and_then(|t| serde_json::from_slice(&t).ok())
        .unwrap_or_default();
    for p in [config, &state] {
        if p.exists() {
            fs::rename(p, beside(p, suffix))?;
        }
    }
    write_private(config, z.get("fleet.yaml").unwrap_or_default())?;
    if let Some(mut st) = new_state {
        keep_machine_keys(&mut st, &old);
        write_private(&state, pyjson::pretty(&st).as_bytes())?;
    }
    fs::create_dir_all(backup_dir)?;
    let mut restored = 0;
    for (name, data) in z.backups() {
        let target = backup_dir.join(name);
        if !target.exists() {
            fs::write(&target, data)?;
            chmod(&target, 0o600);
            restored += 1;
        }
    }
    Ok(
        json!({"backups": restored, "previous": if replace { format!("*.{stamp}") } else { String::new() }}),
    )
}

/// Replace the machine facts of `state` with those of `old` (this computer's).
pub fn keep_machine_keys(state: &mut Value, old: &Value) {
    for (name, server) in state
        .get_mut("servers")
        .and_then(Value::as_object_mut)
        .into_iter()
        .flatten()
    {
        let Some(server) = server.as_object_mut() else {
            continue;
        };
        for k in MACHINE_KEYS {
            server.shift_remove(k);
            if let Some(v) = old["servers"][name.as_str()].get(k) {
                server.insert(k.to_owned(), v.clone());
            }
        }
    }
}
