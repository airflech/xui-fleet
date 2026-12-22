//! Backups of the master's 3x-ui, kept on this computer.
//!
//! A backup is one tar.gz:
//! - `x-ui.db` — consistent copy exported by the panel itself (WAL included);
//! - `files/<abs path>` — server files the database depends on: the domain certificate it points at, the node-token key and
//!   `/etc/default/x-ui` when present;
//! - `meta.json` — when, from which server, panel port/path, what is inside.
//!
//! The newest `KEEP` backups are kept, plus one per day for `DAILY_DAYS` days.
use crate::{
    pyjson,
    util::{b64, chmod, local, sh, Loose},
};
use anyhow::{bail, Context, Result};
use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use indexmap::IndexMap;
use rusqlite::Connection;
use serde_json::{json, Value};
use std::{
    collections::HashSet,
    fs,
    io::Read,
    path::{Path, PathBuf},
};

const KEEP: usize = 10;
/// Plus one per day for a month: ~40 files of ~120 KB.
const DAILY_DAYS: usize = 30;
const PREFIX: &str = "master-";
const SUFFIX: &str = ".tar.gz";

#[derive(Debug, Clone)]
pub struct BackupInfo {
    pub path: PathBuf,
    pub created: f64,
    pub meta: Value,
    pub size: u64,
}

impl BackupInfo {
    pub fn file(&self) -> String {
        file_name(&self.path)
    }

    pub fn view(&self) -> Value {
        let (m, c) = (&self.meta, &self.meta["counts"]);
        json!({"file": self.file(), "created": self.created as i64, "host": m.s("host"), "domain": m.s("domain"), "inbounds": c.i("inbounds"),
               "clients": c.i("clients"), "nodes": c.i("nodes"), "size": self.size, "reason": m.s("reason")})
    }
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

/// Open a database that came as bytes: on a private copy, removed afterwards.
pub(crate) fn with_db<T>(data: &[u8], read: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("x-ui.db");
    fs::write(&path, data)?;
    let con = Connection::open(&path).context("не удалось открыть базу")?;
    let out = read(&con);
    drop(con);
    out
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub inbounds: i64,
    pub clients: i64,
    pub nodes: i64,
}

/// Refuse to keep a backup that is not a healthy 3x-ui database.
pub fn db_summary(data: &[u8]) -> Result<Counts> {
    with_db(data, |con| {
        let ok: String = con
            .query_row("pragma integrity_check", [], |r| r.get(0))
            .context("это не база 3x-ui")?;
        if ok != "ok" {
            bail!("база в бэкапе повреждена");
        }
        let count = |rest: &str| {
            con.query_row(&format!("select count(*) from {rest}"), [], |r| {
                r.get::<_, i64>(0)
            })
        };
        // people, as the «Пользователи» tab counts them: xui-fleet's own service clients left out
        let clients = count("clients where email not like 'fleet-%'").or_else(|_| count("clients"));
        Ok(Counts {
            inbounds: count("inbounds")?,
            clients: clients?,
            nodes: count("nodes")?,
        })
    })
}

pub type Files = IndexMap<String, Vec<u8>>;

pub fn write_bundle(dir: &Path, db: &[u8], files: &Files, meta: &Value) -> Result<PathBuf> {
    fs::create_dir_all(dir)?;
    chmod(dir, 0o700);
    let created = meta.f("created");
    let path = dir.join(format!(
        "{PREFIX}{}{SUFFIX}",
        local(created, "%Y%m%d-%H%M%S")
    ));
    let tmp = dir.join(format!("{}.tmp", file_name(&path).trim_end_matches(".gz")));
    let mut tar = tar::Builder::new(GzEncoder::new(fs::File::create(&tmp)?, Compression::best()));
    let mut add = |name: &str, data: &[u8]| {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o600);
        h.set_mtime(created as u64);
        tar.append_data(&mut h, name, data)
    };
    add("meta.json", pyjson::pretty(meta).as_bytes())?;
    add("x-ui.db", db)?;
    for (remote, data) in files {
        add(&format!("files{remote}"), data)?;
    }
    tar.into_inner()?.finish()?.sync_all()?;
    chmod(&tmp, 0o600);
    fs::rename(&tmp, &path)?;
    rotate(dir, KEEP, DAILY_DAYS)?;
    Ok(path)
}

/// The backups of a folder, newest first (by the name's date).
pub fn files_in(dir: &Path) -> Vec<PathBuf> {
    let ours = |p: &PathBuf| {
        let n = file_name(p);
        n.starts_with(PREFIX) && n.ends_with(SUFFIX)
    };
    let mut out: Vec<PathBuf> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(ours)
        .collect();
    out.sort_by_key(|p| std::cmp::Reverse(file_name(p)));
    out
}

/// Keep the newest `keep` backups plus the newest of each of the last `days` days, so a burst of changes never pushes out
/// yesterday's state. Returns what was removed.
pub fn rotate(dir: &Path, keep: usize, days: usize) -> Result<Vec<PathBuf>> {
    let mut seen = HashSet::new();
    let mut removed = vec![];
    for (i, p) in files_in(dir).into_iter().enumerate() {
        let day: String = file_name(&p).chars().skip(PREFIX.len()).take(8).collect();
        let first_of_day = seen.len() < days && seen.insert(day);
        if i >= keep && !first_of_day {
            fs::remove_file(&p)?;
            removed.push(p);
        }
    }
    Ok(removed)
}

pub struct Bundle {
    pub meta: Value,
    pub db: Vec<u8>,
    pub files: Files,
}

pub fn read_bundle(path: &Path) -> Result<Bundle> {
    let name = file_name(path);
    let file = fs::File::open(path).with_context(|| format!("бэкап {name} не открывается"))?;
    let mut tar = tar::Archive::new(GzDecoder::new(file));
    let (mut meta, mut db, mut files) = (None, None, Files::new());
    for entry in tar.entries()? {
        let mut entry = entry.with_context(|| format!("бэкап {name} повреждён"))?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let inside = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
        let mut data = vec![];
        entry
            .read_to_end(&mut data)
            .with_context(|| format!("бэкап {name} повреждён"))?;
        match inside.as_str() {
            "meta.json" => meta = Some(serde_json::from_slice(&data)?),
            "x-ui.db" => db = Some(data),
            other => {
                if let Some(remote) = other.strip_prefix("files").filter(|r| r.starts_with('/')) {
                    files.insert(remote.to_owned(), data);
                }
            }
        }
    }
    let (Some(meta), Some(db)) = (meta, db) else {
        bail!("бэкап {name} неполный")
    };
    Ok(Bundle { meta, db, files })
}

fn read_meta(path: &Path) -> Option<Value> {
    let mut tar = tar::Archive::new(GzDecoder::new(fs::File::open(path).ok()?));
    let mut entry = tar
        .entries()
        .ok()?
        .flatten()
        .find(|e| &*e.path_bytes() == b"meta.json")?;
    let mut data = vec![];
    entry.read_to_end(&mut data).ok()?;
    serde_json::from_slice(&data).ok()
}

/// Newest first; a file that cannot be read is left out.
pub fn list_backups(dir: &Path) -> Vec<BackupInfo> {
    let info = |path: PathBuf| {
        let meta = read_meta(&path)?;
        let stat = fs::metadata(&path).ok()?;
        let changed = || {
            stat.modified()
                .ok()?
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .map(|d| d.as_secs_f64())
        };
        let created = meta["created"].as_f64().or_else(changed).unwrap_or(0.0);
        Some(BackupInfo {
            created,
            size: stat.len(),
            meta,
            path,
        })
    };
    files_in(dir).into_iter().filter_map(info).collect()
}

/// Shell that writes each file at its absolute path (root only, mode 600), data inline as base64.
pub fn upload_script<'a>(files: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> String {
    let mut out = String::from("set -e\n");
    for (remote, data) in files {
        let q = sh(remote);
        out += &format!(
            "mkdir -p \"$(dirname {q})\"\nbase64 -d > {q}.fleet-new <<'XUIFLEETB64'\n{}\nXUIFLEETB64\n\
             chmod 600 {q}.fleet-new && mv {q}.fleet-new {q}\n",
            b64(data)
        );
    }
    out
}
