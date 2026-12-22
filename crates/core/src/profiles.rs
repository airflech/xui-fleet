//! Profiles: separate sets of servers on one computer, like kubectl contexts or AWS CLI profiles.
//!
//! A profile is one fleet.yaml with its state, plus its own master backups and sync settings. The first profile
//! ("default") is fleet.yaml itself, its state in `.xui-fleet/`, backups and sync settings in the data folder. Further
//! profiles live in `profiles/<id>/` next to it; their backups and sync settings go to `<data folder>/profiles/<id>/`.
//!
//! Leaving a profile deletes everything it stored on this computer. The servers and the copy kept by sync on a server are
//! never touched: other computers keep working.
use crate::{
    backup, config, pyjson,
    util::{len, random_hex, squeeze, write_private, Loose},
};
use anyhow::{bail, Result};
use serde_json::{json, Value};
use std::{
    env, fs,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard, PoisonError},
};

pub const DEFAULT: &str = "default";
const DEFAULT_NAME: &str = "Основной";
pub(crate) const SYNC_FILES: [&str; 3] = ["sync.json", "sync-base.json", "sync-hostkeys.json"];
static LOCK: Mutex<()> = Mutex::new(());

fn lock() -> MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

fn env_path(name: &str) -> Option<PathBuf> {
    let v = env::var_os(name).filter(|v| !v.is_empty())?;
    let p = PathBuf::from(v);
    Some(match p.strip_prefix("~") {
        Ok(rest) => env::home_dir().unwrap_or_default().join(rest),
        Err(_) => p,
    })
}

/// Name of the program's folder, the same as the application's identifier.
const FOLDER: &str = "io.github.airflech.xui-fleet";

/// Where each OS expects programs to keep the person's data: macOS `~/Library/Application Support`, Windows `%APPDATA%`,
/// Linux `$XDG_DATA_HOME` or `~/.local/share`.
fn user_data() -> PathBuf {
    let home = env::home_dir().unwrap_or_default();
    if cfg!(target_os = "macos") {
        home.join("Library").join("Application Support")
    } else if cfg!(windows) {
        env_path("APPDATA").unwrap_or_else(|| home.join("AppData").join("Roaming"))
    } else {
        env_path("XDG_DATA_HOME").unwrap_or_else(|| home.join(".local").join("share"))
    }
}

/// Per-user folder of the program: settings, access, backups, history.
pub fn app_dir() -> PathBuf {
    env_path("XUI_FLEET_DATA_DIR").unwrap_or_else(|| user_data().join(FOLDER))
}

/// The same folder of the previous version, the one that opened in a browser.
pub fn legacy_dir() -> PathBuf {
    user_data().join("xui-fleet")
}

/// Settings of the default profile.
pub fn base_config() -> PathBuf {
    app_dir().join("fleet.yaml")
}

pub(crate) fn is_id(name: &str) -> bool {
    name.len() == 8
        && name
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The profile a config file belongs to: `<id>` for `profiles/<id>/fleet.yaml`, otherwise the default one.
pub fn profile_of(config: &Path) -> String {
    let name = |p: Option<&Path>| {
        p.and_then(Path::file_name)
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    };
    let own = config.parent();
    let id = name(own);
    if is_id(&id) && name(own.and_then(Path::parent)) == "profiles" {
        id
    } else {
        DEFAULT.into()
    }
}

/// Where this profile keeps its backups and sync settings.
pub fn data_dir(config: &Path) -> PathBuf {
    let id = profile_of(config);
    if id == DEFAULT {
        app_dir()
    } else {
        app_dir().join("profiles").join(id)
    }
}

/// Master backups. Each profile has its own; the default one can be moved with `XUI_FLEET_BACKUP_DIR`.
pub fn backup_dir(config: &Path) -> PathBuf {
    if profile_of(config) != DEFAULT {
        return data_dir(config).join("backups");
    }
    env_path("XUI_FLEET_BACKUP_DIR").unwrap_or_else(|| app_dir().join("backups"))
}

fn clean_name(name: &str) -> Result<String> {
    let text = squeeze(name);
    if text.is_empty() {
        bail!("введите название профиля");
    }
    if len(&text) > 40 {
        bail!("название профиля — не длиннее 40 символов");
    }
    Ok(text)
}

fn there(path: &Path) -> bool {
    path.symlink_metadata().is_ok()
}

fn rm(path: &Path) -> Result<()> {
    let Ok(meta) = path.symlink_metadata() else {
        return Ok(());
    };
    if meta.is_dir() {
        fs::remove_dir_all(path)?
    } else {
        fs::remove_file(path)?
    }
    Ok(())
}

/// Files of a folder whose names start with `prefix`.
fn starting(dir: &Path, prefix: &str) -> Vec<PathBuf> {
    let ours = |p: &PathBuf| {
        p.file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with(prefix))
    };
    let mut out: Vec<PathBuf> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(ours)
        .collect();
    out.sort();
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    id: String,
    name: String,
}

struct Registry {
    active: String,
    profiles: Vec<Entry>,
}

/// The list of profiles next to the default fleet.yaml (profiles.json) and the files of each one.
#[derive(Debug, Clone)]
pub struct Profiles {
    pub base: PathBuf,
}

impl Profiles {
    pub fn new(base: &Path) -> Self {
        Self {
            base: base.to_owned(),
        }
    }

    fn root(&self) -> &Path {
        self.base.parent().unwrap_or(Path::new("."))
    }

    fn file(&self) -> PathBuf {
        self.root().join("profiles.json")
    }

    // ---- registry -------------------------------------------------------
    fn read(&self) -> Registry {
        let raw: Value = fs::read(self.file())
            .ok()
            .and_then(|t| serde_json::from_slice(&t).ok())
            .unwrap_or_default();
        let mut profiles: Vec<Entry> = vec![];
        for p in raw.arr("profiles") {
            let (id, mut name) = (p.s("id"), p.s("name"));
            if (id == DEFAULT || is_id(&id)) && !profiles.iter().any(|x| x.id == id) {
                if name.is_empty() {
                    name = if id == DEFAULT {
                        DEFAULT_NAME.into()
                    } else {
                        id.clone()
                    };
                }
                profiles.push(Entry { id, name });
            }
        }
        if profiles.is_empty() {
            profiles.push(Entry {
                id: DEFAULT.into(),
                name: DEFAULT_NAME.into(),
            });
        }
        let active = profiles
            .iter()
            .find(|p| raw["active"] == p.id)
            .unwrap_or(&profiles[0])
            .id
            .clone();
        Registry { active, profiles }
    }

    fn write(&self, r: &Registry) -> Result<()> {
        let list: Vec<Value> = r
            .profiles
            .iter()
            .map(|p| json!({"id": p.id, "name": p.name}))
            .collect();
        write_private(
            &self.file(),
            pyjson::pretty(&json!({"active": r.active, "profiles": list})).as_bytes(),
        )
    }

    // ---- read -----------------------------------------------------------
    pub fn config_path(&self, id: &str) -> PathBuf {
        if id == DEFAULT {
            return self.base.clone();
        }
        self.root()
            .join("profiles")
            .join(id)
            .join(self.base.file_name().unwrap_or_default())
    }

    pub fn active_id(&self) -> String {
        self.read().active
    }

    pub fn active_config(&self) -> PathBuf {
        self.config_path(&self.active_id())
    }

    pub fn list(&self) -> Vec<Value> {
        let r = self.read();
        let row = |p: &Entry| {
            let path = self.config_path(&p.id);
            json!({"id": p.id, "name": p.name, "active": p.id == r.active, "configured": path.exists(), "master": master_of(&path)})
        };
        r.profiles.iter().map(row).collect()
    }

    // ---- write ----------------------------------------------------------
    /// A new empty profile, made active: the interface shows the first-run screen for it.
    pub fn create(&self, name: &str) -> Result<String> {
        let name = clean_name(name)?;
        let _guard = lock();
        let mut r = self.read();
        free_name(&r, &name, "")?;
        let mut id = random_hex(4);
        while r.profiles.iter().any(|p| p.id == id) {
            id = random_hex(4);
        }
        if let Some(dir) = self.config_path(&id).parent() {
            fs::create_dir_all(dir)?;
        }
        r.profiles.push(Entry {
            id: id.clone(),
            name,
        });
        r.active.clone_from(&id);
        self.write(&r)?;
        Ok(id)
    }

    pub fn switch(&self, id: &str) -> Result<()> {
        let _guard = lock();
        let mut r = self.read();
        find(&mut r, id)?;
        id.clone_into(&mut r.active);
        self.write(&r)
    }

    pub fn rename(&self, id: &str, name: &str) -> Result<()> {
        let name = clean_name(name)?;
        let _guard = lock();
        let mut r = self.read();
        free_name(&r, &name, id)?;
        find(&mut r, id)?.name = name;
        self.write(&r)
    }

    /// Leave a profile: delete everything it keeps on this computer. Returns the profile now active; when it was the last
    /// one, a fresh empty default profile (the first-run screen).
    pub fn remove(&self, id: &str) -> Result<String> {
        let _guard = lock();
        let mut r = self.read();
        find(&mut r, id)?;
        self.wipe_files(id, false)?;
        r.profiles.retain(|p| p.id != id);
        if r.profiles.is_empty() {
            r = Registry {
                active: DEFAULT.into(),
                profiles: vec![Entry {
                    id: DEFAULT.into(),
                    name: DEFAULT_NAME.into(),
                }],
            };
        } else if r.active == id {
            r.active.clone_from(&r.profiles[0].id);
        }
        self.write(&r)?;
        Ok(r.active)
    }

    /// Every profile and everything the program remembers about servers on this computer. Kept: the program itself and its
    /// update settings.
    pub fn wipe_all(&self) -> Result<()> {
        let _guard = lock();
        let mut ids: Vec<String> = self.read().profiles.into_iter().map(|p| p.id).collect();
        ids.push(DEFAULT.into());
        for id in &ids {
            self.wipe_files(id, false)?;
        }
        rm(&self.root().join("profiles"))?;
        rm(&app_dir().join("profiles"))?;
        rm(&self.file())?;
        rm(&app_dir().join("last-job.json"))
    }

    /// The servers of a profile are gone: forget its settings, access and sync, keep the master backups (they are what
    /// brings the network back). The profile stays, showing the first-run screen.
    pub fn forget_network(&self, id: &str) -> Result<Vec<PathBuf>> {
        let _guard = lock();
        find(&mut self.read(), id)?;
        self.wipe_files(id, true)
    }

    /// Delete the files of one profile. Returns what was there.
    fn wipe_files(&self, id: &str, keep_backups: bool) -> Result<Vec<PathBuf>> {
        let config = self.config_path(id);
        let dir = config.parent().unwrap_or(Path::new(".")).to_owned();
        let data = data_dir(&config);
        let mut gone = if id != DEFAULT && !keep_backups {
            vec![dir, data]
        } else {
            // The default profile shares its folders with the data folder: delete its own files only, never the folders.
            let mut own = vec![config.clone(), dir.join(".xui-fleet")];
            let name =
                |p: &Path| format!("{}.", p.file_name().unwrap_or_default().to_string_lossy());
            own.extend(starting(&dir, &name(&config))); // *.before-import-…, *.before-sync, *.tmp
            for f in SYNC_FILES {
                own.push(data.join(f));
                own.extend(starting(&data, &format!("{f}.")));
            }
            if !keep_backups {
                own.extend(backup::files_in(&backup_dir(&config)));
            }
            own
        };
        gone.retain(|p| there(p));
        for p in &gone {
            rm(p)?;
        }
        if id == DEFAULT && !keep_backups {
            let _ = fs::remove_dir(backup_dir(&config)); // only when nothing else is in it (a custom folder may hold more)
        }
        Ok(gone)
    }
}

fn find<'a>(r: &'a mut Registry, id: &str) -> Result<&'a mut Entry> {
    match r.profiles.iter_mut().find(|p| p.id == id) {
        Some(p) => Ok(p),
        None => bail!("такого профиля нет"),
    }
}

fn free_name(r: &Registry, name: &str, except: &str) -> Result<()> {
    if r.profiles
        .iter()
        .any(|p| p.name.to_lowercase() == name.to_lowercase() && p.id != except)
    {
        bail!("профиль «{name}» уже есть");
    }
    Ok(())
}

/// The master's address, to tell profiles apart in the list.
fn master_of(path: &Path) -> Option<String> {
    let doc = config::load_doc(path).ok()?;
    let master = &doc["master"];
    let text = if master["tls"].b("domain") {
        master["tls"].s("domain")
    } else {
        master.s("host")
    };
    (!text.is_empty()).then_some(text)
}

/// The config the command line works with: the active profile when `config` is the default one (fleet.yaml next to
/// profiles.json), the given file otherwise.
pub fn resolve(config: &Path) -> PathBuf {
    let p = Profiles::new(config);
    if p.file().exists() && profile_of(config) == DEFAULT {
        p.active_config()
    } else {
        config.to_owned()
    }
}
