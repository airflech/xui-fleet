//! The first start after the version that opened in a browser: its settings, access, backups, history and sync come along.
//!
//! Everything is copied, nothing is moved: the old folder stays whole, and both programs, should the old one still run, are
//! two computers to the sync — neither can overwrite the other's files.
use crate::{
    history::folder,
    profiles::{app_dir, base_config, is_id, legacy_dir, DEFAULT, SYNC_FILES},
    util::{Log, Loose},
};
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::{
    env, fs,
    path::{Path, PathBuf},
};

fn marker() -> PathBuf {
    app_dir().join("first-start.json")
}

fn read_json(path: &Path) -> Option<Value> {
    serde_json::from_slice(&fs::read(path).ok()?).ok()
}

fn has_network(base: &Path) -> bool {
    base.exists() || base.with_file_name("profiles.json").exists()
}

/// fleet.yaml of the default profile for the one an operation belonged to (`…/profiles/<id>/fleet.yaml` or itself).
fn base_of(config: &Path) -> Option<PathBuf> {
    let own = config.parent()?;
    let above = own.parent();
    let inside = above.is_some_and(|p| p.file_name().is_some_and(|n| n == "profiles"))
        && own.file_name().is_some_and(|n| is_id(&n.to_string_lossy()));
    if inside {
        Some(above?.parent()?.join(config.file_name()?))
    } else {
        Some(config.to_owned())
    }
}

/// Where the old version kept fleet.yaml: it stood next to the program, in any folder. Each finished operation remembers it;
/// on macOS so does the background service.
pub fn find(old_data: &Path) -> Option<PathBuf> {
    let mut jobs: Vec<PathBuf> = fs::read_dir(old_data.join("jobs"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .collect();
    jobs.sort();
    let scopes = jobs
        .iter()
        .rev()
        .filter_map(|p| Some(PathBuf::from(read_json(p)?.s("scope"))));
    let known = scopes
        .filter(|p| p.is_absolute())
        .filter_map(|p| base_of(&p))
        .find(|p| has_network(p));
    known
        .or_else(service_config)
        .or_else(|| Some(old_data.join("fleet.yaml")).filter(|p| has_network(p)))
}

fn service_config() -> Option<PathBuf> {
    let plist = env::home_dir()?.join("Library/LaunchAgents/com.xui-fleet.ui.plist");
    let text = fs::read_to_string(plist).ok()?;
    let strings = |after: &str| -> Option<String> {
        let rest = text.split_once(after)?.1.split_once("<string>")?.1;
        Some(rest.split_once("</string>")?.0.replace("&amp;", "&"))
    };
    let dir = PathBuf::from(strings("<key>WorkingDirectory</key>")?);
    Some(dir.join(strings("<string>--config</string>")?)).filter(|p| has_network(p))
}

fn copy(from: &Path, to: &Path) -> Result<()> {
    if from.is_dir() {
        fs::create_dir_all(to)?;
        for entry in fs::read_dir(from)? {
            let entry = entry?;
            copy(&entry.path(), &to.join(entry.file_name()))?;
        }
    } else if from.exists() {
        if let Some(dir) = to.parent() {
            fs::create_dir_all(dir)?;
        }
        fs::copy(from, to).with_context(|| format!("не удалось скопировать {}", from.display()))?;
    }
    Ok(())
}

/// Copy everything the old version knew: `old` — its fleet.yaml, `data` — its data folder. The settings themselves come last,
/// so a copy that was cut short is simply made again at the next start.
pub fn adopt(old: &Path, data: &Path, log: &Log) -> Result<()> {
    let (new, home) = (base_config(), app_dir());
    let (old_root, new_root) = (
        old.parent().context("папка прежней версии")?,
        new.parent().context("папка приложения")?,
    );
    fs::create_dir_all(&home)?;
    let mut ids: Vec<String> = vec![DEFAULT.into()];
    for dir in fs::read_dir(old_root.join("profiles"))
        .into_iter()
        .flatten()
        .flatten()
    {
        ids.push(dir.file_name().to_string_lossy().into_owned());
    }
    ids.retain(|id| id == DEFAULT || is_id(id));
    // backups, sync settings and history
    for id in &ids {
        let part = if id == DEFAULT {
            PathBuf::new()
        } else {
            Path::new("profiles").join(id)
        };
        for name in SYNC_FILES.iter().chain(&["backups"]) {
            copy(&data.join(&part).join(name), &home.join(&part).join(name))?;
        }
        let (from, to) = (
            old_root.join(&part).join("fleet.yaml"),
            new_root.join(&part).join("fleet.yaml"),
        );
        let key = folder(&from).file_name().context("история")?.to_owned();
        copy(&data.join("history").join(key), &folder(&to))?;
    }
    log("бэкапы главного сервера, история и настройки синхронизации скопированы".into());
    // operations with their logs belong to a profile by the path of its settings
    let moved = |mut d: Value| {
        let scope = PathBuf::from(d.s("scope"));
        if let Ok(rest) = scope.strip_prefix(old_root) {
            d["scope"] = json!(new_root.join(rest));
        }
        d
    };
    for entry in fs::read_dir(data.join("jobs"))
        .into_iter()
        .flatten()
        .flatten()
    {
        if let Some(d) = read_json(&entry.path()) {
            fs::create_dir_all(home.join("jobs"))?;
            fs::write(
                home.join("jobs").join(entry.file_name()),
                moved(d).to_string(),
            )?;
        }
    }
    copy(&data.join("last-job.json"), &home.join("last-job.json"))?;
    if let Some(d) = read_json(&data.join("update.json")) {
        // versions of the old program mean nothing here, the person's choices do
        fs::write(
            home.join("update.json"),
            json!({"channel": d["channel"], "pinned": "", "auto": d["auto"], "available": ""})
                .to_string(),
        )?;
    }
    for id in ids.iter().rev() {
        let part = if id == DEFAULT {
            PathBuf::new()
        } else {
            Path::new("profiles").join(id)
        };
        let (from, to) = (old_root.join(&part), new_root.join(&part));
        copy(
            &from.join(".xui-fleet").join("state.json"),
            &to.join(".xui-fleet").join("state.json"),
        )?;
        if id == DEFAULT {
            copy(&from.join("profiles.json"), &to.join("profiles.json"))?;
        }
        copy(&from.join("fleet.yaml"), &to.join("fleet.yaml"))?;
        if to.join("fleet.yaml").exists() {
            log(format!(
                "настройки и доступы скопированы: {}",
                from.display()
            ));
        }
    }
    Ok(())
}

/// What an old version on this computer left to bring here; only until the first start is over.
pub fn waiting() -> Option<(PathBuf, PathBuf)> {
    if marker().exists()
        || has_network(&base_config())
        || env::var_os("XUI_FLEET_DATA_DIR").is_some()
    {
        return None;
    }
    let data = legacy_dir();
    Some((find(&data)?, data))
}

/// The first start is over: whatever is deleted here later is not brought back from the old version.
pub fn done() -> Result<()> {
    if !marker().exists() {
        fs::create_dir_all(app_dir())?;
        fs::write(marker(), json!({"done": true}).to_string())?;
    }
    Ok(())
}
