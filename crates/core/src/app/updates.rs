//! Versions of the program: what GitHub has published, and what this computer wants of it.
use crate::{
    http,
    profiles::app_dir,
    pyjson,
    util::{cut, local, now, Loose},
    VERSION,
};
use anyhow::{bail, Result};
use regex::Regex;
use serde_json::{json, Value};
use std::{
    cmp::Reverse,
    fs,
    sync::{LazyLock, Mutex, PoisonError},
    time::Duration,
};

pub const REPO: &str = "airflech/xui-fleet";
/// The signed list of installers every release of the application carries (Tauri's updater reads it).
pub const MANIFEST: &str = "latest.json";

type Key = (u32, u32, u32, u32, u32);

/// Comparable: 0.3.0-beta.1 < 0.3.0-rc.1 < 0.3.0 < 0.3.1.
fn key(version: &str) -> Key {
    static V: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^v?(\d+)\.(\d+)(?:\.(\d+))?(?:[-.]?(alpha|beta|rc|a|b)\.?(\d*))?")
            .expect("regex")
    });
    let Some(m) = V.captures(version.trim()) else {
        return (0, 0, 0, 3, 0);
    };
    let n = |i: usize| m.get(i).and_then(|x| x.as_str().parse().ok()).unwrap_or(0);
    let pre = match m.get(4).map(|x| x.as_str()) {
        Some("a" | "alpha") => 0,
        Some("b" | "beta") => 1,
        Some("rc") => 2,
        _ => 3,
    };
    (n(1), n(2), n(3), pre, n(5))
}

pub fn newer(a: &str, b: &str) -> bool {
    key(a) > key(b)
}

pub fn is_prerelease(v: &str) -> bool {
    key(v).3 < 3
}

/// The choices of this computer, kept in `update.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub prereleases: bool,
    /// An older version chosen by hand: no automatic updates until resumed, or the next check would bring the newest back.
    pub pinned: String,
    /// Off: a new version is offered (a button), not installed by itself.
    pub auto: bool,
    pub available: String,
}

impl Settings {
    pub fn load() -> Self {
        let d: Value = fs::read(app_dir().join("update.json"))
            .ok()
            .and_then(|t| serde_json::from_slice(&t).ok())
            .unwrap_or_default();
        Self {
            prereleases: d["channel"] == "prerelease",
            pinned: d.s("pinned"),
            auto: d.b("auto"),
            available: d.s("available"),
        }
    }

    pub fn view(&self) -> Value {
        json!({"channel": if self.prereleases { "prerelease" } else { "stable" }, "pinned": self.pinned, "auto": self.auto, "available": self.available})
    }

    pub fn save(&self) -> Result<()> {
        fs::create_dir_all(app_dir())?;
        Ok(fs::write(
            app_dir().join("update.json"),
            pyjson::pretty(&self.view()),
        )?)
    }

    pub fn change(edit: impl FnOnce(&mut Self)) -> Result<Self> {
        let mut s = Self::load();
        let before = s.clone();
        edit(&mut s);
        if s != before {
            s.save()?;
        }
        Ok(s)
    }

    /// The newer version to offer now, if any.
    pub fn offer(&self) -> &str {
        if newer(&self.available, VERSION) {
            &self.available
        } else {
            ""
        }
    }
}

#[derive(Debug, Clone)]
pub struct Release {
    pub version: String,
    pub prerelease: bool,
    pub date: String,
    pub notes: String,
    pub page: String,
}

impl Release {
    pub fn view(&self) -> Value {
        json!({"version": self.version, "prerelease": self.prerelease, "date": self.date, "notes": self.notes, "page": self.page})
    }

    /// Where the signed list of this release is.
    pub fn manifest(version: &str) -> String {
        format!("https://github.com/{REPO}/releases/download/v{version}/{MANIFEST}")
    }
}

/// Why GitHub did not give the list, for a person. Without an account GitHub answers at most 60 requests an hour from one IP
/// address (every program on this network counts), then 403/429 until the limit resets.
pub fn refusal(status: u16, header: impl Fn(&str) -> Option<String>) -> String {
    let get = |k: &str| header(k).unwrap_or_default();
    let (remaining, reset, retry) = (
        get("x-ratelimit-remaining"),
        get("x-ratelimit-reset"),
        get("retry-after"),
    );
    if !matches!(status, 403 | 429) || (remaining != "0" && retry.is_empty()) {
        return format!("GitHub ответил {status}");
    }
    let minutes = |seconds: f64| (seconds / 60.0).round().max(1.0) as i64;
    let when = if let Ok(at) = reset.parse::<f64>() {
        format!(
            " Лимит сбросится в {} (через {} мин).",
            local(at, "%H:%M"),
            minutes(at - now())
        )
    } else if let Ok(s) = retry.parse::<f64>() {
        format!(" Повторите через {} мин.", minutes(s))
    } else {
        String::new()
    };
    format!(
        "GitHub временно не отвечает этому компьютеру: исчерпан лимит запросов без входа в аккаунт (60 в час с одного IP-адреса, считаются все \
         программы в этой сети).{when}"
    )
}

/// The published versions of the application, newest first. Releases without the signed list (the old Python program, or one
/// still being built) cannot be installed and are left out.
pub fn parse(list: &Value) -> Vec<Release> {
    let mut out: Vec<Release> = vec![];
    for r in list.as_array().into_iter().flatten() {
        if r.b("draft") || !r.arr("assets").iter().any(|a| a["name"] == MANIFEST) {
            continue;
        }
        let version = r.s("tag_name").trim_start_matches('v').to_owned();
        out.push(Release {
            prerelease: r.b("prerelease") || is_prerelease(&version),
            date: r.s("published_at"),
            notes: cut(&r.s("body"), 4000),
            page: r.s("html_url"),
            version,
        });
    }
    out.sort_by_key(|r| Reverse(key(&r.version)));
    out
}

pub fn releases(fresh: bool) -> Result<Vec<Release>> {
    static CACHE: Mutex<Option<(f64, Vec<Release>)>> = Mutex::new(None);
    let mut cache = CACHE.lock().unwrap_or_else(PoisonError::into_inner);
    // A list that does not know the installed version is out of date (e.g. read while that release was still being built).
    if let Some((_, list)) = cache
        .as_ref()
        .filter(|c| !fresh && now() - c.0 < 60.0 && c.1.iter().any(|r| r.version == VERSION))
    {
        return Ok(list.clone());
    }
    let agent = http::agent(Duration::from_secs(15), true);
    let url = format!("https://api.github.com/repos/{REPO}/releases?per_page=50");
    let r = http::send(
        &agent,
        "GET",
        &url,
        &[("Accept", "application/vnd.github+json")],
        http::Body::None,
    )?;
    if r.status != 200 {
        bail!("{}", refusal(r.status, |k| r.header(k)));
    }
    let list = parse(&serde_json::from_slice(&r.body)?);
    *cache = Some((now(), list.clone()));
    Ok(list)
}

pub fn latest(list: &[Release], prereleases: bool) -> Option<&Release> {
    list.iter().find(|r| prereleases || !r.prerelease)
}

/// What the «Versions» window shows.
pub fn view(fresh: bool) -> Value {
    let mut out = Settings::load().view();
    out["current"] = json!(VERSION);
    out["repo"] = json!(REPO);
    out["releases"] = json!([]);
    out["error"] = json!("");
    match releases(fresh) {
        Ok(list) => {
            out["releases"] = list.iter().map(Release::view).collect();
            out["latest"] = json!(latest(&list, false).map_or("", |r| &r.version));
            out["latestPre"] = json!(latest(&list, true)
                .filter(|r| r.prerelease)
                .map_or("", |r| &r.version));
        }
        Err(e) => {
            out["error"] = json!(format!("не удалось получить список версий с GitHub: {e:#}"))
        }
    }
    out
}

/// Remember the newer version to offer; returns it when this computer may install it by itself.
pub fn check() -> Result<Option<String>> {
    let s = Settings::load();
    let list = releases(false)?;
    let found = latest(&list, s.prereleases)
        .filter(|r| newer(&r.version, VERSION))
        .map(|r| r.version.clone());
    let s = Settings::change(|s| s.available = found.clone().unwrap_or_default())?;
    Ok(found.filter(|_| s.auto && s.pinned.is_empty()))
}

/// A version was chosen and put in place. An older one is pinned.
pub fn installed(version: &str) -> Result<()> {
    let list = releases(false).unwrap_or_default();
    Settings::change(|s| {
        let newest = latest(&list, s.prereleases)
            .filter(|r| newer(&r.version, version))
            .map(|r| r.version.clone());
        s.pinned = if newest.is_some() && newer(VERSION, version) {
            version.to_owned()
        } else {
            String::new()
        };
        s.available = newest.unwrap_or_default();
    })?;
    Ok(())
}
