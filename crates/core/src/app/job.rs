//! One long operation at a time; the page follows its log. The last operations of each profile are kept with their logs.
use crate::{
    profiles::app_dir,
    reconcile::Report,
    util::{now, Log, Loose},
};
use anyhow::Result;
use serde_json::{json, Value};
use std::{
    fs,
    panic::{catch_unwind, AssertUnwindSafe},
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

const KEEP: usize = 40;

/// What an operation ended with.
#[derive(Debug)]
pub enum Done {
    Nothing,
    Text(String),
    Report(Report),
    /// A dry run: the page offers to apply exactly what it found.
    Plan(Report),
    Rows(Vec<(String, String)>),
}

impl From<Report> for Done {
    fn from(r: Report) -> Self {
        Self::Report(r)
    }
}

impl From<String> for Done {
    fn from(s: String) -> Self {
        Self::Text(s)
    }
}

#[derive(Debug, Default)]
struct Current {
    id: i64,
    title: String,
    lines: Vec<String>,
    running: bool,
    ok: Option<bool>,
    result: Value,
    started: f64,
    /// When it ended (the header shows it quietly after a minute).
    finished: f64,
    /// The profile (its fleet.yaml) it belongs to: history is per profile.
    scope: String,
    preview: Option<Vec<String>>,
}

/// Copies are the same job.
#[derive(Debug, Clone, Default)]
pub struct Job(Arc<Mutex<Current>>);

fn last_file() -> PathBuf {
    app_dir().join("last-job.json")
}

fn dir() -> PathBuf {
    app_dir().join("jobs")
}

/// Files of the history, oldest first.
fn archived() -> Vec<PathBuf> {
    let all = fs::read_dir(dir())
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path());
    let mut out: Vec<PathBuf> = all
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    out.sort();
    out
}

fn read(path: &PathBuf) -> Option<Value> {
    serde_json::from_slice(&fs::read(path).ok()?).ok()
}

fn tail(lines: &[String], n: usize) -> &[String] {
    &lines[lines.len().saturating_sub(n)..]
}

impl Job {
    /// The last operation survives a restart of the program.
    pub fn load() -> Self {
        let job = Self::default();
        if let Some(d) = read(&last_file()).filter(|d| d["id"].is_i64()) {
            let mut c = job.lock();
            (c.id, c.title, c.lines, c.ok) =
                (d.i("id"), d.s("title"), d.strs("lines"), d["ok"].as_bool());
            c.result = d["result"].clone();
            let written = || {
                fs::metadata(last_file())
                    .ok()?
                    .modified()
                    .ok()?
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()
                    .map(|t| t.as_secs_f64())
            };
            // written by an older version without the time: the file's own time is when it ended
            c.finished = Some(d.f("finished"))
                .filter(|t| *t > 0.0)
                .or_else(written)
                .unwrap_or(0.0);
        }
        job
    }

    fn lock(&self) -> MutexGuard<'_, Current> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn running(&self) -> bool {
        self.lock().running
    }

    pub fn title(&self) -> String {
        self.lock().title.clone()
    }

    fn log(&self) -> Log {
        let me = self.clone();
        Arc::new(move |line| me.lock().lines.push(line))
    }

    /// Start `work` in the background; false when another operation runs.
    pub fn start(
        &self,
        title: &str,
        scope: &str,
        work: impl FnOnce(&Log) -> Result<Done> + Send + 'static,
    ) -> bool {
        {
            let mut c = self.lock();
            if c.running {
                return false;
            }
            let last = archived()
                .last()
                .and_then(|p| p.file_stem()?.to_str()?.parse().ok())
                .unwrap_or(0);
            *c = Current {
                id: c.id.max(last) + 1,
                title: title.into(),
                running: true,
                started: now(),
                scope: scope.into(),
                result: json!({}),
                ..Current::default()
            };
        }
        let me = self.clone();
        std::thread::spawn(move || {
            let log = me.log();
            // shown to the person, never takes the program down
            let out = catch_unwind(AssertUnwindSafe(|| work(&log)))
                .unwrap_or_else(|_| Err(anyhow::anyhow!("внутренний сбой программы")));
            me.finish(out);
        });
        true
    }

    fn finish(&self, out: Result<Done>) {
        let mut c = self.lock();
        let c = &mut *c;
        c.ok = Some(true);
        match out {
            Ok(Done::Nothing) => {}
            Ok(Done::Text(text)) => c.lines.push(text),
            Ok(Done::Rows(rows)) => {
                c.lines
                    .extend(rows.into_iter().map(|(k, v)| format!("{k}: {v}")));
                c.lines.push("Готово.".into());
            }
            Ok(Done::Report(r)) => c.report(&r),
            Ok(Done::Plan(r)) => {
                c.report(&r);
                c.preview = Some(r.changes);
            }
            Err(e) => {
                c.lines.push(format!("Ошибка: {e:#}"));
                c.ok = Some(false);
            }
        }
        c.finished = now();
        c.save();
        c.archive();
        c.running = false;
    }

    // ---- history --------------------------------------------------------
    /// The earlier operations of one profile, newest first, without their logs.
    pub fn history(scope: &str) -> Vec<Value> {
        let row = |d: Value| json!({"id": d["id"], "title": d["title"], "ok": d["ok"], "started": d["started"], "finished": d["finished"], "lines": d.arr("lines").len()});
        entries(scope).map(row).collect()
    }

    pub fn past(id: i64, scope: &str) -> Option<Value> {
        entries(scope).find(|d| d["id"] == id)
    }

    /// Drop the history of one profile (it was deleted), or all of it (everything was wiped).
    pub fn forget(scope: Option<&str>) {
        for p in archived() {
            if scope.is_none_or(|s| read(&p).is_some_and(|d| d.s("scope") == s)) {
                let _ = fs::remove_file(p);
            }
        }
    }

    pub fn view(&self) -> Value {
        let c = self.lock();
        let age = (c.finished > 0.0 && !c.running).then(|| (now() - c.finished) as i64);
        let preview = c
            .preview
            .as_ref()
            .filter(|_| !c.running && c.ok == Some(true));
        json!({"id": c.id, "title": c.title, "lines": c.lines, "running": c.running, "ok": c.ok, "result": if c.result.is_object() { c.result.clone() } else { json!({}) }, "age": age, "preview": preview})
    }

    /// Forget the last operation (it belongs to another profile, or to one that was just deleted). `forget`: leave no file
    /// behind either.
    pub fn clear(&self, forget: bool) {
        let mut c = self.lock();
        if c.running {
            return;
        }
        (c.title, c.lines, c.ok, c.result) = (String::new(), vec![], None, json!({}));
        if forget {
            let _ = fs::remove_file(last_file());
        } else {
            c.save();
        }
    }
}

/// The newest first.
fn entries(scope: &str) -> impl Iterator<Item = Value> + '_ {
    archived()
        .into_iter()
        .rev()
        .filter_map(|p| read(&p))
        .filter(move |d| d.s("scope") == scope)
}

/// History is a convenience: an operation never fails over it.
fn put(path: &PathBuf, data: &Value) {
    let _ = path.parent().map(fs::create_dir_all);
    let _ = fs::write(path, data.to_string());
}

impl Current {
    fn report(&mut self, r: &Report) {
        self.result = json!({"changes": r.changes.len(), "warnings": r.warnings});
        self.lines
            .extend(r.warnings.iter().map(|w| format!("⚠ {w}")));
        let quiet = r.changes.is_empty() && self.lines.iter().all(|l| l.starts_with('⚠'));
        self.lines.push(if !r.failed.is_empty() {
            format!(
                "Не настроены: {}. Причина — в строках [ошибка] выше. Остальное применено.",
                r.failed.join(", ")
            )
        } else if quiet {
            "Готово: изменений нет, всё уже настроено.".into()
        } else {
            "Готово.".into()
        });
        self.ok = Some(r.failed.is_empty());
    }

    fn save(&self) {
        put(
            &last_file(),
            &json!({"id": self.id, "title": self.title, "lines": tail(&self.lines, 300), "ok": self.ok, "result": self.result, "finished": self.finished}),
        );
    }

    fn archive(&self) {
        let data = json!({"id": self.id, "title": self.title, "ok": self.ok, "started": self.started, "finished": self.finished, "scope": self.scope,
                          "lines": tail(&self.lines, 500)});
        put(&dir().join(format!("{:06}.json", self.id)), &data);
        let all = archived();
        for old in &all[..all.len().saturating_sub(KEEP)] {
            let _ = fs::remove_file(old);
        }
    }
}
