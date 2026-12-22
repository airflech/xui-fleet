//! What the program does by itself while it is open: backups, sync, history, repairs, reminders, updates.
use super::{job::Done, note, updates, App};
use crate::{
    engine::{record, Fleet},
    sync::content_hash,
    util::{now, now_i, Loose},
};
use anyhow::Result;
use serde_json::json;
use std::{path::PathBuf, sync::Arc, thread, time::Duration};

/// A server whose Reality failed twice in a row gets another masking site by itself (at most once an hour per server), as an
/// operation everyone sees in the log and the history. The same for WARP that stopped passing traffic: its entry point is
/// picked again (at most once in 3 hours: Cloudflare's own trouble passes by itself, and each try restarts Xray on that server
/// for a moment). (what was recorded, when it was last repaired, the pause, what it is called, the repair)
type Repair = (
    &'static str,
    &'static str,
    f64,
    &'static str,
    fn(&Fleet, &str) -> Result<String>,
);
const REPAIRS: [Repair; 2] = [
    (
        "reality-dead",
        "reality_heal_at",
        3600.0,
        "Автозамена сайта маскировки на",
        Fleet::heal_reality,
    ),
    (
        "warp-dead",
        "warp_heal_at",
        3.0 * 3600.0,
        "Автопочинка WARP на",
        Fleet::fix_warp,
    ),
];

/// What the sync remembers between its rounds.
#[derive(Default)]
struct SyncRound {
    last_pull: f64,
    seen: Option<String>,
    profile: Option<PathBuf>,
}

impl App {
    pub fn start_background(self: &Arc<Self>) {
        let spawn = |work: fn(Arc<Self>)| {
            let me = self.clone();
            thread::spawn(move || work(me));
        };
        spawn(|me| me.backup_on_start()); // quietly, so the page opens at once
        spawn(|me| me.sync_loop());
        spawn(|me| me.update_loop());
        spawn(|me| {
            thread::sleep(Duration::from_secs(20)); // let the page open first
            loop {
                if let Err(e) = me.history_round() {
                    note(&format!("история: {e:#}")); // a server that does not answer is just a gap in the history
                }
                thread::sleep(Duration::from_secs(60));
            }
        });
    }

    fn backup_on_start(&self) {
        let work = || -> Result<()> {
            if self.path().exists() {
                let fleet = self.quiet_fleet()?;
                let fresh = fleet
                    .backups()
                    .first()
                    .is_some_and(|b| now() - b.created < 12.0 * 3600.0);
                if !fresh
                    && fleet
                        .state
                        .text(&fleet.cfg.master.name, "api_token")
                        .is_some()
                {
                    fleet.backup_master("при запуске приложения (прошлому бэкапу больше 12 ч)")?;
                }
            }
            Ok(())
        };
        if let Err(e) = work() {
            self.tell(&format!(
                "⚠ xui-fleet: бэкап главного сервера не сделан — {e:#}"
            )); // the page shows the age of the last one
        }
    }

    /// Send local changes a few seconds after they happen; take newer data from the server on start and every minute.
    fn sync_loop(&self) {
        let mut round = SyncRound::default();
        loop {
            // The active profile, held for the whole round: it cannot be switched or deleted under the sync.
            if !self.job.running() {
                if let Some(_held) = self.hold_data(Duration::ZERO) {
                    match self.sync_round(&mut round) {
                        Ok(msg) if !msg.is_empty() => note(&msg),
                        Ok(_) => {}
                        Err(e) => {
                            let _ = self.sync().note_error(&format!("{e:#}"));
                            round.last_pull = now(); // do not hammer an unreachable server
                        }
                    }
                }
            }
            thread::sleep(Duration::from_secs(5));
        }
    }

    fn sync_round(&self, r: &mut SyncRound) -> Result<String> {
        let path = self.path();
        if r.profile.as_ref() != Some(&path) {
            // another profile: its own sync, checked right away
            *r = SyncRound {
                profile: Some(path.clone()),
                ..SyncRound::default()
            };
        }
        let mut s = self.sync();
        if !s.enabled() {
            return Ok(String::new());
        }
        if path.exists() && s.meta.b("hash") {
            let hash = content_hash(&path)?;
            if s.meta["hash"] != hash {
                if r.seen.as_ref() == Some(&hash) {
                    r.seen = None;
                    return s.push(false); // unchanged for one round: the edit is finished
                }
                r.seen = Some(hash);
                return Ok(String::new());
            }
        }
        if now() - r.last_pull > 60.0 {
            r.last_pull = now();
            return s.pull();
        }
        Ok(String::new())
    }

    /// Releases on GitHub, every half an hour: a newer version is offered, or installed when the person allowed that and is not
    /// looking at the window.
    fn update_loop(self: Arc<Self>) {
        loop {
            match updates::check() {
                Ok(Some(version)) => {
                    let mut waited = 0;
                    while waited < 30 && (self.job.running() || !self.desktop.unattended()) {
                        thread::sleep(Duration::from_secs(60));
                        waited += 1;
                    }
                    if waited < 30 {
                        self.install(&version, true);
                    }
                }
                Ok(None) => {}
                Err(e) => note(&format!("проверка обновлений на GitHub не удалась: {e:#}")),
            }
            thread::sleep(Duration::from_secs(1800));
        }
    }

    /// Download a version as an operation with a log; the program restarts itself once the operation has ended.
    pub(super) fn install(self: &Arc<Self>, version: &str, auto: bool) -> bool {
        let (me, version) = (self.clone(), version.to_owned());
        let title = format!(
            "{} версии {version}",
            if auto {
                "Автообновление: установка"
            } else {
                "Установка"
            }
        );
        self.job.start(&title, &self.scope(), move |log| {
            log(format!(
                "скачиваю версию {version} с GitHub и проверяю подпись…"
            ));
            let install = me.desktop.download(&version, log)?;
            updates::installed(&version)?;
            let pinned = !updates::Settings::load().pinned.is_empty();
            log(format!(
                "версия {version} проверена{}",
                if pinned {
                    " — автообновление на этом компьютере на паузе"
                } else {
                    ""
                }
            ));
            thread::spawn(move || {
                while me.job.running() {
                    thread::sleep(Duration::from_millis(100));
                }
                thread::sleep(Duration::from_secs(3)); // the page shows the result
                if let Err(e) = install() {
                    note(&format!("установка версии {version}: {e:#}"));
                    me.job.start(
                        &format!("Установка версии {version}"),
                        &me.scope(),
                        move |_| Err(e),
                    );
                }
            });
            Ok(Done::Text(
                "Устанавливаю: приложение закроется и откроется само".into(),
            ))
        })
    }

    /// Route health every 5 minutes and traffic counters every hour, while the program runs (see history.rs).
    fn history_round(self: &Arc<Self>) -> Result<()> {
        if self.job.running() || !self.path().exists() {
            return Ok(());
        }
        let fleet = self.quiet_fleet()?;
        if !fleet.master_ready() {
            return Ok(());
        }
        let done = record(&fleet, &fleet.history())?;
        // The rent of the servers: once a day, a reminder in Telegram (in the morning, not at night).
        if (9..22).contains(&jiff::ZonedDateTime::now().hour()) {
            if let Err(e) = fleet.billing_reminders(None) {
                note(&format!("оплата серверов: {e:#}")); // Telegram unreachable: tomorrow again
            }
        }
        for item in &done {
            let Some((kind, name)) = item.split_once(':') else {
                continue;
            };
            let Some((_, key, pause, title, repair)) = REPAIRS.iter().find(|r| r.0 == kind) else {
                continue;
            };
            if self.job.running()
                || now() - fleet.state.get(name, key).as_f64().unwrap_or(0.0) < *pause
            {
                continue;
            }
            fleet.state.update(name, json!({*key: now_i()}))?;
            let title = format!("{title} {name}");
            let (me, name, repair, what) = (self.clone(), name.to_owned(), *repair, title.clone());
            // Nobody pressed a button: the outcome also goes to Telegram, since the master's own bot knows nothing about it.
            self.job.start(&title, &self.scope(), move |log| match me.fleet(log).and_then(|f| repair(&f, &name)) {
                Ok(text) => {
                    me.tell(&format!("🛠 xui-fleet: {what} — {text}"));
                    Ok(Done::Text(text))
                }
                Err(e) => {
                    me.tell(&format!("🛠 xui-fleet: {what} — не получилось: {e:#}. Подробности — в журнале операций приложения."));
                    Err(e)
                }
            });
        }
        Ok(())
    }
}
