//! The page's requests as a table: one line per endpoint says its path, what it needs, when it may run and what it does.
//!
//! Checks are declared once: a field marked `may` is optional; a value that does not fit is refused with a message for the
//! person, before anything is touched.
use super::{
    job::{Done, Job},
    updates, App,
};
use crate::{
    appbackup as ab,
    config::{self, MasterRole, Server, TelegramNotify, UserConfig, UserGroup},
    engine::{Fleet, RemoveMaster},
    history::History,
    profiles,
    stats::user_fields,
    util::{cut, len, no_log, now_i, squeeze, to_s, truthy, unb64, Log, Loose},
};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Map, Value};
use std::{collections::HashSet, fs, sync::Arc};

const BUSY: &str = "уже выполняется другая операция — дождитесь её окончания";

#[derive(Clone, Copy)]
enum Kind {
    Text,
    Whole,
    Flag,
    One(&'static [&'static str]),
}
use Kind::{Flag, One, Text, Whole};

/// (field, what it must be, may be left out)
type Need = (&'static str, Kind, bool);

#[derive(Clone, Copy, PartialEq, Eq)]
enum When {
    Any,
    /// Refuse while another operation runs (it would race with it).
    Idle,
    /// Answer `{"busy": true}` while an operation runs (the data would be half-written).
    Quiet,
}
use When::{Any, Idle, Quiet};

struct Route {
    path: &'static str,
    needs: &'static [Need],
    when: When,
    run: fn(&Call) -> Result<Value>,
}

const fn route(
    path: &'static str,
    needs: &'static [Need],
    when: When,
    run: fn(&Call) -> Result<Value>,
) -> Route {
    Route {
        path,
        needs,
        when,
        run,
    }
}

const NAME: Need = ("name", Text, false);
const LIMITS: &[Need] = &[NAME, ("devices", Whole, true), ("ips", Whole, true)];

const READ: &[Route] = &[
    route("/api/overview", &[], Any, |c| c.app.overview()),
    route("/api/live", &[], Any, |c| c.app.live()),
    route("/api/job", &[], Any, |c| Ok(c.app.job.view())),
    route("/api/jobs", &[], Any, |c| {
        Ok(json!({"jobs": Job::history(&c.app.scope())}))
    }),
    route("/api/jobs/one", &[("id", Whole, false)], Any, |c| {
        Job::past(c.body.i("id"), &c.app.scope()).context("эта операция уже не хранится")
    }),
    route("/api/versions", &[], Any, |c| {
        Ok(updates::view(c.body.b("fresh")))
    }),
    route("/api/version", &[], Any, |c| Ok(c.app.version())),
    route("/api/sync", &[], Any, sync_status),
    route("/api/drift", &[], Quiet, |c| {
        // for the status next to the server list: is everything as configured, and if not, what would change
        let mut out = c.fleet()?.drift()?;
        out["at"] = json!(now_i());
        Ok(out)
    }),
    route("/api/history/health", &[("hours", Whole, true)], Any, |c| {
        Ok(History::new(&c.app.path()).health(c.or("hours", 24).min(24 * 14), 288))
    }),
    route("/api/history/traffic", &[("days", Whole, true)], Any, |c| {
        Ok(History::new(&c.app.path()).traffic(c.or("days", 7).min(120)))
    }),
    route("/api/master/probe", &[], Quiet, |c| {
        Ok(c.fleet()?.master_probe())
    }),
    route("/api/inbounds", &[], Quiet, |c| {
        Ok(json!({"inbounds": c.fleet()?.inbounds_view()?}))
    }),
    route("/api/users/stats", &[], Quiet, |c| {
        Ok(json!({"stats": c.fleet()?.user_stats()?}))
    }),
    route("/api/user", &[NAME], Any, |c| {
        c.fleet()?.user_detail(&c.name())
    }),
    route("/api/panels", &[], Quiet, |c| {
        Ok(json!({"panels": c.fleet()?.panels()}))
    }),
    route("/api/backups", &[], Any, |c| {
        let fleet = c.fleet()?;
        let list: Vec<Value> = fleet
            .backups()
            .iter()
            .map(crate::backup::BackupInfo::view)
            .collect();
        Ok(json!({"backups": list, "dir": fleet.backup_dir()}))
    }),
];

const WRITE: &[Route] = &[
    // ---- servers and settings
    route("/api/setup", &[], Idle, |c| {
        c.app.setup(&c.body)?;
        c.job(
            "Настройка главного сервера",
            |f, _| Ok(f.apply(None, false, true)?.into()),
        )
    }),
    route("/api/access", &[], Idle, |c| {
        let only = c.app.set_access(&c.body)?.map(|n| HashSet::from([n]));
        c.job(
            &format!("Подключение к серверу {}", c.body.s("name")),
            move |f, _| Ok(f.apply(only.as_ref(), false, true)?.into()),
        )
    }),
    route("/api/panel/password", &[NAME], Any, |c| {
        let name = c.name();
        c.job(
            &format!("Новый пароль панели {name}"),
            move |f, _| Ok(f.reset_panel_password(&name)?.into()),
        )
    }),
    route("/api/apply", &[], Any, apply),
    route("/api/plan", &[], Any, |c| {
        c.job("Что изменит «Применить»", |f, _| {
            Ok(Done::Plan(f.apply(None, true, true)?))
        })
    }),
    route("/api/upgrade", &[], Any, |c| {
        c.job("Обновление 3x-ui", |f, _| {
            Ok(Done::Rows(f.upgrade(None).into_iter().collect()))
        })
    }),
    route("/api/check", &[], Any, |c| {
        let user = Some(c.body.s("user")).filter(|u| !u.is_empty());
        c.job("Проверка подключений", move |f, _| {
            Ok(f.check_links(user.as_deref())?.into())
        })
    }),
    route("/api/node", &[], Idle, |c| {
        let name = c.app.add_node(&c.body)?;
        c.job(
            &format!("Добавление сервера {name}"),
            move |f, _| Ok(f.apply(Some(&HashSet::from([name])), false, true)?.into()),
        )
    }),
    route("/api/node/label", &[NAME], Any, |c| {
        let (name, label, flag) = (c.name(), c.body.s("label"), c.body.s("flag"));
        let hide = c.hidden(&[
            "direct",
            "xhttp",
            "hy2",
            "warp",
            "cascade",
            "cascade_xhttp",
            "cascade_hy2",
            "cascade_warp",
        ]);
        let path = c.app.path();
        let only = HashSet::from([name.clone()]);
        c.change(
            &format!("Название сервера {name}"),
            || config::set_node_label(&path, &name, &label, &flag, Some(hide)),
            move |f, _| Ok(f.apply(Some(&only), false, false)?.into()),
        )
    }),
    route(
        "/api/node/remove",
        &[NAME, ("purge", Flag, true)],
        Any,
        |c| {
            let (name, purge, app) = (c.name(), c.body.b("purge"), c.app.clone());
            c.job(
                &format!(
                    "Удаление сервера {name}{}",
                    if purge { " вместе с 3x-ui" } else { "" }
                ),
                move |f, _| {
                    let report = f.remove_node(&name, purge)?;
                    config::remove_node_entry(&app.path(), &name)?;
                    Ok(report.into())
                },
            )
        },
    ),
    route(
        "/api/node/rotate",
        &[NAME, ("site", Flag, true)],
        Any,
        |c| {
            let (name, site) = (c.name(), c.body["site"] != false);
            c.job(
                &format!("Смена маскировки {name}"),
                move |f, _| Ok(f.rotate_masking(&name, site)?.into()),
            )
        },
    ),
    route("/api/reality/fix", &[NAME], Any, |c| {
        let name = c.name();
        c.job(
            &format!("Замена сайта маскировки на {name}"),
            move |f, _| Ok(f.heal_reality(&name)?.into()),
        )
    }),
    route("/api/warp/fix", &[NAME], Any, |c| {
        let name = c.name();
        c.job(&format!("Починка WARP на {name}"), move |f, _| {
            Ok(f.fix_warp(&name)?.into())
        })
    }),
    route("/api/master/remove", &[], Any, |c| {
        let name = c.fleet()?.cfg.master.name;
        if squeeze(&c.body.s("confirm")).to_lowercase() != name.to_lowercase() {
            bail!("для подтверждения введите имя главного сервера: {name}");
        }
        let b = &c.body;
        let how = RemoveMaster {
            purge: b.b("purge"),
            purge_nodes: b.b("purgeNodes"),
            sync_data: b.b("syncData"),
            without_backup: b.b("withoutBackup"),
        };
        let app = c.app.clone();
        c.start(
            &format!(
                "Удаление главного сервера{}",
                if how.purge {
                    " вместе с 3x-ui"
                } else {
                    ""
                }
            ),
            move |log| Ok(app.remove_master(how, log)?.into()),
        )
    }),
    route("/api/master/role", &[], Any, |c| {
        let b = &c.body;
        if !b.b("vpn") && !b.b("cascades") && !b.b("warp") {
            bail!("главный сервер должен выполнять хотя бы одну роль");
        }
        let text = |k: &str| b.get(k).filter(|v| !v.is_null()).map(to_s);
        let role = MasterRole {
            vpn: b.b("vpn"),
            cascades: b.b("cascades"),
            label: text("label"),
            flag: text("flag"),
            hide: Some(c.hidden(&["direct", "xhttp", "hy2", "warp"])),
            warp: Some(b.b("warp") && !b.b("vpn")),
        };
        let path = c.app.path();
        c.change(
            "Роль главного сервера",
            || config::set_master_role(&path, &role),
            |f, _| Ok(f.apply(None, false, true)?.into()),
        )
    }),
    route(
        "/api/master/addresses",
        &[("mode", One(&["main", "both", "reserve"]), false)],
        Any,
        |c| {
            let mode = c.body.s("mode");
            let title = match mode.as_str() {
                "main" => "основной домен",
                "both" => "основной и резервный домены",
                _ => "только резервный домен",
            };
            c.change(
                &format!("Адреса подключений: {title}"),
                || config::set_address_mode(&c.app.path(), &mode),
                reapply,
            )
        },
    ),
    route(
        "/api/master/apps",
        &[("apps", One(&["any", "happ_incy"]), false)],
        Any,
        |c| {
            let (title, apps): (_, &[&str]) = if c.body["apps"] == "any" {
                ("Подписка: любые приложения", &[])
            } else {
                ("Подписка: только Happ и INCY", &["happ", "incy"])
            };
            c.change(
                title,
                || config::set_allowed_apps(&c.app.path(), apps),
                |f, _| Ok(f.set_app_gate()?.into()),
            )
        },
    ),
    route("/api/master/support", &[("url", Text, true)], Any, |c| {
        let url = config::normalize_support(&c.body.s("url"))?; // refuse a bad value before anything is written
        let title = if url.is_empty() {
            "Ссылка на поддержку убрана".into()
        } else {
            format!("Поддержка: {url}")
        };
        c.change(
            &title,
            || config::set_support_url(&c.app.path(), &url),
            |f, _| Ok(f.set_support_url()?.into()),
        )
    }),
    route(
        "/api/master/tgproxy",
        &[("enabled", Flag, false)],
        Any,
        |c| {
            let on = c.body.b("enabled");
            if on == c.fleet()?.cfg.telegram_proxy.enabled {
                return unchanged();
            }
            let title = if on {
                "Прокси для Telegram: включаю"
            } else {
                "Прокси для Telegram: выключаю"
            };
            c.change(
                title,
                || config::set_telegram_proxy(&c.app.path(), on),
                reapply,
            )
        },
    ),
    route("/api/groups", &[], Any, groups),
    route("/api/server/billing", &[NAME], Any, server_billing),
    route("/api/master/announce", &[("text", Text, true)], Any, |c| {
        let text = config::normalize_announce(&c.body.s("text"))?; // refuse a too long one before anything is written
        if text == c.fleet()?.cfg.clients.announce {
            return Ok(json!({"unchanged": true}));
        }
        let short = text.replace('\n', " ");
        let title = match len(&short) {
            0 => "Объявление убрано".into(),
            n if n > 40 => format!("Объявление: {}…", cut(&short, 40)),
            _ => format!("Объявление: {short}"),
        };
        c.change(
            &title,
            || config::set_announce(&c.app.path(), &text),
            |f, _| Ok(f.set_announce()?.into()),
        )
    }),
    route("/api/master/title", &[("name", Text, true)], Any, |c| {
        let name = c.body.s("name");
        let title = if name.is_empty() {
            "Название VPN убрано".into()
        } else {
            format!("Название VPN: {name}")
        };
        c.change(
            &title,
            || config::set_vpn_name(&c.app.path(), &name),
            |f, _| Ok(f.set_vpn_name()?.into()),
        )
    }),
    route("/api/routing/direct", &[], Any, routing_direct),
    // ---- Telegram
    route(
        "/api/notify/telegram/connect",
        &[("token", Text, false)],
        Any,
        |c| {
            // Step 1: the bot's token — checked on the master through the cascades, then given to the panel's bot.
            let token = c.body.s("token");
            c.change(
                "Подключение бота Telegram",
                || c.telegram(&json!({"enabled": true})),
                move |f, _| Ok(f.connect_telegram(&token)?.into()),
            )
        },
    ),
    route(
        "/api/notify/telegram",
        &[
            ("chat_id", Text, true),
            ("report", One(&["daily", "weekly"]), true),
            ("backup", Flag, true),
            ("expire_days", Whole, true),
            ("traffic_gb", Whole, true),
        ],
        Any,
        telegram_settings,
    ),
    route("/api/notify/telegram/test", &[], Idle, |c| {
        Ok(json!({"ok": true, "message": c.fleet()?.telegram_test()?}))
    }),
    route("/api/notify/telegram/off", &[], Any, |c| {
        c.change(
            "Уведомления в Telegram выключены",
            || c.telegram(&json!({"enabled": false})),
            reapply,
        )
    }),
    // ---- domains and entries
    route("/api/domain", &[("domain", Text, false)], Any, |c| {
        let domain = c.body.s("domain");
        c.job(
            &format!("Домен подписки {domain}"),
            move |f, _| Ok(f.set_sub_domain(&domain)?.into()),
        )
    }),
    route("/api/domain/reserve", &[("domain", Text, true)], Any, |c| {
        let domain = c.body.s("domain");
        let title = if domain.is_empty() {
            "Удаление резервного домена".into()
        } else {
            format!("Резервный домен {domain}")
        };
        c.job(&title, move |f, _| {
            Ok(f.set_reserve_domain(&domain)?.into())
        })
    }),
    route("/api/inbound/edit", &[("id", Whole, false)], Any, |c| {
        inbound(c, false)
    }),
    route("/api/inbound/delete", &[("id", Whole, false)], Any, |c| {
        inbound(c, true)
    }),
    // ---- users
    route(
        "/api/user",
        &[NAME, ("expiry", Whole, true), ("comment", Text, true)],
        Any,
        |c| {
            let name = c.name();
            let fields =
                user_fields(&json!({"comment": c.body["comment"], "expiry": c.body["expiry"]}))?; // checked before a job starts
            let user = UserConfig {
                name: name.clone(),
                comment: fields.s("comment"),
                total_gb: 0.0,
                limit_ip: 0,
            };
            config::check_user_name(&name)?;
            c.job(
                &format!("Создание пользователя {name}"),
                move |f, _| {
                    Ok(Done::Text(format!(
                        "Подписка создана: {}",
                        f.add_user(user, fields.i("expiryTime"))?
                    )))
                },
            )
        },
    ),
    route("/api/user/delete", &[NAME], Any, |c| {
        let name = c.name();
        c.job(
            &format!("Удаление пользователя {name}"),
            move |f, _| Ok(f.delete_user(&name)?.into()),
        )
    }),
    route("/api/user/edit", LIMITS, Idle, |c| {
        // the dialog saves settings and limits with one button: one change in the panel, one connection
        let b = &c.body;
        let limits = (b.has("devices") || b.has("ips")).then(|| (&b["devices"], &b["ips"]));
        Ok(json!({"ok": true, "user": c.fleet()?.edit_user(&c.name(), b, limits)?}))
    }),
    route("/api/user/limits", LIMITS, Idle, |c| {
        c.user(|f, name| f.set_user_limits(name, &c.body["devices"], &c.body["ips"]))
    }),
    route("/api/user/reset", &[NAME], Idle, |c| {
        c.user(Fleet::reset_user_traffic)
    }),
    route(
        "/api/user/device/forget",
        &[NAME, ("id", Whole, false)],
        Idle,
        |c| c.user(|f, name| f.forget_device(name, c.body.i("id"))),
    ),
    // ---- backups, moving, the program itself
    route("/api/backup", &[], Any, |c| {
        c.job("Бэкап главного сервера", |f, _| {
            f.backup_master("вручную, кнопкой в интерфейсе")
                .map(|_| Done::Nothing)
        })
    }),
    route("/api/backups/open", &[], Any, |c| {
        let folder = c.fleet()?.backup_dir();
        fs::create_dir_all(&folder)?;
        c.app.desktop.open(&folder.display().to_string())?;
        ok()
    }),
    route("/api/open", &[("url", Text, false)], Any, |c| {
        let url = url::Url::parse(&c.body.s("url"))?;
        if !matches!(url.scheme(), "https" | "http") {
            bail!("такую ссылку открыть нельзя");
        }
        c.app.desktop.open(url.as_str())?;
        ok()
    }),
    route("/api/migrate", &[("host", Text, false)], Any, |c| {
        let (host, backup) = (c.body.s("host"), c.body.s("backup"));
        let (ssh, password) = ssh_fields(&c.body)?;
        if !ssh.b("key") && password.is_none() {
            bail!("введите пароль SSH нового сервера");
        }
        c.job(
            &format!("Перенос главного сервера на {host}"),
            move |f, _| {
                Ok(
                    f.migrate_master(&host, &ssh, password.as_deref(), Some(&backup))?
                        .into(),
                )
            },
        )
    }),
    route("/api/app/export", &[], Idle, |c| {
        ab::check_password(&c.body.s("password"))?;
        let name = format!("xui-fleet-{}.xfleet", crate::util::today());
        let Some(path) = c.app.desktop.save_as(&name)? else {
            return Ok(json!({"cancelled": true}));
        };
        let data = ab::export_bytes(
            &c.app.path(),
            &c.fleet()?.backup_dir(),
            &c.body.s("password"),
            None,
        )?;
        crate::util::write_private(&path, &data)?;
        Ok(json!({"ok": true, "path": path, "size": data.len()}))
    }),
    route("/api/app/inspect", &[], Any, |c| {
        let info = ab::describe(&unb64(&c.body.s("data"))?, &c.body.s("password"))?;
        Ok(json!({"info": info, "configured": c.app.path().exists()}))
    }),
    route("/api/app/import", &[], Idle, |c| {
        let path = c.app.path();
        let data = unb64(&c.body.s("data"))?;
        let mut out = ab::import_bytes(
            &data,
            &c.body.s("password"),
            &path,
            &profiles::backup_dir(&path),
            c.body.b("replace"),
            None,
        )?;
        out["ok"] = json!(true);
        Ok(out)
    }),
    route(
        "/api/versions/settings",
        &[("channel", One(&["stable", "prerelease"]), true)],
        Any,
        |c| {
            let b = &c.body;
            let new = updates::Settings::change(|s| {
                if b.b("channel") {
                    s.prereleases = b["channel"] == "prerelease";
                }
                if b.b("resume") {
                    s.pinned.clear();
                }
                if b.has("auto") {
                    s.auto = b.b("auto");
                }
            })?;
            let mut out = new.view();
            out["ok"] = json!(true);
            Ok(out)
        },
    ),
    route(
        "/api/versions/install",
        &[("version", Text, false)],
        Any,
        |c| {
            if c.app.install(&c.body.s("version"), false) {
                ok()
            } else {
                bail!(BUSY)
            }
        },
    ),
    // ---- sync between computers
    route("/api/sync/disable", &[], Any, |c| {
        c.app.sync().disable();
        ok()
    }),
    route(
        "/api/sync/enable",
        &[("server", Text, false)],
        Any,
        sync_enable,
    ),
    route("/api/sync/now", &[], Any, |c| {
        let app = c.app.clone();
        c.start("Синхронизация", move |log| {
            let mut s = app.sync();
            let mut last = String::from("всё уже совпадает");
            for msg in [s.pull()?, s.push(false)?] {
                if !msg.is_empty() {
                    log(msg.clone());
                    last = msg;
                }
            }
            Ok(last.into())
        })
    }),
    route("/api/sync/join", &[("host", Text, false)], Idle, sync_join),
];

struct Call {
    app: Arc<App>,
    body: Value,
}

fn ok() -> Result<Value> {
    Ok(json!({"ok": true}))
}

fn unchanged() -> Result<Value> {
    Ok(json!({"ok": true, "unchanged": true}))
}

/// Only the panel, no SSH to the servers.
fn reapply(f: &mut Fleet, _: &Log) -> Result<Done> {
    Ok(f.apply(None, false, false)?.into())
}

impl App {
    /// Answer the page: `body` is absent for reading.
    pub fn answer(self: &Arc<Self>, path: &str, body: Option<Value>) -> Result<Value> {
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        if let Some(action) = path
            .strip_prefix("/api/profile/")
            .filter(|_| body.is_some())
        {
            return self.profile_change(action, &body.unwrap_or_default());
        }
        let table = if body.is_some() { WRITE } else { READ };
        let Some(route) = table.iter().find(|r| r.path == path) else {
            bail!("не найдено")
        };
        if route.when != Any && self.job.running() {
            if route.when == Quiet {
                return Ok(json!({"busy": true}));
            }
            bail!(BUSY);
        }
        let asked = || {
            url::form_urlencoded::parse(query.as_bytes())
                .map(|(k, v)| (k.into_owned(), json!(v)))
                .collect::<Map<_, _>>()
        };
        let mut body = body.unwrap_or_else(|| Value::Object(asked()));
        if !body.is_object() {
            body = json!({});
        }
        for need in route.needs {
            check(&mut body, need)?;
        }
        (route.run)(&Call {
            app: self.clone(),
            body,
        })
    }
}

impl Call {
    fn fleet(&self) -> Result<Fleet> {
        self.app.quiet_fleet()
    }

    fn name(&self) -> String {
        self.body.s("name")
    }

    /// A number, or `default` when it is missing or 0.
    fn or(&self, key: &str, default: i64) -> i64 {
        Some(self.body.i(key))
            .filter(|n| *n != 0)
            .unwrap_or(default)
    }

    /// The kinds of entries whose box is not ticked.
    fn hidden(&self, kinds: &[&str]) -> Vec<String> {
        kinds
            .iter()
            .filter(|k| self.body[format!("show_{k}")] == false)
            .map(|k| (*k).to_owned())
            .collect()
    }

    /// Something done to the user, and the card as it is now.
    fn user(&self, work: impl FnOnce(&Fleet, &str) -> Result<()>) -> Result<Value> {
        let (fleet, name) = (self.fleet()?, self.name());
        work(&fleet, &name)?;
        Ok(json!({"ok": true, "user": fleet.user_detail(&name)?}))
    }

    fn telegram(&self, fields: &Value) -> Result<()> {
        config::set_telegram(&self.app.path(), fields).map(drop)
    }

    /// Start a background operation; the page follows its log.
    fn start(
        &self,
        title: &str,
        work: impl FnOnce(&Log) -> Result<Done> + Send + 'static,
    ) -> Result<Value> {
        if self.app.job.start(title, &self.app.scope(), work) {
            ok()
        } else {
            bail!(BUSY)
        }
    }

    fn job(
        &self,
        title: &str,
        work: impl FnOnce(&mut Fleet, &Log) -> Result<Done> + Send + 'static,
    ) -> Result<Value> {
        let app = self.app.clone();
        self.start(title, move |log| work(&mut app.fleet(log)?, log))
    }

    /// A setting is written to fleet.yaml and then applied. If applying fails, the old file comes back: the program never shows
    /// a setting the servers do not have.
    fn change(
        &self,
        title: &str,
        change: impl FnOnce() -> Result<()>,
        work: impl FnOnce(&mut Fleet, &Log) -> Result<Done> + Send + 'static,
    ) -> Result<Value> {
        if self.app.job.running() {
            bail!(BUSY);
        }
        let path = self.app.path();
        let before = fs::read_to_string(&path)?;
        change()?;
        let after = fs::read_to_string(&path)?;
        let app = self.app.clone();
        self.start(title, move |log| {
            let done = app.fleet(log).and_then(|mut f| work(&mut f, log));
            // untouched since (e.g. by sync)
            if done.is_err() && fs::read_to_string(&path)? == after {
                config::write_text(&path, &before)?;
                log("настройка не сохранена: применить её не удалось, вернул прежнюю. Если часть изменений успела дойти до серверов, «Применить» \
                     вернёт их к прежним настройкам."
                    .into());
            }
            done
        })
    }
}

// ---------------------------------------------------------------- fields
/// Field names as the person sees them in the forms.
fn label(key: &str) -> &str {
    match key {
        "name" => "имя",
        "host" => "адрес сервера",
        "domain" => "домен",
        "mode" => "режим",
        "id" => "номер",
        "version" => "версия",
        "server" => "сервер",
        "devices" => "устройств",
        "ips" => "IP одновременно",
        "confirm" => "подтверждение",
        other => other,
    }
}

pub(super) fn whole(v: &Value, key: &str) -> Result<i64> {
    let text = if v.is_boolean() {
        String::new()
    } else {
        to_s(v)
    };
    let n: i64 = text
        .trim()
        .parse()
        .map_err(|_| anyhow!("поле «{}» должно быть целым числом", label(key)))?;
    if n < 0 {
        bail!("поле «{}» не может быть отрицательным", label(key));
    }
    Ok(n)
}

/// Check one declared field and bring it to its type; the others pass through untouched.
fn check(body: &mut Value, (key, kind, optional): &Need) -> Result<()> {
    let value = &body[*key];
    if value.is_null() || value.as_str().is_some_and(|s| s.trim().is_empty()) {
        if *optional {
            return Ok(());
        }
        bail!("не заполнено поле «{}»", label(key));
    }
    let new = match kind {
        Text if value.is_string() || value.is_number() => json!(to_s(value).trim()),
        Text => bail!("поле «{}» должно быть текстом", label(key)),
        Whole => json!(whole(value, key)?),
        Flag => json!(truthy(value)),
        One(options) if options.iter().any(|o| value == o) => value.clone(),
        One(options) => bail!("поле «{}»: допустимо {}", label(key), options.join(", ")),
    };
    body[*key] = new;
    Ok(())
}

/// One required text field (for handlers that read a field conditionally).
pub(super) fn required(body: &Value, key: &'static str) -> Result<String> {
    let mut one = json!({key: body[key]});
    check(&mut one, &(key, Text, false))?;
    Ok(one.s(key))
}

/// The SSH part of a form: what goes into fleet.yaml, and the password (kept apart).
pub(super) fn ssh_fields(body: &Value) -> Result<(Value, Option<String>)> {
    let mut ssh = json!({});
    if body.b("sshUser") {
        ssh["user"] = body["sshUser"].clone();
    }
    if body.b("sshPort") {
        ssh["port"] = json!(whole(&body["sshPort"], "sshPort")?);
    }
    if body.b("sshKey") {
        ssh["key"] = body["sshKey"].clone();
    }
    Ok((ssh, Some(body.s("sshPassword")).filter(|p| !p.is_empty())))
}

/// The same for a new server: written into its entry, `missing` when there is neither a key nor a password.
pub(super) fn login(body: &Value, entry: &mut Value, missing: &str) -> Result<Option<String>> {
    let (ssh, password) = ssh_fields(body)?;
    if !ssh.b("key") && password.is_none() {
        bail!("{missing}");
    }
    if ssh.as_object().is_some_and(|s| !s.is_empty()) {
        entry["ssh"] = ssh;
    }
    Ok(password)
}

// ---------------------------------------------------------------- the longer handlers
fn apply(c: &Call) -> Result<Value> {
    let name = c.name();
    if !name.is_empty() {
        // one server: its own setup and its cascade; the others are left as they are
        c.fleet()?.cfg.node(&name)?; // an unknown name fails here, before a job starts
        return c.job(
            &format!("Перенастройка сервера {name}"),
            move |f, _| Ok(f.apply(Some(&HashSet::from([name])), false, true)?.into()),
        );
    }
    let title = if c.body.b("fix") {
        "Исправление расхождений"
    } else {
        "Перенастройка всех серверов"
    };
    c.job(title, |f, _| Ok(f.apply(None, false, true)?.into()))
}

fn inbound(c: &Call, delete: bool) -> Result<Value> {
    let (id, body, app) = (c.body.i("id"), c.body.clone(), c.app.clone());
    let name = if body.b("label") {
        body.s("label")
    } else {
        id.to_string()
    };
    c.job(
        &format!(
            "{} входящего «{name}»",
            if delete {
                "Удаление"
            } else {
                "Изменение"
            }
        ),
        move |f, log| {
            let server = if delete {
                f.delete_inbound(id)?
            } else {
                f.edit_inbound(id, &body)?
            };
            let Some(server) = server else {
                return Ok(Done::Text("Готово".into()));
            };
            let fleet = app.fleet(log)?; // fleet.yaml may have changed
            log(format!("применяю настройки сервера {server}"));
            let only = (server != fleet.cfg.master.name).then(|| HashSet::from([server]));
            Ok(fleet.apply(only.as_ref(), false, false)?.into())
        },
    )
}

/// User groups: which servers the members get, and the limits a new member starts with. When the servers of a group change, the
/// members' entries change too.
fn groups(c: &Call) -> Result<Value> {
    let raw = c.body["groups"]
        .as_array()
        .context("groups: список групп")?
        .clone();
    let new = raw
        .iter()
        .map(UserGroup::from_value)
        .collect::<Result<Vec<_>>>()?; // refused here, before anything is written
    let cfg = c.fleet()?.cfg;
    let known: HashSet<&str> = cfg.servers().iter().map(|s| s.name()).collect();
    for g in &new {
        let mut bad: Vec<&str> = g
            .servers
            .iter()
            .map(String::as_str)
            .filter(|s| !known.contains(s))
            .collect();
        if !bad.is_empty() {
            bad.sort_unstable();
            bad.dedup();
            bail!(
                "группа «{}»: таких серверов нет — {}",
                g.name,
                bad.join(", ")
            );
        }
    }
    if new
        .iter()
        .map(|g| g.name.to_lowercase())
        .collect::<HashSet<_>>()
        .len()
        != new.len()
    {
        bail!("группы: названия повторяются");
    }
    if json!(new) == json!(cfg.groups) {
        return unchanged();
    }
    let servers = |list: &[UserGroup]| {
        let one = |g: &UserGroup| {
            let mut s = g.servers.clone();
            s.sort();
            (g.name.to_lowercase(), s)
        };
        list.iter()
            .map(one)
            .collect::<std::collections::HashMap<_, _>>()
    };
    let path = c.app.path();
    if servers(&new) == servers(&cfg.groups) {
        // only limits for new members: the file alone
        config::set_groups(&path, &raw)?;
        return ok();
    }
    c.change(
        "Группы пользователей",
        || config::set_groups(&path, &raw).map(drop),
        reapply,
    )
}

/// The rent of a server: the date it is paid until, the period, a note; «paid» moves the date one period on. Only the settings
/// file changes — nothing on the servers.
fn server_billing(c: &Call) -> Result<Value> {
    let (name, b, path) = (c.name(), &c.body, c.app.path());
    let cfg = c.fleet()?.cfg;
    let server = cfg
        .server(&name)
        .with_context(|| format!("сервер {name} не найден"))?;
    let new = if b.b("paid") {
        let now = server
            .billing()
            .context("сначала укажите, до какого числа сервер оплачен")?;
        config::set_billing(&path, &name, &now.extended(), now.months, &now.note)?
    } else {
        let months = if b.b("months") {
            whole(&b["months"], "months")?
        } else {
            1
        };
        config::set_billing(&path, &name, &b.s("paidUntil"), months, &b.s("note"))?
    };
    Ok(json!({"ok": true, "paidUntil": new.map_or(String::new(), |b| b.paid_until)}))
}

fn plural<'a>(n: usize, one: &'a str, few: &'a str, many: &'a str) -> &'a str {
    match (n % 10, n % 100) {
        (1, x) if x != 11 => one,
        (2..=4, x) if !(12..=14).contains(&x) => few,
        _ => many,
    }
}

/// «Сайты напрямую»: own lines and named sets go to the master's rules and to the subscription's routing profile.
fn routing_direct(c: &Call) -> Result<Value> {
    let entries: Vec<String> = match &c.body["entries"] {
        Value::Null => vec![],
        Value::String(s) => s.lines().map(Into::into).collect(),
        Value::Array(a) => a.iter().map(to_s).collect(),
        _ => bail!("список сайтов: по одному на строку"),
    };
    let sets: Vec<Value> = match &c.body["sets"] {
        Value::Null => c
            .fleet()?
            .cfg
            .routing
            .direct_sets
            .iter()
            .map(|s| json!(s))
            .collect(), // the sets stay as they are
        Value::Array(a) => a.clone(),
        _ => bail!("список сайтов: по одному на строку"),
    };
    let path = c.app.path();
    // A bad line is refused and «nothing changed» is known before the file is touched.
    let Some(new) = config::try_direct(&path, &entries, &sets)? else {
        return unchanged();
    };
    let on: Vec<&str> = new
        .direct_sets
        .iter()
        .filter(|s| s.enabled)
        .map(|s| s.name.as_str())
        .collect();
    let title = match new.direct_all().len() {
        0 => "Сайты напрямую: только российские".into(),
        n => {
            let sets = if on.is_empty() {
                String::new()
            } else {
                format!(" ({})", on.join(", "))
            };
            format!(
                "Сайты напрямую: {n} {}{sets}",
                plural(n, "запись", "записи", "записей")
            )
        }
    };
    c.change(
        &title,
        || config::set_direct(&path, &entries, &sets).map(drop),
        reapply,
    )
}

/// Who gets the alerts and which ones. A new recipient gets a test message right away.
fn telegram_settings(c: &Call) -> Result<Value> {
    let cur = c.fleet()?.cfg.notify.telegram;
    let mut fields = json!({"enabled": true, "chat_id": cur.chat_id});
    for k in ["chat_id", "report", "backup", "expire_days", "traffic_gb"] {
        if let Some(v) = c.body.get(k).filter(|v| !v.is_null()) {
            fields[k] = v.clone();
        }
    }
    if c.body.has("events") {
        fields["events"] = json!(c.body.strs("events"));
    }
    let new = TelegramNotify::from_value(&config::with_fields(&json!(cur), &fields))?;
    if json!(new) == json!(cur) {
        return unchanged();
    }
    let test = !new.chat_id.is_empty() && new.chat_id != cur.chat_id;
    c.change(
        "Уведомления в Telegram",
        || c.telegram(&fields),
        move |f, log| {
            let report = f.apply(None, false, false)?;
            if test {
                log(f.telegram_test()?);
            }
            Ok(report.into())
        },
    )
}

fn sync_status(c: &Call) -> Result<Value> {
    let mut out = c.app.sync().status();
    out["servers"] = json!([]);
    if c.app.path().exists() {
        let cfg = c.fleet()?.cfg;
        let node = |n: &config::NodeConfig| json!({"name": n.name, "host": n.host, "title": n.label.as_ref().filter(|l| !l.is_empty()).unwrap_or(&n.name)});
        let master =
            json!({"name": cfg.master.name, "host": cfg.master.host, "title": "Главный сервер"});
        out["servers"] = std::iter::once(master)
            .chain(cfg.nodes.iter().map(node))
            .collect();
    }
    Ok(out)
}

fn sync_enable(c: &Call) -> Result<Value> {
    let cfg = c.fleet()?.cfg;
    let name = c.body.s("server");
    let srv: &dyn Server = if name == cfg.master.name {
        &cfg.master
    } else {
        cfg.node(&name)?
    };
    let (ssh, host) = (cfg.ssh_for(srv), srv.host().to_owned());
    let server = json!({"name": name, "host": host, "port": ssh.port(), "user": ssh.user()});
    let (password, app) = (c.body.s("password"), c.app.clone());
    c.start("Включение синхронизации", move |log| {
        let mut s = app.sync();
        s.configure(&server, &password)?;
        // an existing sync on that server: join it instead of overwriting
        let first = s.pull().and_then(|_| {
            if s.meta.b("rev") {
                Ok("данные с сервера взяты".into())
            } else {
                s.push(true)
            }
        });
        match first {
            Ok(msg) => log(msg),
            Err(e) => {
                s.disable();
                return Err(e);
            }
        }
        Ok(Done::Text(format!(
            "Синхронизация включена: данные хранятся на {host}, версия {}",
            s.meta.i("rev")
        )))
    })
}

fn sync_join(c: &Call) -> Result<Value> {
    let (ssh, password) = ssh_fields(&c.body)?;
    let or = |k: &str, d: Value| ssh.get(k).cloned().unwrap_or(d);
    let host = c.body.s("host");
    let mut server = json!({"name": "sync", "host": host, "port": or("port", json!(22)), "user": or("user", json!("root")), "ssh_password": password.unwrap_or_default()});
    if ssh.b("key") {
        server["key"] = ssh["key"].clone();
    }
    let mut sync = c.app.sync();
    let msg = sync.join(&server, &c.body.s("password"))?;
    // the server is one of ours: remember its name so its saved access is used later
    if let Ok(fleet) = c.app.fleet(&no_log()) {
        if let Some(hit) = fleet.cfg.servers().into_iter().find(|s| s.host() == host) {
            sync.remember_name(hit.name())?;
        }
    }
    Ok(json!({"ok": true, "message": msg}))
}
