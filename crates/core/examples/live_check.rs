//! Before every release: the everyday functions, run for real against the live servers.
//!
//! Only the service test user (clients.check_email, «fleet-check») is touched, and everything changed on it is put back.
//!
//!     cargo run --release --example live_check [-- путь/fleet.yaml]
//!
//! Without a path: the settings of the application on this computer, the active profile.
use anyhow::Result;
use serde_json::{json, Value};
use std::{path::PathBuf, process::ExitCode};
use xui_fleet_core::{
    engine::Fleet,
    profiles::{self, Profiles},
    ssh,
    util::{no_log, now_i, Loose},
    xrayconf as xc,
};

const FIELDS: [&str; 8] = [
    "comment",
    "totalGB",
    "expiryTime",
    "enable",
    "limitHwid",
    "limitIp",
    "trafficReset",
    "trafficResetDay",
];
const KEYS: [&str; 6] = ["subId", "uuid", "auth", "flow", "group", "password"];

#[derive(Default)]
struct Steps(Vec<String>);

impl Steps {
    fn say(&mut self, title: &str, ok: bool, detail: &str) {
        println!(
            "{} {title}{}",
            if ok { "✅" } else { "❌" },
            if ok || detail.is_empty() {
                String::new()
            } else {
                format!(" — {detail}")
            }
        );
        if !ok {
            self.0.push(title.into());
        }
    }

    fn end(&mut self, title: &str, r: Result<()>) {
        if let Err(e) = r {
            self.say(title, false, &format!("{e:#}"));
        }
    }
}

struct Check {
    fleet: Fleet,
    name: String,
}

impl Check {
    fn raw(&self) -> Result<Value> {
        let c = self.fleet.master()?.client(&self.name)?;
        let mut v = c["client"].clone();
        let mut ids: Vec<i64> = c
            .arr("inboundIds")
            .iter()
            .filter_map(Value::as_i64)
            .collect();
        ids.sort_unstable();
        v["inboundIds"] = json!(ids);
        Ok(v)
    }

    /// Exactly what the «Save» button of the user card sends.
    fn save(&self, change: Value) -> Result<()> {
        let mut body = json!({"name": self.name, "comment": "", "totalGb": 0, "expiry": 0, "enabled": true, "devices": 0, "ips": 0});
        for (k, v) in change.as_object().into_iter().flatten() {
            body[k] = v.clone();
        }
        self.fleet
            .edit_user(&self.name, &body, Some((&body["devices"], &body["ips"])))
            .map(drop)
    }

    fn user(&self, before: &Value, s: &mut Steps) -> Result<()> {
        let same =
            |a: &Value, b: &Value, keys: &[&str]| keys.iter().all(|k| a.get(*k) == b.get(*k));
        let expiry = (now_i() + 30 * 86400) * 1000;
        self.save(json!({"comment": "live-check", "totalGb": 5, "expiry": expiry, "devices": 3, "ips": 2}))?;
        let got = self.raw()?;
        let want = json!({"comment": "live-check", "totalGB": 5_i64 << 30, "expiryTime": expiry, "enable": true, "limitHwid": 3, "limitIp": 2});
        s.say(
            "карточка пользователя: сохраняются все поля",
            same(
                &got,
                &want,
                &[
                    "comment",
                    "totalGB",
                    "expiryTime",
                    "enable",
                    "limitHwid",
                    "limitIp",
                ],
            ),
            "",
        );
        s.say(
            "карточка пользователя: ключи, ссылка и подключения не тронуты",
            same(&got, before, &KEYS) && got["inboundIds"] == before["inboundIds"],
            "",
        );
        let later = expiry + 31 * 86_400_000;
        self.save(json!({"comment": "live-check", "totalGb": 5, "expiry": later, "devices": 3, "ips": 2, "trafficReset": "monthly", "trafficResetDay": 15}))?;
        let (got, card) = (self.raw()?, self.fleet.user_detail(&self.name)?);
        s.say("продление срока", got.i("expiryTime") == later, "");
        s.say(
            "сброс трафика каждый месяц (15-го)",
            [&got, &card]
                .iter()
                .all(|v| v.s("trafficReset") == "monthly" && v.i("trafficResetDay") == 15),
            "",
        );
        self.save(json!({"comment": "live-check", "enabled": false}))?;
        let off = self.raw()?["enable"] == false;
        self.save(json!({"comment": "live-check"}))?;
        s.say(
            "выключить и включить",
            off && self.raw()?["enable"] == true,
            "",
        );
        self.fleet.reset_user_traffic(&self.name)?;
        s.say("сброс трафика", true, "");
        Ok(())
    }

    fn put_back(&self, before: &Value, s: &mut Steps) -> Result<()> {
        let or = |v: String, other: &str| if v.is_empty() { other.to_owned() } else { v };
        self.save(json!({"comment": before.s("comment"), "totalGb": before.f("totalGB") / f64::from(1 << 30), "expiry": before.i("expiryTime"),
            "enabled": before["enable"] != false, "devices": before.i("limitHwid"), "ips": before.i("limitIp"),
            "trafficReset": or(before.s("trafficReset"), "never"), "trafficResetDay": before.i("trafficResetDay").max(1)}))?;
        let after = self.raw()?;
        s.say(
            "тестовый пользователь возвращён как был",
            FIELDS
                .iter()
                .chain(&KEYS)
                .all(|k| after.get(*k) == before.get(*k)),
            "",
        );
        Ok(())
    }

    fn servers(&self, s: &mut Steps) -> Result<()> {
        let cfg = &self.fleet.cfg;
        let changes = self.fleet.drift()?.strs("changes");
        s.say(
            "настройки и серверы совпадают",
            changes.is_empty(),
            &changes.join("; "),
        );
        // «Сайты напрямую»: the list of the settings is in the rules of the master and in the profiles of the subscription
        let (template, settings) = {
            let m = self.fleet.master()?;
            (m.xray_template()?, m.settings()?)
        };
        let ours = |r: &&Value| r.s("ruleTag").starts_with(xc::RU_RULE_TAG);
        let on_master: Vec<String> = template["routing"]
            .arr("rules")
            .iter()
            .filter(ours)
            .flat_map(|r| [r.strs("domain"), r.strs("ip")].concat())
            .collect();
        let links = settings
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(_, v)| v.as_str());
        let profiles: Vec<Value> = links
            .filter(|v| v.starts_with("happ://routing") || v.starts_with("incy://routing"))
            .filter_map(xc::profile_from_link)
            .collect();
        let direct = cfg.routing.direct_all();
        let in_apps = profiles.iter().all(|p| {
            direct
                .iter()
                .all(|e| p.strs("DirectSites").contains(e) || p.strs("DirectIp").contains(e))
        });
        s.say(
            &format!(
                "сайты напрямую ({}) — на главном сервере и в подписке",
                direct.len()
            ),
            direct.iter().all(|e| on_master.contains(e)) && in_apps && !profiles.is_empty(),
            "",
        );
        if cfg.notify.telegram.enabled {
            let message = self.fleet.telegram_api("getMe", &[], None)?.s("username");
            s.say(
                "уведомления в Telegram работают через каскады",
                settings["tgBotEnable"] == true && settings["tgBotProxy"] == xc::TG_PROXY,
                &message,
            );
        }
        if cfg.telegram_proxy.enabled {
            let link = self.fleet.user_detail(&self.name)?.s("telegramProxy");
            s.say(
                "Telegram без VPN — ссылка у тестового пользователя",
                link.starts_with("https://t.me/proxy?") && link.contains("secret=ee"),
                &link,
            );
        }
        let warnings = self.fleet.check_links(None)?.warnings;
        s.say(
            "все подключения подписки работают",
            warnings.is_empty(),
            &warnings.join("; "),
        );
        Ok(())
    }
}

fn main() -> Result<ExitCode> {
    let path = std::env::args().nth(1).map_or_else(
        || Profiles::new(&profiles::base_config()).active_config(),
        PathBuf::from,
    );
    println!("{}", path.display());
    let fleet = Fleet::open(&profiles::resolve(&path), no_log(), ssh::real())?;
    let c = Check {
        name: fleet.cfg.clients.check_email.clone(),
        fleet,
    };
    let before = c.raw()?;
    let mut s = Steps::default();
    let r = c.user(&before, &mut s);
    s.end("пользовательские функции", r);
    let r = c.put_back(&before, &mut s);
    s.end("тестовый пользователь возвращён как был", r);
    let r = c.servers(&mut s);
    s.end("проверка серверов", r);
    println!(
        "\nИТОГ: {}",
        if s.0.is_empty() {
            "всё работает".into()
        } else {
            format!("не прошло: {}", s.0.join(", "))
        }
    );
    Ok(if s.0.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}
