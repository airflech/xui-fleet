//! Telegram: the panel's bot, alerts and payment reminders.
use super::{gate::restart_panel, Fleet};
use crate::{
    config::Server,
    geo::display_label,
    panel::sleep,
    util::{cut, today, Loose},
};
use anyhow::{bail, Result};
use jiff::civil::Date;
use regex::Regex;
use serde_json::{json, Value};
use std::sync::LazyLock;

/// The master's local SOCKS entry over the cascades.
const TG_PORT: u16 = 62790;

impl Fleet {
    /// One call of the Telegram Bot API, made on the master through its local SOCKS entry over the cascades — the same way
    /// the panel's bot reaches Telegram (it is blocked from Russia), so a success proves that way works. The token travels
    /// inside the script on stdin (never in a command line on the server).
    pub fn telegram_api(
        &self,
        method: &str,
        params: &[(&str, &str)],
        token: Option<&str>,
    ) -> Result<Value> {
        let saved = self.state.text(&self.cfg.master.name, "tg_token");
        let Some(token) = token.map(str::to_owned).or(saved) else {
            bail!("бот не подключён — нажмите «Подключить бота»")
        };
        let q = |v: String| {
            format!(
                "\"{}\"",
                v.replace('\\', "\\\\")
                    .replace('"', "\\\"")
                    .replace('\n', "\\n")
            )
        };
        let mut conf = vec![format!(
            "url = {}",
            q(format!("https://api.telegram.org/bot{token}/{method}"))
        )];
        conf.extend(
            params
                .iter()
                .map(|(k, v)| format!("data-urlencode = {}", q(format!("{k}={v}")))),
        );
        let script = format!(
            "curl -sS -m 25 --socks5-hostname 127.0.0.1:{TG_PORT} -K - <<'XFTG'\n{}\nXFTG\n",
            conf.join("\n")
        );
        let res = self.ssh(&self.cfg.master)?.exec(&script, 60)?;
        let Ok(body) = serde_json::from_str::<Value>(&res.out) else {
            let why = res
                .err
                .trim()
                .lines()
                .last()
                .map_or(String::new(), |l| format!(" ({l})"));
            bail!("Telegram не ответил через каскады главного сервера{why} — проверьте, что каскады работают");
        };
        if !body.b("ok") {
            let (desc, code) = (body.s("description"), body.i("error_code"));
            if code == 401 || desc.contains("Unauthorized") {
                bail!("Telegram не принял токен — скопируйте его из @BotFather ещё раз целиком");
            }
            if desc.contains("chat not found") || desc.contains("bot was blocked") || code == 403 {
                bail!("бот не может написать в этот чат — откройте бота в Telegram и нажмите «Старт», проверьте Telegram ID");
            }
            bail!(
                "Telegram: {}",
                if desc.is_empty() {
                    "ошибка"
                } else {
                    &desc
                }
            );
        }
        Ok(body["result"].clone())
    }

    /// Step 1 of the alerts: the way out to Telegram on the master, the token checked there, then handed to the panel's bot.
    /// Who gets the alerts (the Telegram ID) is step 2 — the bot itself tells it with /id.
    pub fn connect_telegram(&self, token: &str) -> Result<String> {
        static TOKEN: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^\d{5,15}:[A-Za-z0-9_-]{30,60}$").expect("regex"));
        let token = token.trim();
        if !TOKEN.is_match(token) {
            bail!("это не похоже на токен бота: он выглядит как 1234567890:AAH… — скопируйте из @BotFather целиком");
        }
        self.say("Готовлю на главном сервере выход в Telegram через каскады (Telegram заблокирован из России)…");
        self.apply(None, false, false)?;
        sleep(3.0);
        let mut attempt = 0;
        let me = loop {
            // the cascade exits are measured right after Xray starts
            match self.telegram_api("getMe", &[], Some(token)) {
                Ok(me) => break me,
                Err(e)
                    if e.to_string().contains("токен")
                        || crate::ssh::is_ssh_error(&e)
                        || attempt == 3 =>
                {
                    return Err(e)
                }
                Err(_) => sleep(5.0),
            }
            attempt += 1;
        };
        let name = me.s("username");
        self.say(format!(
            "Токен подходит: бот @{name}. Передаю его панели главного сервера…"
        ));
        {
            let m = self.master()?;
            let mut s = m.settings()?;
            s["tgBotToken"] = json!(token);
            s["tgBotEnable"] = json!(true);
            m.update_settings(&s)?;
            restart_panel(&m)?;
        }
        self.state.update(
            &self.cfg.master.name,
            json!({"tg_token": token, "tg_bot": name}),
        )?;
        if self.cfg.notify.telegram.chat_id.is_empty() {
            return Ok(format!("Готово: бот @{name} подключён. Откройте его в Telegram, отправьте /id и вставьте число в окне уведомлений"));
        }
        self.telegram_test()?;
        Ok(format!(
            "Готово: бот @{name} подключён, проверочное сообщение отправлено"
        ))
    }

    /// A message to every recipient of the alerts.
    fn broadcast(&self, text: &str) -> Result<()> {
        for chat in self.cfg.notify.telegram.chat_id.split(',') {
            let (id, topic) = chat.split_once(':').unwrap_or((chat, ""));
            let mut params = vec![("chat_id", id), ("text", text)];
            if !topic.is_empty() {
                params.push(("message_thread_id", topic));
            }
            self.telegram_api("sendMessage", &params, None)?;
        }
        Ok(())
    }

    pub fn telegram_test(&self) -> Result<String> {
        let tg = &self.cfg.notify.telegram;
        if tg.chat_id.is_empty() {
            bail!("не указан Telegram ID — кому писать");
        }
        self.broadcast(&format!(
            "✅ xui-fleet: уведомления работают. Сюда придут сообщения о сбоях серверов{}, а также отчёт {}",
            if tg.events.iter().any(|e| e == "cascades") { " и каскадов" } else { "" },
            if tg.report == "daily" { "каждое утро." } else { "раз в неделю." }
        ))?;
        let bot = self
            .state
            .text(&self.cfg.master.name, "tg_bot")
            .unwrap_or_else(|| "бот".into());
        Ok(format!(
            "Проверочное сообщение от @{bot} отправлено — посмотрите в Telegram"
        ))
    }

    /// A message from the app itself to the Telegram recipients of the master's bot (when it is connected and switched on).
    /// False when there is nowhere to send it; a refusal of Telegram is an error.
    pub fn notify_admin(&self, text: &str) -> Result<bool> {
        let tg = &self.cfg.notify.telegram;
        if !tg.enabled
            || tg.chat_id.is_empty()
            || self.state.text(&self.cfg.master.name, "tg_token").is_none()
        {
            return Ok(false);
        }
        self.broadcast(text)?;
        Ok(true)
    }

    /// Servers whose rent ends within a week (or has ended), soonest first: (server, days left).
    pub fn billing_due(&self, today: Date) -> Vec<(&dyn Server, i64)> {
        let due = self
            .cfg
            .servers()
            .into_iter()
            .filter_map(|s| Some((s, s.billing()?.days_left_from(today))));
        let mut due: Vec<_> = due.filter(|x| x.1 <= 7).collect();
        due.sort_by_key(|x| x.1);
        due
    }

    /// Once a day: a Telegram message about each server 7, 3 and 1 days before its rent ends, on the day, and every day after
    /// it. Returns what was sent (nothing when Telegram is not connected — the page shows it anyway).
    pub fn billing_reminders(&self, day: Option<Date>) -> Result<Vec<String>> {
        let day = day.unwrap_or_else(today);
        let mut sent = vec![];
        for (server, days) in self.billing_due(day) {
            let name = server.name();
            let Some(b) = server.billing() else { continue };
            if (days > 0 && ![7, 3, 1].contains(&days))
                || self.state.get(name, "billing_reminded") == day.to_string()
            {
                continue;
            }
            let (label, flag) = match self.cfg.nodes.iter().find(|n| n.name == name) {
                Some(n) => (n.label.as_deref(), n.flag.as_deref()),
                None => (
                    Some(self.cfg.master.label.as_str()),
                    self.cfg.master.flag.as_deref(),
                ),
            };
            let label = display_label(
                name,
                label,
                flag,
                self.state.text(name, "country").as_deref(),
            );
            let when = b
                .paid_until
                .parse::<Date>()?
                .strftime("%d.%m.%Y")
                .to_string();
            let mut text = match days {
                0 => format!("💳 Сегодня последний день оплаты сервера {label}"),
                d if d < 0 => format!("⛔ Сервер {label} не оплачен: срок кончился {when}"),
                d => {
                    let word = if d == 1 {
                        "день"
                    } else if d < 5 {
                        "дня"
                    } else {
                        "дней"
                    };
                    format!("💳 Через {d} {word} кончается оплата сервера {label} — до {when}")
                }
            };
            if !b.note.is_empty() {
                text += &format!(" ({})", b.note);
            }
            text +=
                ". После оплаты отметьте в xui-fleet: ⋯ сервера → «Оплата сервера» → «Оплачено».";
            self.state
                .update(name, json!({"billing_reminded": day.to_string()}))?; // first: Telegram down — not every minute
            if self.notify_admin(&text)? {
                sent.push(text);
            }
        }
        Ok(sent)
    }
}

/// For the page: an error text of a sane length.
pub(super) fn trimmed(e: &anyhow::Error, n: usize) -> String {
    cut(&format!("{e:#}"), n)
}
