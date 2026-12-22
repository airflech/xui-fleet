//! Subscriptions only for chosen apps (nginx in front of 3x-ui), and the panel settings the page changes one at a time.
use super::{port, public_sub_port, sub_path, Fleet, Master};
use crate::{
    panel::{sleep, Panel},
    provision as pv,
    ssh::Shell,
    util::{no_log, Loose},
};
use anyhow::{bail, Result};
use serde_json::{json, Value};

fn restart(panel: &Panel, settings: &Value) -> Result<()> {
    panel.update_settings(settings)?;
    restart_panel(panel)
}

pub(super) fn restart_panel(panel: &Panel) -> Result<()> {
    panel.restart_panel()?;
    sleep(4.0);
    panel.wait_ready(90).map(drop)
}

fn nz(p: u16) -> Option<u16> {
    (p != 0).then_some(p)
}

impl Fleet {
    /// Without SSH: does 3x-ui sit where the app gate wants it (behind nginx, or on the public port)?
    pub(super) fn sub_gate_drift(&self, s: &Value) -> Option<String> {
        let apps = &self.cfg.clients.allowed_apps;
        let behind = s["subListen"] == "127.0.0.1";
        if !apps.is_empty() && !behind {
            return Some(format!(
                "мастер: подписку будут получать только {} (остальным — сообщение, что приложение не поддерживается)",
                pv::app_names(apps)
            ));
        }
        (apps.is_empty() && behind && self.state.get(&self.cfg.master.name, "sub_gate").b("port"))
            .then(|| "мастер: подписку снова будут получать любые приложения".into())
    }

    /// Put nginx in front of the subscription server when clients.allowed_apps is set, or take it away. The public port and
    /// the links stay the same; 3x-ui moves to 127.0.0.1. Returns what changed, or None.
    pub(super) fn ensure_sub_gate(&self, panel: &Panel, ssh: &dyn Shell) -> Result<Option<String>> {
        let master = &self.cfg.master;
        let clients = &self.cfg.clients;
        let apps = &clients.allowed_apps;
        let mut s = panel.settings()?;
        let gate = self.state.get(&master.name, "sub_gate");
        let behind = s["subListen"] == "127.0.0.1";
        let known = nz(port(&gate["port"]));

        if apps.is_empty() {
            if !gate.b("port") && !behind {
                return Ok(None);
            }
            let public = known.unwrap_or_else(|| public_sub_port(&s));
            pv::remove_sub_gate(ssh)?; // frees the public port first
            if behind {
                s["subListen"] = json!("");
                s["subPort"] = json!(public);
                if !gate.b("port") || s["subURI"] == gate["uri"] {
                    s["subURI"] = json!("");
                }
                restart(panel, &s)?;
            }
            self.state.drop_key(&master.name, "sub_gate")?;
            let msg = format!(
                "мастер: подписку снова получают любые приложения (3x-ui на порту {public})"
            );
            self.say(&msg);
            return Ok(Some(msg));
        }

        let public = known.unwrap_or_else(|| {
            if behind {
                public_sub_port(&s)
            } else {
                nz(port(&s["subPort"])).unwrap_or(2096)
            }
        });
        let facts = pv::sub_gate_facts(ssh, 12096)?;
        // Already behind nginx (e.g. set up from another computer whose state is not here): keep 3x-ui where it is.
        let internal = nz(port(&gate["internal"]))
            .or_else(|| nz(port(&s["subPort"])).filter(|_| behind))
            .unwrap_or(facts.free);
        let tls = self.cfg.tls_for(master);
        let own = tls.own_domain();
        let (cert, key) = (s.s("subCertFile"), s.s("subKeyFile"));
        let host = if s.b("subDomain") {
            s.s("subDomain")
        } else {
            own.unwrap_or(&master.host).to_owned()
        };
        let scheme = if cert.is_empty() || key.is_empty() {
            "http"
        } else {
            "https"
        };
        let uri = format!("{scheme}://{host}:{public}{}", sub_path(&s));
        let ips: Vec<String> = facts.ips.iter().chain([&master.host]).cloned().collect();
        let domains: Vec<String> = own
            .map(|d| {
                std::iter::once(d.to_owned())
                    .chain(tls.reserve_domains.iter().cloned())
                    .collect()
            })
            .unwrap_or_default();
        let conf = pv::sub_gate_conf(&pv::SubGate {
            public_port: public,
            internal_port: internal,
            cert: &cert,
            key: &key,
            apps,
            local_ips: &ips,
            ipv6: facts.ipv6,
            domains: &domains,
            moved_from: self
                .state
                .get(&master.name, "domain_moved_from")
                .as_str()
                .unwrap_or(""),
        });
        let page = pv::unsupported_page(apps, &clients.vpn_name, &clients.support_url);
        let before = s.clone();
        let moving = !behind || port(&s["subPort"]) != internal || s["subURI"] != uri;
        let mut put = || -> Result<bool> {
            let changed = pv::write_sub_gate(ssh, &conf, &page)?;
            if moving {
                s["subListen"] = json!("127.0.0.1");
                s["subPort"] = json!(internal);
                s["subURI"] = json!(uri);
                restart(panel, &s)?; // 3x-ui leaves the public port to nginx
            }
            if (changed || moving) && !pv::reload_nginx_on(ssh, public)? {
                bail!("nginx не занял порт {public}");
            }
            Ok(changed)
        };
        let changed = match put() {
            Ok(changed) => changed,
            Err(e) => {
                // Never leave subscriptions without a listener.
                if moving {
                    // 3x-ui was being moved behind nginx: everything back as it was before this call
                    pv::remove_sub_gate(ssh)?;
                    restart(panel, &before)?;
                } else if pv::reload_nginx_on(ssh, public)? {
                    self.say("⚠ мастер: новая настройка nginx не прошла проверку — работает прежняя, подписка не прерывалась");
                } else {
                    // 3x-ui stays behind nginx and nginx does not answer even with the previous config (write_sub_gate restores
                    // it when a new one is rejected): the subscription server back on the public port.
                    pv::remove_sub_gate(ssh)?;
                    let mut open = before;
                    open["subListen"] = json!("");
                    open["subPort"] = json!(public);
                    restart(panel, &open)?;
                    self.state.drop_key(&master.name, "sub_gate")?;
                    self.say(format!(
                        "⚠ мастер: nginx не отвечает на порту {public} — подписку снова отдаёт сам 3x-ui (без фильтра приложений)"
                    ));
                }
                return Err(e);
            }
        };
        self.state.update(
            &master.name,
            json!({"sub_gate": {"port": public, "internal": internal, "uri": uri, "apps": apps}}),
        )?;
        if !changed && !moving {
            return Ok(None);
        }
        let msg = format!(
            "мастер: подписку получают только {}; остальным приложениям — сообщение, что они не поддерживаются (nginx на порту {public}, 3x-ui на 127.0.0.1:{internal})",
            pv::app_names(apps)
        );
        self.say(&msg);
        Ok(Some(msg))
    }

    /// The gate after a change it depends on (domain, certificate, page texts), when it is on.
    pub(super) fn refresh_sub_gate(&self, m: &Master) -> Result<()> {
        if let Some(ssh) = m
            .ssh()
            .filter(|_| !self.cfg.clients.allowed_apps.is_empty())
        {
            self.ensure_sub_gate(m, ssh)?;
        }
        Ok(())
    }

    /// Apply clients.allowed_apps right away (the page's switch).
    pub fn set_app_gate(&self) -> Result<String> {
        self.backup_before("перед изменением списка приложений для подписки");
        let m = self.master()?;
        let Some(ssh) = m.ssh() else {
            bail!("фильтр приложений ставится на главный сервер по SSH, а он подключён напрямую (api_url)");
        };
        self.ensure_sub_gate(&m, ssh)?; // logs what it changed
        self.reconciler(&m, false, self.log.clone())
            .ensure_subscription_settings()?;
        let apps = &self.cfg.clients.allowed_apps;
        Ok(if apps.is_empty() {
            "Готово: подписку получают любые приложения".into()
        } else {
            format!("Готово: подписку получают только {}, остальные приложения видят сообщение, что они не поддерживаются", pv::app_names(apps))
        })
    }

    /// Set one text setting of the panel. False — it is already so.
    fn put_setting(&self, m: &Master, key: &str, value: &str) -> Result<bool> {
        let mut s = m.settings()?;
        if s.s(key) == value {
            return Ok(false);
        }
        s[key] = json!(value);
        restart(m, &s)?;
        Ok(true)
    }

    /// Put clients.support_url into the panel (the apps' «Support» button) and onto the subscription page.
    pub fn set_support_url(&self) -> Result<String> {
        let url = &self.cfg.clients.support_url;
        self.backup_before("перед изменением ссылки на поддержку");
        let m = self.master()?;
        self.put_setting(&m, "subSupportUrl", url)?;
        self.refresh_sub_gate(&m)?; // the page mentions it too
        Ok(if url.is_empty() {
            self.say("мастер: ссылка на поддержку убрана");
            "Готово: ссылка на поддержку убрана".into()
        } else {
            self.say(format!("мастер: поддержка — {url}"));
            format!("Готово: в Happ появится кнопка «Поддержка» ({url}) после обновления подписки")
        })
    }

    /// Put clients.announce into the panel (the note apps show). An empty one clears it.
    pub fn set_announce(&self) -> Result<String> {
        let text = &self.cfg.clients.announce;
        self.backup_before("перед изменением объявления");
        if !self.put_setting(&self.master()?, "subAnnounce", text)? {
            return Ok("Объявление уже такое".into());
        }
        Ok(if text.is_empty() {
            self.say("мастер: объявление убрано");
            "Готово: объявление убрано".into()
        } else {
            self.say(format!(
                "мастер: объявление в приложениях — {}",
                text.replace('\n', " ")
            ));
            "Готово: пользователи увидят объявление после обновления подписки (приложения обновляют её раз в несколько часов)".into()
        })
    }

    /// Put clients.vpn_name into the panel (the title apps show). An empty name clears it.
    pub fn set_vpn_name(&self) -> Result<String> {
        let name = &self.cfg.clients.vpn_name;
        self.backup_before("перед изменением названия VPN");
        if !self.put_setting(&self.master()?, "subTitle", name)? {
            return Ok("Название уже такое".into());
        }
        Ok(if name.is_empty() {
            self.say("мастер: название VPN убрано");
            "Готово: название убрано, приложения покажут своё".into()
        } else {
            self.say(format!("мастер: название VPN в приложениях — «{name}»"));
            format!("Готово: приложения покажут «{name}» после обновления подписки")
        })
    }

    /// Nothing is printed: for checks in the background.
    #[must_use]
    pub fn quiet(&self) -> Self {
        Self {
            log: no_log(),
            ..self.clone()
        }
    }
}
