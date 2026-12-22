//! Subscription domains of the master, main and reserve.
use super::{public_sub_port, sub_path, with_reserves, Fleet};
use crate::{
    config::{self, Server},
    panel::sleep,
    provision::{self as pv, CertFiles},
    ssh::Shell,
    util::Loose,
};
use anyhow::{bail, Result};
use regex::Regex;
use serde_json::json;
use std::sync::LazyLock;

fn join_or(list: &[String], empty: &str) -> String {
    if list.is_empty() {
        empty.into()
    } else {
        list.join(", ")
    }
}

impl Fleet {
    fn check_domain(&self, ssh: &dyn Shell, domain: &str) -> Result<String> {
        static NAME: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$").expect("regex")
        });
        let domain = domain
            .trim()
            .to_lowercase()
            .trim_end_matches('.')
            .to_owned();
        if !NAME.is_match(&domain) {
            bail!("«{domain}» не похоже на домен");
        }
        let host = &self.cfg.master.host;
        let ips = pv::resolve_public(ssh, &domain)?;
        if ips != [host.clone()] {
            bail!(
                "{domain} сейчас указывает на {}, а должен на {host}. Добавьте у регистратора A-запись {domain} → {host}; обновление расходится до часа.",
                join_or(&ips, "ничего")
            );
        }
        Ok(domain)
    }

    /// One Let's Encrypt certificate for the main and every reserve domain that resolves here.
    fn master_cert(&self, ssh: &dyn Shell, main: &str, reserves: &[String]) -> Result<CertFiles> {
        let m = &self.cfg.master;
        let mut ok = vec![];
        for d in reserves.iter().filter(|d| *d != main) {
            if pv::resolve_public(ssh, d)? == [m.host.clone()] {
                ok.push(d.clone());
            } else {
                self.say(format!(
                    "⚠ {d} не указывает на {} — в сертификат не включаю",
                    m.host
                ));
            }
        }
        let names = with_reserves(main, &ok);
        self.say(format!("сертификат Let's Encrypt для {}", names.join(", ")));
        let cert = pv::issue_domain_cert(
            ssh,
            main,
            self.cfg.tls_for(m).email.as_deref().unwrap_or(""),
            &ok,
        )?;
        if pv::ensure_site(ssh, &names, Some((main, Some(m.decoy_port))), "")? {
            self.say(format!(
                "мастер: сайт-заглушка для {} (nginx, 127.0.0.1:{})",
                names.join(", "),
                m.decoy_port
            ));
        }
        Ok(cert)
    }

    /// HTTP code of a real subscription fetched on each domain (from the master itself).
    fn sub_answers(&self, domains: &[&str]) -> Result<Vec<String>> {
        let m = self.master()?;
        let s = m.settings()?;
        let clients = m.clients()?;
        let sample = clients
            .iter()
            .find(|c| c.b("subId") && c["email"] != self.cfg.clients.bridge_email)
            .map_or(String::new(), |c| c.s("subId"));
        let (port, path) = (public_sub_port(&s), sub_path(&s));
        let ssh = self.ssh(&self.cfg.master)?;
        let ask = |d: &&str| {
            let out = ssh.ask(&format!(
                "curl -s -o /dev/null -w '%{{http_code}}' -m 15 --resolve {d}:{port}:127.0.0.1 https://{d}:{port}{path}{sample}"
            ))?;
            Ok(out.trim().to_owned())
        };
        domains.iter().map(ask).collect()
    }

    /// Serve subscriptions on `domain` with a Let's Encrypt cert once its DNS points at the master.
    ///
    /// Switching to a reserve domain works the same way: the previous main domain becomes a reserve.
    pub fn set_sub_domain(&mut self, domain: &str) -> Result<String> {
        let name = self.cfg.master.name.clone();
        let tls = self.cfg.tls_for(&self.cfg.master);
        let old = if tls.mode == "domain" {
            tls.domain.clone().filter(|d| !d.is_empty())
        } else {
            None
        };
        self.backup_before(&format!("перед сменой домена на {domain}"));
        let (domain, reserves, cert) = {
            let ssh = self.ssh(&self.cfg.master)?;
            let domain = self.check_domain(&*ssh, domain)?;
            let reserves: Vec<String> = tls
                .reserve_domains
                .iter()
                .chain(&old)
                .filter(|d| !d.is_empty() && **d != domain)
                .cloned()
                .collect();
            self.say(format!("DNS: {domain} → {}", self.cfg.master.host));
            let cert = self.master_cert(&*ssh, &domain, &reserves)?;
            (domain, reserves, cert)
        };
        let (path, port) = {
            let m = self.master()?;
            let mut s = m.settings()?;
            // The panel itself too, so its link can use the domain instead of the IP.
            let want = [
                ("subCertFile", &cert.cert),
                ("subKeyFile", &cert.key),
                ("webCertFile", &cert.cert),
                ("webKeyFile", &cert.key),
            ];
            if want.iter().any(|(k, v)| s[*k] != **v) {
                for (k, v) in want {
                    s[k] = json!(v);
                }
                m.update_settings(&s)?;
                m.restart_panel()?;
                sleep(5.0);
                m.wait_ready(90)?;
                self.say("мастер: подписки и панель теперь работают с сертификатом домена");
            }
            (sub_path(&s), public_sub_port(&s))
        };
        config::set_master_domain(&self.config_path, &domain, Some(&reserves))?;
        self.reload()?;
        let old = old.filter(|o| *o != domain);
        if let Some(old) = &old {
            // Apps that still reach the old domain are told the new address (new-url, see sub_gate_conf).
            self.state
                .update(&name, json!({"domain_moved_from": old}))?;
        }
        if !self.cfg.clients.allowed_apps.is_empty() {
            self.refresh_sub_gate(&self.master()?)?; // nginx in front of the subscriptions: the new certificate and address
        }
        if tls.address_mode != self.cfg.tls_for(&self.cfg.master).address_mode {
            self.say(format!(
                "адреса подключений через главный сервер: теперь основной домен {domain} — режим «только резервный» снят, иначе ссылки вели бы на прежний домен"
            ));
        }
        let code = self.sub_answers(&[&domain])?.remove(0);
        if code != "200" {
            bail!(
                "сертификат выпущен, но подписка по https://{domain}:{port}{path}… ответила {}",
                if code.is_empty() {
                    "ошибкой"
                } else {
                    &code
                }
            );
        }
        // Entries via RU carry the domain too (address and Reality SNI).
        self.apply(None, false, false)?;
        if let Some(old) = old {
            self.say(format!("«{old}» оставлен резервным доменом: старые ссылки продолжают открываться, пока он не заблокирован"));
        }
        Ok(format!("Готово: подписки работают по https://{domain}:{port}{path}<subId> с проверенным сертификатом"))
    }

    /// Add a reserve domain to the master (same certificate), or remove all reserves with an empty value.
    pub fn set_reserve_domain(&mut self, domain: &str) -> Result<String> {
        let tls = self.cfg.tls_for(&self.cfg.master);
        let Some(main) = tls.own_domain().map(str::to_owned) else {
            bail!("сначала задайте основной домен подписки")
        };
        self.backup_before("перед изменением резервного домена");
        let reserve = {
            let ssh = self.ssh(&self.cfg.master)?;
            let reserve = if domain.trim().is_empty() {
                None
            } else {
                Some(self.check_domain(&*ssh, domain)?)
            };
            if reserve.as_ref() == Some(&main) {
                bail!("это уже основной домен");
            }
            self.master_cert(&*ssh, &main, reserve.as_slice())?;
            reserve
        };
        config::set_master_domain(&self.config_path, &main, Some(reserve.as_slice()))?;
        self.reload()?;
        if !self.cfg.clients.allowed_apps.is_empty() {
            self.refresh_sub_gate(&self.master()?)?; // the personal fallback addresses follow the new set of domains
        }
        let Some(reserve) = reserve else {
            if tls.address_mode != "main" {
                // the hosts of the removed domain still carry the links: back to the main domain right away
                self.say(format!(
                    "адреса подключений через главный сервер: снова основной домен {main}"
                ));
                self.apply(None, false, false)?;
            }
            return Ok("Резервный домен убран".into());
        };
        let both = [main.as_str(), reserve.as_str()];
        let answers = self.sub_answers(&both)?;
        let bad: Vec<String> = both
            .iter()
            .zip(&answers)
            .filter(|(_, c)| *c != "200")
            .map(|(d, c)| format!("{d} → {}", if c.is_empty() { "ошибка" } else { c }))
            .collect();
        if !bad.is_empty() {
            bail!(
                "сертификат выпущен, но подписка не открывается: {}",
                bad.join(", ")
            );
        }
        self.say(format!(
            "✅ подписки открываются по обоим доменам: {main} и {reserve}"
        ));
        Ok(format!(
            "Готово: резервный домен {reserve}. Если {main} заблокируют — «Перейти на {reserve}»"
        ))
    }

    /// The address a server's panel opens at: the master's shares the domain cert once one is set up; nodes keep their IP.
    pub(super) fn panel_url(&self, server: &dyn Server) -> Option<String> {
        let st = self.state.server(server.name());
        let tls = self.cfg.tls_for(server);
        let host = tls
            .domain()
            .filter(|_| server.is_master())
            .unwrap_or(server.host());
        st.b("panel_port").then(|| {
            format!(
                "{}://{host}:{}{}",
                st.s("scheme"),
                st.i("panel_port"),
                st.s("base_path")
            )
        })
    }
}
