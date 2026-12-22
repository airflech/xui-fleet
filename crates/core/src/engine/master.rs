//! Moving the master, importing an old server, removing servers.
use super::{port, short, telegram::trimmed, warp::register, Fleet, Master};
use crate::{
    backup,
    config::{self, Server, SshConfig, TlsConfig},
    migrate as mg, provision as pv,
    reconcile::{flatten_nodes, Report},
    ssh::{Shell, Target},
    util::{squeeze, truthy, Loose},
    xrayconf as xc,
};
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    path::Path,
};

/// How a network is taken down.
#[derive(Debug, Clone, Copy, Default)]
pub struct RemoveMaster {
    /// Uninstall 3x-ui and everything xui-fleet put on the master (and on the nodes).
    pub purge: bool,
    pub purge_nodes: bool,
    /// The copy kept by sync on the master goes too.
    pub sync_data: bool,
    pub without_backup: bool,
}

impl Fleet {
    /// Move clients and inbounds of a 3x-ui backup onto the master and `node_name`.
    pub fn import_backup(
        &self,
        path: &Path,
        node_name: &str,
        label: Option<&str>,
        dry_run: bool,
    ) -> Result<(Vec<String>, Vec<String>)> {
        let backup = mg::read_backup(path)?;
        if !dry_run {
            let file = path.file_name().unwrap_or_default().to_string_lossy();
            self.auto_backup(0.0, &format!("перед импортом бэкапа {file} на {node_name}"));
        }
        let node = self.cfg.node(node_name)?;
        let local = backup.local_inbounds().len();
        self.say(format!(
            "бэкап: {} клиент(ов), {local} подключений сервера, {} — на его старых нодах (заменятся каскадом)",
            backup.clients.len(),
            backup.inbounds.len() - local
        ));
        let result = {
            let m = self.master()?;
            let id = m
                .nodes()?
                .iter()
                .find(|n| n["name"] == node_name)
                .map(|n| n.i("id"));
            let node_id = id.with_context(|| {
                format!("нода {node_name} ещё не зарегистрирована на мастере — сначала «Применить»")
            })?;
            let ssh = self.ssh(node)?;
            let label = label
                .filter(|l| !l.is_empty())
                .or(node.label.as_deref())
                .unwrap_or("");
            let mut imp = mg::Importer {
                panel: &m,
                backup: &backup,
                node: node_name,
                target: mg::NodeTarget {
                    node_id,
                    host: node.host.clone(),
                    facts: pv::node_facts(&*ssh)?,
                },
                label: label.to_owned(),
                dry: dry_run,
                log: self.log.clone(),
                result: mg::ImportResult::default(),
            };
            let mapping = imp.ensure_inbounds()?;
            let live: HashMap<String, i64> = m
                .inbounds()?
                .iter()
                .map(|i| (i.s("tag"), i.i("id")))
                .collect();
            let cascade: Vec<i64> = ["cascade", "direct"]
                .iter()
                .filter_map(|k| live.get(&xc::tag(k, node_name)).copied())
                .collect();
            imp.ensure_clients(&mapping, &cascade)?;
            self.import_warp(&mut imp, &*ssh, node_name)?;
            imp.ensure_sub_path()?;
            imp.result
        };
        let (mut changes, mut warnings) = (result.changes, result.warnings);
        if !dry_run {
            let report = self.apply(Some(&HashSet::from([node_name.to_owned()])), false, false)?;
            changes.extend(report.changes);
            warnings.extend(report.warnings);
        }
        Ok((changes, warnings))
    }

    fn import_warp(&self, imp: &mut mg::Importer, ssh: &dyn Shell, node_name: &str) -> Result<()> {
        let tags = imp.backup.warp_tags();
        let Some(old) = imp.backup.warp_outbound().filter(|_| !tags.is_empty()) else {
            return Ok(());
        };
        self.with_node_panel(node_name, ssh, |panel| {
            let template = panel.xray_template()?;
            let current = template.arr("outbounds").iter().find(|o| o["tag"] == "warp");
            let registered = truthy(&panel.post("/xray/warp/data")?);
            let own = current.filter(|c| registered && c["settings"]["secretKey"] != old["settings"]["secretKey"]);
            let warp = if let Some(w) = own {
                w.clone() // already has its own WARP identity from an earlier run
            } else {
                let w = register(panel, old)?;
                self.say(format!("{node_name}: зарегистрировал для сервера собственный WARP (старый занят прежним сервером)"));
                w
            };
            let merged = mg::merge_warp(&template, &warp, &tags.iter().cloned().collect(), "");
            if merged != template {
                imp.change(format!("{node_name}: WARP как на старом сервере для {}", tags.join(", ")), |_| {
                    panel.save_xray_template(&merged)?;
                    panel.restart_xray()
                })?;
            }
            Ok(())
        })
    }

    /// Move the master's 3x-ui to another server from a backup (when the old one is blocked or dead).
    pub fn migrate_master(
        &mut self,
        new_host: &str,
        ssh: &Value,
        password: Option<&str>,
        backup_file: Option<&str>,
    ) -> Result<Report> {
        let master = self.cfg.master.clone();
        if new_host == master.host {
            bail!("новый адрес совпадает с текущим");
        }
        let path = if let Some(f) = backup_file.filter(|f| !f.is_empty()) {
            self.backup_dir()
                .join(Path::new(f).file_name().context("бэкап не найден")?)
        } else {
            self.say("пробую сделать свежий бэкап со старого сервера…");
            match self.backup_master("перед переносом") {
                Ok(b) => b.path,
                Err(e) => {
                    let Some(last) = self.backups().into_iter().next() else {
                        bail!("старый сервер недоступен ({e:#}), а сохранённых бэкапов нет");
                    };
                    self.say(format!(
                        "старый сервер недоступен — беру последний бэкап {}",
                        last.file()
                    ));
                    last.path
                }
            }
        };
        let bundle = backup::read_bundle(&path)?;
        let c = backup::db_summary(&bundle.db)?;
        if bundle
            .files
            .get("/etc/default/x-ui")
            .is_some_and(|b| String::from_utf8_lossy(b).contains("XUI_DB_TYPE=postgres"))
        {
            bail!("перенос поддерживается только для SQLite-панели");
        }
        let file = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        self.say(format!(
            "бэкап {file}: подключений {}, клиентов {}, нод {}",
            c.inbounds, c.clients, c.nodes
        ));

        let temp = format!("{}-new", master.name);
        self.state.forget(&temp)?;
        let given = |v: String| (!v.is_empty()).then_some(v);
        let password = password.filter(|p| !p.is_empty()).map(str::to_owned);
        let ssh_port = Some(port(&ssh["port"])).filter(|p| *p != 0).unwrap_or(22);
        let access = SshConfig {
            user: given(ssh.s("user")).or(Some("root".into())),
            port: Some(ssh_port),
            key: given(ssh.s("key")),
            password: password.clone(),
            ..SshConfig::default()
        };
        let target = Target {
            name: temp.clone(),
            host: new_host.to_owned(),
            cfg: access.clone(),
            state: self.state.clone(),
            jump: None,
            note: None,
        };
        let new_state = {
            let new = (self.connect)(&target)?;
            self.restore_master(&*new, &master, new_host, &bundle)?
        };
        let mut old = self.state.server(&master.name);
        if let Some(m) = old.as_object_mut() {
            m.shift_remove("ssh_password");
            m.insert("host".into(), json!(master.host));
        }
        self.state
            .update(&format!("{}-previous", master.name), old)?;
        self.state.forget(&master.name)?;
        self.state.update(&master.name, new_state)?;
        self.state.update(
            &master.name,
            json!({"ssh_host_key": self.state.get(&temp, "ssh_host_key"), "cert_pin": ""}),
        )?;
        if let Some(p) = password {
            self.state
                .update(&master.name, json!({"ssh_password": p}))?;
        }
        self.state.forget(&temp)?;
        let mut entry = json!({"user": access.user, "port": ssh_port});
        if let Some(k) = &access.key {
            entry["key"] = json!(k);
        }
        config::set_master_host(&self.config_path, new_host, entry)?;
        self.reload()?;
        self.say(format!(
            "главный сервер теперь {new_host}; привожу ноды и каскады в порядок"
        ));
        let mut report = self.apply(None, false, false)?;
        let tls = self.cfg.tls_for(&self.cfg.master);
        if let Some(domain) = tls.domain() {
            let ips = pv::resolve_public(&*self.ssh(&self.cfg.master)?, domain)?;
            if ips != [new_host] {
                let now = if ips.is_empty() {
                    "нет записи".into()
                } else {
                    ips.join(", ")
                };
                report.warnings.insert(
                    0,
                    format!(
                        "Перенаправьте домен {domain} на {new_host} (A-запись у регистратора, сейчас {now}). Пока DNS не обновится, пользователи \
                         ходят на старый сервер. После обновления нажмите «Домен подписки», чтобы новый сервер сам продлевал сертификат."
                    ),
                );
            }
        }
        Ok(report)
    }

    /// 3x-ui on the new server with the database of the old one. Returns how to reach its panel (for the state).
    fn restore_master(
        &self,
        new: &dyn Shell,
        master: &config::MasterConfig,
        host: &str,
        bundle: &backup::Bundle,
    ) -> Result<Value> {
        let facts = pv::facts(new)?;
        if facts.get("init").map(String::as_str) != Some("systemd") {
            bail!("на новом сервере нужен Linux с systemd");
        }
        if facts.get("xui").is_none_or(String::is_empty) {
            let version = &self.cfg.panel.version;
            self.say(format!("новый сервер: устанавливаю 3x-ui {version}"));
            let stub = config::MasterConfig {
                host: host.to_owned(),
                panel_port: None,
                ..master.clone()
            };
            pv::install(
                new,
                version,
                &stub,
                &TlsConfig {
                    mode: "none".into(),
                    ..self.cfg.tls_for(master)
                },
            )?;
        }
        self.say("новый сервер: восстанавливаю базу 3x-ui и файлы из бэкапа");
        new.run("systemctl stop x-ui; rm -f /etc/x-ui/x-ui.db-wal /etc/x-ui/x-ui.db-shm")?;
        let db = std::iter::once(("/etc/x-ui/x-ui.db", bundle.db.as_slice()));
        new.run(&backup::upload_script(db.chain(
            bundle.files.iter().map(|(k, v)| (k.as_str(), v.as_slice())),
        )))?;
        new.run("systemctl start x-ui")?;
        let (panel_port, base) = pv::settings(new)?;
        let scheme = if pv::cert_path(new)?.is_empty() {
            "http"
        } else {
            "https"
        };
        let token = pv::mint_token(new, pv::MASTER_TOKEN, "admin")?;
        if !pv::wait_token(
            new,
            &format!("{scheme}://127.0.0.1:{panel_port}{base}"),
            &token,
        )? {
            bail!("панель на новом сервере не запустилась — смотрите `journalctl -u x-ui` на нём");
        }
        let sub = new.ask(&format!(
            "{}{} setting -show true 2>/dev/null | sed -n 's/^subPort: //p'",
            pv::ENV,
            pv::XUI
        ))?;
        let gate = port(&self.state.get(&master.name, "sub_gate")["port"]); // nginx's, behind the app gate
        for p in [panel_port, sub.trim().parse().unwrap_or(2096), 80, gate]
            .into_iter()
            .filter(|p| *p != 0)
        {
            pv::open_port(new, p, "tcp")?;
        }
        Ok(
            json!({"api_token": token, "scheme": scheme, "panel_port": panel_port, "base_path": base}),
        )
    }

    /// Hide a node's non-service inbounds from subscriptions; they keep working for cached configs.
    ///
    /// `keep` maps tags that must stay visible to their new remark ("" keeps the current one).
    pub fn hide_legacy(&self, node_name: &str, keep: &HashMap<String, String>) -> Result<Report> {
        let mut report = Report::default();
        self.auto_backup(
            0.0,
            &format!("перед скрытием старых подключений {node_name}"),
        );
        let m = self.master()?;
        let id = m
            .nodes()?
            .iter()
            .find(|n| n["name"] == node_name)
            .map(|n| n.i("id"));
        let id = id.with_context(|| format!("нода {node_name} не зарегистрирована на мастере"))?;
        for inbound in m
            .inbounds()?
            .iter()
            .filter(|i| i.i("nodeId") == id && !i.s("tag").starts_with(xc::PREFIX))
        {
            let name = keep.get(&inbound.s("tag"));
            let was = inbound.s("remark");
            let remark = name
                .filter(|r| !r.is_empty())
                .cloned()
                .unwrap_or_else(|| was.clone());
            if inbound.b("excludeFromSub") == name.is_none() && was == remark {
                continue;
            }
            let mut updated = inbound.clone();
            if let Some(u) = updated.as_object_mut() {
                u.retain(|k, _| {
                    ![
                        "clientStats",
                        "up",
                        "down",
                        "fallbackParent",
                        "originNodeGuid",
                    ]
                    .contains(&k.as_str())
                });
            }
            updated["excludeFromSub"] = json!(name.is_none());
            updated["remark"] = json!(remark);
            if name.is_some_and(|r| !r.is_empty()) {
                updated["subSortIndex"] = json!(4001); // after the unified set
            }
            let msg = if name.is_some() {
                format!("{node_name}: «{remark}» остаётся в подписке")
            } else {
                format!("{node_name}: «{was}» скрыт из подписки (работает у тех, кто не обновился)")
            };
            self.say(&msg);
            report.changes.push(msg);
            m.update_inbound(inbound.i("id"), &updated)?;
        }
        Ok(report)
    }

    // ---- removal --------------------------------------------------------
    /// Take a node out of the network. `purge`: also remove 3x-ui and everything xui-fleet put on it.
    pub fn remove_node(&self, name: &str, purge: bool) -> Result<Report> {
        let node = self.cfg.node(name)?;
        self.auto_backup(0.0, &format!("перед удалением сервера {name}"));
        let (mut report, ports) = {
            let m = self.open_master(false, 30)?;
            let ports = if purge {
                self.server_ports(&m, name)?
            } else {
                vec![]
            };
            let mut rec = self.reconciler(&m, false, self.log.clone());
            rec.remove_node(name)?;
            (rec.report, ports)
        };
        if purge {
            self.purge(node, &ports, &mut report, false);
        }
        self.state.forget(name)?;
        Ok(report)
    }

    /// Does the master panel answer? Asked before deleting the master: without it there is no backup.
    pub fn master_probe(&self) -> Value {
        let error = self
            .open_master(false, 15)
            .err()
            .map_or(String::new(), |e| short(&e));
        json!({"alive": error.is_empty(), "error": error, "lastBackup": self.backups().first().map(|b| b.created)})
    }

    /// Take down the whole network of this profile. The master's backup is made first (it holds every user), so the network
    /// can be brought back with «Перенос главного сервера». When no backup can be made, nothing is touched unless the user
    /// agreed to go on without one.
    pub fn remove_master(&self, how: RemoveMaster) -> Result<Report> {
        let mut report = Report::default();
        // a short check first: the panel may be long gone, and waiting 90 s for it twice looks like a hang
        self.say("проверяю, отвечает ли главная панель…");
        let nodes = self
            .cfg
            .nodes
            .iter()
            .filter(|_| how.purge_nodes)
            .map(|n| n as &dyn Server);
        let asked = self.open_master(false, 15).and_then(|m| {
            let all = nodes.clone().chain([&self.cfg.master as &dyn Server]);
            all.map(|s| Ok((s.name().to_owned(), self.server_ports(&m, s.name())?)))
                .collect::<Result<HashMap<_, _>>>()
        });
        let (ports, problem) = match asked {
            Err(e) => (
                HashMap::new(),
                Some(format!("главная панель не отвечает ({})", short(&e))),
            ),
            Ok(p) => (
                p,
                self.backup_master("перед удалением главного сервера")
                    .err()
                    .map(|e| format!("бэкап не удался ({})", short(&e))),
            ),
        };
        if let Some(problem) = problem {
            if !how.without_backup {
                bail!("{problem} — без бэкапа ничего не удаляю. Подтвердите удаление без бэкапа или сначала верните панель.");
            }
            let what = if how.purge {
                "; на сервере — по SSH то, что известно из настроек"
            } else {
                ""
            };
            self.say(format!(
                "⚠ {problem} — удаляю без бэкапа, как вы подтвердили{what}"
            ));
        }
        if !how.purge {
            self.say("серверы не меняются: 3x-ui на них продолжает работать, пользователи — подключаться");
            return Ok(report);
        }
        let of = |name: &str| ports.get(name).cloned().unwrap_or_default();
        for node in nodes {
            self.purge(node, &of(node.name()), &mut report, false);
        }
        self.purge(
            &self.cfg.master,
            &of(&self.cfg.master.name),
            &mut report,
            how.sync_data,
        );
        Ok(report)
    }

    /// Ports opened for xui-fleet's connections hosted on this server, plus its panel port.
    fn server_ports(&self, m: &Master, name: &str) -> Result<Vec<u16>> {
        // the master's own entries carry no nodeId (or 0)
        let id = if name == self.cfg.master.name {
            0
        } else {
            flatten_nodes(&m.nodes()?)
                .iter()
                .find(|n| n["name"] == name)
                .map_or(-1, |n| n.i("id"))
        };
        let ours = |i: &&Value| i.s("tag").starts_with(xc::PREFIX) && i.i("nodeId") == id;
        let mut ports: Vec<u16> = m
            .inbounds()?
            .iter()
            .filter(ours)
            .map(|i| port(&i["port"]))
            .collect();
        ports.push(port(&self.state.get(name, "panel_port")));
        ports.retain(|p| *p != 0);
        Ok(ports)
    }

    /// Uninstall on one server; a failure is reported, never stops the rest.
    fn purge(&self, server: &dyn Server, ports: &[u16], report: &mut Report, sync_data: bool) {
        let name = server.name();
        let tls = self.cfg.tls_for(server);
        let mut domains: Vec<String> = tls
            .domain()
            .map(str::to_owned)
            .into_iter()
            .chain(tls.reserve_domains.clone())
            .collect();
        if tls.mode == "ip" && pv::is_ip(server.host()) {
            domains.push(server.host().to_owned()); // the installer's Let's Encrypt certificate for the IP, renewed by acme.sh
        }
        let ssh = match self.ssh(server) {
            Ok(s) => s,
            Err(e) => {
                return report.warnings.push(format!(
                    "{name}: не удалось подключиться по SSH ({e:#}) — 3x-ui на сервере остался"
                ))
            }
        };
        self.say(format!("{name}: удаляю 3x-ui и всё, что ставил xui-fleet"));
        match pv::uninstall(
            &*ssh,
            ports,
            &domains,
            self.cfg.ssh_for(server).port(),
            sync_data,
        ) {
            Ok(lines) => {
                for line in lines {
                    self.say(format!("{name}: {line}"));
                }
                report
                    .changes
                    .push(format!("{name}: 3x-ui удалён с сервера"));
            }
            Err(e) => report
                .warnings
                .push(format!("{name}: удаление 3x-ui не завершено: {e:#}")),
        }
    }

    // ---- panels ---------------------------------------------------------
    /// Link, login and password of every 3x-ui panel, read from each server and checked live.
    pub fn panels(&self) -> Vec<Value> {
        let labels = crate::geo::display_labels(&self.cfg.nodes, &self.countries());
        let mut names = vec![(
            self.cfg.master.name.clone(),
            "Главная панель (RU)".to_owned(),
        )];
        names.extend(
            self.cfg
                .nodes
                .iter()
                .filter(|n| n.enabled)
                .map(|n| (n.name.clone(), format!("Нода {}", labels[&n.name]))),
        );
        let row = |me: &Self, (name, title): &(String, String), error: &str| {
            let url = me.cfg.server(name).and_then(|s| me.panel_url(s));
            json!({"name": name, "title": title, "url": url, "username": null, "password": null, "valid": false,
                   "selfSigned": me.state.get(name, "cert_pin").as_str().is_some_and(|p| !p.is_empty()), "error": error})
        };
        let me = self.clone();
        let one = move |item: (String, String)| {
            let st = me.state.server(&item.0);
            let mut out = row(&me, &item, "");
            let Some(server) = me.cfg.server(&item.0).filter(|_| st.b("panel_port")) else {
                out["error"] = json!("сервер ещё не настроен");
                return out;
            };
            match me.ssh(server).and_then(|ssh| {
                pv::panel_login(
                    &*ssh,
                    &st.s("scheme"),
                    st.i("panel_port"),
                    &st.s("base_path"),
                )
            }) {
                Ok(login) => {
                    if login.username.is_none() {
                        out["error"] =
                            json!("панель ставили не через xui-fleet — сохранённого пароля нет");
                    } else if !login.valid {
                        out["error"] =
                            json!("сохранённый пароль не подходит — его меняли в панели");
                    }
                    out["username"] = json!(login.username);
                    out["password"] = json!(login.password);
                    out["valid"] = json!(login.valid);
                }
                Err(e) => out["error"] = json!(trimmed(&e, 200)),
            }
            out
        };
        super::parallel(&names, 25.0, one, |item| {
            row(self, item, "сервер не ответил вовремя — данные не получены")
        })
    }

    pub fn reset_panel_password(&self, name: &str) -> Result<String> {
        let server = self
            .cfg
            .server(name)
            .with_context(|| format!("нода {name} не найдена в конфиге"))?;
        let ssh = self.ssh(server)?;
        let out = ssh.ask(&format!(
            "{}{} setting -show true 2>/dev/null; cat /etc/x-ui/install-result.env 2>/dev/null",
            pv::ENV,
            pv::XUI
        ))?;
        let saved = out
            .lines()
            .find_map(|l| l.strip_prefix("XUI_USERNAME="))
            .map(|v| {
                squeeze(v)
                    .split(' ')
                    .next()
                    .unwrap_or("")
                    .trim_matches(['\'', '"'])
                    .to_owned()
            });
        let username = saved
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| format!("admin{}", crate::util::random_hex(3)));
        pv::set_panel_password(&*ssh, &username)?;
        self.say(format!(
            "{name}: задан новый пароль панели (логин {username})"
        ));
        Ok(format!(
            "Новый пароль для {name} задан — он показан в блоке «Панели 3x-ui»"
        ))
    }
}
