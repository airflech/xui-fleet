//! xui-fleet in a terminal: the same engine and the same data as the application.
use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use serde_json::{json, Map, Value};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{BufRead, IsTerminal, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
};
use xui_fleet_core::{
    appbackup as ab,
    config::{self, UserConfig},
    engine::Fleet,
    profiles,
    reconcile::Report,
    ssh,
    util::{cut, local, round_i, write_private, Loose},
    xrayconf as xc, VERSION,
};

const EXAMPLE: &str = include_str!("../../../fleet.example.yaml");

#[derive(Parser)]
#[command(name = "xui-fleet", version = VERSION, about = "Автоматизация 3x-ui: главная панель в RU, зарубежные ноды, каскад и общая подписка.")]
struct Cli {
    /// Файл настроек. По умолчанию fleet.yaml из этой папки, а если его нет — настройки приложения.
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Создать пример fleet.yaml
    Init {
        /// Перезаписать файл
        #[arg(long)]
        force: bool,
    },
    /// Привести все серверы и главную панель к состоянию из настроек (можно повторять)
    Apply {
        /// Только эти ноды (через запятую)
        #[arg(long)]
        only: Option<String>,
        /// Показать план, ничего не менять
        #[arg(long)]
        dry_run: bool,
        /// Не ходить по SSH на серверы, только панель
        #[arg(long)]
        skip_provision: bool,
    },
    /// Показать, что сделает apply (то же, что apply --dry-run)
    Plan {
        #[arg(long)]
        only: Option<String>,
    },
    /// Состояние нод и подключений по данным главной панели
    Status,
    /// Обновить 3x-ui до panel.version: сначала ноды, затем мастер
    Upgrade {
        #[arg(long)]
        only: Option<String>,
    },
    /// Отдавать подписки на своём домене (сертификат Let's Encrypt). Домен должен указывать на мастер
    SubDomain { domain: String },
    /// Резервный домен подписки (тот же сертификат). Переключиться на него: sub-domain РЕЗЕРВНЫЙ
    ReserveDomain {
        /// Пусто — убрать резервный домен
        #[arg(default_value = "")]
        domain: String,
    },
    /// Версия приложения
    Version,
    /// Копия приложения для переноса на другой компьютер (настройки, доступы, бэкапы мастера), под паролем
    AppExport {
        /// Куда сохранить, например xui-fleet.xfleet
        file: PathBuf,
    },
    /// Восстановить приложение из копии (.xfleet) на этом компьютере
    AppImport {
        file: PathBuf,
        /// Заменить текущие настройки (они сохранятся рядом)
        #[arg(long)]
        replace: bool,
    },
    /// Сделать бэкап 3x-ui главного сервера (хранятся последние 10)
    Backup,
    /// Перенести главный сервер на другой сервер из бэкапа (при блокировке старого)
    MigrateMaster {
        /// IP нового сервера
        host: String,
        #[arg(long, default_value = "root")]
        ssh_user: String,
        #[arg(long, default_value_t = 22)]
        ssh_port: u16,
        #[arg(long)]
        ssh_key: Option<String>,
        /// Переменная окружения с паролем SSH
        #[arg(long)]
        password_env: Option<String>,
        /// Имя файла бэкапа (по умолчанию — свежий или последний)
        #[arg(long)]
        backup: Option<String>,
    },
    /// Проверить трафиком все подключения из подписки пользователя (с главного сервера)
    Check {
        #[arg(long)]
        user: Option<String>,
    },
    /// Скрыть из подписки старые подключения ноды (не созданные сервисом). Они продолжают работать
    HideLegacy {
        #[arg(long)]
        node: String,
        /// Тег, который оставить в подписке; можно «тег=Новое название»
        #[arg(long)]
        keep: Vec<String>,
    },
    /// Перенести клиентов и подключения из бэкапа 3x-ui на мастер и ноду
    ImportBackup {
        /// Файл .db — бэкап 3x-ui
        backup: PathBuf,
        /// Нода, на которой воссоздать подключения
        #[arg(long)]
        node: String,
        /// Как назвать страну в подключениях, например "🇬🇧 UK"
        #[arg(long)]
        label: Option<String>,
        /// Только показать план
        #[arg(long)]
        dry_run: bool,
    },
    /// Забыть сохранённый SSH-ключ хоста (после переустановки сервера)
    ForgetHost { name: String },
    /// Управление нодами
    #[command(subcommand)]
    Node(Node),
    /// Пользователи и подписки
    #[command(subcommand)]
    User(User),
}

#[derive(Subcommand)]
enum Node {
    /// Зарегистрировать новый сервер: установка, подключение к мастеру, каскад, подписки
    Add(Box<NodeAdd>),
    /// Убрать ноду с мастера (подключения, каскад, запись ноды) и из настроек. Сам сервер не трогается
    Remove {
        name: String,
        /// Не спрашивать подтверждение
        #[arg(short, long)]
        yes: bool,
    },
    /// Ноды из настроек
    List,
}

#[derive(Args)]
struct NodeAdd {
    /// Короткое имя, например de-fra-1
    name: String,
    /// IP или домен сервера
    host: String,
    /// Название в приложениях, например "🇩🇪 Germany"
    #[arg(long)]
    label: Option<String>,
    #[arg(long)]
    ssh_user: Option<String>,
    #[arg(long)]
    ssh_port: Option<u16>,
    /// Путь к приватному ключу
    #[arg(long)]
    ssh_key: Option<String>,
    /// Имя переменной окружения с SSH-паролем
    #[arg(long)]
    password_env: Option<String>,
    /// Порт прямого входа на ноде (по умолчанию 443)
    #[arg(long)]
    port: Option<u16>,
    /// Порт каскадного входа на RU
    #[arg(long)]
    cascade_port: Option<u16>,
    /// Без каскада через главный сервер
    #[arg(long)]
    no_cascade: bool,
    /// Не выдавать пользователям прямое подключение
    #[arg(long)]
    no_direct: bool,
    /// Только записать в настройки
    #[arg(long)]
    no_apply: bool,
}

#[derive(Subcommand)]
enum User {
    /// Создать пользователя на всех подключениях и показать ссылку подписки
    Add {
        name: String,
        #[arg(long, default_value = "")]
        comment: String,
        /// Лимит трафика, 0 = без лимита
        #[arg(long, default_value_t = 0.0)]
        total_gb: f64,
    },
    /// Ссылки подписок всех пользователей
    List,
}

/// fleet.yaml here, or the settings of the application.
fn config_path(given: Option<PathBuf>) -> PathBuf {
    let path = given.unwrap_or_else(|| {
        Some(PathBuf::from("fleet.yaml"))
            .filter(|p| p.exists())
            .unwrap_or_else(profiles::base_config)
    });
    profiles::resolve(&path)
}

fn open(path: &Path) -> Result<Fleet> {
    if !path.exists() {
        bail!(
            "нет файла {}. Создайте его: `xui-fleet init`",
            path.display()
        );
    }
    Fleet::open(path, Arc::new(|line| println!("{line}")), ssh::real())
}

fn only(value: Option<&str>) -> Option<HashSet<String>> {
    let names: HashSet<String> = value?
        .split(',')
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(Into::into)
        .collect();
    (!names.is_empty()).then_some(names)
}

/// Ok only when every server was configured.
fn show(report: &Report, dry: bool) -> Result<()> {
    if report.changes.is_empty() {
        println!("Изменений нет: всё уже соответствует настройкам.");
    } else {
        println!(
            "{}: {}",
            if dry {
                "Будет изменено"
            } else {
                "Применено изменений"
            },
            report.changes.len()
        );
    }
    for name in &report.failed {
        println!("✗ {name}: сервер не настроен, причина выше");
    }
    for warning in &report.warnings {
        println!("! {warning}");
    }
    if !report.subscriptions.is_empty() {
        println!("Подписки (одна ссылка — все подключения):");
        links(report.subscriptions.iter());
    }
    if !report.failed.is_empty() {
        bail!("не настроены: {}", report.failed.join(", "));
    }
    Ok(())
}

fn links<'a>(all: impl Iterator<Item = (&'a String, &'a String)>) {
    let mut rows: Vec<_> = all.collect();
    rows.sort();
    for (name, url) in rows {
        println!("  {name}: {url}");
    }
}

fn table(head: &[&str], rows: &[Vec<String>]) {
    let width = |i: usize| {
        rows.iter()
            .map(|r| r[i].chars().count())
            .chain([head[i].chars().count()])
            .max()
            .unwrap_or(0)
    };
    let widths: Vec<usize> = (0..head.len()).map(width).collect();
    let line = |cells: &[String]| {
        let padded: Vec<String> = cells
            .iter()
            .zip(&widths)
            .map(|(c, w)| format!("{c}{}", " ".repeat(w - c.chars().count())))
            .collect();
        println!("{}", padded.join("  ").trim_end());
    };
    line(&head.iter().map(|h| (*h).to_owned()).collect::<Vec<_>>());
    rows.iter().for_each(|r| line(r));
}

/// Typed without being shown; from a pipe — a plain line.
fn ask_password(question: &str) -> Result<String> {
    if std::io::stdin().is_terminal() {
        return Ok(rpassword::prompt_password(format!("{question}: "))?);
    }
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

fn confirm(question: &str) -> Result<bool> {
    print!("{question} [д/Н]: ");
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(["д", "да", "y", "yes"].contains(&line.trim().to_lowercase().as_str()))
}

fn status(fleet: &Fleet) -> Result<()> {
    let s = fleet.status(false)?;
    let port = |tag: String| {
        s.inbounds
            .iter()
            .find(|i| i["tag"] == tag)
            .map(|i| i.i("port"))
    };
    let dash = || "—".to_owned();
    let mut rows: Vec<Vec<String>> = s
        .nodes
        .iter()
        .map(|n| {
            let name = n.s("name");
            let error = Some(n.s("lastError"))
                .filter(|e| !e.is_empty())
                .unwrap_or_else(|| n.s("xrayError"));
            vec![
                name.clone(),
                n.s("status"),
                format!("{} мс", n.i("latencyMs")),
                format!("{} / {}", n.s("panelVersion"), n.s("xrayVersion")),
                format!("{}% / {}%", round_i(n.f("cpuPct")), round_i(n.f("memPct"))),
                port(xc::tag("direct", &name)).map_or_else(dash, |p| format!(":{p}")),
                port(xc::tag("cascade", &name)).map_or_else(dash, |p| format!("RU:{p}")),
                cut(&error, 80),
            ]
        })
        .collect();
    for node in fleet
        .cfg
        .nodes
        .iter()
        .filter(|n| !s.nodes.iter().any(|x| x["name"] == n.name))
    {
        let mut row = vec![node.name.clone(), "не зарегистрирована".into()];
        row.resize(8, String::new());
        rows.push(row);
    }
    println!(
        "Мастер {} ({})",
        fleet.cfg.master.name, fleet.cfg.master.host
    );
    table(
        &[
            "Нода",
            "Статус",
            "Пинг",
            "Версии",
            "CPU/RAM",
            "Прямой",
            "Каскад",
            "Ошибка",
        ],
        &rows,
    );
    Ok(())
}

fn node_add(path: &Path, a: &NodeAdd) -> Result<()> {
    let fleet = open(path)?;
    if fleet.cfg.nodes.iter().any(|n| n.name == a.name) {
        println!("Нода {} уже есть в настройках — просто применяю.", a.name);
    } else {
        let part = |fields: &[(&str, Option<Value>)]| -> Option<Value> {
            let m: Map<String, Value> = fields
                .iter()
                .filter_map(|(k, v)| Some(((*k).to_owned(), v.clone()?)))
                .collect();
            (!m.is_empty()).then_some(Value::Object(m))
        };
        let off = |on: bool| on.then(|| json!(false));
        let text = |v: &Option<String>| v.clone().filter(|v| !v.is_empty()).map(Value::from);
        let ssh = [
            ("user", text(&a.ssh_user)),
            ("port", a.ssh_port.map(Value::from)),
            ("key", text(&a.ssh_key)),
            ("password_env", text(&a.password_env)),
        ];
        let entry = part(&[
            ("name", Some(json!(a.name))),
            ("host", Some(json!(a.host))),
            ("label", text(&a.label)),
            ("ssh", part(&ssh)),
            (
                "direct",
                part(&[
                    ("enabled", off(a.no_direct)),
                    ("port", a.port.map(Value::from)),
                ]),
            ),
            (
                "cascade",
                part(&[
                    ("enabled", off(a.no_cascade)),
                    ("port", a.cascade_port.map(Value::from)),
                ]),
            ),
        ]);
        config::append_node(path, entry.unwrap_or_default())?;
        println!("Нода {} добавлена в {}.", a.name, path.display());
    }
    if a.no_apply {
        return Ok(());
    }
    show(
        &open(path)?.apply(Some(&HashSet::from([a.name.clone()])), false, true)?,
        false,
    )
}

fn nodes(path: &Path) -> Result<()> {
    let cfg = open(path)?.cfg;
    let row = |n: &config::NodeConfig| {
        let (d, c) = (cfg.direct_for(n, None), cfg.cascade_for(n));
        let port = |p: Option<u16>| {
            p.filter(|p| *p != 0)
                .map_or("авто".to_owned(), |p| format!(":{p}"))
        };
        let direct = if d.enabled {
            port(d.port)
        } else {
            "скрыт".into()
        };
        vec![
            n.name.clone(),
            n.host.clone(),
            n.label.clone().unwrap_or_default(),
            direct,
            if c.enabled {
                port(c.port)
            } else {
                "выкл".into()
            },
        ]
    };
    table(
        &["Имя", "Хост", "Название", "Прямой вход", "Каскад"],
        &cfg.nodes.iter().map(row).collect::<Vec<_>>(),
    );
    Ok(())
}

fn run(cli: Cli) -> Result<()> {
    if matches!(cli.command, Command::Version) {
        println!("{VERSION}");
        return Ok(());
    }
    let path = config_path(cli.config);
    match cli.command {
        Command::Version => {}
        Command::Init { force } => {
            if path.exists() && !force {
                bail!(
                    "{} уже существует (--force чтобы перезаписать)",
                    path.display()
                );
            }
            config::write_text(&path, EXAMPLE)?;
            println!(
                "Создан {}. Укажите мастер, затем: xui-fleet apply",
                path.display()
            );
        }
        Command::Apply {
            only: names,
            dry_run,
            skip_provision,
        } => show(
            &open(&path)?.apply(only(names.as_deref()).as_ref(), dry_run, !skip_provision)?,
            dry_run,
        )?,
        Command::Plan { only: names } => show(
            &open(&path)?.apply(only(names.as_deref()).as_ref(), true, true)?,
            true,
        )?,
        Command::Status => status(&open(&path)?)?,
        Command::Upgrade { only: names } => {
            for (name, version) in open(&path)?.upgrade(only(names.as_deref()).as_ref()) {
                println!("{name}: {version}");
            }
        }
        Command::SubDomain { domain } => println!("{}", open(&path)?.set_sub_domain(&domain)?),
        Command::ReserveDomain { domain } => {
            println!("{}", open(&path)?.set_reserve_domain(&domain)?)
        }
        Command::AppExport { file } => {
            let password = ask_password("Пароль для копии (не короче 8 символов)")?;
            ab::check_password(&password)?;
            if std::io::stdin().is_terminal() && ask_password("Ещё раз")? != password {
                bail!("пароли не совпадают");
            }
            let data = ab::export_bytes(&path, &profiles::backup_dir(&path), &password, None)?;
            write_private(&file, &data)?;
            println!("Сохранено: {} ({} КБ). Пароль нужен для восстановления — без него копию не открыть.", file.display(), data.len() / 1024);
        }
        Command::AppImport { file, replace } => {
            let data = fs::read(&file)
                .with_context(|| format!("не удалось прочитать {}", file.display()))?;
            let password = ask_password("Пароль копии")?;
            let info = ab::describe(&data, &password)?;
            let nodes = info.strs("nodes").join(", ");
            println!(
                "Копия от {}: главный сервер {}, ноды {}, бэкапов мастера {}",
                local(info.f("created"), "%d.%m.%Y %H:%M"),
                info.s("master"),
                if nodes.is_empty() { "—" } else { &nodes },
                info.i("masterBackups")
            );
            let out = ab::import_bytes(
                &data,
                &password,
                &path,
                &profiles::backup_dir(&path),
                replace,
                None,
            )?;
            println!(
                "Готово. Восстановлено бэкапов мастера: {}. Откройте приложение — всё на месте.",
                out.i("backups")
            );
        }
        Command::Backup => {
            let fleet = open(&path)?;
            fleet.backup_master("вручную, командой xui-fleet backup")?;
            for b in fleet.backups() {
                let v = b.view();
                println!(
                    "{}  {}  подключений {}, клиентов {}, нод {}",
                    b.file(),
                    v.s("host"),
                    v.i("inbounds"),
                    v.i("clients"),
                    v.i("nodes")
                );
            }
        }
        Command::MigrateMaster {
            host,
            ssh_user,
            ssh_port,
            ssh_key,
            password_env,
            backup,
        } => {
            let password = password_env.and_then(|name| std::env::var(name).ok());
            let mut access = json!({"user": ssh_user, "port": ssh_port});
            if let Some(key) = ssh_key {
                access["key"] = json!(key);
            }
            show(
                &open(&path)?.migrate_master(
                    &host,
                    &access,
                    password.as_deref(),
                    backup.as_deref(),
                )?,
                false,
            )?;
        }
        Command::Check { user } => show(&open(&path)?.check_links(user.as_deref())?, false)?,
        Command::HideLegacy { node, keep } => {
            let one = |k: &String| {
                k.split_once('=')
                    .map_or((k.clone(), String::new()), |(tag, name)| {
                        (tag.to_owned(), name.to_owned())
                    })
            };
            show(
                &open(&path)?
                    .hide_legacy(&node, &keep.iter().map(one).collect::<HashMap<_, _>>())?,
                false,
            )?;
        }
        Command::ImportBackup {
            backup,
            node,
            label,
            dry_run,
        } => {
            let (changes, warnings) =
                open(&path)?.import_backup(&backup, &node, label.as_deref(), dry_run)?;
            show(
                &Report {
                    changes,
                    warnings,
                    ..Report::default()
                },
                dry_run,
            )?;
        }
        Command::ForgetHost { name } => {
            open(&path)?.state.drop_key(&name, "ssh_host_key")?;
            println!("SSH-ключ хоста {name} забыт.");
        }
        Command::Node(Node::Add(a)) => node_add(&path, &a)?,
        Command::Node(Node::Remove { name, yes }) => {
            let fleet = open(&path)?;
            if !yes
                && !confirm(&format!(
                    "Удалить ноду {name} с мастера? Подключения к ней перестанут работать"
                ))?
            {
                bail!("отменено");
            }
            let report = fleet.remove_node(&name, false)?;
            if config::remove_node_entry(&path, &name)? {
                println!("Нода {name} удалена из {}.", path.display());
            }
            println!("Готово, изменений: {}", report.changes.len());
        }
        Command::Node(Node::List) => nodes(&path)?,
        Command::User(User::Add {
            name,
            comment,
            total_gb,
        }) => {
            config::check_user_name(&name)?;
            let url = open(&path)?.add_user(
                UserConfig {
                    name: name.clone(),
                    comment,
                    total_gb,
                    limit_ip: 0,
                },
                0,
            )?;
            println!("Подписка {name}: {url}");
        }
        Command::User(User::List) => links(open(&path)?.subscriptions()?.iter()),
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Ошибка: {e:#}");
            ExitCode::FAILURE
        }
    }
}
