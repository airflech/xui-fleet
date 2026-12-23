//! The application the way the page uses it, on a network that lives in memory (tests/common).
mod common;

use common::{net, Net, FLEET};
use serde_json::json;
use xui_fleet_core::util::Loose;

fn ready() -> Net {
    let n = net(FLEET);
    n.post("/api/apply", json!({}));
    n
}

#[test]
fn a_network_is_built_and_a_second_run_changes_nothing() {
    let n = ready();
    let tags = n.world().tags();
    for kind in ["direct", "cascade", "xhttp"] {
        assert!(tags.contains(&format!("fleet-{kind}-de")), "{tags:?}");
    }
    let w = n.world();
    let cascade = w.inbound("fleet-cascade-de");
    assert!(w.inbound("fleet-direct-de").i("nodeId") != 0 && cascade.i("nodeId") == 0);
    let bridge = w
        .template
        .arr("outbounds")
        .iter()
        .find(|o| o["tag"] == "fleet-out-de")
        .expect("выход на сервер");
    assert_eq!(bridge["settings"]["id"], "uuid-fleet-bridge");
    assert!(w
        .entries_of("alice")
        .contains(&"fleet-cascade-de".to_owned()));
    assert!(
        !w.entries_of("fleet-bridge")
            .contains(&"fleet-cascade-de".to_owned()),
        "служебный клиент ходит только на сервер"
    );
    drop(w);

    n.world().writes.clear();
    n.post("/api/apply", json!({}));
    let writes: Vec<String> = n
        .world()
        .writes
        .iter()
        .filter(|w| !w.contains("restart"))
        .cloned()
        .collect();
    assert_eq!(writes, Vec::<String>::new());
    assert_eq!(
        n.get("/api/drift")["changes"]
            .as_array()
            .map_or(0, Vec::len),
        0
    );
    let o = n.get("/api/overview");
    assert_eq!(o["configured"], true);
}

#[test]
fn a_plan_only_tells_what_would_change() {
    let n = net(FLEET);
    n.post("/api/apply", json!({}));
    n.post("/api/node/label", json!({"name": "de", "label": "Берлин"}));
    n.world().inbounds.clear();
    n.world().writes.clear();
    n.post("/api/plan", json!({}));
    assert_eq!(n.world().writes, Vec::<String>::new());
    assert!(n.world().inbounds.is_empty());
}

#[test]
fn a_server_is_added_for_everyone_and_removed_without_touching_the_rest() {
    let n = ready();
    let before = n.world().inbound("fleet-direct-de").clone();
    n.post(
        "/api/node",
        json!({"name": "nl", "host": "127.0.0.2", "label": "Нидерланды", "sshPassword": "pw"}),
    );
    assert!(n
        .world()
        .entries_of("alice")
        .contains(&"fleet-cascade-nl".to_owned()));
    assert_eq!(n.state()["servers"]["nl"]["ssh_password"], "pw");
    assert!(!n.text().contains("pw"), "{}", n.text());
    assert_eq!(
        n.world().inbound("fleet-direct-de")["streamSettings"],
        before["streamSettings"],
        "ключи прежнего сервера не меняются"
    );

    n.world().scripts.clear();
    n.post("/api/node/remove", json!({"name": "nl"}));
    let w = n.world();
    assert!(
        !w.tags().iter().any(|t| t.ends_with("-nl"))
            && w.tags().contains(&"fleet-direct-de".to_owned())
    );
    assert!(
        !w.scripts.iter().any(|(name, _)| name == "nl"),
        "без «удалить полностью» на сервер не заходим"
    );
    assert!(!w.template.to_string().contains("fleet-out-nl"));
    drop(w);
    assert_eq!(n.yaml().arr("nodes").len(), 1);
    assert!(n.state()["servers"].get("nl").is_none());
}

#[test]
fn a_full_removal_uninstalls_on_that_server_with_its_own_ports() {
    let n = ready();
    let ports: Vec<i64> = n
        .world()
        .inbounds
        .iter()
        .filter(|i| i.i("nodeId") != 0)
        .map(|i| i.i("port"))
        .collect();
    n.world().scripts.clear();
    n.post("/api/node/remove", json!({"name": "de", "purge": true}));
    let w = n.world();
    let calls: Vec<&(String, String)> = w
        .scripts
        .iter()
        .filter(|(_, s)| s.contains("FLEET_PORTS"))
        .collect();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "de");
    let line = calls[0]
        .1
        .lines()
        .find(|l| l.contains("FLEET_PORTS="))
        .unwrap();
    let closed: Vec<&str> = line
        .split('\'')
        .nth(1)
        .unwrap()
        .split_whitespace()
        .collect();
    assert!(
        ports
            .iter()
            .all(|p| closed.contains(&p.to_string().as_str()))
            && !closed.contains(&"22"),
        "{line}"
    );
}

#[test]
fn an_unreachable_server_is_still_removed_and_the_failure_is_said() {
    let n = ready();
    n.world().down.insert("de".into());
    let job = n.post("/api/node/remove", json!({"name": "de", "purge": true}));
    assert!(n.world().nodes.is_empty());
    assert!(job.to_string().contains("SSH"), "{job:#}");
}

#[test]
fn a_dead_server_does_not_stop_the_others() {
    let n = ready();
    n.post(
        "/api/node",
        json!({"name": "nl", "host": "127.0.0.2", "sshPassword": "pw"}),
    );
    n.world().down.insert("nl".into());
    let log = n.fails("/api/apply", json!({}));
    assert!(log.contains("Не настроены: nl"), "{log}");
    assert!(n.world().tags().iter().any(|t| t.ends_with("-de")));
}

#[test]
fn a_dead_cascade_is_reported() {
    let n = net(FLEET);
    n.world().no_traffic = true;
    n.app.answer("/api/apply", Some(json!({}))).unwrap();
    while n.app.job.running() {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let job = n.app.job.view().to_string();
    assert!(job.contains("⚠") || job.contains("не проходит"), "{job}");
}

#[test]
fn a_repaired_warp_is_seen_at_once() {
    let n = ready();
    n.world().no_traffic = true;
    let log = n.fails("/api/warp/fix", json!({"name": "de"}));
    assert!(log.contains("не пропускает трафик"), "{log}");
    let warp = || n.get("/api/live")["warp"].clone();
    assert_eq!(warp()["nodes"].get("de"), Some(&json!(null)), "{}", warp());

    n.world().no_traffic = false;
    n.post("/api/warp/fix", json!({"name": "de"}));
    assert_eq!(warp()["nodes"]["de"], 40, "{}", warp());
}

#[test]
fn warp_is_not_probed_more_than_needed() {
    let n = ready();
    let probes = |pings: bool, prefix: &str| {
        n.world().cf_pings = pings;
        n.world().probes.clear();
        n.post("/api/warp/fix", json!({"name": "de"}));
        let w = n.world();
        w.probes.iter().filter(|t| t.starts_with(prefix)).count()
    };
    let warp = || n.get("/api/live")["warp"].clone();
    // no ping to Cloudflare: the difference from the same way without WARP, the better of two tries
    assert!(probes(false, "warp-base") > 0);
    assert_eq!(warp()["nodes"]["de"], 40);
    // the ping says what WARP adds: nothing to compare with, and one passed try is enough
    assert_eq!(probes(true, "warp-base"), 0);
    assert_eq!(probes(true, "warp-probe"), 1);
    assert_eq!(
        (&warp()["nodes"]["de"], &warp()["added"]["de"]),
        (&json!(40), &json!(6)),
        "{}",
        warp()
    );
}

#[test]
fn the_life_of_a_user() {
    let n = ready();
    n.post("/api/user", json!({"name": "боб", "comment": "друг"}));
    let all = n.world().entries_of("alice");
    assert_eq!(n.world().entries_of("боб"), all);
    n.post(
        "/api/user/edit",
        json!({"name": "боб", "comment": "брат", "totalGb": 5, "expiry": 0, "enabled": false}),
    );
    {
        let w = n.world();
        let c = &w.clients["боб"];
        assert_eq!(
            (c.s("comment"), c.i("totalGB"), c.b("enable")),
            ("брат".into(), 5 << 30, false)
        );
        assert_eq!(
            c["uuid"], "uuid-боб",
            "ссылка пользователя остаётся прежней"
        );
    }
    assert!(n
        .get("/api/user?name=%D0%B1%D0%BE%D0%B1")
        .to_string()
        .contains("брат"));
    assert!(n.get("/api/users/stats").to_string().contains("боб"));
    n.post(
        "/api/user/limits",
        json!({"name": "боб", "devices": 2, "ips": 1}),
    );
    n.post("/api/user/reset", json!({"name": "боб"}));
    n.post("/api/user/delete", json!({"name": "боб"}));
    assert!(!n.world().clients.contains_key("боб") && n.world().clients.contains_key("alice"));
    assert!(!n.text().contains("боб"));
    assert!(!n.refused("/api/user", json!({"name": ""})).is_empty());
}

#[test]
fn a_group_gets_only_its_servers() {
    let n = ready();
    n.post(
        "/api/node",
        json!({"name": "nl", "host": "127.0.0.2", "sshPassword": "pw"}),
    );
    n.post(
        "/api/groups",
        json!({"groups": [{"name": "семья", "servers": ["nl"]}]}),
    );
    n.post("/api/user/edit", json!({"name": "alice", "group": "семья"}));
    n.post("/api/apply", json!({}));
    let has = n.world().entries_of("alice");
    assert!(
        has.contains(&"fleet-cascade-nl".to_owned()) && !has.iter().any(|t| t.ends_with("-de")),
        "{has:?}"
    );
    n.post("/api/user/edit", json!({"name": "alice", "group": ""}));
    n.post("/api/apply", json!({}));
    assert!(n
        .world()
        .entries_of("alice")
        .contains(&"fleet-cascade-de".to_owned()));
}

#[test]
fn an_entry_switched_off_is_not_made_again() {
    let n = ready();
    let id = n.world().inbound("fleet-xhttp-de").i("id");
    n.post("/api/inbound/delete", json!({"id": id}));
    n.post("/api/apply", json!({}));
    assert!(!n.world().tags().contains(&"fleet-xhttp-de".to_owned()));
}

#[test]
fn settings_of_the_subscription_reach_the_panel() {
    let n = ready();
    n.post("/api/master/announce", json!({"text": "Привет"}));
    n.post("/api/master/title", json!({"name": "Мой VPN"}));
    n.post("/api/master/support", json!({"url": "@help"}));
    let s = n.world().settings.to_string();
    assert!(
        s.contains("Привет") && s.contains("Мой VPN") && s.contains("https://t.me/help"),
        "{s}"
    );
    assert!(!n
        .refused("/api/master/announce", json!({"text": "ю".repeat(201)}))
        .is_empty());

    n.post("/api/routing/direct", json!({"entries": "example.org\n10.1.0.0/16", "sets": [{"name": "Игры", "entries": ["steam.example"]}]}));
    let t = n.world().template.to_string();
    assert!(t.contains("example.org") && t.contains("steam.example"));
    let before = n.text();
    n.refused("/api/routing/direct", json!({"entries": "не сайт"}));
    assert_eq!(n.text(), before, "отказ ничего не записывает");
}

#[test]
fn a_domain_and_the_gate_in_front_of_the_subscription() {
    let n = ready();
    n.post("/api/domain", json!({"domain": "vpn.example.ru"}));
    assert_eq!(n.yaml()["master"]["tls"]["domain"], "vpn.example.ru");
    n.post("/api/master/apps", json!({"apps": "happ_incy"}));
    assert_ne!(
        n.world().settings.i("subPort"),
        2096,
        "3x-ui уходит за nginx"
    );
    n.post("/api/master/apps", json!({"apps": "any"}));
    assert_eq!(n.world().settings.i("subPort"), 2096);
    n.world().gate_fails = true;
    n.app
        .answer("/api/master/apps", Some(json!({"apps": "happ_incy"})))
        .unwrap();
    while n.app.job.running() {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(
        n.world().settings.i("subPort"),
        2096,
        "nginx не поднялся — подписка отвечает по-старому"
    );
}

#[test]
fn telegram_is_called_from_the_master_and_the_token_stays_private() {
    let n = ready();
    let token = format!("1234567890:{}", "A".repeat(35));
    n.post("/api/notify/telegram/connect", json!({"token": token}));
    n.post("/api/notify/telegram", json!({"chat_id": "12345"}));
    assert!(!n.text().contains(&token));
    assert_eq!(n.world().settings["tgBotToken"], json!(token));
    assert!(n
        .world()
        .scripts
        .iter()
        .any(|(name, s)| name == "ru" && s.contains("api.telegram.org")));
    n.fails("/api/notify/telegram/connect", json!({"token": "bad"}));
}

#[test]
fn the_master_is_removed_only_by_its_name_and_not_silently_without_a_backup() {
    let n = ready();
    n.refused("/api/master/remove", json!({"confirm": "нет"}));
    n.world().panel_dead = true;
    n.fails(
        "/api/master/remove",
        json!({"confirm": "ru", "purge": true}),
    );
    assert!(n.app.path().exists());
    n.post(
        "/api/master/remove",
        json!({"confirm": "ru", "purge": true, "withoutBackup": true}),
    );
    assert_eq!(n.get("/api/overview")["configured"], false);
}

#[test]
fn a_backup_is_kept_and_seen() {
    let n = ready();
    n.post("/api/backup", json!({}));
    let list = n.get("/api/backups");
    assert!(!list.arr("backups").is_empty(), "{list}");
}

#[test]
fn a_copy_of_the_program_opens_on_another_computer_with_the_password() {
    let mut n = ready();
    let made = n
        .app
        .answer("/api/app/export", Some(json!({"password": "пароль-копии"})))
        .unwrap();
    let copy = std::fs::read(made.s("path")).unwrap();
    assert!(!String::from_utf8_lossy(&copy).contains("alice"));
    let (fleet, state) = (n.yaml(), n.state());
    n.new_computer("two");
    assert_eq!(n.get("/api/overview")["configured"], false);
    let data = xui_fleet_core::util::b64(&copy);
    n.refused(
        "/api/app/import",
        json!({"data": data, "password": "другой"}),
    );
    n.post(
        "/api/app/import",
        json!({"data": data, "password": "пароль-копии"}),
    );
    assert_eq!(
        (n.yaml(), n.state()["servers"]["de"]["api_token"].clone()),
        (fleet, state["servers"]["de"]["api_token"].clone())
    );
}

#[test]
fn profiles_do_not_see_each_other() {
    let n = ready();
    n.post("/api/profile/create", json!({"name": "Второй"}));
    let o = n.get("/api/overview");
    assert_eq!(
        (&o["configured"], &o["profile"]["name"]),
        (&json!(false), &json!("Второй"))
    );
    assert_eq!(
        n.get("/api/jobs")["jobs"],
        json!([]),
        "операции другого профиля не видны"
    );
    let second = o["profile"].s("id");
    n.post("/api/profile/switch", json!({"id": "default"}));
    assert_eq!(n.get("/api/overview")["configured"], true);
    n.refused(
        "/api/profile/remove",
        json!({"id": second, "confirm": "мимо"}),
    );
    n.post(
        "/api/profile/remove",
        json!({"id": second, "confirm": "второй"}),
    );
    assert_eq!(n.get("/api/overview").arr("profiles").len(), 1);
    n.post("/api/profile/wipe", json!({"confirm": "стереть"}));
    assert_eq!(n.get("/api/overview")["configured"], false);
}

#[test]
fn an_unknown_address_and_a_bad_field_are_refused() {
    let n = ready();
    assert!(n.app.answer("/api/nope", None).is_err());
    assert!(n
        .refused(
            "/api/server/billing",
            json!({"name": "ru", "paidUntil": "ерунда"})
        )
        .contains("дат"));
    n.post(
        "/api/server/billing",
        json!({"name": "ru", "paidUntil": "2027-02-03", "months": 3}),
    );
    assert_eq!(n.yaml()["master"]["billing"]["paid_until"], "2027-02-03");
}

/// The scripts of the sync are for the GNU tools of a server, not for the ones of macOS.
#[test]
#[cfg(not(target_os = "macos"))]
fn two_computers_share_one_network() {
    use common::REMOTE;
    let clean = || {
        let shell = if cfg!(windows) {
            r"C:\Program Files\Git\bin\bash.exe"
        } else {
            "bash"
        };
        std::process::Command::new(shell)
            .args(["-c", &format!("rm -rf {REMOTE}")])
            .status()
            .unwrap();
    };
    clean();
    let mut n = ready();
    n.post(
        "/api/sync/enable",
        json!({"server": "ru", "password": "пароль-синхр"}),
    );
    n.new_computer("two");
    let join =
        |password: &str| json!({"host": "127.0.0.1", "password": password, "sshPassword": "pw"});
    assert!(
        n.app
            .answer("/api/sync/join", Some(join("другой-пароль")))
            .is_err()
            || n.app.job.view()["ok"] != true
    );
    while n.app.job.running() {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    n.post("/api/sync/join", join("пароль-синхр"));
    assert_eq!(n.yaml()["nodes"][0]["name"], "de");
    n.post(
        "/api/node",
        json!({"name": "nl", "host": "127.0.0.2", "sshPassword": "pw"}),
    );
    n.post("/api/sync/now", json!({}));
    n.back_to("one");
    n.post("/api/node/label", json!({"name": "de", "label": "Берлин"}));
    n.post("/api/sync/now", json!({}));
    let names: Vec<String> = n
        .yaml()
        .arr("nodes")
        .iter()
        .map(|x: &serde_json::Value| x.s("name"))
        .collect();
    assert_eq!(names, ["de", "nl"], "правки обоих компьютеров сошлись");
    assert_eq!(n.yaml()["nodes"][0]["label"], "Берлин");
    clean();
}
