//! Rules that need no network: settings, sites that go directly, the Xray template, history, versions, parsing.
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
};
use xui_fleet_core::{
    app::{reach, updates},
    config::{self, FleetConfig},
    history::{self, History},
    stats, sync,
    util::{now_i, Loose},
    xrayconf as xc,
};

fn direct(lines: &[&str]) -> anyhow::Result<Vec<String>> {
    config::normalize_direct(
        &lines.iter().map(ToString::to_string).collect::<Vec<_>>(),
        &[],
    )
}

#[test]
fn sites_are_written_the_way_xray_and_the_apps_read_them() {
    let got = direct(&[
        "steampowered.com",
        "https://store.steampowered.com/app/730",
        "*.valve.net",
        "full:a.com",
        "1.2.3.4",
        "10.0.0.0/8",
        "сайт.рф",
        "2001:db8::/32",
        "  ",
        "# заметка",
        "steampowered.com",
    ])
    .unwrap();
    assert_eq!(
        got,
        [
            "domain:steampowered.com",
            "domain:store.steampowered.com",
            "domain:valve.net",
            "full:a.com",
            "1.2.3.4/32",
            "10.0.0.0/8",
            "domain:xn--80aswg.xn--p1ai",
            "2001:db8::/32"
        ]
    );
    for bad in ["geosite:steam", "geoip:us", "привет", "a..b", "300.1.1.1/8"] {
        assert!(direct(&[bad]).is_err(), "{bad}");
    }
    let keep = ["geosite:apple".to_owned()];
    assert_eq!(
        config::normalize_direct(&["geosite:apple".into(), "x.com".into()], &keep).unwrap(),
        ["geosite:apple", "domain:x.com"]
    );
    for (id, _, _, entries) in config::DIRECT_PRESETS {
        assert_eq!(direct(entries).unwrap(), entries, "{id}");
    }
}

#[test]
fn settings_with_a_mistake_are_refused() {
    let with = |nodes: Value| {
        FleetConfig::from_value(
            &json!({"master": {"name": "ru", "host": "1.1.1.1"}, "nodes": nodes}),
        )
    };
    assert!(
        with(json!([{"name": "ru", "host": "2.2.2.2"}])).is_err(),
        "два сервера с одним именем"
    );
    assert!(with(json!([{"name": "a", "host": "2.2.2.2", "cascade": {"port": 9000}}, {"name": "b", "host": "3.3.3.3", "cascade": {"port": 9000}}])).is_err(), "два каскада на одном порту");
    assert!(
        with(json!([{"name": "a", "host": "2.2.2.2", "typo": 1}])).is_err(),
        "незнакомое поле"
    );
    let cfg = with(json!([{"name": "de", "host": "2.2.2.2"}])).unwrap();
    assert_eq!(cfg.direct_for(&cfg.nodes[0], None).port, Some(443));
    assert_eq!(
        cfg.cascade_for(&cfg.nodes[0]).reality.resolved().1,
        ["ya.ru"]
    );
    let example = FleetConfig::from_value(
        &xui_fleet_core::yaml::parse(include_str!("../../../fleet.example.yaml")).unwrap(),
    );
    assert!(example.is_ok(), "{:#}", example.err().unwrap());
}

#[test]
fn the_template_gets_routes_before_blocking_rules_and_gives_them_back() {
    let own = json!({"outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "blocked", "protocol": "blackhole"}],
        "routing": {"rules": [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"}, {"type": "field", "ip": ["geoip:private"], "outboundTag": "blocked"}]}});
    let routes = BTreeMap::from([(
        "fleet-cascade-de".to_owned(),
        json!({"tag": "fleet-out-de", "protocol": "vless"}),
    )]);
    let once = xc::merge_template(&own, &routes, false, &[], false);
    let tags: Vec<String> = once["routing"]
        .arr("rules")
        .iter()
        .map(|r| r.s("outboundTag"))
        .collect();
    assert_eq!(tags, ["api", "fleet-out-de", "blocked"]);
    assert_eq!(xc::merge_template(&once, &routes, false, &[], false), once);
    assert_eq!(
        xc::merge_template(&once, &BTreeMap::new(), false, &[], false),
        own,
        "чужие правила и выходы остаются"
    );
}

#[test]
fn counters_become_days_and_probes_become_uptime() {
    let dir = tempfile::tempdir().unwrap();
    std::env::set_var("XUI_FLEET_DATA_DIR", dir.path());
    let h = History::new(&dir.path().join("fleet.yaml"));
    let now = now_i();
    for (k, ms) in [json!(20), json!(22), Value::Null, json!(25)]
        .into_iter()
        .enumerate()
    {
        h.add(
            "health",
            &json!({"t": now - (3 - k as i64) * 300, "n": {"uk": ms}, "m": 1}),
        )
        .unwrap();
    }
    let uk = h.health(24, 288)["nodes"]["uk"].clone();
    assert_eq!((uk.f("uptime"), uk.f("median")), (75.0, 22.0));
    // the counter of the panel went down in the last row: it was reset, count from zero
    for (k, (alice, ru, d)) in [(100, 10, 15), (160, 30, 40), (40, 35, 50)]
        .into_iter()
        .enumerate()
    {
        h.add("traffic", &json!({"t": now - (2 - k as i64) * 60, "u": {"alice": alice}, "r": {"uk": {"ru": ru, "d": d, "rb": ru}}})).unwrap();
    }
    let t = h.traffic(7);
    let sum = |v: &Value| {
        v.as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_f64)
            .sum::<f64>()
    };
    assert_eq!(sum(&t["users"]["alice"]), 100.0);
    assert_eq!(
        (sum(&t["routes"]["uk"]["ru"]), sum(&t["routes"]["uk"]["d"])),
        (25.0, 10.0)
    );

    let sample = history::traffic_sample(
        &[
            json!({"email": "alice", "traffic": {"up": 1, "down": 2}}),
            json!({"email": "fleet-check", "traffic": {"up": 9, "down": 9}}),
        ],
        &[
            json!({"tag": "fleet-rxh-uk", "up": 5, "down": 5}),
            json!({"tag": "fleet-xhttp-uk", "nodeId": 3, "up": 1, "down": 1}),
            json!({"tag": "mine", "up": 7, "down": 7}),
        ],
        &HashMap::from([(3, "uk".to_owned())]),
        &HashSet::from(["fleet-check".to_owned()]),
    );
    assert_eq!(
        (&sample["u"], &sample["r"]),
        (
            &json!({"alice": 3}),
            &json!({"uk": {"ru": 10, "d": 2, "rb": 10}})
        )
    );
}

#[test]
fn changes_of_two_computers_are_merged() {
    let base = json!({"nodes": [{"name": "a", "host": "1"}, {"name": "b", "host": "2"}], "users": [{"name": "u1"}], "master": {"label": "RU"}});
    let mut here = base.clone();
    here["nodes"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name": "new-here", "host": "3"}));
    let there = json!({"nodes": [{"name": "a", "host": "1", "label": "UK"}], "users": [{"name": "u1"}, {"name": "u2"}], "master": {"label": "RU"}});
    let mut clash = vec![];
    let m = sync::merge3(Some(&base), &here, &there, "", &mut clash);
    assert_eq!(
        m["nodes"],
        json!([{"name": "a", "host": "1", "label": "UK"}, {"name": "new-here", "host": "3"}])
    );
    assert_eq!((m.arr("users").len(), clash.len()), (2, 0));
    let label = |text: &str| {
        let mut v = base.clone();
        v["master"]["label"] = json!(text);
        v
    };
    let m = sync::merge3(Some(&base), &label("Здесь"), &label("Там"), "", &mut clash);
    assert_eq!(
        (m["master"].s("label"), clash),
        ("Здесь".into(), vec!["master.label".to_owned()])
    );
}

#[test]
fn versions_are_offered_by_channel_and_only_when_they_can_be_installed() {
    let release = |tag: &str, pre: bool, file: &str| json!({"tag_name": tag, "prerelease": pre, "draft": false, "published_at": "2026-12-01T00:00:00Z", "body": "б", "html_url": "u", "assets": [{"name": file}]});
    let list = updates::parse(&json!([
        release("v0.21.0-beta.1", true, "latest.json"),
        release("v0.20.1", false, "latest.json"),
        release("v0.19.16", false, "xui-fleet-0.19.16.zip")
    ]));
    let names: Vec<&str> = list.iter().map(|r| r.version.as_str()).collect();
    assert_eq!(
        names,
        ["0.21.0-beta.1", "0.20.1"],
        "версии для браузера сюда не ставятся"
    );
    assert_eq!(updates::latest(&list, false).unwrap().version, "0.20.1");
    assert_eq!(
        updates::latest(&list, true).unwrap().version,
        "0.21.0-beta.1"
    );
    assert!(
        updates::newer("0.21.0", "0.21.0-beta.2")
            && updates::newer("0.20.10", "0.20.9")
            && !updates::newer("0.20.0", "0.20.0")
    );

    let reset = (now_i() + 600).to_string();
    let limited = updates::refusal(403, |k| match k {
        "x-ratelimit-remaining" => Some("0".into()),
        "x-ratelimit-reset" => Some(reset.clone()),
        _ => None,
    });
    assert!(
        limited.contains("лимит запросов") && limited.contains("через 10 мин"),
        "{limited}"
    );
    assert_eq!(updates::refusal(404, |_| None), "GitHub ответил 404");
}

#[test]
fn answers_of_the_system_are_read_in_any_language() {
    let ru: Vec<u8> = [
        &b"\x8e\xe2\xa2\xa5\xe2 1.2.3.4: \xe7=32 \xa2\xe0=17\xac\xe1 TTL=56\r\n"[..],
        &b"\x8e\xe2\xa2\xa5\xe2 1.2.3.4: \xe7=32 \xa2\xe0<1\xac\xe1 TTL=56"[..],
    ]
    .concat();
    assert_eq!(reach::parse_ping(&ru), [17.0, 1.0]);
    assert_eq!(reach::parse_ping(b"64 bytes from 1.2.3.4: icmp_seq=1 ttl=56 time=15.2 ms\n64 bytes from 1.2.3.4: icmp_seq=2 ttl=56 time=15.4 ms"), [15.2, 15.4]);
    assert!(reach::parse_ping(b"Request timed out.").is_empty());

    let mut dns = vec![0, 7, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0];
    dns.extend(b"\x01a\x07example\x00\x00\x01\x00\x01");
    dns.extend(b"\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x3c\x00\x02\xc0\x0c");
    dns.extend(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x4d\x69\x92\xc1");
    assert_eq!(
        reach::parse_dns_a(&dns, 7).as_deref(),
        Some("77.105.146.193")
    );
    assert_eq!(
        (
            reach::parse_dns_a(&dns, 8),
            reach::parse_dns_a(&dns[..40], 7),
            reach::parse_dns_a(b"\0", 7)
        ),
        (None, None, None)
    );
}

#[test]
fn limits_are_whole_numbers_from_0_to_1000() {
    for (given, want) in [(json!(0), 0), (json!("4"), 4), (json!(1000), 1000)] {
        assert_eq!(stats::validate_limit(&given, "устройств").unwrap(), want);
    }
    for bad in [json!(-1), json!(1001), json!("x")] {
        assert!(stats::validate_limit(&bad, "устройств").is_err(), "{bad}");
    }
}

#[test]
fn the_page_calls_only_what_exists_and_repeats_no_id() {
    let ui = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ui");
    let mut page = fs::read_to_string(format!("{ui}/index.html")).unwrap();
    let ids: Vec<String> = regex::Regex::new(r#"\sid="([^"]+)""#)
        .unwrap()
        .captures_iter(&page)
        .map(|c| c[1].to_owned())
        .collect();
    assert_eq!(
        ids.len(),
        ids.iter().collect::<HashSet<_>>().len(),
        "повторяется id"
    );
    for f in fs::read_dir(ui)
        .unwrap()
        .flatten()
        .filter(|f| f.path().extension().is_some_and(|e| e == "js"))
    {
        page += &fs::read_to_string(f.path()).unwrap();
    }
    let api = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/app/api.rs")).unwrap();
    let called: HashSet<String> = regex::Regex::new(r#"['"](/api/[a-z/]+)"#)
        .unwrap()
        .captures_iter(&page)
        .map(|c| c[1].to_owned())
        .collect();
    assert!(called.len() > 30);
    for path in called.iter().filter(|p| !p.starts_with("/api/profile/")) {
        assert!(
            api.contains(&format!("\"{path}\"")),
            "страница вызывает {path}, а такого адреса нет"
        );
    }
}
