//! The data of the version that opened in a browser is found and copied whole.
use serde_json::{json, Value};
use std::{fs, path::Path};
use xui_fleet_core::{app::job::Job, history::folder, legacy, profiles, util::no_log};

fn put(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

#[test]
fn everything_comes_along_and_the_old_folder_stays() {
    let dir = tempfile::tempdir().unwrap();
    let (program, data, new) = (
        dir.path().join("старая программа"),
        dir.path().join("data"),
        dir.path().join("new"),
    );
    let id = "5ac6a16c";
    // history is filed under a key made from the path: ask for it as the old version did
    std::env::set_var("XUI_FLEET_DATA_DIR", &data);
    let old = program.join("fleet.yaml");
    let old_second = program.join("profiles").join(id).join("fleet.yaml");
    put(&old, "version: 1\nmaster: {name: ru, host: 9.9.9.9}\n");
    put(
        &program.join(".xui-fleet/state.json"),
        r#"{"servers": {"ru": {"ssh_password": "p"}}}"#,
    );
    put(
        &program.join("profiles.json"),
        r#"{"active": "5ac6a16c", "profiles": [{"id": "default", "name": "Основной"}, {"id": "5ac6a16c", "name": "Тестовый"}]}"#,
    );
    put(
        &old_second,
        "version: 1\nmaster: {name: t, host: 8.8.8.8}\n",
    );
    put(&folder(&old).join("health.jsonl"), "{\"t\": 1}\n");
    put(&folder(&old_second).join("traffic.jsonl"), "{\"t\": 2}\n");
    put(&data.join("sync.json"), r#"{"rev": 7}"#);
    put(&data.join("backups/master-20260101-000000.tar.gz"), "b1");
    put(
        &data
            .join("profiles")
            .join(id)
            .join("backups/master-20260202-000000.tar.gz"),
        "b2",
    );
    let job = |scope: &Path, n: u32| {
        json!({"id": n, "title": "Т", "ok": true, "scope": scope, "lines": ["x"], "started": 1.0, "finished": 2.0}).to_string()
    };
    put(&data.join("jobs/000001.json"), &job(&old, 1));
    put(
        &data.join("jobs/000002.json"),
        &job(&dir.path().join("нет такой папки/fleet.yaml"), 2),
    );
    put(&data.join("jobs/000003.json"), &job(&old_second, 3));
    put(
        &data.join("update.json"),
        r#"{"channel": "prerelease", "pinned": "0.19.1", "auto": true, "available": "0.19.9"}"#,
    );
    let found = legacy::find(&data).unwrap();
    assert_eq!(
        found, old,
        "the profile of the last operation leads to the main settings"
    );

    std::env::set_var("XUI_FLEET_DATA_DIR", &new);
    legacy::adopt(&found, &data, &no_log()).unwrap();
    let base = profiles::base_config();
    let second = new.join("profiles").join(id).join("fleet.yaml");
    let same = |a: &Path, b: &Path| {
        assert_eq!(
            fs::read(a).unwrap(),
            fs::read(b).unwrap(),
            "{}",
            b.display()
        )
    };
    same(&old, &base);
    same(&old_second, &second);
    same(
        &program.join(".xui-fleet/state.json"),
        &new.join(".xui-fleet/state.json"),
    );
    same(&data.join("sync.json"), &new.join("sync.json"));
    same(
        &data.join("backups/master-20260101-000000.tar.gz"),
        &profiles::backup_dir(&base).join("master-20260101-000000.tar.gz"),
    );
    same(
        &data
            .join("profiles")
            .join(id)
            .join("backups/master-20260202-000000.tar.gz"),
        &profiles::backup_dir(&second).join("master-20260202-000000.tar.gz"),
    );
    assert_eq!(
        fs::read_to_string(folder(&base).join("health.jsonl")).unwrap(),
        "{\"t\": 1}\n"
    );
    assert_eq!(
        fs::read_to_string(folder(&second).join("traffic.jsonl")).unwrap(),
        "{\"t\": 2}\n"
    );
    assert_eq!(profiles::Profiles::new(&base).active_config(), second);
    assert_eq!(Job::history(&base.display().to_string()).len(), 1);
    assert_eq!(Job::history(&second.display().to_string()).len(), 1);
    let update: Value =
        serde_json::from_slice(&fs::read(new.join("update.json")).unwrap()).unwrap();
    assert_eq!(
        update,
        json!({"channel": "prerelease", "pinned": "", "auto": true, "available": ""})
    );
    assert!(old.exists() && data.join("sync.json").exists());
}
