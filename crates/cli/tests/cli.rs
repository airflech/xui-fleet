//! The command line as a person runs it: the real program, a folder of its own, no servers.
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

/// The exit code and everything printed.
fn run(dir: &Path, input: &str, args: &[&str]) -> (i32, String) {
    let mut p = Command::new(env!("CARGO_BIN_EXE_xui-fleet"))
        .args(args)
        .current_dir(dir)
        .env("XUI_FLEET_DATA_DIR", dir.join("data"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // a command that asks for nothing may already have closed its input
    let _ = p.stdin.take().unwrap().write_all(input.as_bytes());
    let out = p.wait_with_output().unwrap();
    let text = [out.stdout, out.stderr].concat();
    (
        out.status.code().unwrap(),
        String::from_utf8(text).expect("UTF-8"),
    )
}

#[test]
fn the_example_is_written_once_and_is_valid() {
    let d = tempfile::tempdir().unwrap();
    let (code, out) = run(d.path(), "", &["init"]);
    assert_eq!(code, 0, "{out}");
    let (code, out) = run(d.path(), "", &["init"]);
    assert!(code == 1 && out.contains("уже существует"), "{out}");
    let (code, out) = run(d.path(), "", &["node", "list"]);
    assert_eq!(code, 0, "{out}");
}

#[test]
fn a_missing_or_broken_file_is_said_in_words() {
    let d = tempfile::tempdir().unwrap();
    let (code, out) = run(d.path(), "", &["-c", "no.yaml", "status"]);
    assert!(code == 1 && out.contains("no.yaml"), "{out}");
    fs::write(d.path().join("bad.yaml"), "version: 1\nmaster: [").unwrap();
    let (code, out) = run(d.path(), "", &["-c", "bad.yaml", "node", "list"]);
    assert!(code == 1 && !out.contains("panicked"), "{out}");
}

#[test]
fn a_copy_goes_to_another_computer_with_its_secrets() {
    let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let yaml = "version: 1\nmaster: {name: ru, host: 203.0.113.10}\nnodes: []\n";
    let state = r#"{"servers": {"ru": {"token": "тайна"}}}"#;
    fs::write(a.path().join("fleet.yaml"), yaml).unwrap();
    fs::create_dir(a.path().join(".xui-fleet")).unwrap();
    fs::write(a.path().join(".xui-fleet/state.json"), state).unwrap();
    let copy = b.path().join("copy.xfleet");
    let copy = copy.to_str().unwrap();

    let (code, out) = run(a.path(), "short\n", &["app-export", copy]);
    assert!(code == 1 && !Path::new(copy).exists(), "{out}");
    let (code, out) = run(a.path(), "длинный пароль\n", &["app-export", copy]);
    assert_eq!(code, 0, "{out}");
    let raw = fs::read(copy).unwrap();
    assert!(
        !raw.windows(12).any(|w| w == b"203.0.113.10"),
        "не зашифровано"
    );

    let import = ["-c", "fleet.yaml", "app-import", copy];
    let (code, out) = run(b.path(), "другой пароль\n", &import);
    assert!(code == 1 && !b.path().join("fleet.yaml").exists(), "{out}");
    let (code, out) = run(b.path(), "длинный пароль\n", &import);
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        fs::read_to_string(b.path().join("fleet.yaml")).unwrap(),
        yaml
    );
    let got = fs::read_to_string(b.path().join(".xui-fleet/state.json")).unwrap();
    assert!(got.contains("тайна"), "{got}");
    // what is already set up is replaced only when asked
    let (code, out) = run(b.path(), "длинный пароль\n", &import);
    assert_eq!(code, 1, "{out}");
}
