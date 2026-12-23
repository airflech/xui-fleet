//! SSH against a real `sshd` on this computer (skipped where there is none).
use serde_json::json;
use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};
use xui_fleet_core::{
    config::SshConfig,
    pool,
    ssh::{is_unreachable, route, Shell, Target},
    state::State,
};

fn tool(name: &str) -> Option<PathBuf> {
    [
        "C:/Program Files/Git/usr/bin",
        "/usr/sbin",
        "/usr/bin",
        "/usr/local/sbin",
    ]
    .iter()
    .flat_map(|d| {
        [
            Path::new(d).join(name),
            Path::new(d).join(format!("{name}.exe")),
        ]
    })
    .find(|p| p.is_file())
}

fn unix(p: &Path) -> String {
    let s = p.to_string_lossy().replace('\\', "/");
    match s.split_once(":/") {
        Some((d, rest)) if cfg!(windows) => format!("/{}/{rest}", d.to_lowercase()),
        _ => s,
    }
}

struct Server {
    child: Child,
    port: u16,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn keygen(path: &Path, kind: &str) {
    let ok = Command::new(tool("ssh-keygen").unwrap())
        .args(["-q", "-t", kind, "-N", "", "-f"])
        .arg(unix(path))
        .status()
        .unwrap();
    assert!(ok.success());
}

fn sshd(dir: &Path, host_keys: &[&str]) -> Option<Server> {
    let bin = tool("sshd")?;
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut conf = format!(
        "Port {port}\nListenAddress 127.0.0.1\nAuthorizedKeysFile {}\nStrictModes no\nPidFile none\nPasswordAuthentication no\n",
        unix(&dir.join("client.pub"))
    );
    for k in host_keys {
        conf += &format!("HostKey {}\n", unix(&dir.join(k)));
    }
    let file = dir.join(format!("sshd-{port}.conf"));
    fs::write(&file, conf).unwrap();
    let child = Command::new(bin)
        .args(["-D", "-e", "-f"])
        .arg(unix(&file))
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Some(Server { child, port })
}

fn user() -> String {
    std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "root".into())
}

fn target(dir: &Path, port: u16, state: &State) -> Target {
    let key = dir.join("client").to_string_lossy().into_owned();
    // "root" here would mean "no sudo": the login name goes in only when it is not needed for that
    Target {
        name: "srv".into(),
        host: "127.0.0.1".into(),
        cfg: SshConfig {
            user: Some(user()),
            port: Some(port),
            key: Some(key),
            ..SshConfig::default()
        },
        state: state.clone(),
        jump: None,
        note: None,
    }
}

#[test]
fn a_real_server() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    if tool("sshd").is_none() || tool("ssh-keygen").is_none() {
        eprintln!("пропущено: нет sshd");
        return;
    }
    keygen(&dir.join("client"), "ed25519");
    keygen(&dir.join("host_ed"), "ed25519");
    keygen(&dir.join("host_ec"), "ecdsa");
    // A plain user on this computer has no sudo: a stand-in that just runs the command.
    let state = State::open(&dir.join("state.json")).unwrap();
    let srv = sshd(dir, &["host_ed", "host_ec"]).unwrap();
    let t = target(dir, srv.port, &state);
    let ssh = match t.connect_plain() {
        Ok(s) => s,
        Err(e) => panic!("{e}"),
    };
    assert!(state
        .text("srv", "ssh_host_key")
        .unwrap()
        .starts_with("ssh-ed25519 "));

    let r = ssh.attempt("echo привет; echo беда >&2; exit 3").unwrap();
    assert_eq!(
        (r.code, r.out.as_str(), r.err.as_str()),
        (3, "привет\n", "беда\n")
    );
    let e = ssh.run("echo причина >&2; exit 4").unwrap_err().to_string();
    assert!(e.contains("кодом 4") && e.contains("причина"), "{e}");
    assert_eq!(
        ssh.run_env("printf %s \"$A\"", &[("A", "it's «x»")], 60)
            .unwrap(),
        "it's «x»"
    );
    // more than one SSH packet both ways (bash on Windows reads its input byte by byte, so not megabytes)
    let big = "x".repeat(120_000);
    let r = ssh
        .attempt(&format!("cat <<'EOF' | tee /dev/stderr\n{big}\nEOF"))
        .unwrap();
    assert_eq!((r.out.len(), r.err.len()), (big.len() + 1, big.len() + 1));

    // a tunnel to a service that only the server sees
    let echo = TcpListener::bind("127.0.0.1:0").unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in echo.incoming().flatten() {
            std::thread::spawn(move || {
                let mut b = [0; 4];
                s.read_exact(&mut b).unwrap();
                s.write_all(&b).unwrap();
            });
        }
    });
    let tunnel = ssh.forward(echo_port).unwrap();
    for _ in 0..3 {
        let mut s = TcpStream::connect(("127.0.0.1", tunnel.port)).unwrap();
        s.write_all(b"ping").unwrap();
        let mut b = [0; 4];
        s.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"ping");
    }
    drop(tunnel);
    drop(ssh);

    // another type of key is remembered: the server proves that one, it is not "changed"
    let ec = fs::read_to_string(dir.join("host_ec.pub")).unwrap();
    let ec = ec.split_whitespace().take(2).collect::<Vec<_>>().join(" ");
    state.update("srv", json!({"ssh_host_key": ec})).unwrap();
    t.connect_plain().unwrap();
    // a different key is refused
    state
        .update("srv", json!({"ssh_host_key": "ssh-ed25519 AAAA"}))
        .unwrap();
    let e = t.connect_plain().err().unwrap();
    assert!(
        e.to_string().contains("ключ хоста изменился") && !is_unreachable(&e),
        "{e}"
    );
    state.drop_key("srv", "ssh_host_key").unwrap();

    // a wrong key: refused login, not «unreachable»
    keygen(&dir.join("other"), "ed25519");
    let mut wrong = t.clone();
    wrong.cfg.key = Some(dir.join("other").to_string_lossy().into_owned());
    let e = wrong.connect_plain().err().unwrap();
    assert!(
        e.to_string().contains("отклонил вход") && !is_unreachable(&e),
        "{e}"
    );

    // nothing listens there; with a way through the master the connection still works and the way is remembered
    let master = t.clone();
    let mut blocked = t.clone();
    blocked.name = "node".into();
    blocked.host = "localhost".into();
    let said = Arc::new(Mutex::new(vec![]));
    let log = said.clone();
    blocked.note = Some(Arc::new(move |m| log.lock().unwrap().push(m)));
    let free = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut dead = blocked.clone();
    dead.cfg.port = Some(free);
    let e = dead.connect_plain().err().unwrap();
    assert!(is_unreachable(&e), "{e}");
    dead.jump = Some(Arc::new(move || master.clone()));
    let e = dead.connect_plain().err().unwrap();
    assert!(e.to_string().contains("ни через главный сервер"), "{e}");
    // remembered: straight through the master, without trying the direct way
    let master = t.clone();
    blocked.jump = Some(Arc::new(move || master.clone()));
    state
        .update(
            "node",
            json!({"ssh_route": {"via": "master", "at": xui_fleet_core::util::now()}}),
        )
        .unwrap();
    let s = blocked.connect_plain().unwrap();
    assert!(s.via_master);
    assert_eq!(s.run("echo ok").unwrap(), "ok\n");
    state
        .update("node", json!({"ssh_route": {"via": "master", "at": 0}}))
        .unwrap();
    assert!(!blocked.connect_plain().unwrap().via_master);
    assert_eq!(route(&state, "node")["via"], "direct");
    assert!(said
        .lock()
        .unwrap()
        .iter()
        .any(|m| m.contains("снова доступен")));
}

#[test]
fn one_connection_for_several_reads() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    if tool("sshd").is_none() || tool("ssh-keygen").is_none() {
        eprintln!("пропущено: нет sshd");
        return;
    }
    keygen(&dir.join("client"), "ed25519");
    keygen(&dir.join("host_ed"), "ed25519");
    let state = State::open(&dir.join("state.json")).unwrap();
    let srv = sshd(dir, &["host_ed"]).unwrap();
    let t = target(dir, srv.port, &state);
    let logins = Arc::new(Mutex::new(0));
    let count = logins.clone();
    let connect = pool::keep(Arc::new(move |t: &Target| {
        *count.lock().unwrap() += 1;
        Ok(Box::new(t.connect_plain()?))
    }));
    let made = || *logins.lock().unwrap();
    let ok = |t: &Target| assert_eq!(connect(t).unwrap().run("echo ok").unwrap(), "ok\n");

    ok(&t);
    ok(&t);
    // two at once share it, and the end of one does not close the other
    let (a, b) = (connect(&t).unwrap(), connect(&t).unwrap());
    drop(a);
    assert_eq!(b.run("echo ok").unwrap(), "ok\n");
    drop(b);
    assert_eq!(made(), 1);

    // a server reached through the master is not kept
    let mut far = t.clone();
    far.name = "node".into();
    let master = t.clone();
    far.jump = Some(Arc::new(move || master.clone()));
    ok(&far);
    ok(&far);
    assert_eq!(made(), 3);

    // another login is another connection: here the remembered host key was forgotten
    state.drop_key("srv", "ssh_host_key").unwrap();
    ok(&t);
    assert_eq!(made(), 4);
    ok(&t);
    assert_eq!(made(), 4);

    // the server closed it (a restart, a computer that slept): a new one by itself, no error
    connect(&t).unwrap().attempt("kill $PPID").ok();
    ok(&t);
    assert_eq!(made(), 5);
}
