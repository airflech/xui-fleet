//! What this computer itself sees: the way to every server, and whether the subscription opens on each domain.
use crate::{
    config::{FleetConfig, Server, TlsConfig},
    http, net,
    util::{median, round_i, Loose},
    xrayconf as xc,
};
use indexmap::IndexMap;
use regex::bytes::Regex;
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, HashMap},
    net::UdpSocket,
    sync::{Arc, LazyLock},
    thread,
    time::{Duration, Instant},
};

/// TEST-NET: nothing answers there, unless a VPN on this computer fakes it.
const FAKE: &str = "192.0.2.1";

/// Round trip to a server, ms: the median time to open a TCP connection (one round trip), on the first of `ports` that
/// answers. The ports are tried at once, so a server that answers on none costs one `timeout`, not one per port.
pub fn tcp_rtt(
    host: &str,
    ports: &[u16],
    tries: usize,
    timeout: f64,
    iface: Option<&str>,
) -> Option<i64> {
    let one = |port: u16| {
        let mut times = vec![];
        for _ in 0..tries {
            let start = Instant::now();
            if net::connect(host, port, Duration::from_secs_f64(timeout), iface).is_err() {
                break;
            }
            times.push(start.elapsed().as_secs_f64() * 1000.0);
        }
        median(&times).map(round_i)
    };
    thread::scope(|s| {
        let runs: Vec<_> = ports.iter().map(|p| s.spawn(move || one(*p))).collect();
        let got: Vec<_> = runs.into_iter().map(|r| r.join().ok().flatten()).collect();
        got.into_iter().flatten().next()
    })
}

/// Reply times from `ping` output, ms. Windows prints "время=17мс TTL=56" / "time<1ms TTL=56" (TTL in capitals, any
/// language), Linux and macOS "icmp_seq=1 ttl=56 time=15.2 ms" — case matters, or Linux's "seq=1 ttl=" would read as a time.
pub fn parse_ping(out: &[u8]) -> Vec<f64> {
    static TIMES: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?-u)[=<](\d+(?:[.,]\d+)?)\s?[^\s]{0,4}?\s+TTL=|time[=<]\s?(\d+(?:\.\d+)?)\s?ms",
        )
        .expect("regex")
    });
    let number = |c: regex::bytes::Captures| {
        let m = c.get(1).or_else(|| c.get(2))?;
        std::str::from_utf8(m.as_bytes())
            .ok()?
            .replace(',', ".")
            .parse()
            .ok()
    };
    TIMES.captures_iter(out).filter_map(number).collect()
}

/// Round trip by the system ping (what the person would see themselves); None when the host does not answer pings.
pub fn icmp_rtt(host: &str, iface: Option<&str>) -> Option<i64> {
    let mut cmd = std::process::Command::new("ping");
    if cfg!(windows) {
        cmd.args(["-n", "3", "-w", "1000", host]);
    } else if cfg!(target_os = "macos") {
        cmd.args(["-c", "3", "-i", "0.2", "-W", "1000"])
            .args(iface.map(|i| ["-b", i]).into_iter().flatten())
            .arg(host);
    } else {
        cmd.args(["-c", "3", "-i", "0.2", "-W", "1", host]);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // no console window
    }
    let out = cmd.stdin(std::process::Stdio::null()).output().ok()?.stdout;
    median(&parse_ping(&out)).map(round_i)
}

/// From this computer (where the person is): to the master and straight to every foreign server, by ping — the time to open a
/// TCP connection runs several ms higher (equipment on the way inspects new connections) and is only the fallback.
///
/// A VPN on this computer (Happ, v2RayTun… in TUN mode) answers every TCP connection itself, in 0–1 ms, and swallows pings: the
/// figures would be fake. On macOS the measurement goes around it; elsewhere a connection to an address that does not exist
/// tells it, and then the figures are left out (`vpn`: true).
pub fn route_rtts(cfg: &FleetConfig) -> Value {
    let iface = net::physical_interface();
    let iface = iface.as_deref();
    let ports = |s: &dyn Server, own: Option<u16>| -> Vec<u16> {
        own.into_iter()
            .chain([443, cfg.ssh_for(s).port()])
            .collect()
    };
    let mut targets = vec![(None, cfg.master.host.as_str(), ports(&cfg.master, None))];
    for n in &cfg.nodes {
        let d = cfg.direct_for(n, None);
        targets.push((
            Some(n.name.as_str()),
            &n.host,
            ports(n, d.port.filter(|p| d.enabled && *p != 0)),
        ));
    }
    // ping and the TCP fallback at once: a server that ignores pings does not wait for ping to give up
    let one = |host: &str, ports: &[u16]| {
        thread::scope(|s| {
            let tcp = s.spawn(|| tcp_rtt(host, ports, 3, 1.5, iface));
            icmp_rtt(host, iface).or_else(|| tcp.join().ok().flatten())
        })
    };
    let (faked, got) = thread::scope(|s| {
        let fake = s.spawn(|| tcp_rtt(FAKE, &[443], 1, 1.0, iface).is_some());
        let runs: Vec<_> = targets
            .iter()
            .map(|(name, host, ports)| (name, s.spawn(|| one(host, ports))))
            .collect();
        let got: Vec<_> = runs
            .into_iter()
            .map(|(name, r)| (*name, r.join().ok().flatten()))
            .collect();
        (fake.join().unwrap_or(false), got)
    });
    let of = |ms: Option<i64>| json!(ms.filter(|_| !faked));
    let nodes: Map<String, Value> = got
        .iter()
        .filter_map(|(name, ms)| Some(((*name)?.to_owned(), of(*ms))))
        .collect();
    let mut out = json!({"master": of(got[0].1), "nodes": nodes});
    if faked {
        out["vpn"] = json!(true);
    }
    out
}

/// IPv4 address of `name` asked straight from a public DNS through `iface`. A VPN in TUN mode answers the system's own lookups
/// with made-up addresses (198.18.x.x), which lead nowhere outside it.
fn resolve_direct(name: &str, iface: &str) -> Option<String> {
    let qid = u16::from_be_bytes(crate::util::random_bytes(2).try_into().ok()?);
    let mut q = [qid, 0x0100, 1, 0, 0, 0]
        .iter()
        .flat_map(|v: &u16| v.to_be_bytes())
        .collect::<Vec<u8>>();
    for part in idna::domain_to_ascii(name.trim_end_matches('.'))
        .ok()?
        .split('.')
    {
        q.push(u8::try_from(part.len()).ok()?);
        q.extend(part.bytes());
    }
    q.extend([0, 0, 1, 0, 1]);
    let ask = |server: &str| -> Option<String> {
        let socket =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).ok()?;
        net::bind_to(&socket, iface).ok()?;
        let socket: UdpSocket = socket.into();
        socket.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
        socket.send_to(&q, (server, 53)).ok()?;
        let mut buf = [0; 1500];
        let n = socket.recv(&mut buf).ok()?;
        parse_dns_a(&buf[..n], qid)
    };
    ["77.88.8.8", "1.1.1.1"].iter().find_map(|s| ask(s))
}

/// The first A record of a DNS answer to query `qid`.
pub fn parse_dns_a(data: &[u8], qid: u16) -> Option<String> {
    let word = |i: usize| Some(u16::from_be_bytes([*data.get(i)?, *data.get(i + 1)?]));
    let skip_name = |mut i: usize| {
        while let Some(&n) = data.get(i) {
            match n {
                0 => return i + 1,
                n if n & 0xC0 == 0xC0 => return i + 2,
                n => i += usize::from(n) + 1,
            }
        }
        i
    };
    if data.len() < 12 || word(0)? != qid {
        return None;
    }
    let mut pos = 12;
    for _ in 0..word(4)? {
        pos = skip_name(pos) + 4;
    }
    for _ in 0..word(6)? {
        pos = skip_name(pos);
        let (kind, size) = (word(pos)?, usize::from(word(pos + 8)?));
        pos += 10;
        if kind == 1 && size == 4 {
            return Some(
                data.get(pos..pos + 4)?
                    .iter()
                    .map(u8::to_string)
                    .collect::<Vec<_>>()
                    .join("."),
            );
        }
        pos += size;
    }
    None
}

/// Does the subscription answer on each domain from this computer (DNS, TCP and a valid certificate)? This is the user's own
/// network, so a domain blocked by the provider shows up here first.
pub fn domains(tls: &TlsConfig, users: &IndexMap<String, String>) -> BTreeMap<String, bool> {
    let (Some(main), Some(link)) = (tls.own_domain(), users.values().next()) else {
        return BTreeMap::new();
    };
    let port = url::Url::parse(link)
        .ok()
        .and_then(|u| u.port())
        .unwrap_or(443);
    let mut all = vec![main.to_owned()];
    all.extend(tls.reserve_domains.iter().filter(|d| *d != main).cloned());
    let iface = net::physical_interface();
    let check = |domain: &str| -> bool {
        let wait = Duration::from_secs(4);
        let stream = match &iface {
            Some(i) => {
                resolve_direct(domain, i).and_then(|ip| net::connect(&ip, port, wait, Some(i)).ok())
            }
            None => net::connect(domain, port, wait, None).ok(),
        };
        stream.is_some_and(|s| handshake(s, domain, wait).is_ok())
    };
    thread::scope(|s| {
        let runs: Vec<_> = all.iter().map(|d| (d, s.spawn(|| check(d)))).collect();
        runs.into_iter()
            .map(|(d, r)| (d.clone(), r.join().unwrap_or(false)))
            .collect()
    })
}

fn handshake(mut stream: std::net::TcpStream, domain: &str, wait: Duration) -> anyhow::Result<()> {
    static CONFIG: LazyLock<Arc<rustls::ClientConfig>> = LazyLock::new(|| {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let b = rustls::ClientConfig::builder_with_provider(http::provider())
            .with_safe_default_protocol_versions()
            .expect("tls");
        Arc::new(b.with_root_certificates(roots).with_no_client_auth())
    });
    stream.set_read_timeout(Some(wait))?;
    stream.set_write_timeout(Some(wait))?;
    let mut tls = rustls::ClientConnection::new(CONFIG.clone(), domain.to_owned().try_into()?)?;
    while tls.is_handshaking() {
        tls.complete_io(&mut stream)?;
    }
    Ok(())
}

/// Which ways in users really have, from the entries on the panel — what the map draws, whatever the settings say: an entry
/// counts when it is switched on and goes into subscriptions. Per node: cascade (via RU), direct, warp (any WARP entry, direct
/// or via RU); for the master: vpn (its own entries, traffic leaves from it) and warp. A node that has entries of none of these
/// kinds is not offered to users at all.
pub fn real_routes(master: &str, nodes: &[Value], inbounds: &[Value]) -> Value {
    let names: HashMap<i64, String> = nodes.iter().map(|n| (n.i("id"), n.s("name"))).collect();
    let mut hub = json!({"vpn": false, "warp": false});
    let mut out: Map<String, Value> = Map::new();
    let mut mark = |name: &str, keys: &[&str]| {
        let row = out
            .entry(name)
            .or_insert_with(|| json!({"cascade": false, "direct": false, "warp": false}));
        for k in keys {
            row[*k] = json!(true);
        }
    };
    for i in inbounds {
        let tag = i.s("tag");
        let Some((kind, owner)) = xc::inbound_kind(&tag) else {
            continue;
        };
        if i["enable"] == false || i.b("excludeFromSub") {
            continue;
        }
        let here = !i.b("nodeId");
        match kind {
            "rwarp" if here => mark(owner, &["cascade", "warp"]),
            "cascade" | "rxh" | "rhy2" if here => mark(owner, &["cascade"]),
            "direct" | "xhttp" | "hy2" | "warp" => {
                if here {
                    if owner == master {
                        // its WARP entry alone (master.warp) is not the VPN role
                        hub[if kind == "warp" { "warp" } else { "vpn" }] = json!(true);
                    }
                } else if let Some(name) = names.get(&i.i("nodeId")) {
                    mark(
                        name,
                        if kind == "warp" {
                            &["direct", "warp"]
                        } else {
                            &["direct"]
                        },
                    );
                }
            }
            _ => {}
        }
    }
    for n in nodes {
        mark(&n.s("name"), &[]); // every registered node gets a row, even with nothing offered
    }
    json!({"master": hub, "nodes": out})
}
