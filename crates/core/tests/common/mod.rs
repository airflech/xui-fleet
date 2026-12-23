//! A network that lives in memory: the 3x-ui panels of the master and the nodes answer over HTTP, their servers answer the
//! scripts sent over SSH. The program under test is the whole application, called the way the page calls it.
#![allow(dead_code)]
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, HashSet},
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use tempfile::TempDir;
use xui_fleet_core::{
    app::{App, Desktop, Install},
    ssh::{Connect, Output, Shell, SshError, Tunnel},
    util::{Log, Loose},
    yaml,
};

pub const REMOTE: &str = "/tmp/xui-fleet-test-sync";
const CERT: &str = "-----BEGIN CERTIFICATE-----\nAAEC\n-----END CERTIFICATE-----\n";

fn template() -> Value {
    json!({"log": {"loglevel": "warning"}, "inbounds": [{"tag": "api", "port": 62789}],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "blocked", "protocol": "blackhole"}],
        "routing": {"domainStrategy": "AsIs", "rules": [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
            {"type": "field", "ip": ["geoip:private"], "outboundTag": "blocked"}]}})
}

pub struct World {
    pub nodes: Vec<Value>,
    pub inbounds: Vec<Value>,
    pub clients: Map<String, Value>,
    pub hosts: Vec<Value>,
    pub template: Value,
    pub settings: Value,
    node_templates: BTreeMap<String, Value>,
    /// What changed something on the panel: method and path.
    pub writes: Vec<String>,
    /// Scripts sent to servers.
    pub scripts: Vec<(String, String)>,
    /// Servers that do not answer over SSH.
    pub down: HashSet<String>,
    /// The panel of the master does not answer.
    pub panel_dead: bool,
    /// Traffic through the entries does not get through.
    pub no_traffic: bool,
    /// Cloudflare answers the pings of the servers.
    pub cf_pings: bool,
    /// Checks with real traffic, by the name of the entry.
    pub probes: Vec<String>,
    /// Nginx on the master listens where it was told.
    pub gate_fails: bool,
    installed: HashSet<String>,
    gate: String,
    seq: i64,
}

impl Default for World {
    fn default() -> Self {
        Self {
            nodes: vec![],
            inbounds: vec![],
            clients: Map::new(),
            hosts: vec![],
            template: template(),
            settings: json!({"subEnable": true, "subPort": 2096, "webPort": 2053, "subPath": "/s/", "subCertFile": "/c", "webCertFile": "/c", "webKeyFile": "/k"}),
            node_templates: BTreeMap::new(),
            writes: vec![],
            scripts: vec![],
            down: HashSet::new(),
            panel_dead: false,
            no_traffic: false,
            cf_pings: false,
            probes: vec![],
            gate_fails: false,
            installed: HashSet::new(),
            gate: String::new(),
            seq: 0,
        }
    }
}

type Answer = Result<Value, String>;

fn after<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    path.strip_prefix(prefix)
}

fn decode(text: &str) -> String {
    url::form_urlencoded::parse(format!("x={}", text.replace('+', "%2B")).as_bytes())
        .next()
        .map(|p| p.1.into_owned())
        .unwrap_or_default()
}

fn without(v: &Value, key: &str) -> Value {
    let mut v = v.clone();
    v.as_object_mut().unwrap().shift_remove(key);
    v
}

fn attached(client: &Value) -> Vec<i64> {
    client
        .arr("inboundIds")
        .iter()
        .filter_map(Value::as_i64)
        .collect()
}

impl World {
    fn next(&mut self) -> i64 {
        self.seq += 1;
        self.seq
    }

    pub fn tags(&self) -> Vec<String> {
        let mut t: Vec<String> = self.inbounds.iter().map(|i| i.s("tag")).collect();
        t.sort();
        t
    }

    pub fn inbound(&self, tag: &str) -> &Value {
        self.inbounds
            .iter()
            .find(|i| i["tag"] == tag)
            .unwrap_or_else(|| panic!("нет {tag}: {:?}", self.tags()))
    }

    /// Entries a user has, by tag.
    pub fn entries_of(&self, email: &str) -> Vec<String> {
        let ids = attached(&self.clients[email]);
        let mut t: Vec<String> = self
            .inbounds
            .iter()
            .filter(|i| ids.contains(&i.i("id")))
            .map(|i| i.s("tag"))
            .collect();
        t.sort();
        t
    }

    fn panel(
        &mut self,
        method: &str,
        full: &str,
        body: &Value,
        form: &Map<String, Value>,
    ) -> Answer {
        let (name, rest) = match after(full, "/p-").and_then(|r| r.split_once('/')) {
            Some((name, rest)) => (name.to_owned(), format!("/{rest}")),
            None => ("ru".to_owned(), full.to_owned()),
        };
        let path = rest.strip_prefix("/panel/api").unwrap_or(&rest).to_owned();
        if name != "ru" {
            return self.node_panel(&name, &path, form);
        }
        if self.panel_dead {
            return Err("панель лежит".into());
        }
        let reads = [
            "/setting/all",
            "/xray/",
            "/xray/testOutbound",
            "/clients/onlinesByGuid",
            "/clients/clientIpsByGuid",
            "/xray/outbound-subs/parse",
            "/clients/onlines",
            "/clients/lastOnline",
        ];
        if method != "GET"
            && !reads.contains(&path.as_str())
            && !path.starts_with("/clients/hwids")
            && !path.starts_with("/clients/ips")
            && !path.starts_with("/nodes/probe")
        {
            self.writes.push(format!("{method} {path}"));
        }
        let ok = Ok(Value::Null);
        match path.as_str() {
            "/server/status" => {
                return Ok(
                    json!({"xray": {"state": "running", "version": "26.1.1"}, "panelVersion": "3.11.0", "panelGuid": "GUID-M"}),
                )
            }
            "/server/getNewX25519Cert" => {
                let k = self.next();
                return Ok(
                    json!({"privateKey": format!("PRIV{k}"), "publicKey": format!("PUB{k}")}),
                );
            }
            "/server/getNewVlessEnc" => {
                let k = self.next();
                return Ok(
                    json!({"auths": [{"id": "x25519", "decryption": "X", "encryption": "X"}, {"id": "mlkem768", "decryption": format!("mlkem.D{k}"), "encryption": format!("mlkem.E{k}")}]}),
                );
            }
            "/server/restartXrayService" | "/setting/restartPanel" => return ok,
            "/setting/all" => return Ok(self.settings.clone()),
            "/setting/update" => {
                self.settings = body.clone();
                return ok;
            }
            "/xray/" => return Ok(json!(json!({"xraySetting": self.template}).to_string())),
            "/xray/update" => {
                self.template =
                    serde_json::from_str(form["xraySetting"].as_str().unwrap()).unwrap();
                return ok;
            }
            "/xray/warp/data" => return Ok(json!("")),
            "/xray/outbound-subs/parse" => {
                let link = |i: &Value| json!({"protocol": i["protocol"], "settings": {"address": "127.0.0.1", "port": i["port"]}});
                return Ok(json!(self.inbounds.iter().map(link).collect::<Vec<_>>()));
            }
            "/xray/warp/reg" => return Ok(warp_account("ru")),
            "/xray/testOutbound" => {
                let o: Value = serde_json::from_str(form["outbound"].as_str().unwrap()).unwrap();
                self.probes.push(o.s("tag"));
                return Ok(self.test_outbound(&o));
            }
            "/nodes/list" => return Ok(json!(self.nodes)),
            "/nodes/add" => {
                let mut n = without(body, "apiToken");
                n["id"] = json!(self.next());
                n["status"] = json!("online");
                n["hasApiToken"] = json!(true);
                n["guid"] = json!(format!("GUID-{}", body.s("name")));
                self.nodes.push(n.clone());
                return Ok(n);
            }
            "/inbounds/list" => {
                let mut out = self.inbounds.clone();
                for i in out.iter_mut().filter(|i| i["protocol"] == "hysteria") {
                    let id = i.i("id");
                    let has: Vec<Value> = self
                        .clients
                        .iter()
                        .filter(|(_, c)| attached(c).contains(&id))
                        .map(|(e, _)| json!({"email": e, "auth": format!("auth-{e}")}))
                        .collect();
                    i["settings"]["clients"] = json!(has);
                }
                return Ok(json!(out));
            }
            "/inbounds/add" => {
                if self.inbounds.iter().any(|i| i["tag"] == body["tag"]) {
                    return Err("tag exists".into());
                }
                let mut i = body.clone();
                i["id"] = json!(self.next());
                self.inbounds.push(i.clone());
                return Ok(i);
            }
            "/clients/list" => return Ok(self.clients.values().cloned().collect()),
            "/clients/add" => {
                let c = &body["client"];
                let email = c.s("email");
                if self.clients.contains_key(&email) {
                    return Err("duplicate email".into());
                }
                let mut c = c.clone();
                c["uuid"] = json!(format!("uuid-{email}"));
                c["inboundIds"] = body["inboundIds"].clone();
                self.clients.insert(email, c);
                return ok;
            }
            "/clients/bulkAttach" | "/clients/bulkDetach" => {
                let ids: Vec<i64> = body
                    .arr("inboundIds")
                    .iter()
                    .filter_map(Value::as_i64)
                    .collect();
                for email in body.strs("emails") {
                    let c = self.clients.get_mut(&email).ok_or("not found")?;
                    let mut now = attached(c);
                    now.retain(|i| !ids.contains(i));
                    if path.ends_with("Attach") {
                        now.extend(&ids);
                    }
                    c["inboundIds"] = json!(now);
                }
                return ok;
            }
            "/hosts/list" => return Ok(json!(self.hosts)),
            "/clients/onlines" => return Ok(self.clients.keys().take(1).cloned().collect()),
            "/clients/lastOnline" => {
                return Ok(Value::Object(
                    self.clients.keys().map(|e| (e.clone(), json!(5))).collect(),
                ))
            }
            "/clients/onlinesByGuid" => {
                return Ok(json!({"GUID-de": self.clients.keys().collect::<Vec<_>>()}))
            }
            "/clients/clientIpsByGuid" => return Ok(json!({})),
            _ => {}
        }
        if path.starts_with("/clients/list/paged") {
            let first = path.contains("?page=1&");
            let items: Vec<Value> = self
                .clients
                .values()
                .map(|c| {
                    let mut c = c.clone();
                    c["up"] = json!(1);
                    c["down"] = json!(2);
                    c["lastOnline"] = json!(0);
                    c
                })
                .collect();
            return Ok(
                json!({"items": if first { items } else { vec![] }, "total": self.clients.len()}),
            );
        }
        if let Some(id) = after(&path, "/nodes/update/") {
            for n in self
                .nodes
                .iter_mut()
                .filter(|n| n.i("id").to_string() == id)
            {
                for (k, v) in without(body, "apiToken").as_object().unwrap() {
                    n[k] = v.clone();
                }
            }
            return ok;
        }
        if let Some(id) = after(&path, "/nodes/del/") {
            self.nodes.retain(|n| n.i("id").to_string() != id);
            return ok;
        }
        if path.starts_with("/nodes/probe/") {
            return Ok(json!({}));
        }
        if let Some(id) = after(&path, "/inbounds/update/") {
            for i in self
                .inbounds
                .iter_mut()
                .filter(|i| i.i("id").to_string() == id)
            {
                let own = i["id"].clone();
                *i = body.clone();
                i["id"] = own;
            }
            return ok;
        }
        if let Some(id) = after(&path, "/inbounds/setEnable/") {
            for i in self
                .inbounds
                .iter_mut()
                .filter(|i| i.i("id").to_string() == id)
            {
                i["enable"] = body["enable"].clone();
            }
            return ok;
        }
        if let Some(id) = after(&path, "/inbounds/del/") {
            self.inbounds.retain(|i| i.i("id").to_string() != id);
            for c in self.clients.values_mut() {
                let left: Vec<i64> = attached(c)
                    .into_iter()
                    .filter(|i| i.to_string() != id)
                    .collect();
                c["inboundIds"] = json!(left);
            }
            return ok;
        }
        if let Some(e) = after(&path, "/clients/get/") {
            let c = self.clients.get(&decode(e)).ok_or("not found")?;
            return Ok(json!({"client": without(c, "inboundIds"), "inboundIds": c["inboundIds"]}));
        }
        if let Some(e) = after(&path, "/clients/update/") {
            let old = self.clients.shift_remove(&decode(e)).ok_or("not found")?;
            let mut c = without(body, "id");
            c["uuid"] = old["uuid"].clone();
            c["inboundIds"] = old["inboundIds"].clone();
            self.clients.insert(old.s("email"), c);
            return ok;
        }
        if let Some(e) = after(&path, "/clients/del/") {
            self.clients.shift_remove(&decode(e));
            return ok;
        }
        if path == "/hosts/add" || path.starts_with("/hosts/update/") {
            let group = after(&path, "/hosts/update/")
                .map_or_else(|| format!("g{}", self.hosts.len() + 100), Into::into);
            self.hosts.retain(|h| h["groupId"] != group);
            let mut h = body.clone();
            h["groupId"] = json!(group);
            self.hosts.push(h);
            return ok;
        }
        if let Some(group) = after(&path, "/hosts/del/") {
            self.hosts.retain(|h| h["groupId"] != group);
            return ok;
        }
        if path.starts_with("/clients/hwids/") {
            return Ok(
                json!([{"id": 1, "deviceOs": "iOS", "userAgent": "Happ/1.2/x", "lastSeen": 4, "firstSeen": 1}]),
            );
        }
        if path.starts_with("/clients/ips/") {
            return Ok(json!([{"ip": "2.2.2.2", "time": "2026-01-01 00:00:00", "node": "de"}]));
        }
        if path.starts_with("/clients/resetTraffic/") {
            return ok;
        }
        Err(format!("нет такого пути {method} {path}"))
    }

    fn node_panel(&mut self, name: &str, path: &str, form: &Map<String, Value>) -> Answer {
        let t = self
            .node_templates
            .entry(name.to_owned())
            .or_insert_with(template);
        Ok(match path {
            "/server/status" => json!({"xray": {"state": "running"}, "panelVersion": "3.11.0"}),
            "/xray/" => json!(json!({"xraySetting": t}).to_string()),
            "/xray/update" => {
                *t = serde_json::from_str(form["xraySetting"].as_str().unwrap()).unwrap();
                Value::Null
            }
            "/xray/warp/data" => json!(""),
            "/xray/warp/reg" => warp_account(name),
            "/server/restartXrayService" => Value::Null,
            other => return Err(format!("панель ноды: {other}")),
        })
    }

    /// Works only when the master dials with a client that really sits on the entry of the node.
    fn test_outbound(&self, o: &Value) -> Value {
        let s = &o["settings"];
        let (port, id) = (s["port"].as_i64(), s["id"].as_str());
        let there: Vec<i64> = self
            .inbounds
            .iter()
            .filter(|i| i.i("nodeId") != 0 && i["port"].as_i64() == port)
            .map(|i| i.i("id"))
            .collect();
        let known = o["protocol"] != "vless"
            || id.is_none()
            || self
                .clients
                .values()
                .any(|c| c["uuid"].as_str() == id && attached(c).iter().any(|i| there.contains(i)));
        if known && !self.no_traffic {
            json!({"success": true, "delay": 40, "egress": {"ipv4": "5.5.5.5", "country": "DE"}})
        } else {
            json!({"success": false, "error": "EOF"})
        }
    }

    fn script(&mut self, name: &str, s: &str) -> (i64, String) {
        let ok = |t: &str| (0, t.to_owned());
        if s.contains("os-release") {
            let v = if self.installed.contains(name) {
                "xui=v3.11.0\n"
            } else {
                ""
            };
            return (0, format!("os=debian 13\narch=x86_64\ninit=systemd\n{v}"));
        }
        if s.contains("install.sh") {
            self.installed.insert(name.to_owned());
            return ok("");
        }
        if s.contains("-getCert true") && s.contains("sed -n") {
            return ok("/a.pem\n/b.pem\n");
        }
        if s.contains("-show true") {
            return (0, format!("port: 2053\nwebBasePath: /p-{name}/\n"));
        }
        if s.contains("-getApiToken") {
            return (0, format!("apiToken: TOK-{name}\n"));
        }
        if s.contains("XUIFLEETCONF") {
            let same = self.gate == s;
            self.gate = s.to_owned();
            return ok(if same { "same\n" } else { "changed\n" });
        }
        if s.contains("echo listening") {
            return ok(if self.gate_fails {
                "missing\n"
            } else {
                "listening\n"
            });
        }
        if s.contains("echo removed") {
            self.gate.clear();
            return ok("removed\n");
        }
        let answers: &[(&[&str], &str)] = &[
            (&["-getCert"], "cert: \n"),
            (&["dgst"], "PIN=\n"),
            (&["sed -n 's/^subPort: //p'"], "2096\n"),
            (&["server/status"], "200"),
            (
                &["ss -Htuln | awk '{print $1, $5}'"],
                "tcp 0.0.0.0:22\nudp 0.0.0.0:53\n",
            ),
            (&["/dev/tcp/127.0.0.1/$p"], ""),
            (&["ALLOW' && echo"], "added\n"),
            (&["seq 6"], "6"),
            (
                &["dns-query"],
                r#"{"Answer": [{"type": 1, "data": "127.0.0.1"}]}"#,
            ),
            (&["NOFILE"], "U=admin\nP=pw\nR=\"success\":true\n"),
            (&["hostname -I"], "9.9.9.9\n---\nv6\n---\n443\n12096\n"),
            (&["s_client", "CHECK_IP"], "1.1.1.5 shop.example\n"),
            (
                &["s_client"],
                "10.0.0.7 shop7.example\n10.0.0.8 shop8.example\n",
            ),
            (&["xf-warp.json"], "204:0.45 204:0.48 204:0.41 colo=FRA\n"),
            (&["xf-warp2"], "w:204:0.05 w:204:0.06 d:204:0.03 d:204:0.02"),
            (&["ipinfo.io"], "DE\n"),
            (&["FLEET_PORTS"], "удалено: /etc/x-ui\n"),
            (&["base64 -w0 /"], ""),
            (&["http_code", "--resolve"], "200"),
            (
                &["api.telegram.org"],
                r#"{"ok": true, "result": {"username": "my_bot"}}"#,
            ),
            (&["ping"], "1.5\n2.5\n"),
        ];
        if self.cf_pings && s.contains("ping -c 10") {
            return ok("5.0\n7.0\n6.0\n");
        }
        if s.starts_with("cat /a.pem") {
            return ok(CERT);
        }
        if s.starts_with("cat /b.pem") {
            return ok("KEY\n");
        }
        ok(answers
            .iter()
            .find(|(all, _)| all.iter().all(|x| s.contains(x)))
            .map_or("", |a| a.1))
    }
}

fn warp_account(name: &str) -> Value {
    json!(json!({"data": {"private_key": format!("PK-{name}"), "client_id": "AQID"}, "config": {"config": {
        "peers": [{"public_key": "PUB", "endpoint": {"host": "engage.cloudflareclient.com:2408"}}],
        "interface": {"addresses": {"v4": "172.16.0.2", "v6": "2606::1"}}}}})
    .to_string())
}

type Shared = Arc<Mutex<World>>;

fn serve(world: Shared) -> u16 {
    let server = Arc::new(tiny_http::Server::http("127.0.0.1:0").unwrap());
    let port = server.server_addr().to_ip().unwrap().port();
    for _ in 0..4 {
        let (server, world) = (server.clone(), world.clone());
        std::thread::spawn(move || {
            while let Ok(mut r) = server.recv() {
                let mut raw = String::new();
                r.as_reader().read_to_string(&mut raw).unwrap();
                let kind = r
                    .headers()
                    .iter()
                    .find(|h| h.field.equiv("Content-Type"))
                    .map(|h| h.value.to_string())
                    .unwrap_or_default();
                let body = if kind.contains("json") {
                    serde_json::from_str(&raw).unwrap_or_default()
                } else {
                    Value::Null
                };
                let form = if kind.contains("form") {
                    url::form_urlencoded::parse(raw.as_bytes())
                        .map(|(k, v)| (k.into_owned(), json!(v)))
                        .collect()
                } else {
                    Map::new()
                };
                let (path, query) = r
                    .url()
                    .split_once('?')
                    .map_or((r.url().to_owned(), None), |(p, q)| {
                        (p.to_owned(), Some(q.to_owned()))
                    });
                let path = query
                    .filter(|_| path.ends_with("/paged"))
                    .map_or(path.clone(), |q| format!("{path}?{q}"));
                let method = r.method().to_string();
                let answer = if path.ends_with("/server/getDb") {
                    Err("db".to_owned())
                } else {
                    world.lock().unwrap().panel(&method, &path, &body, &form)
                };
                let _ = if path.ends_with("/server/getDb") && !world.lock().unwrap().panel_dead {
                    r.respond(tiny_http::Response::from_data(database()))
                } else {
                    let text = match answer {
                        Ok(v) => json!({"success": true, "msg": "", "obj": v}),
                        Err(e) => json!({"success": false, "msg": e, "obj": null}),
                    };
                    r.respond(tiny_http::Response::from_string(text.to_string()))
                };
            }
        });
    }
    port
}

fn database() -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("x.db");
    let db = rusqlite::Connection::open(&file).unwrap();
    db.execute_batch(
        "create table inbounds(id integer primary key, tag text, port int, protocol text, remark text, settings text, stream_settings text, sniffing text, enable int, up int, down int, total int, node_id int);
         create table clients(id integer primary key, email text); create table nodes(id integer primary key); create table settings(key text, value text);
         create table client_inbounds(client_id int, inbound_id int); insert into clients(email) values('alice');",
    )
    .unwrap();
    drop(db);
    std::fs::read(file).unwrap()
}

struct Server {
    name: String,
    world: Shared,
    port: u16,
}

fn bash(script: &str) -> (i64, String, String) {
    let exe = if cfg!(windows) {
        r"C:\Program Files\Git\bin\bash.exe"
    } else {
        "bash"
    };
    let mut p = Command::new(exe)
        .arg("-s")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = p.stdin.take().unwrap();
    let text = script.to_owned();
    let writer = std::thread::spawn(move || stdin.write_all(text.as_bytes()));
    let out = p.wait_with_output().unwrap();
    let _ = writer.join();
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    (
        out.status.code().unwrap_or(1).into(),
        text(&out.stdout),
        text(&out.stderr),
    )
}

impl Shell for Server {
    fn name(&self) -> &str {
        &self.name
    }

    fn exec(&self, script: &str, _silence: u64) -> anyhow::Result<Output> {
        if script.contains(REMOTE) {
            let (code, out, err) = bash(script);
            return Ok(Output { code, out, err });
        }
        let mut w = self.world.lock().unwrap();
        w.scripts.push((self.name.clone(), script.to_owned()));
        let (code, out) = w.script(&self.name, script);
        Ok(Output {
            code,
            out,
            err: String::new(),
        })
    }

    fn forward(&self, _port: u16) -> anyhow::Result<Tunnel> {
        Ok(Tunnel::local(self.port))
    }
}

/// The system around the program, without a window.
struct NoWindow(PathBuf);

impl Desktop for NoWindow {
    fn open(&self, _target: &str) -> anyhow::Result<()> {
        Ok(())
    }
    fn save_as(&self, _name: &str) -> anyhow::Result<Option<PathBuf>> {
        Ok(Some(self.0.clone()))
    }
    fn download(&self, version: &str, _log: &Log) -> anyhow::Result<Install> {
        anyhow::bail!("версия {version}: в проверке не скачивается")
    }
    fn unattended(&self) -> bool {
        false
    }
}

/// A computer with the program and a network it manages. One at a time: the data folder is set for the whole process.
pub struct Net {
    pub app: Arc<App>,
    pub world: Shared,
    pub dir: TempDir,
    connect: Connect,
    _alone: MutexGuard<'static, ()>,
}

pub const FLEET: &str = "version: 1
master: {name: ru, host: 127.0.0.1, label: Москва}
nodes:
  - {name: de, host: 127.0.0.1, label: Германия}
users:
  - name: alice
";

pub fn net(fleet: &str) -> Net {
    static ALONE: Mutex<()> = Mutex::new(());
    let alone = ALONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    std::env::set_var("XUI_FLEET_NO_WAIT", "1");
    std::env::set_var("XUI_FLEET_SYNC_REMOTE", REMOTE);
    let dir = tempfile::tempdir().unwrap();
    let world = Shared::default();
    let port = serve(world.clone());
    let to = world.clone();
    let connect: Connect = Arc::new(move |t| {
        if to.lock().unwrap().down.contains(&t.name) {
            return Err(SshError::Unreachable(format!("{}: не отвечает", t.name)).into());
        }
        Ok(Box::new(Server {
            name: t.name.clone(),
            world: to.clone(),
            port,
        }))
    });
    let app = computer(dir.path(), "one", &connect, fleet);
    Net {
        app,
        world,
        dir,
        connect,
        _alone: alone,
    }
}

fn computer(dir: &Path, name: &str, connect: &Connect, fleet: &str) -> Arc<App> {
    let home = dir.join(name);
    std::fs::create_dir_all(&home).unwrap();
    std::env::set_var("XUI_FLEET_DATA_DIR", &home);
    if !fleet.is_empty() {
        std::fs::write(home.join("fleet.yaml"), fleet).unwrap();
    }
    App::new(
        &home.join("fleet.yaml"),
        connect.clone(),
        Box::new(NoWindow(home.join("saved.xfleet"))),
    )
}

impl Net {
    pub fn world(&self) -> MutexGuard<'_, World> {
        self.world.lock().unwrap()
    }

    /// Another computer with nothing on it yet; from here on it is the current one.
    pub fn new_computer(&mut self, name: &str) -> Arc<App> {
        std::mem::replace(
            &mut self.app,
            computer(self.dir.path(), name, &self.connect, ""),
        )
    }

    /// Back to a computer that was here before.
    pub fn back_to(&mut self, name: &str) {
        self.app = computer(self.dir.path(), name, &self.connect, "");
    }

    pub fn get(&self, path: &str) -> Value {
        self.app
            .answer(path, None)
            .unwrap_or_else(|e| panic!("{path}: {e:#}"))
    }

    pub fn refused(&self, path: &str, body: Value) -> String {
        match self.app.answer(path, Some(body)) {
            Err(e) => format!("{e:#}"),
            Ok(v) => panic!("{path}: должно быть отказано, а вышло {v}"),
        }
    }

    fn wait(&self) -> Value {
        for _ in 0..6000 {
            if !self.app.job.running() {
                return self.app.job.view();
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("операция не закончилась");
    }

    /// Change something; the operation it starts must succeed. The operation is returned.
    pub fn post(&self, path: &str, body: Value) -> Value {
        self.app
            .answer(path, Some(body))
            .unwrap_or_else(|e| panic!("{path}: {e:#}"));
        let job = self.wait();
        assert!(job["ok"] != false, "{path}: {job:#}");
        job
    }

    /// The operation must fail; its log is returned.
    pub fn fails(&self, path: &str, body: Value) -> String {
        self.app
            .answer(path, Some(body))
            .unwrap_or_else(|e| panic!("{path}: {e:#}"));
        let job = self.wait();
        assert_eq!(job["ok"], false, "{path}: {job:#}");
        job.strs("lines").join("\n")
    }

    pub fn yaml(&self) -> Value {
        yaml::parse(&self.text()).unwrap()
    }

    pub fn text(&self) -> String {
        std::fs::read_to_string(self.app.path()).unwrap()
    }

    pub fn state(&self) -> Value {
        let file = self
            .app
            .path()
            .with_file_name(".xui-fleet")
            .join("state.json");
        serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap()
    }
}
