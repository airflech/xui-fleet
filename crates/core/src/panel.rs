//! Client for the 3x-ui v3 REST API (Bearer-token auth, /panel/api/*).
use crate::{
    http::{self, Body},
    pyjson,
    util::{to_i, truthy, Loose},
};
use anyhow::Result;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use regex::Regex;
use serde_json::{json, Value};
use std::{
    sync::LazyLock,
    time::{Duration, Instant},
};

/// What the panel refused or why it did not answer.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct PanelError(pub String);

fn err<T>(msg: impl Into<String>) -> Result<T> {
    Err(PanelError(msg.into()).into())
}

pub fn is_panel_error(e: &anyhow::Error) -> bool {
    e.downcast_ref::<PanelError>().is_some()
}

pub struct Panel {
    pub base_url: String,
    auth: String,
    agent: ureq::Agent,
}

/// Fields of the panel's client record that the update form does not take (or takes in another shape).
const CLIENT_RECORD_ONLY: [&str; 10] = [
    "createdAt",
    "updatedAt",
    "uuid",
    "allowedIPs",
    "privateKey",
    "publicKey",
    "preSharedKey",
    "keepAlive",
    "forwardedPorts",
    "reverse",
];

/// In tests the fake panel restarts instantly: no pauses, and one that does not answer is not waited for.
fn hurry() -> bool {
    static ON: LazyLock<bool> = LazyLock::new(|| std::env::var_os("XUI_FLEET_NO_WAIT").is_some());
    *ON
}

pub fn sleep(seconds: f64) {
    if !hurry() {
        std::thread::sleep(Duration::from_secs_f64(seconds));
    }
}

impl Panel {
    pub fn new(base_url: &str, token: &str) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_owned(),
            auth: format!("Bearer {token}"),
            agent: http::agent(Duration::from_secs(30), false),
        }
    }

    // ---- transport ------------------------------------------------------
    fn call(
        &self,
        method: &str,
        path: &str,
        json_body: Option<&Value>,
        form: Option<&[(&str, &str)]>,
        retries: u32,
    ) -> Result<Value> {
        let url = format!("{}/panel/api{path}", self.base_url);
        let mut last = String::new();
        for attempt in 1..=retries {
            let body = match (json_body, form) {
                (Some(v), _) => Body::Json(pyjson::compact(v)),
                (_, Some(f)) => Body::Form(f),
                _ => Body::None,
            };
            let reply = match http::send(
                &self.agent,
                method,
                &url,
                &[("Authorization", &self.auth)],
                body,
            ) {
                Ok(r) if r.status >= 500 => Err(format!("{method} {path}: HTTP {}", r.status)),
                Ok(r) => Ok(r),
                Err(e) => Err(e.to_string()), // panel restarting, tunnel hiccup
            };
            let reply = match reply {
                Ok(r) => r,
                Err(why) => {
                    last = why;
                    sleep(1.5 * f64::from(attempt));
                    continue;
                }
            };
            match reply.status {
                401 | 403 => {
                    return err(format!(
                        "{method} {path}: API-токен отклонён (HTTP {})",
                        reply.status
                    ))
                }
                404 => {
                    return err(format!(
                        "{method} {path}: HTTP 404 — неверный base path или токен не передан"
                    ))
                }
                _ => {}
            }
            let Ok(mut body) = serde_json::from_slice::<Value>(&reply.body) else {
                return err(format!("{method} {path}: не JSON (HTTP {})", reply.status));
            };
            if body.has("success") {
                if !body.b("success") {
                    let msg = body.s("msg");
                    return err(format!(
                        "{method} {path}: {}",
                        if msg.is_empty() {
                            "панель вернула ошибку"
                        } else {
                            &msg
                        }
                    ));
                }
                return Ok(body["obj"].take());
            }
            return Ok(body);
        }
        err(format!("{method} {path}: панель недоступна ({last})"))
    }

    /// Raw file from the API (e.g. the database backup).
    pub fn download(&self, path: &str) -> Result<Vec<u8>> {
        let url = format!("{}/panel/api{path}", self.base_url);
        let agent = http::agent(Duration::from_secs(120), false);
        let r = http::send(
            &agent,
            "GET",
            &url,
            &[("Authorization", &self.auth)],
            Body::None,
        )
        .map_err(|e| PanelError(format!("GET {path}: {e}")))?;
        if r.status != 200 {
            return err(format!("GET {path}: HTTP {}", r.status));
        }
        Ok(r.body)
    }

    pub fn get(&self, path: &str) -> Result<Value> {
        self.call("GET", path, None, None, 3)
    }

    pub fn post(&self, path: &str) -> Result<Value> {
        self.call("POST", path, None, None, 3)
    }

    pub fn post_json(&self, path: &str, body: &Value) -> Result<Value> {
        self.call("POST", path, Some(body), None, 3)
    }

    pub fn post_form(&self, path: &str, form: &[(&str, &str)]) -> Result<Value> {
        self.call("POST", path, None, Some(form), 3)
    }

    fn list(v: Value) -> Vec<Value> {
        match v {
            Value::Array(a) => a,
            _ => vec![],
        }
    }

    pub fn wait_ready(&self, seconds: u64) -> Result<Value> {
        let start = Instant::now();
        loop {
            match self.call("GET", "/server/status", None, None, 1) {
                Ok(v) => return Ok(v),
                Err(e) if e.to_string().contains("токен") => return Err(e),
                Err(e) if hurry() || start.elapsed().as_secs() >= seconds => {
                    return err(format!("панель не ответила за {seconds}с: {e}"))
                }
                Err(_) => std::thread::sleep(Duration::from_secs(2)),
            }
        }
    }

    // ---- server ---------------------------------------------------------
    pub fn status(&self) -> Result<Value> {
        self.get("/server/status")
    }

    pub fn new_x25519(&self) -> Result<Value> {
        self.get("/server/getNewX25519Cert")
    }

    /// Restart Xray. The panel may drop the very connection that asked for it (an EOF instead of an answer) — the restart
    /// has happened then; it counts as done once the panel answers again.
    pub fn restart_xray(&self) -> Result<()> {
        if self.post("/server/restartXrayService").is_err() {
            sleep(3.0);
            self.wait_ready(60)?;
        }
        Ok(())
    }

    // ---- settings -------------------------------------------------------
    pub fn settings(&self) -> Result<Value> {
        self.post("/setting/all")
    }

    pub fn update_settings(&self, settings: &Value) -> Result<()> {
        self.post_json("/setting/update", settings).map(drop)
    }

    pub fn restart_panel(&self) -> Result<()> {
        self.post("/setting/restartPanel").map(drop)
    }

    // ---- xray template --------------------------------------------------
    pub fn xray_template(&self) -> Result<Value> {
        let mut obj = self.post("/xray/")?;
        if let Value::String(s) = &obj {
            obj = serde_json::from_str(s)?;
        }
        Ok(match obj["xraySetting"].take() {
            Value::String(s) => serde_json::from_str(&s)?,
            v => v,
        })
    }

    /// Real HTTP probe through the outbound, run by the panel's own Xray. The panel runs one probe at a time (another copy
    /// of the app, or its own 5-minute check, may be probing right now): wait for the turn instead of reporting a working
    /// link as broken.
    pub fn test_outbound(&self, outbound: &Value) -> Result<Value> {
        const BUSY: &str = "already running";
        let text = pyjson::ascii(outbound);
        for attempt in 0..45 {
            // up to ~90 s: a probe through a dead way waits for its own timeout
            if attempt > 0 {
                sleep(2.0);
            }
            let got = match self.post_form("/xray/testOutbound", &[("outbound", &text)]) {
                Ok(v) if truthy(&v) => v,
                Ok(_) => json!({}),
                Err(e) if e.to_string().contains(BUSY) => continue,
                Err(e) => return Err(e),
            };
            if got.s("msg").contains(BUSY) || got.s("error").contains(BUSY) {
                continue;
            }
            return Ok(got);
        }
        err("панель занята другими проверками подключений — попробуйте через минуту")
    }

    pub fn save_xray_template(&self, template: &Value) -> Result<()> {
        self.post_form(
            "/xray/update",
            &[("xraySetting", &pyjson::pretty(template))],
        )
        .map(drop)
    }

    // ---- nodes ----------------------------------------------------------
    pub fn nodes(&self) -> Result<Vec<Value>> {
        self.get("/nodes/list").map(Self::list)
    }

    pub fn add_node(&self, payload: &Value) -> Result<Value> {
        self.post_json("/nodes/add", payload)
    }

    pub fn update_node(&self, id: i64, payload: &Value) -> Result<()> {
        self.post_json(&format!("/nodes/update/{id}"), payload)
            .map(drop)
    }

    pub fn delete_node(&self, id: i64) -> Result<()> {
        self.post(&format!("/nodes/del/{id}")).map(drop)
    }

    pub fn probe_node(&self, id: i64) -> Result<Value> {
        self.post(&format!("/nodes/probe/{id}"))
    }

    // ---- inbounds -------------------------------------------------------
    pub fn inbounds(&self) -> Result<Vec<Value>> {
        Ok(Self::list(self.get("/inbounds/list")?)
            .into_iter()
            .map(decode_inbound)
            .collect())
    }

    pub fn add_inbound(&self, payload: &Value) -> Result<Value> {
        self.post_json("/inbounds/add", payload).map(decode_inbound)
    }

    pub fn update_inbound(&self, id: i64, payload: &Value) -> Result<()> {
        self.post_json(&format!("/inbounds/update/{id}"), payload)
            .map(drop)
    }

    /// On/off has its own call: /inbounds/update ignores `enable` (3x-ui 3.11).
    pub fn set_inbound_enable(&self, id: i64, enable: bool) -> Result<()> {
        self.post_json(
            &format!("/inbounds/setEnable/{id}"),
            &json!({"enable": enable}),
        )
        .map(drop)
    }

    pub fn delete_inbound(&self, id: i64) -> Result<()> {
        self.post(&format!("/inbounds/del/{id}")).map(drop)
    }

    // ---- clients --------------------------------------------------------
    pub fn clients(&self) -> Result<Vec<Value>> {
        self.get("/clients/list").map(Self::list)
    }

    /// {"client": {...}, "inboundIds": [...]} or null when there is no such client.
    pub fn client(&self, email: &str) -> Result<Value> {
        match self.get(&format!("/clients/get/{}", seg(email))) {
            Err(e) if is_panel_error(&e) => Ok(Value::Null),
            other => other,
        }
    }

    pub fn add_client(&self, client: &Value, inbound_ids: &[i64]) -> Result<()> {
        self.post_json(
            "/clients/add",
            &json!({"client": client, "inboundIds": inbound_ids}),
        )
        .map(drop)
    }

    pub fn attach_clients(&self, emails: &[String], inbound_ids: &[i64]) -> Result<()> {
        self.post_json(
            "/clients/bulkAttach",
            &json!({"emails": emails, "inboundIds": inbound_ids}),
        )
        .map(drop)
    }

    pub fn detach_clients(&self, emails: &[String], inbound_ids: &[i64]) -> Result<()> {
        self.post_json(
            "/clients/bulkDetach",
            &json!({"emails": emails, "inboundIds": inbound_ids}),
        )
        .map(drop)
    }

    pub fn delete_client(&self, email: &str) -> Result<()> {
        self.post(&format!("/clients/del/{}", seg(email))).map(drop)
    }

    pub fn sub_links(&self, sub_id: &str) -> Result<Vec<String>> {
        Ok(
            Self::list(self.get(&format!("/clients/subLinks/{sub_id}"))?)
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect(),
        )
    }

    // ---- client statistics ----------------------------------------------
    /// Every client with its limits and traffic counters (up/down, lastOnline, lastSubFetch).
    pub fn clients_with_traffic(&self) -> Result<Vec<Value>> {
        let mut out: Vec<Value> = vec![];
        for page in 1.. {
            let res = self.get(&format!("/clients/list/paged?page={page}&pageSize=200"))?;
            let items = res.arr("items");
            out.extend_from_slice(items);
            if items.is_empty() || out.len() as i64 >= to_i(&res["total"]) {
                break;
            }
        }
        Ok(out)
    }

    fn object(v: Value) -> Value {
        if v.is_object() {
            v
        } else {
            json!({})
        }
    }

    /// Who is connected right now, per server (keyed by the panel GUID of the master or a node).
    pub fn onlines_by_server(&self) -> Result<Value> {
        self.post("/clients/onlinesByGuid").map(Self::object)
    }

    /// Recent client IPs per server: {guid: {email: [{ip, timestamp}]}}.
    pub fn ips_by_server(&self) -> Result<Value> {
        self.post("/clients/clientIpsByGuid").map(Self::object)
    }

    /// Devices registered by the subscription (HWID).
    pub fn client_devices(&self, email: &str) -> Result<Vec<Value>> {
        self.post(&format!("/clients/hwids/{}", seg(email)))
            .map(Self::list)
    }

    /// Recent IPs of one client with the server each one was seen on: [{ip, time, node}].
    pub fn client_ips(&self, email: &str) -> Result<Vec<Value>> {
        self.post(&format!("/clients/ips/{}", seg(email)))
            .map(Self::list)
    }

    pub fn forget_device(&self, email: &str, device_id: i64) -> Result<()> {
        self.call(
            "DELETE",
            &format!("/clients/hwids/{}/{device_id}", seg(email)),
            None,
            None,
            3,
        )
        .map(drop)
    }

    /// Zero the counters; a user disabled by the quota is enabled again (one disabled by hand stays off).
    pub fn reset_traffic(&self, email: &str) -> Result<()> {
        self.post(&format!("/clients/resetTraffic/{}", seg(email)))
            .map(drop)
    }

    /// Change only the given fields. 3x-ui 3.11 replaces the whole record with the body (a field left out becomes empty:
    /// the user is switched off, the comment, the term and the group are lost) and refuses a body without the email. So
    /// the current record is read and sent back whole, with `fields` on top.
    pub fn update_client(&self, email: &str, fields: &Value) -> Result<()> {
        static BAD_FIELD: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"Go struct field \.?(\w+) of type").unwrap());
        let cur = self.client(email)?;
        let record = if cur["client"].is_object() {
            &cur["client"]
        } else {
            &cur
        };
        if !record.b("email") {
            return err(format!(
                "клиент {email} не найден в панели — обновите список"
            ));
        }
        // The record as the panel shows it is not quite the form it takes back: «id» is the database number there and the
        // client's key here, WireGuard lists come as strings… Send what is ours and the scalars; a field the panel cannot
        // read is dropped (named in its error) — the panel then keeps it as it is.
        let mut body = record.clone();
        let fields = fields.as_object().cloned().unwrap_or_default();
        if let Some(m) = body.as_object_mut() {
            m.retain(|k, v| !CLIENT_RECORD_ONLY.contains(&k.as_str()) && !v.is_null());
            if record.has("uuid") {
                m.insert("id".into(), json!(record.s("uuid")));
            }
            m.extend(fields.clone());
            m.insert("email".into(), json!(email));
        }
        for _ in 0..12 {
            let Err(e) = self.post_json(&format!("/clients/update/{}", seg(email)), &body) else {
                return Ok(());
            };
            let text = e.to_string();
            let name = BAD_FIELD
                .captures(&text)
                .map(|m| m[1].to_owned())
                .filter(|_| is_panel_error(&e));
            match name.filter(|n| {
                body.has(n)
                    && !fields.contains_key(n)
                    && !["email", "id", "enable"].contains(&n.as_str())
            }) {
                Some(n) => body.as_object_mut().map(|m| m.shift_remove(&n)),
                None => return Err(e),
            };
        }
        err(format!("панель не принимает изменения клиента {email}"))
    }
}

/// One path segment: names may hold letters of any alphabet, never a slash or a query.
pub fn seg(value: &str) -> String {
    const KEEP: &AsciiSet = &NON_ALPHANUMERIC
        .remove(b'@')
        .remove(b'.')
        .remove(b'-')
        .remove(b'_')
        .remove(b'~');
    utf8_percent_encode(value, KEEP).to_string()
}

/// Older panels return settings blocks as JSON strings; normalise to objects.
fn decode_inbound(mut inbound: Value) -> Value {
    for key in ["settings", "streamSettings", "sniffing"] {
        if let Some(v) = inbound[key]
            .as_str()
            .filter(|s| !s.is_empty())
            .and_then(|s| serde_json::from_str(s).ok())
        {
            inbound[key] = v;
        }
    }
    inbound
}
