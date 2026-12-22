//! Pure builders for 3x-ui inbounds and Xray outbounds/routing. No I/O here.
//!
//! To add a new transport, add one more [`Profile`]: everything else (cascade outbound, drift detection) is derived from
//! the inbound the profile produces.
use crate::{
    pyjson,
    util::{b64, random_hex, truthy, unb64, Loose},
};
use anyhow::{bail, Result};
use regex::Regex;
use serde_json::{json, Map, Value};
use std::{collections::BTreeMap, sync::LazyLock};

pub const PREFIX: &str = "fleet-";
const VISION: &str = "xtls-rprx-vision";

/// (kind, server) of an entry xui-fleet created, from its tag; None for anything else.
pub fn inbound_kind(tag: &str) -> Option<(&str, &str)> {
    static RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^fleet-(direct|cascade|xhttp|hy2|rhy2|warpup|warp|rwarp|rxh)-(.+)$").unwrap()
    });
    RE.captures(tag)
        .map(|m| (m.get(1).unwrap().as_str(), m.get(2).unwrap().as_str()))
}

/// Tag of an entry or exit of a node: `fleet-<kind>-<node>`. One naming scheme for every node.
///
/// direct, xhttp, hy2, warp — on the node itself (warp leaves through Cloudflare WARP); warpup — a hidden node entry the
/// master dials for RU → node → WARP; cascade, rhy2, rxh, rwarp — on the RU master, chained to the node.
pub fn tag(kind: &str, node: &str) -> String {
    format!("{PREFIX}{kind}-{node}")
}

/// Exits of the master towards a node: `out`, `out-hy2`, `out-warp`.
pub fn out_tag(node: &str) -> String {
    tag("out", node)
}

fn or(text: String, default: &str) -> String {
    if text.is_empty() {
        default.to_owned()
    } else {
        text
    }
}

/// Hysteria2 outbound on the master that dials a node's own Hysteria2 entry (the RU → node leg of «via RU · Hysteria2»).
/// It does not touch the node's Reality entry, so a dead masking site leaves this way working. Same certificate pin, the
/// same salamander password and the bridge client's auth as any app would use.
pub fn hy2_outbound_for_inbound(inbound: &Value, tag: &str, address: &str, auth: &str) -> Value {
    let stream = &inbound["streamSettings"];
    let tls = &stream["tlsSettings"];
    let mut out = json!({
        "network": "hysteria", "security": "tls",
        "tlsSettings": {"serverName": or(tls.s("serverName"), address), "alpn": ["h3"], "fingerprint": "chrome"},
        "hysteriaSettings": {"version": 2, "auth": auth, "udpIdleTimeout": 60},
    });
    if let Some(pin) = tls["settings"].arr("pinnedPeerCertSha256").first() {
        out["tlsSettings"]["pinnedPeerCertSha256"] = pin.clone();
    }
    if let Some(m) = stream["finalmask"]
        .arr("udp")
        .iter()
        .find(|m| m["type"] == "salamander")
    {
        out["finalmask"] = json!({"udp": [{"type": "salamander", "settings": {"password": m["settings"]["password"]}}]});
    }
    json!({"tag": tag, "protocol": "hysteria", "settings": {"address": address, "port": inbound.i("port"), "version": 2}, "streamSettings": out})
}

/// Names of the entries as users see them. `hub`: the master's own name (`master.label`) — "RU" only when it is called so;
/// the master can be anywhere.
pub fn remark(kind: &str, label: &str, hub: &str) -> String {
    match kind {
        "warp" => format!("{label} · WARP"),
        "rwarp" => format!("{label} · через {hub} → WARP"),
        "rxh" => format!("{label} · через {hub} (XHTTP)"),
        "rhy2" => format!("{label} · через {hub} (Hysteria2)"),
        "cascade" => format!("{label} · через {hub}"),
        "xhttp" => format!("{label} · XHTTP"),
        "hy2" => format!("{label} · Hysteria2"),
        _ => label.to_owned(),
    }
}

/// Certificate of a Hysteria2 entry: a self-signed one inline plus its pin in the links, or a real one by file path (no
/// pin needed).
#[derive(Debug, Clone, Default)]
pub struct HysteriaCert {
    pub cert_pem: String,
    pub key_pem: String,
    pub pin_hex: String,
    pub cert_file: String,
    pub key_file: String,
}

impl HysteriaCert {
    /// The certificate block of the inbound's `tlsSettings`.
    pub fn block(&self) -> Value {
        let mut cert = if self.cert_file.is_empty() {
            json!({"certificate": self.cert_pem.lines().collect::<Vec<_>>(), "key": self.key_pem.lines().collect::<Vec<_>>()})
        } else {
            json!({"certificateFile": self.cert_file, "keyFile": self.key_file})
        };
        cert["usage"] = json!("encipherment");
        cert["ocspStapling"] = json!(3600);
        cert["oneTimeLoading"] = json!(false);
        cert["buildChain"] = json!(false);
        cert
    }

    pub fn pins(&self) -> Value {
        if self.pin_hex.is_empty() {
            json!([])
        } else {
            json!([self.pin_hex])
        }
    }
}

/// What every entry has: where it listens and how it is shown.
#[derive(Debug, Clone, Default)]
pub struct Place {
    pub tag: String,
    pub remark: String,
    pub port: u16,
    pub node_id: Option<i64>,
    pub sort_index: i64,
    /// Address written into share links, independent of how the subscription was fetched.
    pub share_addr: String,
    pub exclude_from_sub: bool,
}

fn finish(mut inbound: Value, p: &Place) -> Value {
    if let Some(id) = p.node_id {
        inbound["nodeId"] = json!(id);
    }
    if !p.share_addr.is_empty() {
        inbound["shareAddrStrategy"] = json!("custom");
        inbound["shareAddr"] = json!(p.share_addr);
    }
    inbound
}

/// Hysteria2 over QUIC with salamander obfuscation.
pub fn build_hysteria_inbound(p: &Place, host: &str, cert: &HysteriaCert) -> Value {
    finish(
        json!({
            "enable": true, "remark": p.remark, "listen": "", "port": p.port, "protocol": "hysteria", "tag": p.tag,
            "expiryTime": 0, "total": 0, "subSortIndex": p.sort_index, "excludeFromSub": p.exclude_from_sub,
            "settings": {"version": 2, "clients": []},
            "streamSettings": {
                "network": "hysteria",
                "hysteriaSettings": {"version": 2, "udpIdleTimeout": 60},
                "security": "tls",
                "tlsSettings": {
                    "serverName": host, "minVersion": "1.3", "maxVersion": "1.3", "alpn": ["h3"],
                    "certificates": [cert.block()],
                    "settings": {"fingerprint": "chrome", "pinnedPeerCertSha256": cert.pins()},
                },
                "finalmask": {
                    "udp": [{"type": "salamander", "settings": {"password": random_hex(8)}}],
                    "quicParams": {"congestion": "bbr", "maxIdleTimeout": 30, "keepAlivePeriod": 10, "maxIncomingStreams": 1024},
                },
            },
            "sniffing": {"enabled": false},
        }),
        p,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Tcp,
    Xhttp,
    /// XHTTP + VLESS Encryption + Vision + XMUX; needs the encryption keys.
    XhttpEnc,
}

const PROFILES: [(&str, Profile); 3] = [
    ("vless-reality-tcp", Profile::Tcp),
    ("vless-reality-xhttp", Profile::Xhttp),
    ("vless-reality-xhttp-enc", Profile::XhttpEnc),
];

/// XMUX from the field guides: a few long-lived H2 connections, each retired after a random number of requests / seconds,
/// so no single connection grows into the long fat flow that gets frozen.
fn xmux() -> Value {
    json!({"maxConcurrency": "16-32", "maxConnections": 0, "cMaxReuseTimes": 0, "hMaxRequestTimes": "600-900", "hMaxReusableSecs": "1800-3000"})
}

impl Profile {
    pub fn by_name(name: &str) -> Result<Self> {
        match PROFILES.iter().find(|x| x.0 == name) {
            Some(x) => Ok(x.1),
            None => bail!(
                "неизвестный профиль «{name}»; доступны: {}",
                PROFILES.map(|x| x.0).join(", ")
            ),
        }
    }

    pub fn name(self) -> &'static str {
        PROFILES.iter().find(|x| x.1 == self).map_or("", |x| x.0)
    }

    /// Client flow required by this transport ("" = none).
    pub fn flow(self) -> &'static str {
        if self == Self::Xhttp {
            ""
        } else {
            VISION
        }
    }

    /// Transport part of streamSettings.
    fn network(self) -> Value {
        if self == Self::Tcp {
            return json!({"network": "tcp", "tcpSettings": {"header": {"type": "none"}}});
        }
        // mode auto: with Reality the client picks stream-one (one bidirectional H2 stream).
        let mut s = json!({"network": "xhttp", "xhttpSettings": {"path": format!("/{}", random_hex(6)), "host": "", "mode": "auto"}});
        if self == Self::XhttpEnc {
            s["xhttpSettings"]["xmux"] = xmux();
        }
        s
    }
}

/// The site a Reality entry pretends to be, and its key pair.
#[derive(Debug, Clone, Default)]
pub struct Reality {
    pub target: String,
    pub server_names: Vec<String>,
    pub fingerprint: String,
    pub private_key: String,
    pub public_key: String,
}

/// `vless_enc` — {"decryption", "encryption"} pair from the panel's getNewVlessEnc (mlkem768).
pub fn build_inbound(
    p: &Place,
    profile: Profile,
    r: &Reality,
    sniffing: bool,
    vless_enc: Option<&Value>,
) -> Result<Value> {
    let enc = if profile == Profile::XhttpEnc {
        if vless_enc.is_none() {
            bail!("профилю {} нужны ключи VLESS Encryption", profile.name());
        }
        vless_enc
    } else {
        None
    };
    let mut stream = profile.network();
    stream["security"] = json!("reality");
    stream["realitySettings"] = json!({
        "show": false, "xver": 0, "target": r.target, "serverNames": r.server_names, "privateKey": r.private_key,
        "minClientVer": "", "maxClientVer": "", "maxTimediff": 0, "shortIds": [random_hex(8)], "mldsa65Seed": "",
        "settings": {"publicKey": r.public_key, "fingerprint": r.fingerprint, "serverName": "", "spiderX": "/", "mldsa65Verify": ""},
    });
    Ok(finish(
        json!({
            "enable": true, "remark": p.remark, "listen": "", "port": p.port, "protocol": "vless", "tag": p.tag,
            "expiryTime": 0, "total": 0, "subSortIndex": p.sort_index, "excludeFromSub": p.exclude_from_sub,
            "settings": vless_settings(enc), "streamSettings": stream,
            "sniffing": {"enabled": sniffing, "destOverride": ["http", "tls", "quic", "fakedns"], "metadataOnly": false, "routeOnly": false},
        }),
        p,
    ))
}

pub fn vless_settings(vless_enc: Option<&Value>) -> Value {
    match vless_enc {
        // Xray refuses to start when "decryption" is set together with a "fallbacks" key (even an empty one).
        Some(e) => {
            json!({"clients": [], "decryption": e["decryption"], "encryption": e["encryption"]})
        }
        None => json!({"clients": [], "decryption": "none", "encryption": "none", "fallbacks": []}),
    }
}

pub fn is_protected(inbound: &Value) -> bool {
    !["", "none"].contains(&inbound["settings"].s("decryption").as_str())
}

/// Upgrade an existing XHTTP inbound in place: VLESS Encryption + XMUX. Keys and path stay, so users only need to refresh
/// the subscription. None when nothing is missing.
pub fn harden_xhttp(current: &Value, vless_enc: Option<&Value>) -> Option<Value> {
    let stream = &current["streamSettings"];
    if stream["network"] != "xhttp" {
        return None;
    }
    let need_enc = vless_enc.filter(|_| !is_protected(current));
    if need_enc.is_none() && stream["xhttpSettings"].b("xmux") {
        return None;
    }
    let mut updated = clean(current);
    if need_enc.is_some() {
        let mut settings = vless_settings(need_enc);
        settings["clients"] = json!(updated["settings"].arr("clients"));
        updated["settings"] = settings;
    }
    updated["streamSettings"]["xhttpSettings"]["xmux"] = xmux();
    Some(updated)
}

/// The live record without what the panel only reports.
pub fn clean(current: &Value) -> Value {
    let mut updated = current.clone();
    if let Some(m) = updated.as_object_mut() {
        for key in [
            "clientStats",
            "up",
            "down",
            "fallbackParent",
            "originNodeGuid",
        ] {
            m.shift_remove(key);
        }
    }
    updated
}

/// How an entry should look; see [`inbound_drift`].
#[derive(Debug, Clone, Default)]
pub struct Wanted {
    pub remark: String,
    pub port: u16,
    pub target: String,
    pub server_names: Vec<String>,
    pub exclude_from_sub: bool,
    pub sort_index: i64,
    pub share_addr: String,
    pub fingerprint: String,
}

/// An update payload when the live inbound differs from the config.
///
/// Keys, short ids and the transport are never rotated here: existing client links must keep working.
pub fn inbound_drift(current: &Value, w: &Wanted) -> Option<Value> {
    let reality = &current["streamSettings"]["realitySettings"];
    let same = current["remark"] == w.remark
        && current.i("port") == i64::from(w.port)
        && reality["target"] == w.target
        && reality.strs("serverNames") == w.server_names
        && current.b("excludeFromSub") == w.exclude_from_sub
        && (if current.i("subSortIndex") == 0 {
            1
        } else {
            current.i("subSortIndex")
        }) == w.sort_index
        && (w.share_addr.is_empty()
            || (current["shareAddrStrategy"] == "custom" && current["shareAddr"] == w.share_addr))
        && (w.fingerprint.is_empty() || reality["settings"]["fingerprint"] == w.fingerprint);
    if same {
        return None;
    }
    let mut u = clean(current);
    if !w.fingerprint.is_empty() {
        // only goes into share links and the cascade outbound; never breaks a client
        u["streamSettings"]["realitySettings"]["settings"]["fingerprint"] = json!(w.fingerprint);
    }
    u["remark"] = json!(w.remark);
    u["port"] = json!(w.port);
    u["excludeFromSub"] = json!(w.exclude_from_sub);
    u["subSortIndex"] = json!(w.sort_index);
    if !w.share_addr.is_empty() {
        u["shareAddrStrategy"] = json!("custom");
        u["shareAddr"] = json!(w.share_addr);
    }
    u["streamSettings"]["realitySettings"]["target"] = json!(w.target);
    u["streamSettings"]["realitySettings"]["serverNames"] = json!(w.server_names);
    Some(u)
}

/// VLESS outbound on the master that dials the given (node-hosted) inbound.
pub fn outbound_for_inbound(
    inbound: &Value,
    tag: &str,
    address: &str,
    client_id: &str,
    flow: &str,
) -> Result<Value> {
    let stream = &inbound["streamSettings"];
    let reality = &stream["realitySettings"];
    let network = or(stream.s("network"), "tcp");
    let mut out = json!({"network": network, "security": "reality"});
    match network.as_str() {
        "tcp" => out["tcpSettings"] = json!({"header": {"type": "none"}}),
        "xhttp" => {
            let xh = &stream["xhttpSettings"];
            let get = |k: &str, d: &str| xh.get(k).cloned().unwrap_or_else(|| json!(d));
            out["xhttpSettings"] = json!({"path": get("path", "/"), "host": get("host", ""), "mode": get("mode", "auto")});
        }
        other => bail!("каскад не умеет транспорт «{other}»"),
    }
    out["realitySettings"] = json!({
        "publicKey": reality["settings"].s("publicKey"),
        "fingerprint": or(reality["settings"].s("fingerprint"), "firefox"),
        "serverName": reality.strs("serverNames").first().cloned().unwrap_or_default(),
        "shortId": reality.strs("shortIds").first().cloned().unwrap_or_default(),
        "spiderX": "/",
    });
    Ok(json!({
        "tag": tag, "protocol": "vless",
        "settings": {"address": address, "port": inbound.i("port"), "id": client_id, "flow": flow, "encryption": or(inbound["settings"].s("encryption"), "none")},
        "streamSettings": out,
    }))
}

/// What counts as "Russian" for routing. Domain rules only: the master never resolves names itself, because a Russian
/// resolver may answer blocked sites with a stub address in Russia, which would then go "direct".
const RU_DOMAINS: [&str; 10] = [
    "geosite:category-ru",
    "domain:ru",
    "domain:su",
    "domain:xn--p1ai",
    "domain:xn--d1acj3b",
    "domain:xn--80asehdb",
    "domain:xn--80aswg",
    "domain:xn--c1avg",
    "domain:moscow",
    "domain:tatar",
];
pub const RU_RULE_TAG: &str = "fleet-ru-direct";

/// Own lines: sites first, then addresses.
fn split_extra(extra: &[String]) -> (Vec<&str>, Vec<&str>) {
    extra
        .iter()
        .map(String::as_str)
        .partition(|e| !e.starts_with("geoip:") && !e.contains('/'))
}

fn ru_direct_rules(tags: &[&String], extra: &[String]) -> Vec<Value> {
    let (sites, nets) = split_extra(extra);
    vec![
        json!({"type": "field", "ruleTag": RU_RULE_TAG, "inboundTag": tags, "domain": ([&RU_DOMAINS[..], &sites].concat()), "outboundTag": "direct"}),
        json!({"type": "field", "ruleTag": format!("{RU_RULE_TAG}-ip"), "inboundTag": tags, "ip": ([&["geoip:ru"][..], &nets].concat()), "outboundTag": "direct"}),
    ]
}

/// The routing profile shared by Happ and INCY (same format): everything through the VPN except Russian sites, local
/// networks and the user's extra entries. Uses the apps' own geo files (geosite, geoip with "ru").
pub fn ru_profile(extra: &[String], name: &str) -> Value {
    let (sites, nets) = split_extra(extra);
    let local = [
        "geoip:private",
        "geoip:ru",
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "224.0.0.0/4",
        "255.255.255.255",
    ];
    json!({
        "Name": name,
        "GlobalProxy": "true",
        "RouteOrder": "block-proxy-direct",
        "DirectSites": ([&["geosite:private"][..], &RU_DOMAINS, &sites].concat()),
        "DirectIp": ([&local[..], &nets].concat()),
        "ProxySites": [], "ProxyIp": [], "BlockSites": [], "BlockIp": [],
        // Russian names are resolved by Yandex DNS, the rest remotely through the tunnel (no DNS leaks abroad).
        "DomesticDNSType": "DoH", "DomesticDNSDomain": "https://77.88.8.8/dns-query", "DomesticDNSIP": "77.88.8.8",
        "RemoteDNSType": "DoH", "RemoteDNSDomain": "https://1.1.1.1/dns-query", "RemoteDNSIP": "1.1.1.1",
        "DomainStrategy": "IPIfNonMatch",
        "FakeDNS": "false",
    })
}

pub const PROFILE_NAME: &str = "RU напрямую";

fn profile_link(scheme: &str, profile: &Value) -> String {
    format!(
        "{scheme}://routing/onadd/{}",
        b64(pyjson::compact(profile).as_bytes())
    )
}

/// Happ routing profile (<happ://routing/onadd/>…), sent by 3x-ui in the Routing header.
pub fn happ_routing_link(extra: &[String], name: &str) -> String {
    profile_link("happ", &ru_profile(extra, name))
}

/// The same profile for INCY: 3x-ui puts it into the subscription body for INCY. INCY replaces a profile of the same name
/// only when `LastUpdated` grows, so it carries the time of the change.
pub fn incy_routing_link(extra: &[String], name: &str, updated: i64) -> String {
    let mut p = ru_profile(extra, name);
    if let Some(m) = p.as_object_mut() {
        m.shift_remove("RouteOrder"); // a Happ-only field
    }
    p["LastUpdated"] = json!(updated.to_string());
    profile_link("incy", &p)
}

/// The JSON inside a happ:// or incy:// routing link, or None.
pub fn profile_from_link(link: &str) -> Option<Value> {
    static RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^[a-z]+://routing/(?:on)?add/(.+)$").unwrap());
    // base64 itself may contain "/": everything after the command is the payload
    let m = RE.captures(link.trim())?;
    let body = m[1].trim_end_matches('=');
    let padded = format!("{body}{}", "=".repeat((4 - body.len() % 4) % 4));
    serde_json::from_slice(&unb64(&padded).ok()?).ok()
}

/// The way out for the Telegram bot of the master's 3x-ui: Telegram is blocked from Russia, so the bot talks to it through
/// a SOCKS entry that only the server itself can reach, and from there over whichever cascade to a node answers fastest
/// right now (a node that is down is skipped — the alert about it still gets out).
pub const TG_TAG: &str = "fleet-tg";
const TG_PORT: u16 = 62790; // next to 3x-ui's own API entry (62789), on 127.0.0.1 only
pub const TG_PROXY: &str = "socks5://127.0.0.1:62790";
pub const MTPROTO_TAG: &str = "fleet-mtproto";
/// Where 3x-ui's mtg hands its traffic to Xray (routed like the bot's: the cascades).
pub const MTPROTO_ROUTE_PORT: u16 = 62791;
const OUT_PREFIX: &str = "fleet-out-"; // every cascade exit of the master (prefix match)

/// Replace every fleet-managed outbound/rule in the Xray template.
///
/// `routes` maps a master inbound tag to the outbound its traffic must leave through. Anything not prefixed with
/// `fleet-out-` is left untouched.
pub fn merge_template(
    template: &Value,
    routes: &BTreeMap<String, Value>,
    ru_direct: bool,
    extra: &[String],
    tg_proxy: bool,
) -> Value {
    let mut tpl = template.clone();
    let ours = |v: &Value, key: &str, prefix: &str| v.s(key).starts_with(prefix);
    let mut outbounds: Vec<Value> = tpl
        .arr("outbounds")
        .iter()
        .filter(|o| !ours(o, "tag", OUT_PREFIX))
        .cloned()
        .collect();
    let mut routing: Map<String, Value> = tpl["routing"].as_object().cloned().unwrap_or_default();
    let rules = routing
        .get("rules")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let rules: Vec<Value> = rules
        .into_iter()
        .filter(|r| {
            !ours(r, "outboundTag", OUT_PREFIX)
                && !ours(r, "ruleTag", RU_RULE_TAG)
                && r["ruleTag"] != TG_TAG
        })
        .collect();

    // The Telegram way out: put back only when wanted and there is a cascade exit to use.
    // Keys untouched unless something of ours was or will be there: a template is compared as a whole (drift).
    let had_bal = routing.get("balancers").cloned().unwrap_or(Value::Null);
    if tpl.has("inbounds") || tg_proxy {
        tpl["inbounds"] = tpl
            .arr("inbounds")
            .iter()
            .filter(|i| i["tag"] != TG_TAG)
            .cloned()
            .collect();
    }
    let mut balancers: Vec<Value> = had_bal
        .as_array()
        .into_iter()
        .flatten()
        .filter(|b| b["tag"] != TG_TAG)
        .cloned()
        .collect();
    let exits = json!([OUT_PREFIX]);
    if tpl["burstObservatory"]["subjectSelector"] == exits {
        // ours; someone else's stays
        tpl.as_object_mut()
            .map(|m| m.shift_remove("burstObservatory"));
    }
    let tg_on = tg_proxy && !routes.is_empty();
    if tg_on {
        if let Some(list) = tpl.get_mut("inbounds").and_then(Value::as_array_mut) {
            list.push(json!({"tag": TG_TAG, "listen": "127.0.0.1", "port": TG_PORT, "protocol": "socks", "settings": {"auth": "noauth", "udp": false}}));
        }
        // the fallback: before the first measurements, or if none answered
        let fallback = routes
            .values()
            .map(|o| o.s("tag"))
            .min()
            .unwrap_or_default();
        balancers.push(json!({"tag": TG_TAG, "selector": exits, "strategy": {"type": "leastPing"}, "fallbackTag": fallback}));
        if !tpl.has("burstObservatory") {
            tpl["burstObservatory"] = json!({"subjectSelector": exits,
                "pingConfig": {"destination": "https://api.telegram.org/", "interval": "5m", "connectivity": "", "timeout": "10s", "sampling": 2}});
        }
    }
    if !balancers.is_empty() {
        routing.insert("balancers".into(), json!(balancers));
    } else if truthy(&had_bal) {
        routing.shift_remove("balancers"); // only ours was there
    }

    let mut new_rules = vec![];
    if tg_on {
        new_rules.push(json!({"type": "field", "ruleTag": TG_TAG, "inboundTag": [TG_TAG], "balancerTag": TG_TAG}));
    }
    // Russian destinations of the RU entries leave from the master; must precede the cascade rules.
    if ru_direct && !routes.is_empty() {
        new_rules.extend(ru_direct_rules(&routes.keys().collect::<Vec<_>>(), extra));
    }
    let mut managed: Vec<Value> = vec![];
    for (inbound_tag, outbound) in routes {
        if !managed.iter().any(|o| o["tag"] == outbound["tag"]) {
            managed.push(outbound.clone()); // several entries (VLESS, Hysteria2) may share one exit
        }
        new_rules.push(
            json!({"type": "field", "inboundTag": [inbound_tag], "outboundTag": outbound["tag"]}),
        );
    }
    // The master's own WARP outbound stays last (where merge_warp puts it): the cascade exits go before it, so the two
    // functions agree on the order and never "fix" each other.
    let place = outbounds
        .iter()
        .position(|o| o["tag"] == "warp")
        .unwrap_or(outbounds.len());
    outbounds.splice(place..place, managed);

    // Keep the internal API rule first; fleet rules must win over everything else (otherwise e.g. a geoip/bittorrent rule
    // could leak cascade traffic via RU).
    let is_api = |r: &Value| r["outboundTag"] == "api" || r["inboundTag"] == json!(["api"]);
    let mut head = rules.iter().rposition(is_api).map_or(0, |i| i + 1);
    // The master's own WARP rule (its WARP entry → warp, see merge_warp) sits right after the API rule; it only concerns
    // its own entry, so it stays there — otherwise this and merge_warp would keep reordering the rules on every run (a
    // difference that is not one, and an Xray restart each time).
    while rules
        .get(head)
        .is_some_and(|r| r["outboundTag"] == "warp" && r.b("inboundTag"))
    {
        head += 1;
    }
    tpl["outbounds"] = json!(outbounds);
    routing.insert(
        "rules".into(),
        json!([&rules[..head], &new_rules, &rules[head..]].concat()),
    );
    tpl["routing"] = Value::Object(routing);
    tpl
}
