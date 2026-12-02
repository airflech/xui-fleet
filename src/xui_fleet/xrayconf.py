"""Pure builders for 3x-ui inbounds and Xray outbounds/routing. No I/O here.

To add a new transport, register one more Profile: everything else (cascade
outbound, drift detection) is derived from the inbound the profile produces.
"""
from __future__ import annotations

import copy
import secrets
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

PREFIX = "fleet-"
VISION = "xtls-rprx-vision"


def inbound_kind(tag: str):
    """(kind, server) of an entry xui-fleet created, from its tag; None for anything else."""
    import re
    m = re.match(r"^" + re.escape(PREFIX) + r"(direct|cascade|xhttp|hy2|rhy2|warpup|warp|rwarp|rxh)-(.+)$", tag or "")
    return (m.group(1), m.group(2)) if m else None


def direct_tag(node: str) -> str:
    return f"{PREFIX}direct-{node}"


def cascade_tag(node: str) -> str:
    return f"{PREFIX}cascade-{node}"


def out_tag(node: str) -> str:
    return f"{PREFIX}out-{node}"


def xhttp_tag(node: str) -> str:
    return f"{PREFIX}xhttp-{node}"


def hy2_tag(node: str) -> str:
    return f"{PREFIX}hy2-{node}"


# One naming scheme for every node so users see the same set everywhere.
def rhy2_tag(node: str) -> str:
    """Hysteria2 entry on the RU master chained to the node (UDP survives TCP freezes)."""
    return f"{PREFIX}rhy2-{node}"


def warp_tag(node: str) -> str:
    """Entry on the node whose traffic leaves through Cloudflare WARP."""
    return f"{PREFIX}warp-{node}"


def warpup_tag(node: str) -> str:
    """Hidden node entry the master dials for RU -> node -> WARP."""
    return f"{PREFIX}warpup-{node}"


def rwarp_tag(node: str) -> str:
    """Hysteria2 entry on the master chained to the node's WARP exit."""
    return f"{PREFIX}rwarp-{node}"


def out_warp_tag(node: str) -> str:
    return f"{PREFIX}out-warp-{node}"


def out_hy2_tag(node: str) -> str:
    return f"{PREFIX}out-hy2-{node}"


def hy2_outbound_for_inbound(inbound: Dict[str, Any], *, tag: str, address: str, auth: str) -> Dict[str, Any]:
    """Hysteria2 outbound on the master that dials a node's own Hysteria2 entry (the RU → node leg of «via RU ·
    Hysteria2»). It does not touch the node's Reality entry, so a dead masking site leaves this way working.
    Same certificate pin, the same salamander password and the bridge client's auth as any app would use."""
    stream = inbound.get("streamSettings") or {}
    tls = stream.get("tlsSettings") or {}
    pins = (tls.get("settings") or {}).get("pinnedPeerCertSha256") or []
    salamander = next((m for m in ((stream.get("finalmask") or {}).get("udp") or []) if m.get("type") == "salamander"), None)
    out_stream: Dict[str, Any] = {
        "network": "hysteria", "security": "tls",
        "tlsSettings": {"serverName": tls.get("serverName") or address, "alpn": ["h3"], "fingerprint": "chrome"},
        "hysteriaSettings": {"version": 2, "auth": auth, "udpIdleTimeout": 60},
    }
    if pins:
        out_stream["tlsSettings"]["pinnedPeerCertSha256"] = pins[0]
    if salamander:
        out_stream["finalmask"] = {"udp": [{"type": "salamander", "settings": {"password": salamander["settings"]["password"]}}]}
    return {"tag": tag, "protocol": "hysteria", "settings": {"address": address, "port": int(inbound["port"]), "version": 2},
            "streamSettings": out_stream}


def remark_warp(label: str) -> str:
    return f"{label} · WARP"


def remark_cascade_warp(label: str, hub: str = "RU") -> str:
    return f"{label} · через {hub} → WARP"


def rxh_tag(node: str) -> str:
    """Protected XHTTP entry on the RU master, routed to the node."""
    return f"{PREFIX}rxh-{node}"


def remark_cascade_xhttp(label: str, hub: str = "RU") -> str:
    return f"{label} · через {hub} (XHTTP)"


def remark_cascade_hy2(label: str, hub: str = "RU") -> str:
    return f"{label} · через {hub} (Hysteria2)"


def remark_direct(label: str) -> str:
    return label


def remark_cascade(label: str, hub: str = "RU") -> str:
    """`hub`: the master's own name (master.label) — "RU" only when it is called so; the master can be anywhere."""
    return f"{label} · через {hub}"


def remark_xhttp(label: str) -> str:
    return f"{label} · XHTTP"


def remark_hy2(label: str) -> str:
    return f"{label} · Hysteria2"


def build_hysteria_inbound(*, tag: str, remark: str, port: int, node_id: Optional[int], host: str, cert_pem: str = "",
                           key_pem: str = "", pin_hex: str = "", sort_index: int, cert_file: str = "",
                           key_file: str = "", share_addr: str = "") -> Dict[str, Any]:
    """Hysteria2 over QUIC with salamander obfuscation.

    Either a self-signed cert inline + its pin in the links, or a real cert by file path (no pin needed).
    """
    if cert_file:
        cert = {"certificateFile": cert_file, "keyFile": key_file}
    else:
        cert = {"certificate": cert_pem.splitlines(), "key": key_pem.splitlines()}
    cert.update(usage="encipherment", ocspStapling=3600, oneTimeLoading=False, buildChain=False)
    inbound = {
        "enable": True, "remark": remark, "listen": "", "port": port, "protocol": "hysteria", "tag": tag,
        "expiryTime": 0, "total": 0, "subSortIndex": sort_index, "excludeFromSub": False,
        "settings": {"version": 2, "clients": []},
        "streamSettings": {
            "network": "hysteria",
            "hysteriaSettings": {"version": 2, "udpIdleTimeout": 60},
            "security": "tls",
            "tlsSettings": {
                "serverName": host, "minVersion": "1.3", "maxVersion": "1.3", "alpn": ["h3"],
                "certificates": [cert],
                "settings": {"fingerprint": "chrome", "pinnedPeerCertSha256": [pin_hex] if pin_hex else []},
            },
            "finalmask": {
                "udp": [{"type": "salamander", "settings": {"password": secrets.token_hex(8)}}],
                "quicParams": {"congestion": "bbr", "maxIdleTimeout": 30, "keepAlivePeriod": 10,
                               "maxIncomingStreams": 1024},
            },
        },
        "sniffing": {"enabled": False},
    }
    if node_id is not None:
        inbound["nodeId"] = node_id
    if share_addr:
        inbound["shareAddrStrategy"], inbound["shareAddr"] = "custom", share_addr
    return inbound


@dataclass(frozen=True)
class Profile:
    name: str
    flow: str  # client flow required by this transport ("" = none)
    network: Callable[[], Dict[str, Any]]  # transport part of streamSettings
    encrypted: bool = False  # VLESS Encryption on top of Reality


def _tcp() -> Dict[str, Any]:
    return {"network": "tcp", "tcpSettings": {"header": {"type": "none"}}}


def _xhttp() -> Dict[str, Any]:
    return {"network": "xhttp", "xhttpSettings": {"path": "/" + secrets.token_hex(6), "host": "", "mode": "auto"}}


# XMUX from the field guides: a few long-lived H2 connections, each retired after a random number of
# requests / seconds, so no single connection grows into the long fat flow that gets frozen.
XMUX: Dict[str, Any] = {"maxConcurrency": "16-32", "maxConnections": 0, "cMaxReuseTimes": 0,
                        "hMaxRequestTimes": "600-900", "hMaxReusableSecs": "1800-3000"}


def _xhttp_protected() -> Dict[str, Any]:
    stream = _xhttp()
    # mode auto: with Reality the client picks stream-one (one bidirectional H2 stream).
    stream["xhttpSettings"]["xmux"] = dict(XMUX)
    return stream


PROFILES: Dict[str, Profile] = {
    "vless-reality-tcp": Profile("vless-reality-tcp", VISION, _tcp),
    "vless-reality-xhttp": Profile("vless-reality-xhttp", "", _xhttp),
    # XHTTP + VLESS Encryption + Vision + XMUX; needs `vless_enc` (see build_inbound).
    "vless-reality-xhttp-enc": Profile("vless-reality-xhttp-enc", VISION, _xhttp_protected, encrypted=True),
}


def get_profile(name: str) -> Profile:
    if name not in PROFILES:
        raise ValueError(f"неизвестный профиль {name!r}; доступны: {', '.join(PROFILES)}")
    return PROFILES[name]


def build_inbound(
    *,
    tag: str,
    remark: str,
    port: int,
    profile: Profile,
    target: str,
    server_names: List[str],
    fingerprint: str,
    private_key: str,
    public_key: str,
    node_id: Optional[int] = None,
    exclude_from_sub: bool = False,
    sniffing: bool = True,
    sort_index: int = 1,
    share_addr: str = "",
    vless_enc: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """`vless_enc` — {"decryption", "encryption"} pair from the panel's getNewVlessEnc (mlkem768)."""
    if profile.encrypted and not vless_enc:
        raise ValueError(f"профилю {profile.name} нужны ключи VLESS Encryption")
    stream = profile.network()
    stream["security"] = "reality"
    stream["realitySettings"] = {
        "show": False,
        "xver": 0,
        "target": target,
        "serverNames": list(server_names),
        "privateKey": private_key,
        "minClientVer": "",
        "maxClientVer": "",
        "maxTimediff": 0,
        "shortIds": [secrets.token_hex(8)],
        "mldsa65Seed": "",
        "settings": {
            "publicKey": public_key,
            "fingerprint": fingerprint,
            "serverName": "",
            "spiderX": "/",
            "mldsa65Verify": "",
        },
    }
    inbound: Dict[str, Any] = {
        "enable": True,
        "remark": remark,
        "listen": "",
        "port": port,
        "protocol": "vless",
        "tag": tag,
        "expiryTime": 0,
        "total": 0,
        "subSortIndex": sort_index,
        "excludeFromSub": exclude_from_sub,
        "settings": vless_settings(vless_enc if profile.encrypted else None),
        "streamSettings": stream,
        "sniffing": {
            "enabled": sniffing,
            "destOverride": ["http", "tls", "quic", "fakedns"],
            "metadataOnly": False,
            "routeOnly": False,
        },
    }
    if node_id is not None:
        inbound["nodeId"] = node_id
    if share_addr:
        # Address written into share links, independent of how the sub was fetched.
        inbound["shareAddrStrategy"], inbound["shareAddr"] = "custom", share_addr
    return inbound


def vless_settings(vless_enc: Optional[Dict[str, str]]) -> Dict[str, Any]:
    if vless_enc:
        # Xray refuses to start when "decryption" is set together with a "fallbacks" key (even an empty one).
        return {"clients": [], "decryption": vless_enc["decryption"], "encryption": vless_enc["encryption"]}
    return {"clients": [], "decryption": "none", "encryption": "none", "fallbacks": []}


def is_protected(inbound: Dict[str, Any]) -> bool:
    settings = inbound.get("settings") or {}
    return (settings.get("decryption") or "none") != "none"


def harden_xhttp(current: Dict[str, Any], vless_enc: Optional[Dict[str, str]]) -> Optional[Dict[str, Any]]:
    """Upgrade an existing XHTTP inbound in place: VLESS Encryption + XMUX. Keys and path stay, so
    users only need to refresh the subscription. None when nothing is missing."""
    stream = current.get("streamSettings") or {}
    if stream.get("network") != "xhttp":
        return None
    need_enc = not is_protected(current) and vless_enc is not None
    need_mux = not (stream.get("xhttpSettings") or {}).get("xmux")
    if not (need_enc or need_mux):
        return None
    updated = _clean(current)
    if need_enc:
        clients = (updated.get("settings") or {}).get("clients") or []
        updated["settings"] = dict(vless_settings(vless_enc), clients=clients)
    updated["streamSettings"].setdefault("xhttpSettings", {})["xmux"] = dict(XMUX)
    return updated


def _clean(current: Dict[str, Any]) -> Dict[str, Any]:
    updated = copy.deepcopy(current)
    for key in ("clientStats", "up", "down", "fallbackParent", "originNodeGuid"):
        updated.pop(key, None)
    return updated


def inbound_drift(
    current: Dict[str, Any],
    *,
    remark: str,
    port: int,
    target: str,
    server_names: List[str],
    exclude_from_sub: bool,
    sort_index: int,
    share_addr: str = "",
    fingerprint: str = "",
) -> Optional[Dict[str, Any]]:
    """Return an update payload when the live inbound differs from the config.

    Keys, short ids and the transport are never rotated here: existing client
    links must keep working.
    """
    reality = (current.get("streamSettings") or {}).get("realitySettings") or {}
    same = (
        current.get("remark") == remark
        and int(current.get("port") or 0) == port
        and reality.get("target") == target
        and list(reality.get("serverNames") or []) == list(server_names)
        and bool(current.get("excludeFromSub")) == exclude_from_sub
        and int(current.get("subSortIndex") or 1) == sort_index
        and (not share_addr or (current.get("shareAddrStrategy") == "custom" and current.get("shareAddr") == share_addr))
        and (not fingerprint or (reality.get("settings") or {}).get("fingerprint") == fingerprint)
    )
    if same:
        return None
    updated = _clean(current)
    if fingerprint:  # only goes into share links and the cascade outbound; never breaks a client
        updated["streamSettings"]["realitySettings"].setdefault("settings", {})["fingerprint"] = fingerprint
    updated["remark"] = remark
    updated["port"] = port
    updated["excludeFromSub"] = exclude_from_sub
    updated["subSortIndex"] = sort_index
    if share_addr:
        updated["shareAddrStrategy"], updated["shareAddr"] = "custom", share_addr
    updated["streamSettings"]["realitySettings"]["target"] = target
    updated["streamSettings"]["realitySettings"]["serverNames"] = list(server_names)
    return updated


def outbound_for_inbound(inbound: Dict[str, Any], *, tag: str, address: str, client_id: str, flow: str) -> Dict[str, Any]:
    """VLESS outbound on the master that dials the given (node-hosted) inbound."""
    stream = inbound["streamSettings"]
    reality = stream["realitySettings"]
    out_stream: Dict[str, Any] = {"network": stream.get("network", "tcp"), "security": "reality"}
    network = out_stream["network"]
    if network == "tcp":
        out_stream["tcpSettings"] = {"header": {"type": "none"}}
    elif network == "xhttp":
        xh = stream.get("xhttpSettings") or {}
        out_stream["xhttpSettings"] = {"path": xh.get("path", "/"), "host": xh.get("host", ""), "mode": xh.get("mode", "auto")}
    else:
        raise ValueError(f"каскад не умеет транспорт {network!r}")
    names = reality.get("serverNames") or []
    out_stream["realitySettings"] = {
        "publicKey": (reality.get("settings") or {}).get("publicKey", ""),
        "fingerprint": (reality.get("settings") or {}).get("fingerprint") or "firefox",
        "serverName": names[0] if names else "",
        "shortId": (reality.get("shortIds") or [""])[0],
        "spiderX": "/",
    }
    return {
        "tag": tag,
        "protocol": "vless",
        "settings": {
            "address": address,
            "port": int(inbound["port"]),
            "id": client_id,
            "flow": flow,
            "encryption": (inbound.get("settings") or {}).get("encryption") or "none",
        },
        "streamSettings": out_stream,
    }


# What counts as "Russian" for routing. Domain rules only: the master never resolves names itself, because
# a Russian resolver may answer blocked sites with a stub address in Russia, which would then go "direct".
RU_DOMAINS = ["geosite:category-ru", "domain:ru", "domain:su", "domain:xn--p1ai", "domain:xn--d1acj3b",
              "domain:xn--80asehdb", "domain:xn--80aswg", "domain:xn--c1avg", "domain:moscow", "domain:tatar"]
RU_IPS = ["geoip:ru"]
RU_RULE_TAG = f"{PREFIX}ru-direct"


def ru_direct_rules(inbound_tags: List[str], extra: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    extra = extra or []
    domains = RU_DOMAINS + [e for e in extra if not e.startswith("geoip:") and "/" not in e]
    ips = RU_IPS + [e for e in extra if e.startswith("geoip:") or "/" in e]
    tags = sorted(inbound_tags)
    return [{"type": "field", "ruleTag": RU_RULE_TAG, "inboundTag": tags, "domain": domains, "outboundTag": "direct"},
            {"type": "field", "ruleTag": RU_RULE_TAG + "-ip", "inboundTag": tags, "ip": ips, "outboundTag": "direct"}]


def ru_profile(extra: Optional[List[str]] = None, name: str = "RU напрямую") -> Dict[str, Any]:
    """The routing profile shared by Happ and INCY (same format): everything through the VPN except Russian
    sites, local networks and the user's extra entries. Uses the apps' own geo files (geosite, geoip with "ru")."""
    extra = extra or []
    return {
        "Name": name,
        "GlobalProxy": "true",
        "RouteOrder": "block-proxy-direct",
        "DirectSites": ["geosite:private"] + RU_DOMAINS + [e for e in extra if not e.startswith("geoip:") and "/" not in e],
        "DirectIp": ["geoip:private", "geoip:ru", "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                     "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255"] + [e for e in extra if e.startswith("geoip:") or "/" in e],
        "ProxySites": [], "ProxyIp": [], "BlockSites": [], "BlockIp": [],
        # Russian names are resolved by Yandex DNS, the rest remotely through the tunnel (no DNS leaks abroad).
        "DomesticDNSType": "DoH", "DomesticDNSDomain": "https://77.88.8.8/dns-query", "DomesticDNSIP": "77.88.8.8",
        "RemoteDNSType": "DoH", "RemoteDNSDomain": "https://1.1.1.1/dns-query", "RemoteDNSIP": "1.1.1.1",
        "DomainStrategy": "IPIfNonMatch",
        "FakeDNS": "false",
    }


def _profile_link(scheme: str, profile: Dict[str, Any]) -> str:
    import base64
    import json
    data = json.dumps(profile, ensure_ascii=False, separators=(",", ":")).encode()
    return f"{scheme}://routing/onadd/" + base64.b64encode(data).decode()


def happ_routing_link(extra: Optional[List[str]] = None, name: str = "RU напрямую") -> str:
    """Happ routing profile (happ://routing/onadd/…), sent by 3x-ui in the Routing header."""
    return _profile_link("happ", ru_profile(extra, name))


def incy_routing_link(extra: Optional[List[str]] = None, name: str = "RU напрямую", updated: int = 0) -> str:
    """The same profile for INCY (incy://routing/onadd/…): 3x-ui puts it into the subscription body for INCY.
    INCY replaces a profile of the same name only when LastUpdated grows, so it carries the time of the change."""
    profile = {k: v for k, v in ru_profile(extra, name).items() if k != "RouteOrder"}  # a Happ-only field
    profile["LastUpdated"] = str(int(updated))
    return _profile_link("incy", profile)


def profile_from_link(link: str) -> Optional[Dict[str, Any]]:
    """The JSON inside a happ:// or incy:// routing link, or None."""
    import base64
    import json
    import re
    m = re.match(r"^[a-z]+://routing/(?:on)?add/(.+)$", (link or "").strip())
    if not m:
        return None
    try:  # base64 itself may contain "/": everything after the command is the payload
        return json.loads(base64.b64decode(m.group(1) + "=="))
    except ValueError:
        return None


# The way out for the Telegram bot of the master's 3x-ui: Telegram is blocked from Russia, so the bot talks to it
# through a SOCKS entry that only the server itself can reach, and from there over whichever cascade to a node
# answers fastest right now (a node that is down is skipped — the alert about it still gets out).
MTPROTO_TAG = f"{PREFIX}mtproto"
MTPROTO_ROUTE_PORT = 62791  # where 3x-ui's mtg hands its traffic to Xray (routed like the bot's: the cascades)
TG_TAG = f"{PREFIX}tg"
TG_PORT = 62790  # next to 3x-ui's own API entry (62789), on 127.0.0.1 only
TG_PROXY = f"socks5://127.0.0.1:{TG_PORT}"
TG_EXITS = [f"{PREFIX}out-"]  # every cascade exit of the master (prefix match)


def _tg_parts(fallback: str) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
    inbound = {"tag": TG_TAG, "listen": "127.0.0.1", "port": TG_PORT, "protocol": "socks",
               "settings": {"auth": "noauth", "udp": False}}
    balancer = {"tag": TG_TAG, "selector": list(TG_EXITS), "strategy": {"type": "leastPing"},
                "fallbackTag": fallback}  # before the first measurements, or if none answered
    observatory = {"subjectSelector": list(TG_EXITS),
                   "pingConfig": {"destination": "https://api.telegram.org/", "interval": "5m", "connectivity": "",
                                  "timeout": "10s", "sampling": 2}}
    rule = {"type": "field", "ruleTag": TG_TAG, "inboundTag": [TG_TAG], "balancerTag": TG_TAG}
    return inbound, balancer, observatory, rule


def merge_template(template: Dict[str, Any], routes: Dict[str, Dict[str, Any]],
                   ru_direct: bool = False, extra_direct: Optional[List[str]] = None, tg_proxy: bool = False) -> Dict[str, Any]:
    """Replace every fleet-managed outbound/rule in the Xray template.

    `routes` maps a master inbound tag to the outbound its traffic must leave
    through. Anything not prefixed with `fleet-out-` is left untouched.
    """
    tpl = copy.deepcopy(template)
    managed = f"{PREFIX}out-"
    outbounds = [o for o in tpl.get("outbounds") or [] if not str(o.get("tag", "")).startswith(managed)]
    routing = tpl.setdefault("routing", {})
    rules = [r for r in routing.get("rules") or [] if not str(r.get("outboundTag", "")).startswith(managed)
             and not str(r.get("ruleTag", "")).startswith(RU_RULE_TAG) and r.get("ruleTag") != TG_TAG]
    # The Telegram way out: put back only when wanted and there is a cascade exit to use.
    tg_in, tg_bal, tg_obs, tg_rule = _tg_parts(sorted(o["tag"] for o in routes.values())[0] if routes else "")
    # Keys untouched unless something of ours was or will be there: a template is compared as a whole (drift).
    had_bal = routing.get("balancers")
    if "inbounds" in tpl or tg_proxy:
        tpl["inbounds"] = [i for i in tpl.get("inbounds") or [] if i.get("tag") != TG_TAG]
    balancers = [b for b in had_bal or [] if b.get("tag") != TG_TAG]
    if tpl.get("burstObservatory", {}).get("subjectSelector") == TG_EXITS:  # ours; someone else's stays
        tpl.pop("burstObservatory")
    tg_on = tg_proxy and bool(routes)
    if tg_on:
        tpl["inbounds"].append(tg_in)
        balancers.append(tg_bal)
        tpl.setdefault("burstObservatory", tg_obs)
    if balancers:
        routing["balancers"] = balancers
    elif had_bal:  # only ours was there
        routing.pop("balancers", None)

    # Russian destinations of the RU entries leave from the master; must precede the cascade rules.
    new_rules = ru_direct_rules(list(routes), extra_direct) if ru_direct and routes else []
    added: Dict[str, bool] = {}
    managed_outs: List[Dict[str, Any]] = []
    for inbound_tag in sorted(routes):
        outbound = routes[inbound_tag]
        if outbound["tag"] not in added:  # several entries (VLESS, Hysteria2) may share one exit
            managed_outs.append(outbound)
            added[outbound["tag"]] = True
        new_rules.append({"type": "field", "inboundTag": [inbound_tag], "outboundTag": outbound["tag"]})
    # The master's own WARP outbound stays last (where migrate.merge_warp puts it): the cascade exits go before it,
    # so the two functions agree on the order and never "fix" each other.
    at = next((i for i, o in enumerate(outbounds) if o.get("tag") == "warp"), len(outbounds))
    outbounds = outbounds[:at] + managed_outs + outbounds[at:]

    # Keep the internal API rule first; fleet rules must win over everything else
    # (otherwise e.g. a geoip/bittorrent rule could leak cascade traffic via RU).
    head = 0
    for i, rule in enumerate(rules):
        if rule.get("outboundTag") == "api" or rule.get("inboundTag") == ["api"]:
            head = i + 1
    # The master's own WARP rule (its WARP entry → warp, see migrate.merge_warp) sits right after the API rule; it
    # only concerns its own entry, so it stays there — otherwise this and merge_warp would keep reordering the
    # rules on every run (a difference that is not one, and an Xray restart each time).
    while head < len(rules) and rules[head].get("outboundTag") == "warp" and rules[head].get("inboundTag"):
        head += 1
    tpl["outbounds"] = outbounds
    if tg_on:
        new_rules.insert(0, tg_rule)
    routing["rules"] = rules[:head] + new_rules + rules[head:]
    return tpl
