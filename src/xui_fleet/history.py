"""History of the network, kept on this computer: route health every 5 minutes, traffic counters every hour.

Samples are taken by the running app (see ui.serve), so the history has gaps while the app is closed —
the page says so. Health is measured from the main server (wherever it is): latency master → node.

Files, one folder per profile (keyed by its fleet.yaml path):
    health.jsonl   {"t": epoch, "n": {node: latency_ms | null (down)}, "m": 1 | 0 (master Xray running)}
    warp.jsonl     {"t": epoch, "w": {node: ms | null} (real traffic through the node's WARP from the master),
                    "wa": {node: ms} (what WARP adds: ping from the node to its Cloudflare entry, else the traffic
                    difference with and without WARP)}
    traffic.jsonl  {"t": epoch, "u": {user: bytes total}, "r": {node: {"ru": bytes via RU, "d": bytes direct}}}
Counters are cumulative (as 3x-ui keeps them); per-day amounts are the differences between samples, and a
counter that went down (reset in the panel) counts from zero.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

HEALTH_EVERY = 300
TRAFFIC_EVERY = 3600
KEEP_HEALTH_DAYS = 14
KEEP_TRAFFIC_DAYS = 120
CASCADE_KINDS = {"cascade", "rhy2", "rxh", "rwarp"}  # on the master, owned by a node: traffic RU → node
DIRECT_KINDS = {"direct", "xhttp", "hy2", "warp"}  # on the node itself


def folder(config_path: Path) -> Path:
    from .service import APP_DIR
    key = hashlib.sha1(str(Path(config_path).resolve()).encode()).hexdigest()[:12]
    return APP_DIR / "history" / key


def _append(path: Path, row: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")


def _read(path: Path, since: float) -> List[Dict[str, Any]]:
    out = []
    try:
        with path.open(encoding="utf-8") as f:
            for line in f:
                try:
                    row = json.loads(line)
                except ValueError:
                    continue  # a line cut by a crash
                if row.get("t", 0) >= since:
                    out.append(row)
    except FileNotFoundError:
        pass
    return out


def _oldest(path: Path) -> Optional[float]:
    try:
        with path.open(encoding="utf-8") as f:
            for line in f:
                try:
                    return float(json.loads(line).get("t", 0))
                except (ValueError, AttributeError):
                    continue  # a line cut by a crash
    except FileNotFoundError:
        pass
    return None


def _prune(path: Path, keep_days: int, now: Optional[float] = None) -> None:
    """Drop old lines about once a day: only when the oldest line is a day past the limit, so the file is
    rewritten once a day, not on every sample once it holds a full period."""
    now = now or time.time()
    oldest = _oldest(path)
    if oldest is None or oldest >= now - (keep_days + 1) * 86400:
        return
    rows = _read(path, now - keep_days * 86400)
    tmp = path.with_suffix(".tmp")
    tmp.write_text("".join(json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n" for r in rows), encoding="utf-8")
    tmp.replace(path)


# ---------------------------------------------------------------- taking samples
def health_sample(nodes: Iterable[Dict[str, Any]], master_status: Dict[str, Any]) -> Dict[str, Any]:
    """From the panel's own node probes (what the page shows live). The probe only says the node's panel
    answers; a route also needs Xray running there, so a node with an Xray error counts as down."""
    n = {}
    for node in nodes:
        if not node.get("enable", True):
            continue
        ok = node.get("status") == "online" and not node.get("xrayError")
        n[node.get("name")] = int(node.get("latencyMs") or 0) if ok else None
    xray = (master_status.get("xray") or {}).get("state")
    return {"t": int(time.time()), "n": n, "m": 1 if xray == "running" else 0}


def traffic_sample(clients: Iterable[Dict[str, Any]], inbounds: Iterable[Dict[str, Any]], node_names: Dict[Any, str],
                   hidden: Iterable[str]) -> Dict[str, Any]:
    from . import xrayconf as xc
    skip = set(hidden)
    users = {}
    for c in clients:
        email = c.get("email")
        if email and email not in skip:
            t = c.get("traffic") or {}
            users[email] = int(t.get("up") or 0) + int(t.get("down") or 0)
    routes: Dict[str, Dict[str, int]] = {}
    for i in inbounds:
        kind = xc.inbound_kind(i.get("tag", ""))
        if not kind:
            continue
        total = int(i.get("up") or 0) + int(i.get("down") or 0)
        name = kind[1]
        if kind[0] in CASCADE_KINDS and not i.get("nodeId"):
            r = routes.setdefault(name, {"ru": 0, "d": 0, "rb": 0})
            r["ru"] += total
            if kind[0] != "rwarp":  # this part reaches the node through its own entries (the bridge), see traffic()
                r["rb"] += total
        elif kind[0] in DIRECT_KINDS and i.get("nodeId"):
            routes.setdefault(node_names.get(i.get("nodeId"), name), {"ru": 0, "d": 0, "rb": 0})["d"] += total
    return {"t": int(time.time()), "u": users, "r": routes}


class History:
    def __init__(self, config_path: Path):
        self.dir = folder(config_path)

    def add_health(self, row: Dict[str, Any]) -> None:
        _append(self.dir / "health.jsonl", row)
        _prune(self.dir / "health.jsonl", KEEP_HEALTH_DAYS)

    def add_traffic(self, row: Dict[str, Any]) -> None:
        _append(self.dir / "traffic.jsonl", row)
        _prune(self.dir / "traffic.jsonl", KEEP_TRAFFIC_DAYS)

    def last(self, kind: str) -> float:
        rows = _read(self.dir / f"{kind}.jsonl", time.time() - 2 * 86400)
        return rows[-1]["t"] if rows else 0

    def add_warp(self, row: Dict[str, Any]) -> None:
        _append(self.dir / "warp.jsonl", row)
        _prune(self.dir / "warp.jsonl", KEEP_HEALTH_DAYS)

    def last_warp(self, max_age: float = 3 * HEALTH_EVERY) -> Dict[str, Any]:
        """The latest WARP check if it is recent: {"at": epoch, "nodes": {server: ms | None}, "added": {server: ms}},
        or {}. Checks live in warp.jsonl; older versions wrote them into health rows."""
        since = time.time() - max_age
        rows = [r for r in _read(self.dir / "warp.jsonl", since)] + [r for r in _read(self.dir / "health.jsonl", since) if "w" in r]
        if not rows:
            return {}
        row = max(rows, key=lambda r: r.get("t", 0))
        return {"at": row["t"], "nodes": row.get("w") or {}, "added": row.get("wa") or {}, "reality": row.get("r") or {}}

    def forget(self) -> None:
        for p in self.dir.glob("*.jsonl"):
            p.unlink(missing_ok=True)

    # ------------------------------------------------------------ reading for the page
    def health(self, hours: int, points: int = 288) -> Dict[str, Any]:
        """Per node: latency series (null = route down), uptime % and median / 95th latency over the period.
        Long periods are thinned to about `points` per node, keeping the worst sample of each bucket."""
        since = time.time() - hours * 3600
        rows = _read(self.dir / "health.jsonl", since)
        names = sorted({n for r in rows for n in r.get("n", {})})
        step = max(1, len(rows) // points)
        out: Dict[str, Any] = {}
        for name in names:
            seen = [(r["t"], r["n"][name]) for r in rows if name in r.get("n", {})]
            if not seen:
                continue
            up = [v for _t, v in seen if v is not None]
            series = []
            for k in range(0, len(seen), step):
                chunk = seen[k:k + step]
                down = any(v is None for _t, v in chunk)
                series.append([chunk[-1][0], None if down else max(v for _t, v in chunk)])
            lat = sorted(up)
            out[name] = {"points": series, "uptime": round(100 * len(up) / len(seen), 2),
                         "median": lat[len(lat) // 2] if lat else None,
                         "p95": lat[min(len(lat) - 1, int(len(lat) * 0.95))] if lat else None}
        master = [r.get("m", 1) for r in rows]
        # WARP on each server (real traffic from the master every 5 minutes, warp.jsonl): the least steady way
        warp: Dict[str, Any] = {}
        wrows = _read(self.dir / "warp.jsonl", since)
        for name in sorted({n for r in wrows for n in r.get("w") or {}}):
            seen = [r["w"][name] for r in wrows if name in (r.get("w") or {})]
            lat = sorted(v for v in seen if v is not None)
            warp[name] = {"uptime": round(100 * len(lat) / len(seen), 2), "median": lat[len(lat) // 2] if lat else None,
                          "p95": lat[min(len(lat) - 1, int(len(lat) * 0.95))] if lat else None}
        return {"nodes": out, "warp": warp, "master": round(100 * sum(master) / len(master), 2) if master else None,
                "from": rows[0]["t"] if rows else None, "samples": len(rows), "every": HEALTH_EVERY}

    def down_since(self, hours: int = 72) -> Dict[str, int]:
        """What is down at the latest sample and since when (the first sample of the current failure):
        {"node:<name>": t} — the server itself, {"ru:<name>": t} — the master does not reach it, {"master": t}."""
        rows = _read(self.dir / "health.jsonl", time.time() - hours * 3600)
        since: Dict[str, int] = {}
        for r in rows:
            down = {"node:" + k for k, v in (r.get("n") or {}).items() if v is None}
            down |= {"ru:" + k for k in r.get("rd") or ()}
            if r.get("m", 1) == 0:
                down.add("master")
            for k in list(since):
                if k not in down:
                    del since[k]
            for k in down:
                since.setdefault(k, int(r["t"]))
        return since

    def traffic(self, days: int) -> Dict[str, Any]:
        """Per day (local dates): bytes of every user and of every route (via RU / direct)."""
        since = time.time() - (days + 1) * 86400
        rows = _read(self.dir / "traffic.jsonl", since)
        day_keys: List[str] = []
        users: Dict[str, Dict[str, int]] = {}
        routes: Dict[str, Dict[str, Dict[str, int]]] = {}

        def add(bucket: Dict[str, int], day: str, amount: int) -> None:
            bucket[day] = bucket.get(day, 0) + amount
        for prev, cur in zip(rows, rows[1:]):
            day = time.strftime("%Y-%m-%d", time.localtime(cur["t"]))
            if day not in day_keys:
                day_keys.append(day)
            for email, total in cur.get("u", {}).items():
                before = prev.get("u", {}).get(email)
                if before is None:
                    continue  # appeared in this sample: its earlier traffic is not "today's"
                add(users.setdefault(email, {}), day, total - before if total >= before else total)
            for node, r in cur.get("r", {}).items():
                p = prev.get("r", {}).get(node)
                if p is None:
                    continue
                delta = {k: r.get(k, 0) - p.get(k, 0) if r.get(k, 0) >= p.get(k, 0) else r.get(k, 0) for k in ("ru", "d", "rb")}
                # Traffic via RU goes on to the node through the node's own entries (the bridge client), so the
                # node counts it once more: what is really direct is the rest. Older samples have no "rb"
                # (the part without RU → WARP, which uses a hidden entry of its own): all of "ru" then.
                bridge = delta["rb"] if "rb" in r and "rb" in p else delta["ru"]
                add(routes.setdefault(node, {}).setdefault("ru", {}), day, delta["ru"])
                add(routes.setdefault(node, {}).setdefault("d", {}), day, max(0, delta["d"] - bridge))
        cutoff = time.strftime("%Y-%m-%d", time.localtime(time.time() - (days - 1) * 86400))
        day_keys = [d for d in day_keys if d >= cutoff]
        return {"days": day_keys,
                "users": {u: [v.get(d, 0) for d in day_keys] for u, v in users.items()},
                "routes": {n: {k: [v.get(k, {}).get(d, 0) for d in day_keys] for k in ("ru", "d")} for n, v in routes.items()},
                "from": rows[0]["t"] if rows else None, "every": TRAFFIC_EVERY}


def record(fleet: Any, hist: History, now: Optional[float] = None) -> List[str]:
    """Take whatever samples are due. Returns what was recorded (for tests and the log)."""
    from .reconcile import _flatten_nodes
    now = now or time.time()
    done = []
    want_health = now - hist.last("health") >= HEALTH_EVERY - 5
    want_traffic = now - hist.last("traffic") >= TRAFFIC_EVERY - 5
    # WARP on its own clock: due as soon as there is no check from the last 5 minutes — right after the app starts
    # too, not at the next health sample
    want_warp = now - hist.last("warp") >= HEALTH_EVERY - 5
    if not (want_health or want_traffic or want_warp):
        return done
    if want_health:
        nodes, _inb = fleet.status()
        row = health_sample(nodes, getattr(fleet, "master_status", {}) or {})
        # the network delay measured on the master (ping), where it has one: the panel's figure is an HTTP call
        rtts = getattr(fleet, "master_rtts", {}) or {}
        row["n"] = {k: (rtts.get(k, v) if v is not None else None) for k, v in row["n"].items()}
        # the master is up and the node answers its panel, but the master's ping does not reach it: the way via RU
        # is broken (the map shows how long, see down_since)
        if rtts:
            rd = sorted(k for k, v in row["n"].items() if v is not None and k not in rtts)
            if rd:
                row["rd"] = rd
        hist.add_health(row)
        done.append("health")
    if want_warp:
        try:  # does WARP carry traffic on each server: {server: ms | null}; what it adds: {server: ms}
            last = hist.last_warp(max_age=3 * HEALTH_EVERY)
            before, warp_before = last.get("reality") or {}, last.get("nodes") or {}
            warp = fleet.probe_warp()
            reality = getattr(fleet, "reality", None) or {}
            hist.add_warp({"t": int(now), "w": warp or {}, "wa": getattr(fleet, "warp_added", None) or {}, "r": reality})
            done.append("warp")
            # Reality failed twice in a row on a server: the caller may switch its masking site (heal_reality)
            dead = [n for n, ms in reality.items() if ms is None and n in before and before[n] is None]
            done += [f"reality-dead:{n}" for n in dead]
            # WARP failed twice in a row on a server that is otherwise fine: the caller may re-pick its entry (fix_warp)
            done += [f"warp-dead:{n}" for n, ms in (warp or {}).items()
                     if ms is None and n in warp_before and warp_before[n] is None and n not in dead]
        except Exception:
            pass  # a gap in the WARP history, not in the rest
    if want_traffic:
        with fleet.master_panel(provision=False) as panel:
            names = {n.get("id"): n.get("name") for n in _flatten_nodes(panel.nodes())}
            hist.add_traffic(traffic_sample(panel.clients_with_traffic(), panel.inbounds(), names,
                                            fleet.cfg.clients.service_emails))
        done.append("traffic")
    return done
