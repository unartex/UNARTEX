# Copyright (C) 2026 The UNARTEX Project
# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only egress watcher: where is this host talking, and did you say so?

Everything else in UNARTEX watches what arrives. This watcher watches what
leaves -- established outbound TCP connections in /proc, and flow logs the
operator's own stack already produces (firewall, proxy, conntrack export,
whatever can emit JSONL or CSV). It opens no sockets, resolves no names,
and probes nothing. A destination is judged only against the allowlist
the operator wrote in their own config.

The model, stated plainly:

- Traffic is quiet only when the destination is on ``allowed_destinations``
  *and* the port is on ``allowed_ports``. The port list is not permission
  to talk to strangers on 443; it says which ports are ordinary for this
  host, so an unknown destination on an ordinary port is one weak signal
  and a spread of unordinary ports is a different, louder fact.
- ``canary_destinations`` are addresses nobody on this host should ever
  contact -- a honeypot you run, reserved space, a decommissioned vault.
  Any contact is strong, and canary wins over the allowlist if an operator
  accidentally puts an address in both.
- DNS to a resolver you didn't allowlist gets its own signal (TCP/UDP 53
  and DNS-over-TLS 853 in flow logs; /proc here is TCP only, so plain UDP
  DNS is invisible without a flow log -- that's a real limit, not a bug
  we're hiding).

Config lives under ``config['egress']``. No section means the watcher is
off, because a host whose operator hasn't written an allowlist yet would
otherwise signal on every connection it legitimately makes::

    "egress": {
      "enabled": true,
      "proc": true,                    // read /proc/net/tcp{,6}
      "flow_logs": ["/var/log/flows.jsonl"],
      "allowed_destinations": ["198.51.100.10", "203.0.113.0/24",
                               "2001:db8:1::/48"],
      "allowed_ports": [53, 80, 443, 853],   // [] = any port is ordinary
      "canary_destinations": ["192.0.2.250"],
      "ignore_private": false,         // LAN traffic counts unless you say no
      "lookback_seconds": 86400,       // flow records older than this don't count
      "thresholds": {
        "many_unknown_destinations_weak": 5,
        "many_unknown_destinations_strong": 15,
        "rare_ports_weak": 4,
        "rare_ports_strong": 10,
        "high_volume_bytes": 104857600,
        "dns_bypass_strong_destinations": 3,
        "dns_bypass_strong_bytes": 1048576
      }
    }

Flow records are JSONL objects or CSV with a header row. Recognised fields
(common aliases accepted): ``ts`` (epoch or ISO 8601), ``src_ip``,
``src_port``, ``dst_ip``, ``dst_port``, ``user`` (or ``uid``), ``process``,
``bytes`` (``bytes_out``/``bytes_sent`` win if present), ``protocol``, and
``direction`` (records marked inbound are skipped; unmarked records are
assumed outbound, which is what an egress flow log is). A headerless CSV is
read positionally as ``ts,src_ip,dst_ip,dst_port,user,process,bytes``.

What this can't see: connections that opened and closed between /proc
polls, UDP without flow logs, exfiltration to an allowlisted address on an
allowlisted port (that's what the allowlist *means* -- keep it narrow),
and payload. It counts destinations, ports, and bytes. The structure
underneath -- default-deny egress at your firewall, with this as the
tripwire that tells you the deny list is being tested -- is the control.

This module deliberately doesn't import core: core imports its watchers,
so the signal shape is replicated here (same keys, same truncation) rather
than creating a cycle for the wiring to trip over.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import time
from datetime import datetime, timezone
from pathlib import Path

DEFAULTS = {
    "enabled": True,
    "_comment": "Egress: outbound destinations judged against your allowlist. "
                "Quiet needs an allowed destination on an allowed port; "
                "canary destinations should never be contacted at all. "
                "Remove the whole section to turn the watcher off.",
    "proc": True,
    "flow_logs": [],
    "allowed_destinations": [],   # addresses or CIDRs: your resolvers, mirrors, APIs
    "allowed_ports": [53, 80, 443, 853],
    "canary_destinations": [],
    "ignore_private": False,
    "lookback_seconds": 86400,
    "thresholds": {
        "many_unknown_destinations_weak": 5,
        "many_unknown_destinations_strong": 15,
        "rare_ports_weak": 4,
        "rare_ports_strong": 10,
        "high_volume_bytes": 104857600,        # 100 MiB to strangers
        "dns_bypass_strong_destinations": 3,
        "dns_bypass_strong_bytes": 1048576,    # 1 MiB of "DNS" isn't DNS
    },
}

DNS_PORTS = (53, 853)
_MAX_LISTED = 10  # destinations/processes named in a signal; the count stays exact

# Flow-log field aliases, in priority order per canonical field.
_FIELDS = {
    "ts": ("ts", "timestamp", "time", "start", "@timestamp"),
    "src_ip": ("src_ip", "src", "saddr", "source_ip", "local_ip"),
    "src_port": ("src_port", "sport", "source_port", "local_port"),
    "dst_ip": ("dst_ip", "dst", "daddr", "dest_ip", "destination_ip",
               "destination", "remote_ip"),
    "dst_port": ("dst_port", "dport", "dest_port", "destination_port",
                 "remote_port", "port"),
    "user": ("user", "username", "account"),
    "uid": ("uid",),
    "process": ("process", "comm", "program", "exe"),
    "bytes": ("bytes_out", "bytes_sent", "out_bytes", "bytes", "octets"),
    "protocol": ("protocol", "proto"),
    "direction": ("direction", "dir"),
}
_KNOWN_KEYS = {alias for aliases in _FIELDS.values() for alias in aliases}
_INBOUND = {"in", "inbound", "ingress", "incoming", "reply"}


def now() -> int:
    return int(time.time())


def _signal(kind, strength, source, detail, ts):
    # Same shape as core._signal, replicated to keep the import graph acyclic.
    return {"family": "egress", "kind": kind, "strength": strength,
            "source": str(source)[:64], "detail": detail, "ts": ts}


def settings(st):
    """The egress config with defaults filled in, or None when the operator
    hasn't configured the watcher at all."""
    raw = (st.config or {}).get("egress")
    if not isinstance(raw, dict):
        return None
    cfg = {k: (list(v) if isinstance(v, list) else v) for k, v in DEFAULTS.items()}
    cfg.update(raw)
    thresholds = dict(DEFAULTS["thresholds"])
    if isinstance(raw.get("thresholds"), dict):
        thresholds.update(raw["thresholds"])
    cfg["thresholds"] = thresholds
    return cfg


# ------------------------------------------------------------------ config

def _networks(values, label, problems):
    nets = []
    for v in values or []:
        try:
            nets.append(ipaddress.ip_network(str(v).strip(), strict=False))
        except ValueError:
            problems.append(f"{label}: not an address or CIDR: {str(v)[:64]!r}")
    return nets


def _prepare(cfg):
    """Validate the operator's lists once. Bad entries become an unproven
    signal rather than a crash -- a watcher that dies on a typo protects
    nothing, and a watcher that silently drops an allowlist line lies."""
    problems = []
    ports = []
    for p in cfg.get("allowed_ports") or []:
        try:
            p = int(p)
            if not 1 <= p <= 65535:
                raise ValueError
            ports.append(p)
        except (TypeError, ValueError):
            problems.append(f"allowed_ports: not a port: {str(p)[:64]!r}")
    thresholds = {}
    for k, v in cfg["thresholds"].items():
        try:
            thresholds[k] = int(v)
            if thresholds[k] < 0:
                raise ValueError
        except (TypeError, ValueError):
            problems.append(f"thresholds.{k}: not a non-negative integer: {str(v)[:64]!r}")
            thresholds[k] = DEFAULTS["thresholds"].get(k, 0)
    return {
        "allowed": _networks(cfg.get("allowed_destinations"), "allowed_destinations", problems),
        "canary": _networks(cfg.get("canary_destinations"), "canary_destinations", problems),
        "ports": sorted(set(ports)),
        "thresholds": thresholds,
        "problems": problems,
    }


def _in(ip, nets):
    return any(ip.version == n.version and ip in n for n in nets)


def _ignored(ip, cfg):
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
        return True
    return bool(cfg.get("ignore_private")) and ip.is_private


# ------------------------------------------------------------------ /proc

def _proc_address(field):
    """'0100007F:01BB' -> (127.0.0.1, 443). IPv4 is one little-endian word;
    IPv6 is four of them, which is why this isn't just bytes reversed."""
    raw_hex, _, port_hex = field.rpartition(":")
    raw = bytes.fromhex(raw_hex)
    if len(raw) == 4:
        ip = ipaddress.IPv4Address(raw[::-1])
    elif len(raw) == 16:
        ip = ipaddress.IPv6Address(b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4)))
    else:
        raise ValueError(f"unexpected /proc address {field!r}")
    return ip, int(port_hex, 16)


def _read_proc(proc_root, ts):
    """Established outbound TCP. 'Outbound' is inferred honestly: a
    connection whose local port is one this host listens on is somebody
    who called us, so it belongs to the inbound watchers, not this one."""
    rows, listen_ports, stats = [], set(), []
    for name in ("net/tcp", "net/tcp6"):
        p = Path(proc_root) / name
        entry = {"path": str(p), "exists": p.exists(), "established": 0,
                 "inbound": 0, "skipped": 0}
        stats.append(entry)
        if not entry["exists"]:
            continue
        parsed = []
        for line in p.read_text(errors="replace").splitlines()[1:]:
            f = line.split()
            if len(f) < 8:
                entry["skipped"] += 1
                continue
            try:
                local_ip, local_port = _proc_address(f[1])
                remote_ip, remote_port = _proc_address(f[2])
                uid = int(f[7])
            except ValueError:
                entry["skipped"] += 1
                continue
            if f[3] == "0A":  # LISTEN
                listen_ports.add(local_port)
            elif f[3] == "01":  # ESTABLISHED; SYN_SENT and friends aren't evidence yet
                entry["established"] += 1
                parsed.append((entry, local_ip, local_port, remote_ip, remote_port, uid))
        rows.extend(parsed)
    flows = []
    for entry, local_ip, local_port, remote_ip, remote_port, uid in rows:
        if local_port in listen_ports:
            entry["inbound"] += 1
            continue
        flows.append({"ts": ts, "src_ip": str(local_ip), "src_port": local_port,
                      "dst_ip": str(remote_ip), "dst_port": remote_port,
                      "user": None, "uid": uid, "process": None, "bytes": 0,
                      "protocol": "tcp", "origin": "proc"})
    return flows, stats


# ------------------------------------------------------------------ flow logs

def _timestamp(value):
    if value is None or value == "":
        return None
    try:
        return int(float(value))
    except (TypeError, ValueError):
        pass
    try:
        dt = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


def _record(raw):
    """One operator flow record -> one flow dict, or None if it doesn't
    name a destination we can judge. Strings from logs are truncated data;
    nothing downstream interprets them."""
    if not isinstance(raw, dict):
        return None
    got = {}
    lowered = {str(k).strip().lower(): v for k, v in raw.items()}
    for field, aliases in _FIELDS.items():
        for alias in aliases:
            if lowered.get(alias) not in (None, ""):
                got[field] = lowered[alias]
                break
    if str(got.get("direction", "")).strip().lower() in _INBOUND:
        return None
    try:
        dst = ipaddress.ip_address(str(got.get("dst_ip", "")).strip())
        dst_port = int(got["dst_port"])
        if not 1 <= dst_port <= 65535:
            return None
    except (KeyError, TypeError, ValueError):
        return None

    def _int(field):
        try:
            return int(float(got[field]))
        except (KeyError, TypeError, ValueError):
            return None

    user = str(got["user"]).strip()[:64] if got.get("user") else None
    return {"ts": _timestamp(got.get("ts")),
            "src_ip": str(got.get("src_ip", ""))[:64] or None,
            "src_port": _int("src_port"),
            "dst_ip": str(dst), "dst_port": dst_port,
            "user": user, "uid": _int("uid"),
            "process": str(got["process"]).strip()[:64] if got.get("process") else None,
            "bytes": max(_int("bytes") or 0, 0),
            "protocol": str(got.get("protocol", "")).strip().lower()[:16] or None,
            "origin": "flow_log"}


def _read_flow_log(path):
    """JSONL or CSV, sniffed by content rather than trusted by suffix."""
    p = Path(path).expanduser()
    stats = {"path": str(path)[:200], "exists": p.exists(), "records": 0, "skipped": 0}
    if not stats["exists"]:
        return [], stats
    text = p.read_text(errors="replace")
    lines = [x for x in text.splitlines() if x.strip()]
    flows = []
    if lines and lines[0].lstrip().startswith("{"):
        for line in lines:
            try:
                flow = _record(json.loads(line))
            except json.JSONDecodeError:
                flow = None
            if flow:
                flows.append(flow)
            else:
                stats["skipped"] += 1
    elif lines:
        header = [h.strip().lower() for h in next(csv.reader(io.StringIO(lines[0])))]
        if _KNOWN_KEYS & set(header):
            records = csv.DictReader(io.StringIO(text))
        else:  # headerless: the documented positional order
            keys = ("ts", "src_ip", "dst_ip", "dst_port", "user", "process", "bytes")
            records = (dict(zip(keys, row)) for row in csv.reader(io.StringIO(text)) if row)
        for raw in records:
            if raw is None or not any(str(v).strip() for v in raw.values() if v is not None):
                continue
            flow = _record({k: v for k, v in raw.items() if k is not None})
            if flow:
                flows.append(flow)
            else:
                stats["skipped"] += 1
    stats["records"] = len(flows)
    return flows, stats


# ------------------------------------------------------------------ judging

def _collect(st, proc_root, reference):
    cfg = settings(st)
    if cfg is None:
        return None
    prep = _prepare(cfg)
    flows, proc_stats, log_stats, missing = [], [], [], []
    if cfg.get("proc", True):
        flows, proc_stats = _read_proc(proc_root, reference)
    lookback = cfg.get("lookback_seconds")
    try:
        lookback = int(lookback) if lookback is not None else None
    except (TypeError, ValueError):
        prep["problems"].append("lookback_seconds: not an integer")
        lookback = DEFAULTS["lookback_seconds"]
    for raw in cfg.get("flow_logs") or []:
        records, stats = _read_flow_log(raw)
        log_stats.append(stats)
        if not stats["exists"]:
            missing.append(str(raw)[:200])
        for flow in records:
            # Undated records count -- dropping evidence because a log
            # format forgot timestamps would be the wrong failure. Dated
            # records outside the window are last week's story, already told.
            if lookback and flow["ts"] is not None and flow["ts"] < reference - lookback:
                stats["skipped"] += 1
                stats["records"] -= 1
                continue
            flows.append(flow)
    judged = []
    for flow in flows:
        ip = ipaddress.ip_address(flow["dst_ip"])
        if _ignored(ip, cfg):
            continue
        flow = dict(flow)
        flow["source"] = flow["user"] or (f"uid:{flow['uid']}" if flow["uid"] is not None
                                          else "local")
        if _in(ip, prep["canary"]):
            flow["classification"] = "canary"
        elif not _in(ip, prep["allowed"]):
            flow["classification"] = "dns_bypass" if flow["dst_port"] in DNS_PORTS else "unknown"
        elif prep["ports"] and flow["dst_port"] not in prep["ports"]:
            flow["classification"] = "unexpected_port"
        else:
            flow["classification"] = "allowed"
        judged.append(flow)
    judged.sort(key=lambda f: (f["source"], f["dst_ip"], f["dst_port"],
                               f["origin"], f["process"] or ""))
    return {"config": cfg, "prepared": prep, "flows": judged,
            "proc": proc_stats, "flow_logs": log_stats, "missing": missing}


def _destination(flow):
    ip = flow["dst_ip"]
    return f"[{ip}]:{flow['dst_port']}" if ":" in ip else f"{ip}:{flow['dst_port']}"


def _detail(flows, by_bytes=False):
    """Exact counts, truncated names. The chain records what happened
    without letting a thousand-destination spray bloat every entry."""
    if by_bytes:
        totals = {}
        for f in flows:
            totals[_destination(f)] = totals.get(_destination(f), 0) + f["bytes"]
        listed = sorted(totals, key=lambda d: (-totals[d], d))
    else:
        listed = sorted({_destination(f) for f in flows})
    detail = {
        "flows": len(flows),
        "destination_count": len({f["dst_ip"] for f in flows}),
        "destinations": listed[:_MAX_LISTED],
        "destinations_truncated": len(listed) > _MAX_LISTED,
        "ports": sorted({f["dst_port"] for f in flows})[:_MAX_LISTED],
        "origins": sorted({f["origin"] for f in flows}),
    }
    processes = sorted({f["process"] for f in flows if f["process"]})
    if processes:
        detail["processes"] = processes[:_MAX_LISTED]
    total = sum(f["bytes"] for f in flows)
    if total:
        detail["bytes"] = total
    return detail


def _signals(collected, ts):
    th = collected["prepared"]["thresholds"]
    ports = collected["prepared"]["ports"]
    out = []
    if collected["prepared"]["problems"]:
        out.append(_signal("config_error", "unproven", "local",
                           {"problems": collected["prepared"]["problems"][:_MAX_LISTED]}, ts))
    for path in collected["missing"]:
        out.append(_signal("log_missing", "unproven", "local", {"path": path}, ts))
    by_source = {}
    for f in collected["flows"]:
        by_source.setdefault(f["source"], []).append(f)
    for source in sorted(by_source):
        flows = by_source[source]
        canary = [f for f in flows if f["classification"] == "canary"]
        dns = [f for f in flows if f["classification"] == "dns_bypass"]
        unknown = [f for f in flows if f["classification"] == "unknown"]
        unexpected = [f for f in flows if f["classification"] == "unexpected_port"]
        strangers = unknown + dns  # DNS strangers are still strangers for spread/volume

        if canary:
            out.append(_signal("canary_destination", "strong", source, _detail(canary), ts))
        if dns:
            d = _detail(dns)
            strong = (d["destination_count"] >= th["dns_bypass_strong_destinations"]
                      or d.get("bytes", 0) >= th["dns_bypass_strong_bytes"])
            out.append(_signal("dns_bypass", "strong" if strong else "weak", source, d, ts))
        if unknown:
            d = _detail(unknown)
            n = d["destination_count"]
            if n >= th["many_unknown_destinations_strong"]:
                out.append(_signal("many_unknown_destinations", "strong", source, d, ts))
            elif n >= th["many_unknown_destinations_weak"]:
                out.append(_signal("many_unknown_destinations", "weak", source, d, ts))
            else:
                out.append(_signal("unknown_destination", "weak", source, d, ts))
        if ports:  # an empty port list says every port is ordinary; believe it
            rare = [f for f in strangers if f["dst_port"] not in ports]
            distinct = len({f["dst_port"] for f in rare})
            if distinct >= th["rare_ports_weak"]:
                d = _detail(rare)
                d["rare_port_count"] = distinct
                d["ports"] = sorted({f["dst_port"] for f in rare})[:_MAX_LISTED]
                out.append(_signal("rare_port_spread",
                                   "strong" if distinct >= th["rare_ports_strong"] else "weak",
                                   source, d, ts))
        if strangers and sum(f["bytes"] for f in strangers) >= th["high_volume_bytes"] > 0:
            d = _detail(strangers, by_bytes=True)
            d["threshold_bytes"] = th["high_volume_bytes"]
            out.append(_signal("high_volume_unknown", "strong", source, d, ts))
        if unexpected:
            out.append(_signal("unexpected_port", "weak", source, _detail(unexpected), ts))
    return out


# ------------------------------------------------------------------ public

def watch_egress(st, proc_root="/proc", reference=None):
    """Signals in core's shape, family 'egress'. [] when unconfigured or
    disabled, and [] when everything leaving this host is on the list --
    benign allowed traffic is quiet by construction, not by threshold."""
    ts = int(reference if reference is not None else now())
    collected = _collect(st, proc_root, ts)
    if collected is None or not collected["config"].get("enabled", True):
        return []
    return _signals(collected, ts)


def egress_report(st, proc_root="/proc", reference=None):
    """The whole picture for a CLI or an operator, JSON-serialisable:
    what was read, how it classified, and the same signals the watcher
    would hand the correlator. Reading it changes nothing."""
    ts = int(reference if reference is not None else now())
    collected = _collect(st, proc_root, ts)
    if collected is None:
        return {"configured": False, "enabled": False, "ts": ts, "signals": [],
                "note": "no config['egress'] section; the watcher stays off until "
                        "the operator writes an allowlist"}
    cfg, flows = collected["config"], collected["flows"]
    classes = ("allowed", "unknown", "dns_bypass", "canary", "unexpected_port")
    by_source = {}
    for f in flows:
        s = by_source.setdefault(f["source"], {"source": f["source"], "flows": 0,
                                               "bytes": 0, "destinations": set(),
                                               **{c: 0 for c in classes}})
        s["flows"] += 1
        s["bytes"] += f["bytes"]
        s["destinations"].add(f["dst_ip"])
        s[f["classification"]] += 1
    enabled = bool(cfg.get("enabled", True))
    return {
        "configured": True, "enabled": enabled, "ts": ts,
        "allowed_destinations": [str(n) for n in collected["prepared"]["allowed"]],
        "canary_destinations": [str(n) for n in collected["prepared"]["canary"]],
        "allowed_ports": collected["prepared"]["ports"],
        "config_problems": collected["prepared"]["problems"],
        "proc": collected["proc"], "flow_logs": collected["flow_logs"],
        "flows": len(flows),
        "by_classification": {c: sum(1 for f in flows if f["classification"] == c)
                              for c in classes},
        "bytes_by_classification": {c: sum(f["bytes"] for f in flows
                                           if f["classification"] == c) for c in classes},
        "sources": [{**s, "destinations": len(s["destinations"])}
                    for _k, s in sorted(by_source.items())],
        "signals": _signals(collected, ts) if enabled else [],
        "note": "read-only: /proc TCP and operator flow logs; no sockets, no name "
                "resolution. UDP (plain DNS included) needs a flow log to be seen.",
    }
