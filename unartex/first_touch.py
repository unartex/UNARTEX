# Copyright (C) 2026 The UNARTEX Project
# SPDX-License-Identifier: AGPL-3.0-only
"""The first-touch layer: meet the probe where it starts.

v0.1 answered a system already being hammered. Its watchers counted totals
per log -- sixty missing paths, thirty failed passwords -- and a careful
automated prober doesn't have to be loud in any one log. Twelve missing
paths over an hour, eight names that don't exist in DNS, five recipients
your mail server has never heard of, six usernames nobody issued: every
watcher shrugs, and the prober walks away with a map. Entry, and the swarm
of methods that follows entry, starts from that map.

This layer treats the earliest contact as the event that matters. It reads
pre-authentication evidence -- nothing here needs a credential to have been
presented -- from logs the operator owns, turns it into typed observations
with timestamps, and scores each source across families, timing, and shared
targets. The scoring is deterministic arithmetic you can read below, with
every contribution named in the record. There is no model, no reputation
feed, no network call, and no probing of anyone: a source is judged only on
what it did to systems you put in your own config.

Three design choices carry the false-positive side, and they're worth
stating before the code:

1. **Errors are the signal; traffic isn't.** Velocity counts distinct
   missing paths, not requests, because a browser loading a page is a burst
   of requests and a health checker is metronomic forever. Regular timing
   only counts when it's spread across many distinct paths. A checker
   asking for one healthy path every ten seconds scores zero without needing
   an allowlist, though you can still exempt it explicitly.
2. **One weak family records; it doesn't contain.** Containment needs either
   a canary or honeypot touch, which is hostile by definition, or enough
   points that in practice means several families agreeing, or one family
   behaving in a way ordinary clients don't (grammar violations, dotfiles,
   a ramp into a flood).
3. **The middle tier is a throttle, not a block.** First-touch evidence is
   earlier and therefore thinner than v0.1's. Graduated, reversible
   containment with a TTL prices a false positive at "slowed for fifteen
   minutes" instead of "locked out", and the record shows exactly which
   points produced it.

What this can't see, it says so in the docs: a prober using one address per
question, a very slow drip under the lookback window, or a shared NAT address
where many people look like one source. Thresholds are tuning. The structure
underneath -- uniform refusals, grammars, canaries, signed mandates -- is the
control.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from . import denial

DEFAULTS = {
    "enabled": True,
    "_comment": "First-touch: pre-authentication probing scored across logs you own. "
                "Scores at or above record_score land in the audit chain; throttle_score "
                "proposes a reversible throttle; block_score (or any canary/honeypot "
                "touch) proposes a reversible block. The gate still decides.",
    "lookback_seconds": 86400,
    "record_score": 5,
    "throttle_score": 9,
    "block_score": 14,
    "exempt_sources": [],   # addresses or CIDRs: your health checker, your office NAT
    "exempt_paths": [],     # exact paths: /healthz and the like
    "cohort_min_sources": 6,
    "cohort_window_seconds": 3600,
}


def settings(st):
    cfg = dict(DEFAULTS)
    cfg.update(st.config.get("first_touch") or {})
    return cfg


# ------------------------------------------------------------------ parsing
# Operator-owned logs only. Attacker-controlled strings are truncated data
# fields throughout; nothing downstream interprets them.

_HTTP = re.compile(r'^(\S+) \S+ (\S+) \[([^\]]+)\] "([^"]*)" (\d{3}) (\S+)'
                   r'(?: "([^"]*)" "([^"]*)")?')
_SYSLOG_TS = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2}) (\d{2}:\d{2}:\d{2})\b")
_BIND = re.compile(r"^(\d{2}-[A-Z][a-z]{2}-\d{4} \d{2}:\d{2}:\d{2})(?:\.\d+)? .*?"
                   r"client (?:@\S+ )?(\S+?)#\d+ \(([^)]*)\): query: (\S+) \S+ (\S+)")
_MONTHS = {m: i + 1 for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"))}


def _iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_apache_ts(text):
    try:
        return int(datetime.strptime(text, "%d/%b/%Y:%H:%M:%S %z").timestamp())
    except ValueError:
        return None


def _parse_syslog_ts(line, reference):
    """Syslog has no year or zone. Assume the host's local zone and the year
    that puts the line closest to, but not after, the reference time."""
    m = _SYSLOG_TS.match(line)
    if not m or m.group(1) not in _MONTHS:
        return None
    month, day = _MONTHS[m.group(1)], int(m.group(2))
    hh, mm, ss = (int(x) for x in m.group(3).split(":"))
    year = datetime.fromtimestamp(reference).year
    for y in (year, year - 1):
        try:
            ts = int(datetime(y, month, day, hh, mm, ss).timestamp())
        except ValueError:
            return None
        if ts <= reference + 86400:
            return ts
    return ts


def _parse_any_ts(value, reference):
    if isinstance(value, (int, float)):
        return int(value)
    if not isinstance(value, str):
        return None
    try:
        return int(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp())
    except ValueError:
        return _parse_apache_ts(value) or _parse_syslog_ts(value, reference)


def _lines(st, key):
    for raw in st.config.get(key, []) or []:
        p = Path(raw).expanduser()
        if p.exists():   # a missing log is v0.1's unproven signal; don't double-report
            yield from p.read_text(errors="replace").splitlines()


def _event(ts, source, family, target, **kw):
    return {"ts": int(ts), "source": str(source)[:64], "family": family,
            "target": str(target)[:200], **kw}


def parse_http(st, cfg):
    out = []
    for line in _lines(st, "http_logs"):
        m = _HTTP.match(line)
        if not m:
            continue
        ip, user, ts_text, request, status, _size, referer, agent = m.groups()
        ts = _parse_apache_ts(ts_text)
        if ts is None or user not in ("-", ""):
            continue  # undated, or a credential was presented: not first touch
        req = denial.parse_request_line(request)
        path = req["target"].split("?", 1)[0] if req["target"] else ""
        if path in cfg["exempt_paths"]:
            continue
        out.append(_event(ts, ip, "http", path or "(malformed request line)",
                          method=req["method"], status=int(status),
                          violations=req["violations"],
                          agent=(agent or "-")[:120], referer=(referer or "-")[:120],
                          raw_target=req["target"][:200]))
    return out


_AUTH_PATTERNS = [
    ("invalid_user", re.compile(r"Invalid user (\S+) from (\S+)")),
    ("invalid_user", re.compile(r"Failed \S+ for invalid user (\S+) from (\S+)")),
    ("no_identification", re.compile(r"Did not receive identification string from (\S+)")),
    ("preauth_disconnect", re.compile(r"(?:Connection closed by|Disconnected from)(?: authenticating user \S+)? (\S+?)(?: port \d+)? \[preauth\]")),
    ("preauth_disconnect", re.compile(r"fatal: Unable to negotiate with (\S+)")),
]


def parse_auth(st, reference):
    """Only what happens before a credential could succeed: usernames nobody
    issued, banner grabs, connections that never got as far as auth.
    Password failures for real users stay v0.1's job."""
    out, seen = [], set()
    for line in _lines(st, "auth_logs"):
        ts = _parse_syslog_ts(line, reference)
        if ts is None:
            continue
        for kind, pat in _AUTH_PATTERNS:
            m = pat.search(line)
            if not m:
                continue
            if kind == "invalid_user":
                user, ip = m.group(1)[:64], m.group(2)
                key = (ts, ip, user, kind)
                if key in seen:      # sshd logs the same attempt twice
                    break
                seen.add(key)
                out.append(_event(ts, ip, "auth", user, kind=kind))
            else:
                out.append(_event(ts, m.group(1), "auth", "ssh", kind=kind))
            break
    return out


def parse_dns(st, reference):
    """BIND query logs, or JSON lines: {"ts", "source", "qname", "qtype",
    "rcode"}. Point this at authoritative logs for zones you own. A recursive
    resolver's log is mostly other people's ordinary questions, and scoring
    it would be scoring the internet."""
    out = []
    for line in _lines(st, "dns_logs"):
        line = line.strip()
        if not line:
            continue
        if line.startswith("{"):
            try:
                d = json.loads(line)
            except ValueError:
                continue
            ts = _parse_any_ts(d.get("ts"), reference)
            if ts is None or not d.get("source"):
                continue
            out.append(_event(ts, d["source"], "dns",
                              str(d.get("qname", "")).rstrip(".").lower(),
                              qtype=str(d.get("qtype", "A")).upper()[:12],
                              rcode=str(d.get("rcode", "")).upper()[:12] or None))
            continue
        m = _BIND.match(line)
        if m:
            try:
                ts = int(datetime.strptime(m.group(1), "%d-%b-%Y %H:%M:%S")
                         .replace(tzinfo=timezone.utc).timestamp())
            except ValueError:
                continue
            out.append(_event(ts, m.group(2), "dns", m.group(4).rstrip(".").lower(),
                              qtype=m.group(5).upper()[:12], rcode=None))
    return out


_MAIL_PATTERNS = [
    ("rcpt_rejected", re.compile(r"reject: RCPT from [^[]*\[([^\]]+)\].*?<([^>]+)>: Recipient address rejected")),
    ("vrfy", re.compile(r"reject: (?:VRFY|EXPN) from [^[]*\[([^\]]+)\]")),
    ("disconnect", re.compile(r"disconnect from [^[]*\[([^\]]+)\](.*)$")),
    ("auth_before_mail", re.compile(r"warning: [^[]*\[([^\]]+)\]: SASL \S+ authentication failed")),
]


def parse_mail(st, reference):
    """Postfix-style SMTP logs, or JSON lines: {"ts", "source", "event",
    "recipient"} with event one of rcpt_rejected, vrfy, disconnect_no_mail,
    auth_before_mail. Recipient enumeration is the mail-shaped version of
    path enumeration, and it happens before any credential exists."""
    out = []
    for line in _lines(st, "mail_logs"):
        text = line.strip()
        if text.startswith("{"):
            try:
                d = json.loads(text)
            except ValueError:
                continue
            ts = _parse_any_ts(d.get("ts"), reference)
            if ts is None or not d.get("source"):
                continue
            out.append(_event(ts, d["source"], "mail",
                              d.get("recipient") or "smtp",
                              kind=str(d.get("event", ""))[:40]))
            continue
        ts = _parse_syslog_ts(line, reference)
        if ts is None:
            continue
        for kind, pat in _MAIL_PATTERNS:
            m = pat.search(line)
            if not m:
                continue
            if kind == "rcpt_rejected":
                out.append(_event(ts, m.group(1), "mail", m.group(2).lower(), kind=kind))
            elif kind == "disconnect":
                rest = m.group(2)
                if "mail=" not in rest and "data=" not in rest:
                    out.append(_event(ts, m.group(1), "mail", "smtp",
                                      kind="disconnect_no_mail"))
            else:
                out.append(_event(ts, m.group(1), "mail", "smtp", kind=kind))
            break
    return out


def collect_events(st, reference=None):
    cfg = settings(st)
    reference = int(reference or time.time())
    events = (parse_http(st, cfg) + parse_auth(st, reference)
              + parse_dns(st, reference) + parse_mail(st, reference))
    floor = reference - int(cfg["lookback_seconds"])
    exempt = []
    for raw in cfg["exempt_sources"]:
        try:
            exempt.append(ipaddress.ip_network(str(raw), strict=False))
        except ValueError:
            pass

    def is_exempt(source):
        try:
            addr = ipaddress.ip_address(source)
        except ValueError:
            return True   # first touch judges addresses; anything else isn't one
        return any(addr in net for net in exempt) or addr.is_loopback

    return [e for e in events
            if floor <= e["ts"] <= reference + 300 and not is_exempt(e["source"])]


# ------------------------------------------------------------------ scoring

def _points(contributions, family, rule, points, evidence):
    if points:
        contributions.append({"family": family, "rule": rule, "points": points,
                              "evidence": evidence})


def _band(n, bands):
    """bands: [(minimum, points), ...] ascending. Returns the earned points."""
    earned = 0
    for minimum, points in bands:
        if n >= minimum:
            earned = points
    return earned


_ASSET = re.compile(r"\.(?:css|js|mjs|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|map)$", re.I)
_SENSITIVE_SUFFIX = re.compile(
    r"\.(?:bak|old|orig|save|swp|sql|dump|zip|tar|tgz|gz|env|ini|conf|config|log|key|pem)$", re.I)


def _sensitive_shape(path):
    segments = [s for s in path.split("/") if s]
    if any(s.startswith(".") and s != ".well-known" for s in segments):
        return True
    return bool(_SENSITIVE_SUFFIX.search(path))


def _max_distinct_in_window(pairs, window=60):
    """Most distinct targets touched inside any `window` seconds."""
    best, left, counts = 0, 0, Counter()
    ordered = sorted(pairs)
    for right, (ts, target) in enumerate(ordered):
        counts[target] += 1
        while ts - ordered[left][0] > window:
            old = ordered[left][1]
            counts[old] -= 1
            if not counts[old]:
                del counts[old]
            left += 1
        best = max(best, len(counts))
    return best


def _score_http(events, c):
    errors = [e for e in events if 400 <= e["status"] < 500]
    missing = [e for e in events if e["status"] == 404]
    distinct_missing = {e["target"] for e in missing}
    _points(c, "http", "distinct_missing_paths", len(distinct_missing) and
            _band(len(distinct_missing), [(3, 1), (6, 3), (10, 5), (20, 7), (60, 9)]),
            {"distinct_404_paths": len(distinct_missing),
             "v01_weak_threshold": 20, "v01_strong_threshold": 60})
    velocity = _max_distinct_in_window([(e["ts"], e["target"]) for e in missing])
    _points(c, "http", "enumeration_velocity",
            _band(velocity, [(4, 1), (6, 2), (10, 3)]),
            {"distinct_404_in_60s": velocity})
    # The quiet before a flood: the last five minutes of errors outweighing
    # the fifteen before them is a ramp, whatever the totals say.
    if len(errors) >= 10:
        last = max(e["ts"] for e in errors)
        recent = sum(1 for e in errors if e["ts"] > last - 300)
        prior = sum(1 for e in errors if last - 1200 < e["ts"] <= last - 300)
        if recent >= 8 and recent > prior:
            _points(c, "http", "pre_flood_ramp", 3,
                    {"errors_last_5m": recent, "errors_prior_15m": prior})
    segments = {e["target"].split("/")[1] for e in errors
                if e["target"].startswith("/") and len(e["target"].split("/")) > 1
                and e["target"].split("/")[1]}
    _points(c, "http", "path_spread", _band(len(segments), [(3, 1), (5, 2), (8, 3)]),
            {"distinct_top_segments_in_errors": len(segments)})
    methods = {e["method"] for e in errors if e["method"]}
    _points(c, "http", "verb_spread", _band(len(methods), [(3, 1), (4, 2), (6, 3)]),
            {"methods_in_errors": sorted(methods)})
    violated = [e for e in events if e["violations"]]
    _points(c, "http", "grammar_violations",
            _band(len(violated), [(1, 2), (2, 4), (4, 6)]),
            {"requests": len(violated),
             "codes": sorted({v for e in violated for v in e["violations"]})})
    sensitive = {e["target"] for e in errors if _sensitive_shape(e["target"])}
    _points(c, "http", "dotfile_or_backup_shapes",
            _band(len(sensitive), [(1, 2), (2, 3), (3, 5)]),
            {"distinct_paths": len(sensitive)})
    # Scanner shape, kept deliberately small: each piece has innocent
    # explanations, so together they're worth points and alone they aren't
    # worth containment.
    shape, why = 0, {}
    if len(events) >= 8 and len(errors) / len(events) >= 0.8:
        shape += 2; why["error_ratio"] = round(len(errors) / len(events), 2)
    if len(events) >= 8 and len(errors) >= 5 and not any(
            e["status"] < 400 and _ASSET.search(e["target"]) for e in events):
        shape += 1; why["no_asset_fetches"] = True
    stamps = sorted(e["ts"] for e in events)
    gaps = [b - a for a, b in zip(stamps, stamps[1:])]
    # A polite crawler is metronomic too. Regular timing and a missing user
    # agent only mean something next to errors, so both require them.
    if len(events) >= 8 and len(errors) >= 4 and len({e["target"] for e in events}) >= 5 and gaps:
        mean = sum(gaps) / len(gaps)
        if mean >= 0.5:
            spread = math.sqrt(sum((g - mean) ** 2 for g in gaps) / len(gaps))
            if spread / mean <= 0.2:
                shape += 2; why["machine_regular_gap_seconds"] = round(mean, 2)
    if len(errors) >= 3 and sum(1 for e in events if e["agent"] in ("-", "")) >= 5:
        shape += 1; why["missing_user_agent"] = True
    _points(c, "http", "scanner_shape", min(shape, 6), why)


def _score_dns(events, c):
    nx = {e["target"] for e in events if e["rcode"] == "NXDOMAIN"}
    unknown = {e["target"] for e in events if not e["rcode"]}
    _points(c, "dns", "names_that_dont_exist",
            _band(len(nx), [(3, 2), (6, 4), (12, 6)]),
            {"distinct_nxdomain": len(nx)})
    if not nx:
        # No rcode in the log (BIND query logs don't carry one), so distinct
        # names are weaker evidence and need more of them.
        _points(c, "dns", "distinct_names_no_rcode",
                _band(len(unknown), [(12, 2), (25, 4), (60, 6)]),
                {"distinct_qnames": len(unknown), "rcode_in_log": False})
    qtypes = {e["qtype"] for e in events}
    if "AXFR" in qtypes or "IXFR" in qtypes:
        _points(c, "dns", "zone_transfer_attempt", 4, {"qtypes": sorted(qtypes)})
    odd = qtypes & {"ANY", "NULL", "HINFO", "SRV", "CAA", "DNSKEY", "NSEC"}
    _points(c, "dns", "qtype_spread", _band(len(odd), [(2, 1), (3, 2), (5, 3)]),
            {"unusual_qtypes": sorted(odd)})

    def entropy(text):
        if not text:
            return 0.0
        counts = Counter(text)
        return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())

    tunnelish = {e["target"] for e in events
                 if any(len(label) >= 20 and entropy(label) >= 3.5
                        for label in e["target"].split("."))}
    _points(c, "dns", "long_high_entropy_labels",
            _band(len(tunnelish), [(3, 2), (6, 4)]), {"distinct_names": len(tunnelish)})


def _score_mail(events, c):
    rejected = {e["target"] for e in events if e["kind"] == "rcpt_rejected"}
    _points(c, "mail", "recipients_that_dont_exist",
            _band(len(rejected), [(3, 2), (6, 4), (12, 6)]),
            {"distinct_rejected_recipients": len(rejected)})
    if any(e["kind"] == "vrfy" for e in events):
        _points(c, "mail", "vrfy_or_expn", 4,
                {"attempts": sum(1 for e in events if e["kind"] == "vrfy")})
    _points(c, "mail", "connections_that_never_sent_mail",
            _band(sum(1 for e in events if e["kind"] == "disconnect_no_mail"),
                  [(5, 1), (12, 2), (30, 3)]),
            {"connections": sum(1 for e in events if e["kind"] == "disconnect_no_mail")})
    _points(c, "mail", "auth_attempts_before_any_mail",
            _band(sum(1 for e in events if e["kind"] == "auth_before_mail"),
                  [(3, 2), (8, 4)]),
            {"attempts": sum(1 for e in events if e["kind"] == "auth_before_mail")})


def _score_auth(events, c):
    users = {e["target"] for e in events if e["kind"] == "invalid_user"}
    _points(c, "auth", "usernames_nobody_issued",
            _band(len(users), [(2, 2), (3, 4), (6, 6)]),
            {"distinct_invalid_users": len(users), "v01_weak_threshold_failures": 10})
    _points(c, "auth", "banner_grabs",
            _band(sum(1 for e in events if e["kind"] == "no_identification"),
                  [(3, 2), (8, 3)]),
            {"connections": sum(1 for e in events if e["kind"] == "no_identification")})
    _points(c, "auth", "preauth_disconnects",
            _band(sum(1 for e in events if e["kind"] == "preauth_disconnect"),
                  [(5, 1), (12, 2), (30, 3)]),
            {"connections": sum(1 for e in events if e["kind"] == "preauth_disconnect")})


_SCORERS = {"http": _score_http, "dns": _score_dns, "mail": _score_mail, "auth": _score_auth}


def _cohorts(by_source, cfg):
    """Sources that shared at least two missing paths inside one window.

    This is the distributed case: nobody crosses a per-source threshold, but
    ten addresses asking for the same three things that don't exist, within
    the hour, with almost nothing but errors between them, aren't ten
    coincidences. The guards matter as much as the rule. One shared broken
    link proves nothing, so it takes two; and a source whose traffic mostly
    succeeded isn't counted, because that's your audience hitting a bad
    deploy, not a cohort.
    """
    error_paths, eligible = {}, {}
    for source, events in by_source.items():
        http = [e for e in events if e["family"] == "http"]
        if not http:
            continue
        errors = [e for e in http if 400 <= e["status"] < 500]
        error_paths[source] = {e["target"] for e in errors}
        eligible[source] = (len(errors) >= 2 and len(errors) / len(http) >= 0.75)
    sources = [s for s in error_paths if eligible[s]]
    spans = {s: (min(e["ts"] for e in by_source[s]), max(e["ts"] for e in by_source[s]))
             for s in sources}
    out = {}
    for source in sources:
        peers = []
        for other in sources:
            if other == source:
                continue
            shared = error_paths[source] & error_paths[other]
            if len(shared) < 2:
                continue
            gap = max(spans[source][0], spans[other][0]) - min(spans[source][1], spans[other][1])
            if gap <= int(cfg["cohort_window_seconds"]):
                peers.append((other, len(shared)))
        if len(peers) + 1 >= int(cfg["cohort_min_sources"]):
            out[source] = {"sources": len(peers) + 1,
                           "shared_missing_paths": max(n for _o, n in peers),
                           "peers": sorted(o for o, _n in peers)[:20]}
    return out


def _canary_touches(events, canaries):
    touches = []
    for e in events:
        for can in canaries:
            kind, value = can["kind"], can["value"]
            hit = (
                (kind in ("http_path", "honeypot_path") and e["family"] == "http"
                 and (e["target"] == value or e["target"].rstrip("/") == value.rstrip("/")))
                or (kind == "dns_name" and e["family"] == "dns"
                    and e["target"] == value.rstrip(".").lower())
                or (kind == "mail_recipient" and e["family"] == "mail"
                    and e["target"].lower() == value.lower())
                or (kind == "username" and e["family"] == "auth" and e["target"] == value)
                or (kind == "file_token" and value in (e.get("raw_target") or "")))
            if hit:
                touches.append({"canary_id": can["id"], "kind": kind, "value": value,
                                "family": e["family"], "ts": e["ts"],
                                "at": _iso(e["ts"]), "label": can.get("label", "")})
    return touches


def assess(st, reference=None):
    """Score every source in the lookback window. Benign sources included,
    because a demo (or an operator) should be able to see the zeros."""
    cfg = settings(st)
    if not cfg["enabled"]:
        return []
    by_source = defaultdict(list)
    for e in collect_events(st, reference):
        by_source[e["source"]].append(e)
    cohorts = _cohorts(by_source, cfg)
    canaries = denial.load_canaries(st)
    out = []
    for source, events in sorted(by_source.items()):
        events.sort(key=lambda e: e["ts"])
        contributions = []
        for family, scorer in _SCORERS.items():
            mine = [e for e in events if e["family"] == family]
            if mine:
                scorer(mine, contributions)
        if source in cohorts:
            _points(contributions, "cohort", "shared_missing_paths_across_sources",
                    6, cohorts[source])
        touches = _canary_touches(events, canaries)
        if touches:
            _points(contributions, "canary", "canary_or_honeypot_touch", 20,
                    {"touches": len(touches)})
        score = sum(c["points"] for c in contributions)
        families = sorted({c["family"] for c in contributions})
        tier = ("block" if touches or score >= cfg["block_score"]
                else "throttle" if score >= cfg["throttle_score"]
                else "record" if score >= cfg["record_score"] else "none")
        first, last = events[0], events[-1]
        out.append({
            "source": source, "score": score, "tier": tier,
            "families": families, "contributions": contributions,
            "canary_touches": touches,
            "origin": {
                "first_seen": first["ts"], "first_seen_iso": _iso(first["ts"]),
                "first_family": first["family"], "first_target": first["target"],
                "first_kind": first.get("kind") or (
                    f"HTTP {first.get('method', '')} -> {first.get('status', '')}"
                    if first["family"] == "http" else first.get("qtype", "")),
                "last_seen": last["ts"], "last_seen_iso": _iso(last["ts"]),
                "span_seconds": last["ts"] - first["ts"],
                "events_by_family": dict(sorted(Counter(
                    e["family"] for e in events).items())),
                "events": len(events),
            },
        })
    return sorted(out, key=lambda a: (-a["score"], a["source"]))


def watch_first_touch(st, reference=None):
    """The watcher seam core already knows: typed signals, read-only.

    A block tier is strong, a throttle tier is weak but carries its tier in
    the detail, and a record tier is weak with tier "record" -- the
    correlator reads the tier rather than re-deriving it, and it excludes
    these signals from v0.1's two-weak-families pooling, because the points
    already did that joining with better information.
    """
    signals = []
    for a in assess(st, reference):
        if a["tier"] == "none":
            continue
        signals.append({
            "family": "first_touch",
            "kind": ("canary_touch" if a["canary_touches"]
                     else f"probe_{a['tier']}"),
            "strength": "strong" if a["tier"] == "block" else "weak",
            "source": a["source"],
            "detail": {"score": a["score"], "tier": a["tier"],
                       "families": a["families"],
                       "contributions": a["contributions"],
                       "canary_touches": a["canary_touches"],
                       "origin": a["origin"]},
            "ts": int(time.time()),
        })
    return signals


def origin_report(st, source=None):
    """Answer, from the signed chain alone: where did it start?

    Reads audit entries rather than logs, on purpose. Logs rotate, get
    truncated, and get edited; the chain is the record you can verify, so
    the origin answer should come from the thing that survives.
    """
    origins = {}
    for entry in st.audit_entries():
        if entry["type"] == "origin":
            d = entry["data"]
            current = origins.get(d["source"])
            if current is None or d["origin"]["first_seen"] < current["origin"]["first_seen"]:
                origins[d["source"]] = {**d, "audit_seq": entry["seq"]}
            else:
                current["latest_score"] = d.get("score")
                current["latest_tier"] = d.get("tier")
        elif entry["type"] == "action" and entry["data"].get("target") in origins:
            origins[entry["data"]["target"]].setdefault("actions", []).append(
                {"action": entry["data"]["action"], "ts": entry["ts"],
                 "at": _iso(entry["ts"]), "ttl_seconds": entry["data"].get("ttl_seconds")})
    if source:
        return origins.get(source)
    return [origins[k] for k in sorted(origins)]
