# Copyright (C) 2026 The UNARTEX Project
# SPDX-License-Identifier: AGPL-3.0-only
"""The feedback loop, from the defender's side of the wire.

First touch asks what a probe touched. This layer asks the harder question
that follows it: did the answers change what happened next?

The class of automated framework this is built against doesn't work in a
line. Several workers probe in parallel, what each one finds lands in shared
state, and a planner re-plans from whatever the probes taught it -- with no
human pause between discovery and use. That's the whole trick, and it's an
operating model rather than a new exploit: one point of penetration becomes
chained compromise because trying a new fact everywhere it might work costs
almost nothing, and because somebody's whole job is asking what the new fact
unlocks. Forks and variants differ in details that don't matter here. The
shape repeats because the shape comes from the orchestration, not from
whichever model is plugged into it.

So this module does three things, all of them read-only:

1. **Chaining signatures.** A credential presented shortly after probing
   from the same or a related source. Broad enumeration that narrows, soon
   after, onto exactly the paths that answered differently. Probes in
   several families overlapping inside a minute, with exact duplicates
   colliding the way uncoordinated workers collide and people don't.
2. **Information yield.** An estimate, from logs you own plus response
   samples you captured, of what the questions actually earned: existence
   oracles answered, valid usernames and recipients confirmed, version
   banners shown. Uniform refusals drive it toward zero, which is the point
   of uniform refusals -- and until now nothing in UNARTEX measured whether
   they were working.
3. **An incident graph from the audit chain.** Sources, targets,
   identities, containments, and origins, with the chain sequence on every
   edge. It reads the signed chain and nothing else, so "where did it start
   and what did it chain into" still has an answer after the logs rotate,
   get truncated, or get edited by somebody with an interest in editing
   them.

Two honesty limits belong up front rather than in a footnote.

Yield is measured from the logs we have, not from the attacker's view. A log
records what your server knew; it doesn't always record what the client
could tell apart. SMTP really does say "user unknown" out loud, and a 403
next to a 404 really is a yes/no answer about topology, so those count as
confirmed facts. Your SSH log distinguishes an invalid user from a bad
password for a real one, but a modern sshd works hard not to show the client
that difference, so usernames land in a separate, clearly labelled bucket
instead of inflating the score. And no access log carries the Server header,
so banners are unproven until you supply captured samples. Missing evidence
reports unproven. It doesn't round up to a comforting number.

A signature here is a shape consistent with automated chaining. It isn't
proof of intent, and it certainly isn't an identification of any particular
tool -- load tests, asset inventories, and your own scanner running from an
address you forgot to exempt can rhyme with parts of this. That's why
ordinary browsing followed by a login produces nothing at all, why an
identity that was already signing in from a source before the probing
started is treated as established rather than discovered, and why every
signal carries the truncated evidence that produced it. The gate still
decides what, if anything, happens next.
"""

from __future__ import annotations

import ipaddress
import json
import re
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from . import denial, first_touch

DEFAULTS = {
    "enabled": True,
    "_comment": "Feedback loop: chaining signatures, information yield, and "
                "the audit-chain incident graph. Read-only; it produces typed "
                "signals and reports, and the gate still decides. Point "
                "response_samples at samples you captured yourself if you "
                "want banners and the existence oracle measured rather than "
                "left unproven.",
    "lookback_seconds": 86400,
    # A probe has to be a probe before a login after it means anything.
    # Distinct error targets, not raw volume, because a browser is volume.
    "min_probe_distinct_targets": 5,
    "min_probe_events": 6,
    "chain_window_seconds": 3600,       # probing -> credential presented
    "rapid_chain_seconds": 600,         # inside this, re-planning looks free
    "min_enumeration_targets": 8,       # broad, before narrow counts
    "targeted_window_seconds": 3600,    # enumeration -> focused follow-up
    "min_targeted_followups": 3,
    "parallel_window_seconds": 60,
    "parallel_min_distinct_targets": 8,
    "duplicate_window_seconds": 300,
    "min_colliding_duplicates": 3,
    "related_prefix_v4": 24,
    "related_prefix_v6": 64,
    "exempt_sources": [],   # in addition to first_touch.exempt_sources
    "response_samples": None,   # path to denial.check_responses samples
    "server_config": None,      # optional: a config file you own
    "server_type": None,        # nginx | apache | caddy, with server_config
}

LIMITS = [
    "Yield comes from logs you own and samples you captured. It isn't the "
    "attacker's view, and it can't see a channel you don't log.",
    "A chaining signature is a shape consistent with automated re-planning. "
    "It doesn't identify a tool, and it doesn't prove intent.",
    "Related means a shared network prefix or shared probe targets. A NAT, "
    "a VPN exit, or a cloud range can make strangers look related, which is "
    "why related-source evidence never carries the same weight as same-source.",
    "The incident graph knows only what reached the audit chain. A signal "
    "nobody recorded, or a log nobody configured, isn't in it -- which is "
    "an argument for recording early and shipping the chain off-box.",
]


def settings(st):
    cfg = dict(DEFAULTS)
    cfg.update(st.config.get("feedback") or {})
    return cfg


def _iso(ts):
    return datetime.fromtimestamp(int(ts), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _trunc(values, limit=12, chars=200):
    return [str(v)[:chars] for v in list(values)[:limit]]


# ------------------------------------------------------------------ parsing
# Operator-owned logs only, the same four families first touch reads. The
# difference is what we keep: first touch deliberately drops authenticated
# requests and successful sign-ins, because they aren't first touch. Here
# they're the second half of the sentence, so HTTP and auth get their own
# parsers while DNS and mail reuse first_touch's.

def _parse_http(st, cfg):
    exempt_paths = set(first_touch.settings(st).get("exempt_paths") or [])
    out = []
    for line in first_touch._lines(st, "http_logs"):
        m = first_touch._HTTP.match(line)
        if not m:
            continue
        ip, user, ts_text, request, status, size, referer, agent = m.groups()
        ts = first_touch._parse_apache_ts(ts_text)
        if ts is None:
            continue          # a layer about sequence shouldn't invent times
        req = denial.parse_request_line(request)
        path = req["target"].split("?", 1)[0] if req["target"] else ""
        if path in exempt_paths:
            continue
        out.append(first_touch._event(
            ts, ip, "http", path or "(malformed request line)",
            method=req["method"], status=int(status),
            size=int(size) if str(size).isdigit() else None,
            user=None if user in ("-", "") else user[:64],
            query="?" in (req["target"] or ""),
            violations=req["violations"],
            agent=(agent or "-")[:120], referer=(referer or "-")[:120],
            raw_target=req["target"][:200]))
    return out


_AUTH_OK = re.compile(r"Accepted (\S+) for (\S+) from (\S+)")
_AUTH_FAILED_REAL = re.compile(r"Failed \S+ for (?!invalid user )(\S+) from (\S+)")
_AUTH_FAILED_INVALID = re.compile(r"Failed \S+ for invalid user (\S+) from (\S+)")
_AUTH_INVALID = re.compile(r"Invalid user (\S+) from (\S+)")
_AUTH_NO_IDENT = re.compile(r"Did not receive identification string from (\S+)")
_AUTH_PREAUTH = re.compile(
    r"(?:Connection closed by|Disconnected from)(?: authenticating user \S+)? "
    r"(\S+?)(?: port \d+)? \[preauth\]|fatal: Unable to negotiate with (\S+)")
_SASL_OK = re.compile(r"client=[^[]*\[([^\]]+)\].*?sasl_username=(\S+)")


def _parse_auth(st, reference):
    out, seen = [], set()
    for line in first_touch._lines(st, "auth_logs"):
        ts = first_touch._parse_syslog_ts(line, reference)
        if ts is None:
            continue
        m = _AUTH_OK.search(line)
        if m:
            out.append(first_touch._event(ts, m.group(3), "auth", m.group(2)[:64],
                                          kind="accepted", method=m.group(1)[:24]))
            continue
        matched = False
        for kind, pat in (("failed_real_user", _AUTH_FAILED_REAL),
                          ("invalid_user", _AUTH_FAILED_INVALID),
                          ("invalid_user", _AUTH_INVALID)):
            m = pat.search(line)
            if not m:
                continue
            user, ip = m.group(1)[:64], m.group(2)
            key = (ts, ip, user, kind)
            if key not in seen:      # sshd logs the same attempt twice
                seen.add(key)
                out.append(first_touch._event(ts, ip, "auth", user, kind=kind))
            matched = True
            break
        if matched:
            continue
        m = _AUTH_NO_IDENT.search(line)
        if m:
            out.append(first_touch._event(ts, m.group(1), "auth", "ssh",
                                          kind="no_identification"))
            continue
        m = _AUTH_PREAUTH.search(line)
        if m:
            out.append(first_touch._event(ts, m.group(1) or m.group(2), "auth",
                                          "ssh", kind="preauth_disconnect"))
    return out


def _parse_mail(st, reference):
    """first_touch's mail parser, plus the credential half.

    A Postfix line carrying sasl_username is a successful mail sign-in, and
    JSON lines may use rcpt_accepted / auth_success (with "identity" or
    "recipient") for servers whose text format doesn't say it plainly.
    """
    out = []
    for e in first_touch.parse_mail(st, reference):
        out.append(e)
    for line in first_touch._lines(st, "mail_logs"):
        text = line.strip()
        if text.startswith("{"):
            try:
                d = json.loads(text)
            except ValueError:
                continue
            if d.get("event") == "auth_success" and d.get("source"):
                ts = first_touch._parse_any_ts(d.get("ts"), reference)
                if ts is not None:
                    out.append(first_touch._event(
                        ts, d["source"], "mail",
                        str(d.get("identity") or d.get("recipient") or "smtp")[:64],
                        kind="auth_success"))
            continue
        ts = first_touch._parse_syslog_ts(line, reference)
        m = _SASL_OK.search(line) if ts is not None else None
        if m:
            out.append(first_touch._event(ts, m.group(1), "mail",
                                          m.group(2)[:64], kind="auth_success"))
    # parse_mail already carried JSON rcpt_accepted through as a kind; the
    # JSON auth_success lines would otherwise appear twice, once without an
    # identity worth trusting.
    cleaned, seen = [], set()
    for e in out:
        key = (e["ts"], e["source"], e["family"], e["target"], e.get("kind"))
        if key in seen:
            continue
        seen.add(key)
        cleaned.append(e)
    return [e for e in cleaned
            if not (e.get("kind") == "auth_success" and e["target"] == "smtp"
                    and any(o is not e and o.get("kind") == "auth_success"
                            and o["ts"] == e["ts"] and o["source"] == e["source"]
                            for o in cleaned))]


def collect_events(st, reference=None):
    cfg = settings(st)
    reference = int(reference or time.time())
    events = (_parse_http(st, cfg) + _parse_auth(st, reference)
              + first_touch.parse_dns(st, reference) + _parse_mail(st, reference))
    floor = reference - int(cfg["lookback_seconds"])
    exempt = []
    for raw in list(cfg["exempt_sources"] or []) + list(
            first_touch.settings(st).get("exempt_sources") or []):
        try:
            exempt.append(ipaddress.ip_network(str(raw), strict=False))
        except ValueError:
            pass

    def is_exempt(source):
        try:
            addr = ipaddress.ip_address(source)
        except ValueError:
            return True     # this layer judges addresses; anything else isn't one
        return any(addr in net for net in exempt) or addr.is_loopback

    return sorted((e for e in events
                   if floor <= e["ts"] <= reference + 300 and not is_exempt(e["source"])),
                  key=lambda e: (e["ts"], e["source"], e["family"], e["target"]))


# --------------------------------------------------------------- vocabulary

_ASSET = first_touch._ASSET
_ORDINARY_PATHS = {"/", "/index.html", "/favicon.ico", "/robots.txt",
                   "/sitemap.xml", "/.well-known/security.txt"}
# A refusal that differs from "missing" answers a question. 401 says a door
# exists and wants a credential; 403 says it exists and you may not; 405
# says the resource is real and the verb isn't; 410 says it used to exist.
_DISTINGUISHING = {401, 403, 405, 410}


def _is_probe(e):
    """A question aimed at the map, not at the service.

    Successful ordinary traffic is never a probe here, however much of it
    there is. That one choice is what keeps a person browsing your docs and
    then signing in out of this module entirely.
    """
    if e["family"] == "http":
        return (400 <= e["status"] < 600 or bool(e.get("violations"))) \
            and e["target"] not in ("/favicon.ico",)
    if e["family"] == "auth":
        return e.get("kind") in ("invalid_user", "no_identification",
                                 "preauth_disconnect")
    if e["family"] == "mail":
        return e.get("kind") in ("rcpt_rejected", "vrfy", "disconnect_no_mail",
                                 "auth_before_mail")
    if e["family"] == "dns":
        return e.get("rcode") == "NXDOMAIN" or e.get("qtype") in ("AXFR", "IXFR")
    return False


def _hostile_shape(e):
    if e["family"] == "http":
        return bool(e.get("violations")) or first_touch._sensitive_shape(e["target"])
    return e.get("kind") in ("vrfy",) or e.get("qtype") in ("AXFR", "IXFR")


def _credential_uses(events):
    """Moments a credential was actually presented, success or failure."""
    out = []
    for e in events:
        if e["family"] == "auth" and e.get("kind") in ("accepted", "failed_real_user"):
            out.append({**e, "identity": e["target"],
                        "outcome": "success" if e["kind"] == "accepted" else "failure",
                        "surface": "ssh"})
        elif e["family"] == "http" and e.get("user"):
            out.append({**e, "identity": e["user"],
                        "outcome": "success" if e["status"] < 400 else "failure",
                        "surface": "http"})
        elif e["family"] == "mail" and e.get("kind") == "auth_success":
            out.append({**e, "identity": e["target"], "outcome": "success",
                        "surface": "mail"})
        elif e["family"] == "mail" and e.get("kind") == "auth_before_mail":
            continue    # a failed SASL attempt with no identity in the log
    return out


def _prefix(source, cfg):
    try:
        addr = ipaddress.ip_address(source)
    except ValueError:
        return None
    bits = int(cfg["related_prefix_v4"] if addr.version == 4 else cfg["related_prefix_v6"])
    return str(ipaddress.ip_network(f"{source}/{bits}", strict=False))


def _probe_summary(probes):
    return {
        "events": len(probes),
        "distinct_targets": len({(e["family"], e["target"]) for e in probes}),
        "families": sorted({e["family"] for e in probes}),
        "hostile_shapes": sum(1 for e in probes if _hostile_shape(e)),
        "first_seen": probes[0]["ts"], "first_seen_iso": _iso(probes[0]["ts"]),
        "first_family": probes[0]["family"], "first_target": probes[0]["target"],
        "last_seen": probes[-1]["ts"], "last_seen_iso": _iso(probes[-1]["ts"]),
        "targets": _trunc(sorted({e["target"] for e in probes})),
    }


def _qualifies(probes, cfg):
    if len(probes) < int(cfg["min_probe_events"]):
        return False
    distinct = len({(e["family"], e["target"]) for e in probes})
    if distinct >= int(cfg["min_probe_distinct_targets"]):
        return True
    # Fewer targets, but shapes ordinary clients don't produce, in more than
    # one family, is still a probe worth chaining from.
    return (distinct >= 3 and len({e["family"] for e in probes}) >= 2
            and any(_hostile_shape(e) for e in probes))


def _signal(kind, strength, source, detail):
    return {"family": "feedback", "kind": kind, "strength": strength,
            "source": str(source)[:64], "detail": detail, "ts": int(time.time())}


# ------------------------------------------------------ chaining signatures

def _canary_usernames(st):
    return {c["value"]: c for c in denial.load_canaries(st)
            if c.get("kind") == "username"}


def _chain_signals(st, cfg, by_source, events):
    canaries = _canary_usernames(st)
    uses = _credential_uses(events)
    # A canary username authenticates nowhere, so sshd logs it as an invalid
    # user -- which is exactly why it has to be recognised as a credential
    # presentation here rather than filed with the probing.
    uses += [{**e, "identity": e["target"], "outcome": "failure", "surface": "ssh"}
             for e in events if e.get("kind") == "invalid_user"
             and e["target"] in canaries]
    successes = [u for u in uses if u["outcome"] == "success"]
    probes_by = {s: [e for e in evs if _is_probe(e)] for s, evs in by_source.items()}
    probe_targets = {s: {(e["family"], e["target"]) for e in p}
                     for s, p in probes_by.items()}
    out, reported = [], set()

    for use in sorted(uses, key=lambda u: u["ts"]):
        source, identity = use["source"], use["identity"]
        canary = canaries.get(identity)
        # An identity that was already signing in from this source before any
        # probing isn't a discovery. It's Tuesday. Canaries are exempt from
        # that mercy, because a canary identity has no legitimate Tuesday.
        established = [u for u in successes
                       if u["identity"] == identity and u["source"] == source
                       and u["ts"] < use["ts"]]
        first_use_identity = not any(u["identity"] == identity and u["ts"] < use["ts"]
                                     for u in successes)
        first_use_from_source = not established

        candidates = []
        for other, probes in sorted(probes_by.items()):
            window = [e for e in probes
                      if use["ts"] - int(cfg["chain_window_seconds"]) <= e["ts"] <= use["ts"]]
            if not window or not _qualifies(window, cfg):
                continue
            if other == source:
                relation = "same_source"
            elif _prefix(other, cfg) and _prefix(other, cfg) == _prefix(source, cfg):
                relation = "shared_prefix"
            elif len(probe_targets.get(source, set()) & probe_targets[other]) >= 2:
                relation = "shared_probe_targets"
            else:
                continue
            # Probing that only started after this identity was established
            # from the probing source doesn't explain the credential.
            if other == source and established and window[0]["ts"] > established[0]["ts"] \
                    and not canary:
                continue
            candidates.append((0 if relation == "same_source" else 1,
                               -len(window), other, relation, window))
        if not candidates and not canary:
            continue
        key = (source, identity, use["surface"], use["outcome"])
        if key in reported:
            continue      # the first chained use is the incident; repeats are noise
        reported.add(key)

        if candidates:
            candidates.sort(key=lambda c: c[:3])
            _rank, _n, probe_source, relation, window = candidates[0]
            summary = _probe_summary(window)
            gap = use["ts"] - window[-1]["ts"]
            since_start = use["ts"] - window[0]["ts"]
        else:
            probe_source, relation, summary, gap, since_start = source, "canary_only", None, None, None

        rapid = gap is not None and gap <= int(cfg["rapid_chain_seconds"])
        if canary:
            strength = "strong"     # somebody read the decoy, then used it
        elif use["outcome"] == "success" and relation == "same_source" and (
                rapid or summary["hostile_shapes"] or len(summary["families"]) >= 2
                or summary["distinct_targets"] >= 2 * int(cfg["min_probe_distinct_targets"])):
            strength = "strong"
        else:
            # A failed presentation, a slow chain, or a merely related source
            # each have innocent readings. Weak, with the evidence attached,
            # is the honest tier -- and two weak families still correlate.
            strength = "weak"
        detail = {
            "identity": identity, "user": identity,
            "surface": use["surface"], "outcome": use["outcome"],
            "credential_use_at": _iso(use["ts"]), "credential_use_ts": use["ts"],
            "relation": relation, "probe_source": probe_source,
            "seconds_after_last_probe": gap,
            "seconds_after_first_probe": since_start,
            "rapid": rapid,
            "first_successful_use_of_identity_in_window": first_use_identity,
            "first_use_from_this_source_in_window": first_use_from_source,
            "canary_identity": bool(canary),
            "probe": summary,
            "reading": ("a canary identity was presented; the decoy was read "
                        "and what it held was tried" if canary else
                        "a credential was presented shortly after qualifying "
                        "probing, which is the sequence re-planning produces "
                        "and ordinary browsing doesn't"),
            "graph": {
                "identities": [identity],
                "targets": summary["targets"] if summary else [],
                "related_sources": [probe_source] if probe_source != source else [],
                "origin": ({"first_seen": summary["first_seen"],
                            "first_family": summary["first_family"],
                            "first_target": summary["first_target"]}
                           if summary else None),
            },
        }
        out.append(_signal("canary_credential_use" if canary
                           else "probe_then_credential_use",
                           strength, source, detail))
    return out


def _targeted_signals(cfg, by_source):
    out = []
    for source, events in sorted(by_source.items()):
        http = [e for e in events if e["family"] == "http"]
        if not http:
            continue
        existed = {}       # path -> the event that first showed it was real
        error_targets, followups, broad_at = set(), [], None
        window = int(cfg["targeted_window_seconds"])
        for e in http:
            path = e["target"]
            parent = next((p for p in existed
                           if path == p or path.startswith(p.rstrip("/") + "/")), None)
            if (broad_at is not None and parent is not None
                    and e["ts"] - broad_at <= window
                    and e["ts"] > existed[parent]["ts"]):
                followups.append({**e, "existed_path": parent,
                                  "existed_status": existed[parent]["status"]})
            if 400 <= e["status"] < 500:
                error_targets.add(path)
                if broad_at is None and len(error_targets) >= int(cfg["min_enumeration_targets"]):
                    broad_at = e["ts"]
            # What existed: a distinguishing refusal, or a real page that
            # isn't the homepage, an asset, or the usual furniture.
            if path not in existed and path not in _ORDINARY_PATHS \
                    and not _ASSET.search(path) and (
                        e["status"] in _DISTINGUISHING
                        or (200 <= e["status"] < 400 and path.startswith("/"))):
                existed[path] = e
        if broad_at is None or len(followups) < int(cfg["min_targeted_followups"]):
            continue
        marks = {
            "distinguishing_refusal_revisited":
                any(f["existed_status"] in _DISTINGUISHING for f in followups),
            "method_change": any(f["method"] not in ("GET", "HEAD", "") for f in followups),
            "subpath_exploration": any(f["target"] != f["existed_path"] for f in followups),
            "grammar_violations": any(f.get("violations") for f in followups),
            "credential_presented": any(f.get("user") for f in followups),
            "query_variants": sum(1 for f in followups if f.get("query")) >= 2,
            "sensitive_shapes": any(first_touch._sensitive_shape(f["target"]) for f in followups),
        }
        if not any(marks.values()):
            continue    # rereading pages that worked is just reading
        targets = sorted({f["existed_path"] for f in followups})
        strong = (len(followups) >= 5 and sum(marks.values()) >= 2) or \
            (marks["credential_presented"] and marks["distinguishing_refusal_revisited"])
        first_probe = min((e for e in http if _is_probe(e)), key=lambda e: e["ts"], default=http[0])
        out.append(_signal("probe_then_targeted_followup",
                           "strong" if strong else "weak", source, {
            "enumeration_distinct_error_targets": len(error_targets),
            "enumeration_reached_threshold_at": _iso(broad_at),
            "existed_paths_revisited": _trunc(targets),
            "existed_statuses": {p: existed[p]["status"] for p in targets[:12]},
            "followup_requests": len(followups),
            "followup_paths": _trunc(sorted({f["target"] for f in followups})),
            "followup_methods": sorted({f["method"] for f in followups if f["method"]}),
            "seconds_from_enumeration_to_first_followup":
                followups[0]["ts"] - broad_at,
            "marks": marks,
            "reading": "broad enumeration narrowed onto paths that had "
                       "answered differently, which means the answers were used",
            "graph": {"identities": _trunc(sorted({f["user"] for f in followups if f.get("user")}), 8, 64),
                      "targets": _trunc(targets), "related_sources": [],
                      "origin": {"first_seen": first_probe["ts"],
                                 "first_family": "http",
                                 "first_target": first_probe["target"]}},
        }))
    return out


def _parallel_signals(cfg, by_source, events):
    out = []
    window = int(cfg["parallel_window_seconds"])
    probes_by = {s: [e for e in evs if _is_probe(e)] for s, evs in by_source.items()}

    # Exact duplicates across related sources, counted once per pair of
    # requests, because colliding workers don't check whether a sibling
    # already asked the identical question seconds ago.
    by_question = defaultdict(list)
    for e in events:
        if _is_probe(e):
            by_question[(e["family"], e.get("method", ""), e["target"])].append(e)
    cross = defaultdict(list)
    for question, asked in by_question.items():
        asked.sort(key=lambda e: e["ts"])
        for a, b in zip(asked, asked[1:]):
            if a["source"] != b["source"] and b["ts"] - a["ts"] <= int(cfg["duplicate_window_seconds"]) \
                    and _prefix(a["source"], cfg) == _prefix(b["source"], cfg):
                cross[a["source"]].append((question, b["source"], b["ts"] - a["ts"]))
                cross[b["source"]].append((question, a["source"], b["ts"] - a["ts"]))

    for source, probes in sorted(probes_by.items()):
        if len(probes) < 4:
            continue
        best = None
        for i, start in enumerate(probes):
            inside = [e for e in probes[i:] if e["ts"] - start["ts"] <= window]
            distinct = {(e["family"], e["target"]) for e in inside}
            families = {e["family"] for e in inside}
            segments = {e["target"].split("/")[1] for e in inside
                        if e["family"] == "http" and e["target"].startswith("/")
                        and len(e["target"].split("/")) > 1 and e["target"].split("/")[1]}
            score = (len(families), len(distinct), len(segments))
            if best is None or score > best[0]:
                best = (score, inside, distinct, families, segments)
        _score, inside, distinct, families, segments = best
        overlapping = (len(distinct) >= int(cfg["parallel_min_distinct_targets"])
                       and (len(families) >= 2 or len(segments) >= 4))
        counts = Counter((e["family"], e.get("method", ""), e["target"]) for e in probes)
        duplicated = {q: n for q, n in counts.items() if n >= 2}
        # A duplicate only collides if the repeats were close together.
        # Asking again tomorrow is a retest; asking again in a minute, while
        # other questions are still in flight, is two workers and no claim.
        colliding = []
        for question in duplicated:
            stamps = sorted(e["ts"] for e in probes
                            if (e["family"], e.get("method", ""), e["target"]) == question)
            if any(b - a <= int(cfg["duplicate_window_seconds"])
                   for a, b in zip(stamps, stamps[1:])):
                colliding.append(question)
        duplicate_count = len(colliding) + len({q for q, _o, _g in cross.get(source, [])})
        agents = {e.get("agent") for e in inside if e["family"] == "http" and e.get("agent")}
        signatures = []
        if overlapping:
            signatures.append("overlapping_distinct_probes")
        if duplicate_count >= int(cfg["min_colliding_duplicates"]):
            signatures.append("duplicate_colliding_requests")
        if len(families) >= 3 and len(distinct) >= 6:
            signatures.append("three_families_at_once")
        if not signatures:
            continue
        strong = ("overlapping_distinct_probes" in signatures
                  and "duplicate_colliding_requests" in signatures
                  and (len(families) >= 2 or len(agents) >= 2))
        out.append(_signal("parallel_worker_shape", "strong" if strong else "weak",
                           source, {
            "signatures": signatures,
            "window_seconds": window,
            "window_start": _iso(inside[0]["ts"]),
            "distinct_probe_targets_in_window": len(distinct),
            "probe_events_in_window": len(inside),
            "families_in_window": sorted(families),
            "http_top_segments_in_window": len(segments),
            "user_agents_in_window": len(agents),
            "colliding_duplicate_questions": duplicate_count,
            "duplicated_targets": _trunc(sorted(
                {q[2] for q in colliding}
                | {q[2] for q, _o, _g in cross.get(source, [])})),
            "related_sources_sharing_duplicates":
                _trunc(sorted({o for _q, o, _g in cross.get(source, [])}), 8, 64),
            "reading": "distinct probes overlapped the way parallel workers "
                       "overlap; a load test or an inventory you didn't exempt "
                       "can look like this, so the evidence travels with it",
            "graph": {"identities": [],
                      "targets": _trunc(sorted({t for _f, t in distinct})),
                      "related_sources": _trunc(sorted(
                          {o for _q, o, _g in cross.get(source, [])}), 8, 64),
                      "origin": {"first_seen": probes[0]["ts"],
                                 "first_family": probes[0]["family"],
                                 "first_target": probes[0]["target"]}},
        }))
    return out


def chaining_signals(st, reference=None, events=None):
    """Typed signals, family 'feedback', in the shape the correlator reads."""
    cfg = settings(st)
    if not cfg["enabled"]:
        return []
    events = collect_events(st, reference) if events is None else events
    by_source = defaultdict(list)
    for e in events:
        by_source[e["source"]].append(e)
    signals = (_chain_signals(st, cfg, by_source, events)
               + _targeted_signals(cfg, by_source)
               + _parallel_signals(cfg, by_source, events))
    return sorted(signals, key=lambda s: (s["source"], s["kind"],
                                          str(s["detail"].get("identity", ""))))


def watch_feedback(st, reference=None):
    """The watcher seam. Read-only, holds no keys, proposes nothing."""
    return chaining_signals(st, reference)


# --------------------------------------------------------- information yield
# Weights, stated plainly so an operator can argue with them. Confirming a
# door exists is worth more than confirming one doesn't, because doors are
# what a planner chains from. A banner is worth several doors: it narrows
# every later question at once.

WEIGHTS = {
    "existence_confirmed": 3,
    "nonexistence_confirmed": 1,
    "valid_recipient_confirmed": 3,
    "recipient_nonexistence_confirmed": 1,
    "version_banner_shown": 5,
    "topology_leak_shown": 5,
    "public_name_mapped": 1,
    "public_name_absent": 1,
}


def _sample_facts(samples):
    """What captured samples prove, using denial.py's own leak patterns."""
    if not samples:
        return {"present": False, "oracle": None, "uniform": None,
                "banners": [], "topology": [], "checks": denial.check_responses([])}
    checks = denial.check_responses(samples)
    by_check = {c["check"]: c["status"] for c in checks}
    banners, topology = set(), set()
    for s in samples:
        headers = {str(k).lower(): str(v) for k, v in (s.get("headers") or {}).items()}
        server = headers.get("server", "")
        if re.search(r"/\d|\(\w+\)", server):
            banners.add(f"Server: {server}"[:120])
        for h in denial._LEAK_HEADERS:
            if h in headers:
                banners.add(f"{h}: {headers[h]}"[:120])
        for name, pat in denial._BODY_LEAKS:
            if pat.search(s.get("body") or ""):
                (banners if name == "version_in_body" else topology).add(name)
    oracle = (True if by_check.get("existence_oracle") == "fail"
              else False if by_check.get("existence_oracle") == "pass" else None)
    uniform = (True if by_check.get("uniform_refusal") == "pass"
               else False if by_check.get("uniform_refusal") == "fail" else None)
    return {"present": True, "oracle": oracle, "uniform": uniform,
            "banners": sorted(banners), "topology": sorted(topology),
            "checks": checks}


def _load_samples(st, cfg, samples):
    if samples is not None:
        return samples
    path = cfg.get("response_samples")
    if not path:
        return None
    p = Path(str(path)).expanduser()
    return denial.load_samples(p) if p.exists() else None


def measure_yield(st, samples=None, reference=None, events=None):
    """What the questions earned, per source and overall.

    The central move is small and it's the whole measurement: a 404 only
    confirms nonexistence if an oracle exists. If missing, forbidden,
    dotfile, and honeypot all answer the same status in the same bytes, then
    a thousand refusals taught the prober one thing -- refused -- and the
    score says so instead of counting a thousand facts. Show the same prober
    a 403 next to those 404s and every one of them becomes a reliable no,
    retroactively. That's not a scoring quirk. That's what an oracle is.
    """
    cfg = settings(st)
    events = collect_events(st, reference) if events is None else events
    samples = _load_samples(st, cfg, samples)
    facts = _sample_facts(samples)
    by_source = defaultdict(list)
    for e in events:
        by_source[e["source"]].append(e)

    per_source, global_existed, global_absent = [], set(), set()
    for source, evs in sorted(by_source.items()):
        http = [e for e in evs if e["family"] == "http"]
        refusals = [e for e in http if 400 <= e["status"] < 500]
        shapes = {(e["status"], e.get("size")) for e in refusals}
        statuses = {e["status"] for e in refusals}
        distinguishing = {e["target"] for e in refusals if e["status"] in _DISTINGUISHING}
        missing = {e["target"] for e in refusals if e["status"] == 404}
        # An oracle is observed when this source saw refusals it could tell
        # apart, or proven when your own samples show one. Same status in
        # different sizes also talks, quietly, so shapes count too -- but
        # only when sizes were logged at all.
        sized = [s for s in shapes if s[1] is not None]
        observed_oracle = bool(distinguishing and missing) or len(statuses) >= 2 \
            or (len(statuses) == 1 and len({s[1] for s in sized}) >= 3)
        oracle = observed_oracle or facts["oracle"] is True
        existed_pages = {e["target"] for e in http
                         if 200 <= e["status"] < 400
                         and e["target"] not in _ORDINARY_PATHS
                         and not _ASSET.search(e["target"])}
        global_existed |= distinguishing
        if oracle:
            global_absent |= missing

        rejected = {e["target"] for e in evs if e.get("kind") == "rcpt_rejected"}
        accepted_rcpt = {e["target"] for e in evs if e.get("kind") == "rcpt_accepted"}
        nx = {e["target"] for e in evs if e["family"] == "dns" and e.get("rcode") == "NXDOMAIN"}
        mapped = {e["target"] for e in evs if e["family"] == "dns"
                  and e.get("rcode") in ("NOERROR", "NODATA")}
        # Server-side only. Your log knows; the client may not. Counted,
        # labelled, and kept out of the score.
        valid_users = {e["target"] for e in evs if e.get("kind") == "failed_real_user"}
        invalid_users = {e["target"] for e in evs if e.get("kind") == "invalid_user"}
        questions = (len(refusals) + len(rejected) + len(accepted_rcpt)
                     + len([e for e in evs if e["family"] == "dns"])
                     + len([e for e in evs if e.get("kind") in
                            ("invalid_user", "failed_real_user", "vrfy")]))
        if questions == 0 and not http:
            continue
        counts = {
            "existence_confirmed": len(distinguishing),
            "nonexistence_confirmed": len(missing) if oracle else 0,
            "valid_recipient_confirmed": len(accepted_rcpt),
            "recipient_nonexistence_confirmed": len(rejected),
            "version_banner_shown": len(facts["banners"]) if http else 0,
            "topology_leak_shown": len(facts["topology"]) if http else 0,
            "public_name_mapped": len(mapped),
            "public_name_absent": len(nx),
        }
        score = sum(WEIGHTS[k] * v for k, v in counts.items())
        per_source.append({
            "source": source,
            "questions_asked": questions,
            "requests_observed": len(evs),
            "yield_score": score,
            "yield_per_question": round(score / questions, 3) if questions else 0.0,
            "facts": counts,
            "existence_oracle": ("observed" if observed_oracle
                                 else "proven_by_samples" if facts["oracle"] is True
                                 else "none_observed" if refusals else "no_refusals_seen"),
            "refusal_statuses_seen": sorted(statuses),
            "refusal_shapes_seen": len(shapes),
            "refusals_that_taught_nothing": 0 if oracle else len(refusals),
            "real_pages_seen": len(existed_pages),
            "evidence": {
                "paths_confirmed_to_exist": _trunc(sorted(distinguishing)),
                "paths_confirmed_absent": _trunc(sorted(missing)) if oracle else [],
                "recipients_confirmed": _trunc(sorted(accepted_rcpt)),
                "recipients_confirmed_absent": _trunc(sorted(rejected)),
            },
            "server_side_only": {
                "valid_usernames_your_log_saw": _trunc(sorted(valid_users), 8, 64),
                "invalid_usernames_tried": len(invalid_users),
                "note": "a modern sshd tries not to show this distinction to "
                        "the client, so it isn't scored as a confirmed fact",
            },
        })
    per_source.sort(key=lambda s: (-s["yield_score"], s["source"]))
    total_questions = sum(s["questions_asked"] for s in per_source)
    total_score = sum(s["yield_score"] for s in per_source)
    checks = list(facts["checks"])
    if cfg.get("server_config") and cfg.get("server_type"):
        p = Path(str(cfg["server_config"])).expanduser()
        checks += (denial.check_server_config(p.read_text(errors="replace"),
                                              str(cfg["server_type"]))
                   if p.exists() else
                   [{"check": "server_config_present", "status": "unproven",
                     "detail": "configured server_config doesn't exist"}])
    return {
        "basis": "logs you own" + (" plus response samples you captured"
                                   if facts["present"] else
                                   "; no response samples, so banners and the "
                                   "sample-side oracle are unproven"),
        "weights": dict(WEIGHTS),
        "overall": {
            "sources": len(per_source),
            "questions_asked": total_questions,
            "yield_score": total_score,
            "yield_per_question": round(total_score / total_questions, 3)
                                  if total_questions else 0.0,
            "distinct_paths_confirmed_to_exist": len(global_existed),
            "distinct_paths_confirmed_absent": len(global_absent),
            "sources_that_learned_nothing":
                sum(1 for s in per_source if s["yield_score"] == 0 and s["questions_asked"]),
            "refusals_that_taught_nothing":
                sum(s["refusals_that_taught_nothing"] for s in per_source),
        },
        "samples": {"present": facts["present"],
                    "uniform_refusal": facts["uniform"],
                    "existence_oracle": facts["oracle"],
                    "banners": facts["banners"], "topology_leaks": facts["topology"]},
        "denial_checks": checks,
        "per_source": per_source,
        "note": "SMTP and DNS answer out loud by design, so their facts are "
                "real and mostly not yours to withhold. HTTP is where uniform "
                "refusals pay, and it's where this score moves.",
    }


# ------------------------------------------------------- incident graph
# Chain only. If a fact isn't in the signed record, it isn't in the graph,
# however clearly you remember it.

_CONTAINMENT_TARGET = {"block_source": "source", "throttle_source": "source",
                       "suspend_identity": "identity",
                       "freeze_outbound": "identity",
                       "snapshot_evidence": "target"}


def incident_graph(st):
    nodes, edges = {}, []

    def node(kind, value, **attrs):
        value = str(value)[:200]
        nid = f"{kind}:{value}"
        n = nodes.setdefault(nid, {"id": nid, "kind": kind, "value": value,
                                   "first_seq": None, "last_seq": None,
                                   "attributes": {}})
        for k, v in attrs.items():
            if v is not None and k not in n["attributes"]:
                n["attributes"][k] = v
        return nid

    def touch(nid, seq):
        n = nodes[nid]
        n["first_seq"] = seq if n["first_seq"] is None else min(n["first_seq"], seq)
        n["last_seq"] = seq if n["last_seq"] is None else max(n["last_seq"], seq)

    def edge(src, dst, kind, entry, detail=None):
        if src == dst:
            return
        touch(src, entry["seq"]); touch(dst, entry["seq"])
        edges.append({"from": src, "to": dst, "kind": kind,
                      "seq": entry["seq"], "ts": entry["ts"], "at": _iso(entry["ts"]),
                      "entry_type": entry["type"],
                      "detail": detail or {}})

    entries = st.audit_entries()
    signal_kinds = defaultdict(list)
    for entry in entries:
        data, kind = entry.get("data") or {}, entry.get("type")
        if kind == "origin" and data.get("source"):
            src = node("source", data["source"])
            origin = data.get("origin") or {}
            org = node("origin", data["source"],
                       first_seen=origin.get("first_seen"),
                       first_seen_iso=origin.get("first_seen_iso")
                       or (_iso(origin["first_seen"]) if origin.get("first_seen") else None),
                       first_family=origin.get("first_family"),
                       first_target=origin.get("first_target"),
                       first_kind=origin.get("first_kind"),
                       score=data.get("score"), tier=data.get("tier"),
                       families=data.get("families"))
            edge(org, src, "origin_of", entry,
                 {"score": data.get("score"), "tier": data.get("tier")})
            if origin.get("first_target"):
                edge(src, node("target", origin["first_target"],
                               family=origin.get("first_family")),
                     "first_touched", entry, {"first_seen": origin.get("first_seen")})
            for touch_rec in data.get("canary_touches") or []:
                if touch_rec.get("value"):
                    edge(src, node("target", touch_rec["value"], canary=True),
                         "touched_canary", entry,
                         {"canary_kind": touch_rec.get("kind"),
                          "canary_id": touch_rec.get("canary_id")})
            for contribution in data.get("contributions") or []:
                for peer in (contribution.get("evidence") or {}).get("peers") or []:
                    edge(src, node("source", peer), "cohort_peer", entry,
                         {"rule": contribution.get("rule")})
        elif kind == "signal" and data.get("source"):
            src = node("source", data["source"])
            touch(src, entry["seq"])
            detail = data.get("detail") or {}
            signal_kinds[data["source"]].append(
                {"family": data.get("family"), "kind": data.get("kind"),
                 "strength": data.get("strength"), "seq": entry["seq"]})
            label = {"signal_family": data.get("family"),
                     "signal_kind": data.get("kind"),
                     "strength": data.get("strength")}
            graph = detail.get("graph") or {}
            identities = list(graph.get("identities") or [])
            for key in ("user", "identity", "account"):
                if detail.get(key) and detail[key] not in identities:
                    identities.append(detail[key])
            for identity in identities[:8]:
                edge(src, node("identity", identity), "presented_or_touched_identity",
                     entry, {**label, "outcome": detail.get("outcome"),
                             "surface": detail.get("surface")})
            targets = list(graph.get("targets") or [])
            for key in ("path", "target", "destination", "qname"):
                if isinstance(detail.get(key), str):
                    targets.append(detail[key])
            origin = detail.get("origin") or graph.get("origin") or {}
            if origin.get("first_target"):
                targets.append(origin["first_target"])
                org = node("origin", data["source"],
                           first_seen=origin.get("first_seen"),
                           first_seen_iso=origin.get("first_seen_iso") or (
                               _iso(origin["first_seen"]) if origin.get("first_seen") else None),
                           first_family=origin.get("first_family"),
                           first_target=origin.get("first_target"))
                edge(org, src, "origin_of", entry, label)
            for target in dict.fromkeys(str(t) for t in targets if t):
                edge(src, node("target", target), "probed_or_reached", entry, label)
            for touch_rec in detail.get("canary_touches") or []:
                if touch_rec.get("value"):
                    edge(src, node("target", touch_rec["value"], canary=True),
                         "touched_canary", entry, {**label,
                                                   "canary_kind": touch_rec.get("kind")})
            related = list(graph.get("related_sources") or [])
            if detail.get("probe_source") and detail["probe_source"] != data["source"]:
                related.append(detail["probe_source"])
            for peer in dict.fromkeys(related):
                edge(node("source", peer), src, "probed_before_credential_use"
                     if data.get("kind") == "probe_then_credential_use"
                     else "related_source", entry, label)
        elif kind in ("proposal", "verdict", "action", "reversal"):
            action, target = data.get("action"), data.get("target")
            if not action or target is None:
                continue
            containment = node("containment", f"{action}:{target}",
                               action=action, target=str(target)[:200])
            history = nodes[containment]["attributes"].setdefault("history", [])
            history.append({"seq": entry["seq"], "ts": entry["ts"], "event": kind,
                            **({"allow": data.get("allow"),
                                "reasons": _trunc(data.get("reasons") or [], 6, 160)}
                               if kind == "verdict" else {}),
                            **({"ttl_seconds": data.get("ttl_seconds"),
                                "expires_at": data.get("expires_at")}
                               if kind == "action" else {}),
                            **({"evidence_kinds": data.get("evidence_kinds")}
                               if kind == "proposal" else {}),
                            **({"reason": data.get("reason")} if kind == "reversal" else {})})
            subject_kind = _CONTAINMENT_TARGET.get(action, "target")
            edge(containment, node(subject_kind, target),
                 {"proposal": "proposed_for", "verdict": "judged_for",
                  "action": "applied_to", "reversal": "reversed_for"}[kind],
                 entry, {"action": action,
                         "allow": data.get("allow") if kind == "verdict" else None})
        elif kind == "revocation" and data.get("revoked"):
            rev = node("containment", f"revocation:{data['revoked']}",
                       action="revocation", target=str(data["revoked"])[:200])
            edge(rev, node("identity", data["revoked"]), "applied_to", entry, {})

    # Attribution: an origin owns what its source reached, and what reached
    # back at those things -- the identity a source presented, and the
    # containment that identity drew. The walk doesn't pass through another
    # source, because a shared target is a coincidence until evidence says
    # otherwise, and quietly merging incidents is worse than listing two.
    adjacency = defaultdict(set)
    for e in edges:
        adjacency[e["from"]].add(e["to"])
        adjacency[e["to"]].add(e["from"])
    incidents = []
    for nid, n in sorted(nodes.items()):
        n["origins"] = []
    for org_id, org in sorted(nodes.items()):
        if org["kind"] != "origin":
            continue
        source_id = f"source:{org['value']}"
        reached, frontier = {org_id}, [org_id]
        for depth in range(3):
            nxt = []
            for current in frontier:
                for other in sorted(adjacency[current]):
                    if other in reached:
                        continue
                    if nodes[other]["kind"] == "source" and other != source_id:
                        reached.add(other)      # named as related, not walked
                        continue
                    reached.add(other); nxt.append(other)
            frontier = nxt
        for nid in reached:
            if org_id not in nodes[nid]["origins"]:
                nodes[nid]["origins"].append(org_id)
        grouped = defaultdict(list)
        for nid in sorted(reached):
            if nid != org_id:
                grouped[nodes[nid]["kind"]].append(nodes[nid]["value"])
        seqs = [e["seq"] for e in edges if e["from"] in reached or e["to"] in reached]
        incidents.append({
            "origin": org["value"],
            "first_seen": org["attributes"].get("first_seen"),
            "first_seen_iso": org["attributes"].get("first_seen_iso"),
            "first_family": org["attributes"].get("first_family"),
            "first_target": org["attributes"].get("first_target"),
            "chained_into": {k: sorted(v) for k, v in sorted(grouped.items())},
            "signals": signal_kinds.get(org["value"], []),
            "chain_seq_range": [min(seqs), max(seqs)] if seqs else None,
        })
    verification = st.verify_audit()
    return {
        "source_of_truth": "the signed audit chain alone; no log was read",
        "chain": {"entries": verification["entries"], "ok": verification["ok"],
                  "problems": verification["problems"][:8],
                  "head": verification["head"]},
        "nodes": [nodes[k] for k in sorted(nodes)],
        "edges": sorted(edges, key=lambda e: (e["seq"], e["from"], e["to"], e["kind"])),
        "incidents": incidents,
        "counts": {"nodes": len(nodes), "edges": len(edges),
                   "incidents": len(incidents),
                   **dict(sorted(Counter(n["kind"] for n in nodes.values()).items()))},
    }


def graph_json(graph, indent=2):
    return json.dumps(graph, indent=indent, sort_keys=True) + "\n"


def export_incident_graph(st, path):
    """Write the graph where the operator asked. The only write in here."""
    p = Path(path).expanduser()
    p.parent.mkdir(parents=True, exist_ok=True)
    graph = incident_graph(st)
    p.write_text(graph_json(graph))
    return {"path": str(p), "counts": graph["counts"], "chain_ok": graph["chain"]["ok"]}


def render_graph_text(graph):
    lines = [f"Incident graph: {graph['counts']['nodes']} node(s), "
             f"{graph['counts']['edges']} edge(s), "
             f"{graph['counts']['incidents']} incident(s) with an origin.",
             f"Source of truth: {graph['source_of_truth']}. "
             f"Chain entries {graph['chain']['entries']}, "
             f"verified {'ok' if graph['chain']['ok'] else 'FAILED'}."]
    if graph["chain"]["problems"]:
        lines.append("  Chain problems: " + "; ".join(graph["chain"]["problems"]))
    if not graph["incidents"]:
        lines.append("")
        lines.append("No origin is in the chain yet, so there's nothing to "
                     "attribute. That isn't the same as nothing having happened.")
    for incident in graph["incidents"]:
        lines += ["", f"Origin {incident['origin']}"]
        if incident["first_seen_iso"] or incident["first_target"]:
            lines.append(f"  first touched {incident['first_target'] or '?'} "
                         f"({incident['first_family'] or '?'}) at "
                         f"{incident['first_seen_iso'] or 'an unrecorded time'}")
        if incident["chain_seq_range"]:
            lines.append(f"  chain seq {incident['chain_seq_range'][0]}"
                         f"..{incident['chain_seq_range'][1]}")
        for sig in incident["signals"]:
            lines.append(f"  signal [{sig['seq']}] {sig['family']}/{sig['kind']} "
                         f"({sig['strength']})")
        for kind in ("identity", "target", "containment", "source"):
            values = incident["chained_into"].get(kind) or []
            if values:
                label = {"identity": "identities", "target": "targets",
                         "containment": "containments",
                         "source": "related sources"}[kind]
                shown = values[:16]
                lines.append(f"  chained into {label}: " + ", ".join(shown)
                             + (f" (+{len(values) - len(shown)} more)"
                                if len(values) > len(shown) else ""))
    lines += ["", "Edges (seq is the audit-chain sequence):"]
    for e in graph["edges"]:
        lines.append(f"  [{e['seq']}] {e['from']} --{e['kind']}--> {e['to']}  ({e['at']})")
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------ report

def feedback_report(st, samples=None, reference=None):
    """Signatures, yield, and the graph, with the seam between them stated.

    The signals describe the logs as they are now. The graph describes what
    the chain has already recorded, so a signal in this report won't be in
    this graph until a run records it. Papering over that gap would make the
    graph look like evidence when part of it was still just analysis.
    """
    cfg = settings(st)
    reference = int(reference or time.time())
    events = collect_events(st, reference)
    signals = chaining_signals(st, reference, events=events)
    graph = incident_graph(st)
    recorded = {(e["data"].get("source"), e["data"].get("kind"))
                for e in st.audit_entries() if e["type"] == "signal"}
    return {
        "generated_at": reference, "generated_at_iso": _iso(reference),
        "lookback_seconds": int(cfg["lookback_seconds"]),
        "events_read": len(events),
        "signals": signals,
        "signal_counts": {
            "total": len(signals),
            "by_strength": dict(sorted(Counter(s["strength"] for s in signals).items())),
            "by_kind": dict(sorted(Counter(s["kind"] for s in signals).items())),
            "not_yet_in_chain": sum(1 for s in signals
                                    if (s["source"], s["kind"]) not in recorded),
        },
        "information_yield": measure_yield(st, samples=samples,
                                           reference=reference, events=events),
        "incident_graph": graph,
        "limits": list(LIMITS),
    }


def render_feedback_report(report):
    y = report["information_yield"]
    lines = [f"Feedback loop, {report['generated_at_iso']}: "
             f"{report['events_read']} event(s) read, "
             f"{report['signal_counts']['total']} chaining signal(s) "
             f"{report['signal_counts']['by_strength'] or ''}".rstrip(),
             ""]
    if report["signals"]:
        lines.append("Chaining signatures")
        for s in report["signals"]:
            d = s["detail"]
            extra = (f" identity {d['identity']} ({d['outcome']}, {d['surface']}, "
                     f"{d['seconds_after_last_probe']}s after the last probe)"
                     if d.get("identity") else "")
            lines.append(f"  {s['strength']:6} {s['kind']}  {s['source']}{extra}")
            lines.append(f"         {d.get('reading', '')}")
    else:
        lines.append("No chaining signature in this window. Probing may still "
                     "have happened; this layer only speaks when the answers "
                     "look used.")
    lines += ["", "Information yield",
              f"  basis: {y['basis']}",
              f"  {y['overall']['questions_asked']} question(s) earned "
              f"{y['overall']['yield_score']} point(s) "
              f"({y['overall']['yield_per_question']} per question); "
              f"{y['overall']['refusals_that_taught_nothing']} refusal(s) taught nothing"]
    for s in y["per_source"][:12]:
        facts = ", ".join(f"{k}={v}" for k, v in s["facts"].items() if v)
        lines.append(f"  {s['source']}: score {s['yield_score']} from "
                     f"{s['questions_asked']} question(s), oracle "
                     f"{s['existence_oracle']}" + (f", {facts}" if facts else ""))
    for check in y["denial_checks"]:
        lines.append(f"  denial check {check['check']}: {check['status']} -- {check['detail']}")
    lines += ["", render_graph_text(report["incident_graph"]).rstrip(), "",
              "Limits"] + [f"  - {limit}" for limit in report["limits"]]
    return "\n".join(lines) + "\n"
