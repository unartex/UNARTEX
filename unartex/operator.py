# Copyright (C) 2026 The UNARTEX Project
# SPDX-License-Identifier: AGPL-3.0-only
"""The operator's path from install to running against real logs.

The core loop assumes an operator who has already pointed the watchers at
the right files, signed a sane mandate, and put the thing on a schedule.
On a real box those steps are where people stall, so this module covers
them -- and it covers them read-only:

- `discover()` looks for the logs a Linux box usually has and *suggests*
  a config fragment. It doesn't write config. A tool that picks its own
  scope has already broken the mandate idea, so the operator pastes what
  they agree with.
- `doctor(st)` checks the installation -- config, logs, keys, mandate,
  audit chain, baseline, thresholds -- and changes nothing, ever. It
  reports; the operator fixes.
- `render_systemd(...)` returns hardened unit text for review. It doesn't
  install anything or talk to systemd.
- `dry_run(st)` shows what a real pass would propose and whether the
  mandate would admit it, without minting an envelope, consuming a
  nonce, or touching the audit chain. See the long note on that function:
  calling the real gate here would be a lie, because the gate writes.
- `report(st, hours)` renders a plain-text period report from the signed
  audit chain alone. Facts from the chain, no interpretation layered on
  top, because a report that embellishes is worse than no report.

Nothing in this module needs the network, and nothing in it holds
authority. The worst bug here can do is misinform an operator, which is
still worth testing hard.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import stat
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from . import core, first_touch

LOG_KEYS = ("http_logs", "auth_logs", "dns_logs", "mail_logs")

# Known log locations, relative to a search root, in preference order.
# Patterns with a "*" are globbed (per-vhost access logs mostly); the rest
# are exact paths. Rotated files (.1, .gz, dated suffixes) are deliberately
# not matched: the watchers read the live file, and pointing them at last
# week's rotation would look configured while seeing nothing new.
_CANDIDATES = {
    "http_logs": [
        ("var/log/nginx/access.log", "nginx access"),
        ("var/log/nginx/*access*.log", "nginx access (per-site)"),
        ("var/log/apache2/access.log", "Apache access (Debian layout)"),
        ("var/log/apache2/other_vhosts_access.log", "Apache other-vhosts access"),
        ("var/log/apache2/*access*.log", "Apache access (per-site)"),
        ("var/log/httpd/access_log", "Apache access (RHEL layout)"),
        ("var/log/httpd/*access_log", "Apache access (per-site)"),
        ("var/log/lighttpd/access.log", "lighttpd access"),
        ("var/log/caddy/access.log", "Caddy access"),
        ("usr/local/var/log/nginx/access.log", "nginx access (usr/local)"),
    ],
    "auth_logs": [
        ("var/log/auth.log", "auth (Debian layout)"),
        ("var/log/secure", "secure (RHEL layout)"),
    ],
    "mail_logs": [
        ("var/log/mail.log", "mail (Debian layout)"),
        ("var/log/maillog", "maillog (RHEL layout)"),
        ("var/log/postfix.log", "Postfix"),
        ("var/log/mail/mail.log", "mail (nested)"),
    ],
    "dns_logs": [
        # Authoritative query logs only, matching what the DNS parser
        # actually reads (BIND query format or JSON lines). Resolver logs
        # are detected below purely so the notes can explain the omission.
        ("var/log/named/query.log", "BIND queries"),
        ("var/log/bind/query.log", "BIND queries"),
        ("var/log/bind9/query.log", "BIND queries"),
        ("var/log/named.log", "BIND (single file; queries included only if you configured them)"),
    ],
}

# Present on plenty of boxes, and wrong to suggest: a recursive resolver's
# log is mostly other people's ordinary questions.
_RESOLVER_LOGS = ("var/log/dnsmasq.log", "var/log/unbound/unbound.log",
                  "var/log/unbound.log", "var/log/pihole.log")


def _readable_file(path):
    """A regular file this user can read, with at least one read bit set.

    The read-bit condition matters when discover runs as root: root can
    open a 0000 file, but the service user certainly can't, and suggesting
    it would set up a failure the operator finds later. ACL-only access
    isn't detected; that's rare for /var/log and the notes don't pretend
    otherwise.
    """
    try:
        st = path.stat()
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    if not (st.st_mode & 0o444) or not os.access(path, os.R_OK):
        return None
    return st


# ---------------------------------------------------------------- discover

def discover(search_roots=None):
    """Find candidate logs that exist and are readable, and suggest config.

    `search_roots` defaults to the real filesystem root; tests (and anyone
    inspecting a mounted image) can pass other roots, and known paths are
    checked under each. Returns {"config": fragment with the four log
    lists, "found": one detail dict per file, "notes": [...]}. Only files
    that exist and are readable by the calling user are suggested --
    readability is the caller's, not the future service user's, so run it
    as the user UNARTEX will run as, or read the modes in "found".

    Nothing is written. The fragment is a suggestion for the operator to
    paste into config.json after agreeing with it.
    """
    roots = [Path(r) for r in (search_roots if search_roots is not None else ["/"])]
    config = {key: [] for key in LOG_KEYS}
    found, notes, seen = [], [], set()
    for key in LOG_KEYS:
        for root in roots:
            for rel, label in _CANDIDATES[key]:
                matches = (sorted(root.glob(rel)) if "*" in rel else [root / rel])
                for path in matches:
                    info = _readable_file(path)
                    if info is None:
                        continue
                    # One file reached two ways (symlink, overlapping roots,
                    # a glob re-matching the exact path) is one suggestion.
                    ident = (key, info.st_dev, info.st_ino)
                    if ident in seen:
                        continue
                    seen.add(ident)
                    config[key].append(str(path))
                    found.append({"family": key, "path": str(path), "label": label,
                                  "size_bytes": info.st_size, "empty": info.st_size == 0,
                                  "modified_at": int(info.st_mtime),
                                  "mode": f"{stat.S_IMODE(info.st_mode):04o}"})
    if not config["auth_logs"]:
        notes.append("No auth.log or secure found. Journald-only hosts (no rsyslog) "
                     "don't write one; UNARTEX reads files, so either enable rsyslog "
                     "or export the journal to a file on a schedule. It won't read "
                     "the journal behind your back.")
    if any(_readable_file(root / rel) for root in roots for rel in _RESOLVER_LOGS):
        notes.append("A recursive resolver log (dnsmasq/unbound or similar) exists and "
                     "wasn't suggested for dns_logs on purpose: it's mostly other "
                     "people's ordinary questions. Point dns_logs at authoritative "
                     "query logs for zones you own.")
    if any("caddy" in f["path"] for f in found if f["family"] == "http_logs"):
        notes.append("Caddy's default access log is JSON, and the HTTP watcher reads "
                     "combined/common format. Configure Caddy's common_log format (or "
                     "transform) before expecting signals from that file.")
    restricted = [f["path"] for f in found if not int(f["mode"], 8) & 0o004]
    if restricted:
        notes.append("Not world-readable, so check the service user's groups "
                     "(auth.log is often 0640 root:adm, which wants "
                     "SupplementaryGroups=adm in the unit): " + ", ".join(restricted))
    empty = [f["path"] for f in found if f["empty"]]
    if empty:
        notes.append("Suggested but currently empty -- right path, quiet service, or "
                     "logging that was never turned on: " + ", ".join(empty))
    if not any(config.values()):
        notes.append("No readable candidate logs under the roots searched. That can "
                     "mean a minimal host, journald-only logging, or simply the wrong "
                     "user: /var/log is not readable by everyone.")
    return {"config": config, "found": found, "notes": notes}


# ------------------------------------------------------------------ doctor

def _check(checks, name, status, detail):
    checks.append({"name": name, "status": status, "detail": detail})


def _load_json(path):
    """(object, error). A doctor that crashes on malformed JSON is useless
    exactly when it's needed."""
    if not path.exists():
        return None, "missing"
    try:
        return json.loads(path.read_text()), None
    except (ValueError, OSError) as exc:
        return None, f"unreadable or malformed ({exc.__class__.__name__}: {exc})"


def _is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)


def doctor(st):
    """Check an installation and change nothing.

    Returns {"ok": no fails, "checks": [{"name", "status", "detail"}...],
    "summary": {"pass": n, "warn": n, "fail": n}}. "fail" means a run
    would crash, see nothing, or be refused by the gate; "warn" means it
    would run, but an operator should look. Every check here only reads --
    the tests hash the whole state directory before and after to prove it.
    """
    checks = []
    root = st.root
    if not root.is_dir():
        _check(checks, "state directory", "fail", f"{root} doesn't exist; run init first")
        return _doctor_result(checks)
    mode = stat.S_IMODE(root.stat().st_mode)
    _check(checks, "state directory",
           "fail" if mode & 0o002 else "pass",
           f"{root} mode {mode:04o}" + (" -- world-writable state holds private keys; "
                                        "fix this before anything else" if mode & 0o002 else ""))

    cfg, err = _load_json(root / "config.json")
    if err or not isinstance(cfg, dict):
        _check(checks, "config.json", "fail",
               f"config.json {err or 'is not a JSON object'}; the watchers can't run on it")
        cfg = {}
    else:
        _check(checks, "config.json", "pass", "parses as a JSON object")

    audit_entries = _doctor_logs(checks, cfg)
    _doctor_keys(checks, root)
    mandate = _doctor_mandate(checks, st, cfg)
    _doctor_chain(checks, st, root)
    _doctor_baseline(checks, root, cfg)
    _doctor_thresholds(checks, cfg)
    _doctor_adapters(checks, cfg)
    _doctor_shipping(checks, cfg)
    _doctor_clock(checks, root, mandate, audit_entries)
    return _doctor_result(checks)


def _doctor_result(checks):
    summary = {s: sum(1 for c in checks if c["status"] == s) for s in ("pass", "warn", "fail")}
    return {"ok": summary["fail"] == 0, "checks": checks, "summary": summary}


def _doctor_logs(checks, cfg):
    """Per-file log checks; returns configured paths that exist (for clock)."""
    existing, configured = [], 0
    for key in LOG_KEYS:
        paths = cfg.get(key, [])
        if not isinstance(paths, list) or not all(isinstance(p, str) for p in paths):
            _check(checks, key, "fail", f"{key} must be a list of path strings")
            continue
        for raw in paths:
            configured += 1
            path = Path(raw).expanduser()
            name = f"{key}: {raw}"
            if not path.exists():
                _check(checks, name, "fail", "doesn't exist; that watcher sees nothing "
                       "(rotation or a renamed service usually explains it)")
                continue
            if not path.is_file():
                _check(checks, name, "fail", "exists but isn't a regular file")
                continue
            existing.append(path)
            info = path.stat()
            if _readable_file(path) is None:
                _check(checks, name, "fail",
                       f"not readable by this user (mode {stat.S_IMODE(info.st_mode):04o}); "
                       "check group membership, e.g. adm for auth.log")
            elif info.st_size == 0:
                _check(checks, name, "warn", "exists and readable, but empty -- quiet "
                       "service, fresh rotation, or logging never turned on")
            elif info.st_mtime < core.now() - 7 * 86400:
                days = (core.now() - int(info.st_mtime)) // 86400
                _check(checks, name, "warn", f"readable, {info.st_size} bytes, but last "
                       f"written {days} days ago; the live log may have moved")
            else:
                _check(checks, name, "pass", f"readable, {info.st_size} bytes")
    watched = [k for k in LOG_KEYS if cfg.get(k)]
    missing = [k for k in LOG_KEYS if not cfg.get(k)]
    if not configured and not cfg.get("integrity_paths") and not cfg.get("allowed_listen_ports"):
        _check(checks, "coverage", "fail", "nothing is configured to watch: no logs, no "
               "integrity paths, no allowed ports. Run discover, then edit config.json")
    elif missing:
        _check(checks, "coverage", "warn", "watching " + (", ".join(watched) or "no logs")
               + "; empty families simply aren't in the scoring, which is honest but "
                 "narrower: " + ", ".join(missing))
    else:
        _check(checks, "coverage", "pass", "all four log families configured")
    ports = cfg.get("allowed_listen_ports", [])
    if ports:
        bad = [p for p in ports if not _is_int(p) or not 1 <= p <= 65535]
        _check(checks, "allowed_listen_ports", "fail" if bad else "pass",
               f"not valid ports: {bad}" if bad else f"{len(ports)} expected listener(s)")
    return existing


def _doctor_keys(checks, root):
    for name in ("commander", "proposer", "gate"):
        key, pub = root / "keys" / f"{name}.key", root / "keys" / f"{name}.pub"
        if not key.exists():
            _check(checks, f"key {name}", "fail", f"{key} is missing"
                   + (" (fine day to day only if you moved it deliberately -- mandates "
                      "and revocations need it back)" if name == "commander" else ""))
            continue
        mode = stat.S_IMODE(key.stat().st_mode)
        if mode & 0o077:
            _check(checks, f"key {name}", "fail", f"mode {mode:04o}; private keys must be "
                   "0600. Anyone who read this key holds that role.")
        elif not pub.exists():
            _check(checks, f"key {name}", "fail", f"private key is {mode:04o} but {pub} is missing")
        else:
            try:
                ok = len(bytes.fromhex(pub.read_text().strip())) == 32
            except (ValueError, OSError):
                ok = False
            _check(checks, f"key {name}", "pass" if ok else "fail",
                   f"private key {mode:04o}, public key {'present' if ok else 'not 32 bytes of hex'}")


def _doctor_mandate(checks, st, cfg):
    doc, err = _load_json(st.root / "mandate.json")
    if err or not isinstance(doc, dict) or "payload" not in doc:
        _check(checks, "mandate", "fail", f"mandate.json {err or 'has no payload'}; "
               "the gate will refuse everything")
        return {}
    mandate = doc["payload"]
    if not core._check_signed(st, doc, "commander"):
        _check(checks, "mandate signature", "fail", "doesn't verify against the "
               "commander public key; treat the state as tampered or mismatched")
    else:
        _check(checks, "mandate signature", "pass", f"{mandate.get('id', '?')} verifies")
    expires = mandate.get("expires_at", 0)
    if not _is_int(expires):
        _check(checks, "mandate expiry", "fail", "expires_at isn't an integer timestamp")
    elif expires <= core.now():
        _check(checks, "mandate expiry", "fail", f"expired {_iso(expires)}; watching "
               "continues but the gate denies all containment. Re-issue with "
               "init --remandate after reading the config")
    elif expires < core.now() + 7 * 86400:
        _check(checks, "mandate expiry", "warn", f"expires {_iso(expires)}, inside a "
               "week. Renewal is a decision, so make it before the gate makes it for you")
    else:
        _check(checks, "mandate expiry", "pass", f"valid until {_iso(expires)}")

    actions = mandate.get("actions", [])
    unknown = [a for a in actions if a not in core.ACTIONS]
    default_ttl, max_ttl = mandate.get("default_ttl_seconds"), mandate.get("max_ttl_seconds")
    caps = mandate.get("caps_per_hour", {})
    problems = []
    if unknown:
        problems.append(f"actions outside the vocabulary: {unknown}")
    if not actions:
        problems.append("no actions preauthorized")
    if not (_is_int(default_ttl) and _is_int(max_ttl) and 0 < default_ttl <= max_ttl):
        problems.append(f"TTL bounds don't make sense (default {default_ttl!r}, max {max_ttl!r})")
    bad_caps = {k: v for k, v in caps.items() if not _is_int(v) or v <= 0} if isinstance(caps, dict) else {"caps": caps}
    if bad_caps:
        problems.append(f"caps that aren't positive integers: {bad_caps}")
    generous = _is_int(max_ttl) and max_ttl > 7 * 86400
    _check(checks, "mandate contents", "fail" if problems else "warn" if generous else "pass",
           "; ".join(problems) if problems else
           f"max TTL {max_ttl // 86400} days -- addresses get reassigned, and a week-long "
           "automated block prices a false positive very high" if generous else
           f"{len(actions)} action(s), TTL {default_ttl}-{max_ttl}s, hourly caps present")

    # The gate trusts the signed mandate, not config.json. An operator who
    # edited the config and didn't re-issue is running authority they
    # didn't mean, in one direction or the other.
    wanted = cfg.get("mandate")
    if isinstance(wanted, dict):
        drift = []
        if sorted(a for a in wanted.get("actions", []) if a in core.ACTIONS) != sorted(actions):
            drift.append("actions")
        for field in ("max_ttl_seconds", "default_ttl_seconds"):
            if wanted.get(field) != mandate.get(field):
                drift.append(field)
        if isinstance(wanted.get("caps_per_hour"), dict) and wanted["caps_per_hour"] != caps:
            drift.append("caps_per_hour")
        _check(checks, "config vs signed mandate", "warn" if drift else "pass",
               "config.json disagrees with the signed mandate on " + ", ".join(drift)
               + "; the gate enforces the signed one. Re-issue with init --remandate "
                 "if the config is what you mean" if drift else "they agree")

    rev, err = _load_json(st.root / "revocations.json")
    if err or not isinstance(rev, dict):
        _check(checks, "revocations", "fail", f"revocations.json {err}")
    elif not core._check_signed(st, rev, "commander"):
        _check(checks, "revocations", "fail", "signature doesn't verify; the gate denies everything")
    else:
        revoked = rev.get("payload", {}).get("revoked", [])
        stopped = [r for r in revoked if r in ("correlator", mandate.get("id"))]
        _check(checks, "revocations", "warn" if stopped else "pass",
               f"{', '.join(stopped)} revoked: watching and recording continue, "
               "automated containment doesn't" if stopped else
               f"verifies, {len(revoked)} revocation(s), none stopping the correlator")
    return mandate


def _doctor_chain(checks, st, root):
    try:
        chain = st.verify_audit()
    except Exception as exc:  # malformed line, missing gate pub, ...
        _check(checks, "audit chain", "fail", f"couldn't even be read ({exc.__class__.__name__}: {exc})")
        chain = None
    if chain is not None:
        if not chain["ok"]:
            _check(checks, "audit chain", "fail", f"{chain['entries']} entries, problems: "
                   + "; ".join(chain["problems"][:5])
                   + ". Stop treating this host's account of events as trustworthy")
        elif chain["entries"] == 0:
            _check(checks, "audit chain", "warn", "empty; init normally writes the first entry")
        else:
            _check(checks, "audit chain", "pass",
                   f"{chain['entries']} signed entries verify, head {str(chain['head'])[:12]}...")
    for name in ("nonces.json", "containment.json"):
        doc, err = _load_json(root / name)
        if err:
            _check(checks, name, "fail", f"{name} {err}")
        elif name == "containment.json":
            active = doc.get("active", []) if isinstance(doc, dict) else []
            expired = [c for c in active if isinstance(c, dict) and c.get("expires_at", 0) <= core.now()]
            _check(checks, name, "warn" if expired else "pass",
                   f"{len(expired)} expired containment(s) still recorded; the next run "
                   "sweeps them, or run sweep now" if expired else
                   f"{len(active)} active containment(s)")
        else:
            _check(checks, name, "pass", "parses")


def _doctor_baseline(checks, root, cfg):
    paths = cfg.get("integrity_paths", [])
    if not paths:
        _check(checks, "integrity baseline", "warn", "no integrity_paths configured; "
               "silent file changes aren't being watched")
        return
    if not isinstance(paths, list):
        _check(checks, "integrity baseline", "fail", "integrity_paths must be a list")
        return
    missing = [p for p in paths if not Path(str(p)).expanduser().exists()]
    base, err = _load_json(root / "baseline.json")
    if err:
        _check(checks, "integrity baseline", "fail", f"integrity_paths is set but "
               f"baseline.json is {err}; every run records no_baseline. Review the "
               "files, then run baseline -- a baseline over unreviewed drift protects the drift")
    elif not (base.get("files") if isinstance(base, dict) else None):
        _check(checks, "integrity baseline", "warn", "baseline exists but covers no files")
    elif missing:
        _check(checks, "integrity baseline", "warn",
               f"{len(base['files'])} file(s) baselined, but configured paths are gone: {missing}")
    else:
        _check(checks, "integrity baseline", "pass",
               f"{len(base['files'])} file(s), recorded {_iso(base.get('ts', 0))}")


def _doctor_thresholds(checks, cfg):
    th = cfg.get("thresholds")
    required = core.DEFAULT_CONFIG["thresholds"]
    if not isinstance(th, dict):
        _check(checks, "thresholds", "fail", "thresholds block missing; the watchers will crash")
    else:
        problems, cautions = [], []
        for key in required:
            if key not in th:
                problems.append(f"{key} missing (watcher crashes without it)")
            elif not _is_int(th[key]) or th[key] <= 0:
                problems.append(f"{key}={th[key]!r} isn't a positive integer")
        for weak, strong in (("http_distinct_404_weak", "http_distinct_404_strong"),
                             ("auth_failures_weak", "auth_failures_strong")):
            if _is_int(th.get(weak)) and _is_int(th.get(strong)) and th[weak] > th[strong]:
                problems.append(f"{weak} is above {strong}; the strong signal can never fire first")
        if _is_int(th.get("http_distinct_404_weak")) and th["http_distinct_404_weak"] < 3:
            cautions.append("a couple of broken links would signal as enumeration")
        if _is_int(th.get("auth_failures_weak")) and th["auth_failures_weak"] < 3:
            cautions.append("ordinary password typos would signal as credential failures")
        _check(checks, "thresholds", "fail" if problems else "warn" if cautions else "pass",
               "; ".join(problems or cautions) or "present, positive, weak below strong")

    ft = dict(first_touch.DEFAULTS)
    if isinstance(cfg.get("first_touch"), dict):
        ft.update(cfg["first_touch"])
    elif cfg.get("first_touch") is not None:
        _check(checks, "first_touch", "fail", "first_touch must be an object")
        return
    if not ft.get("enabled", True):
        _check(checks, "first_touch", "warn", "disabled; only the loud v0.1 thresholds remain")
        return
    problems = []
    scores = [ft.get(k) for k in ("record_score", "throttle_score", "block_score")]
    if not all(_is_int(s) and s > 0 for s in scores) or scores != sorted(scores):
        problems.append(f"scores must be positive and record<=throttle<=block, got {scores}")
    if not _is_int(ft.get("lookback_seconds")) or ft["lookback_seconds"] <= 0:
        problems.append("lookback_seconds isn't a positive integer")
    if not _is_int(ft.get("cohort_min_sources")) or ft["cohort_min_sources"] < 2:
        problems.append("cohort_min_sources below 2 makes every source its own cohort")
    for raw in ft.get("exempt_sources", []) or []:
        try:
            ipaddress.ip_network(str(raw), strict=False)
        except ValueError:
            problems.append(f"exempt_sources entry {raw!r} isn't an address or CIDR")
    _check(checks, "first_touch", "fail" if problems else "pass",
           "; ".join(problems) or f"scores {scores}, lookback {ft['lookback_seconds']}s, "
           f"{len(ft.get('exempt_sources') or [])} exempt source(s)")


_KNOWN_ADAPTERS = ("nftables", "iptables", "postfix", "accounts")


def _doctor_adapters(checks, cfg):
    """Config sanity for adapters.py's schema, if an adapters block exists.

    Absent config is the shipped default and isn't a finding. What this
    catches is the enabled-but-broken shape: a binary that isn't on the
    box, a Postfix adapter with nowhere to write, two firewall adapters
    both convinced they own the ruleset. It runs nothing -- a binary is
    looked up, never executed.
    """
    adapters = cfg.get("adapters")
    if adapters is None:
        return
    if not isinstance(adapters, dict):
        _check(checks, "adapters", "fail", "adapters must be an object keyed by adapter name")
        return
    enabled_names = []
    for name, spec in sorted(adapters.items()):
        label = f"adapter {name}"
        if name not in _KNOWN_ADAPTERS:
            _check(checks, label, "warn", "not an adapter this version knows "
                   f"({', '.join(_KNOWN_ADAPTERS)}); it'll be ignored, which may not "
                   "be what you meant")
            continue
        if not isinstance(spec, dict):
            _check(checks, label, "fail", "must be an object")
            continue
        problems, cautions = [], []
        enabled = spec.get("enabled", False)
        if not isinstance(enabled, bool):
            problems.append(f"enabled={enabled!r} isn't a boolean")
            enabled = bool(enabled)
        if enabled:
            enabled_names.append(name)
        for field, value in spec.items():
            if field != "binary" and not field.endswith("_binary"):
                continue
            if not isinstance(value, str) or not value.strip() or any(c.isspace() for c in value):
                problems.append(f"{field} {value!r} isn't a plain binary name or path")
            elif enabled and shutil.which(value) is None:
                problems.append(f"{field} {value} isn't on this box (or not on PATH), "
                                "and the adapter is enabled")
        if name == "nftables" and spec.get("hook_priority") is not None:
            prio = spec["hook_priority"]
            if not _is_int(prio) or not -500 <= prio <= 500:
                problems.append(f"hook_priority {prio!r} is outside -500..500")
        for field in ("throttle_rate_per_minute", "throttle_burst"):
            if spec.get(field) is not None and (not _is_int(spec[field]) or spec[field] <= 0):
                problems.append(f"{field} isn't a positive integer")
        if name == "postfix" and enabled:
            if not spec.get("access_path"):
                problems.append("enabled with no access_path; the adapter has nowhere to write")
            else:
                cautions.append("the map still needs wiring into main.cf by hand "
                                "(check_sender_access); the adapter writes the file, "
                                "it doesn't edit Postfix config")
        if name == "accounts":
            if spec.get("min_uid") is not None and not _is_int(spec["min_uid"]):
                problems.append("min_uid isn't an integer")
            if enabled and spec.get("unix") is True:
                cautions.append("unix locking is on: containment can lock real accounts "
                                "at or above the uid floor. That's an explicit opt-in "
                                "doing what it says -- just be sure you meant it")
        _check(checks, label, "fail" if problems else "warn" if cautions else "pass",
               "; ".join(problems + cautions)
               or ("enabled, binaries present" if enabled else "disabled"))
    if {"nftables", "iptables"} <= set(enabled_names):
        _check(checks, "adapters", "warn", "nftables and iptables are both enabled; "
               "they keep separate tables, so nothing breaks outright, but two "
               "firewalls enforcing one blocklist is a debugging story nobody wants")


def _doctor_shipping(checks, cfg):
    """Config sanity for shipping.py's transports, if shipping is configured.

    Nothing is shipped and no host is contacted to check this; a doctor
    that phones the collector to see if it's home has stopped being a
    doctor.
    """
    shipping = cfg.get("shipping")
    if shipping is None:
        return
    if not isinstance(shipping, dict):
        _check(checks, "shipping", "fail", "shipping must be an object")
        return
    transports = shipping.get("transports", [])
    if not isinstance(transports, list):
        _check(checks, "shipping", "fail", "shipping.transports must be a list")
        return
    if not transports:
        _check(checks, "shipping", "warn", "a shipping block with no transports; "
               "the chain still only lives on this host")
        return
    names = [t.get("name") for t in transports if isinstance(t, dict)]
    duplicates = sorted({n for n in names if n and names.count(n) > 1})
    if duplicates:
        _check(checks, "shipping", "fail", f"duplicate transport name(s): {duplicates}; "
               "each transport keeps its own place in the chain, by name")
    required = {"directory": "path", "rsync": "destination", "syslog": "host"}
    for i, transport in enumerate(transports):
        if not isinstance(transport, dict):
            _check(checks, f"shipping transport {i}", "fail", "must be an object")
            continue
        label = f"shipping {transport.get('name') or i}"
        problems, cautions = [], []
        kind = transport.get("type")
        enabled = transport.get("enabled", True)
        if not isinstance(enabled, bool):
            problems.append(f"enabled={enabled!r} isn't a boolean")
            enabled = bool(enabled)
        if kind not in required:
            problems.append(f"type {kind!r} isn't one of {sorted(required)}")
        elif enabled and not transport.get(required[kind]):
            problems.append(f"a {kind} transport needs {required[kind]}")
        if kind == "syslog":
            port = transport.get("port", 514)
            if not _is_int(port) or not 1 <= port <= 65535:
                problems.append(f"port {port!r} isn't valid")
            if transport.get("protocol", "tcp") not in ("tcp", "udp"):
                problems.append(f"protocol {transport.get('protocol')!r} isn't tcp or udp")
            elif transport.get("protocol") == "udp":
                cautions.append("UDP can drop or truncate large messages; the manifest "
                                "will show the gap, but TCP wouldn't have made one")
        if kind == "rsync":
            options = transport.get("ssh_options", [])
            if not isinstance(options, list) or not all(isinstance(o, str) for o in options):
                problems.append("ssh_options must be a list of strings")
            else:
                for j, option in enumerate(options):
                    if option == "-i" and j + 1 < len(options):
                        key = Path(options[j + 1]).expanduser()
                        if enabled and not key.exists():
                            problems.append(f"ssh identity {options[j + 1]} doesn't exist")
                        elif key.exists() and stat.S_IMODE(key.stat().st_mode) & 0o077:
                            problems.append(f"ssh identity {options[j + 1]} is readable "
                                            "beyond its owner; ssh will refuse it anyway")
            destination = str(transport.get("destination", ""))
            if destination.startswith("-") or any(c.isspace() for c in destination):
                problems.append("destination contains whitespace or starts with a dash; "
                                "shipping refuses that shape before anything runs")
        if transport.get("timeout_seconds") is not None and (
                not _is_int(transport["timeout_seconds"]) or transport["timeout_seconds"] <= 0):
            problems.append("timeout_seconds isn't a positive integer")
        _check(checks, label, "fail" if problems else "warn" if cautions else "pass",
               "; ".join(problems + cautions)
               or (f"{kind}, enabled" if enabled else f"{kind}, parked"))


def _doctor_clock(checks, root, mandate, log_paths):
    """UNARTEX can't verify NTP without the network, and it doesn't do
    network. What it can do is catch a clock that's plainly lying, because
    TTLs, expiry, and correlation windows all believe it."""
    now, anomalies = core.now(), []
    entries = []
    try:
        entries = core.State(root).audit_entries()
    except Exception:
        pass  # the chain check already reported this
    future = [e for e in entries if e.get("ts", 0) > now + 300]
    if future:
        anomalies.append(f"{len(future)} audit entr{'y is' if len(future) == 1 else 'ies are'} "
                         "timestamped in the future")
    backwards = sum(1 for a, b in zip(entries, entries[1:]) if b.get("ts", 0) < a.get("ts", 0) - 300)
    if backwards:
        anomalies.append(f"audit timestamps jump backwards {backwards} time(s)")
    if _is_int(mandate.get("issued_at")) and mandate["issued_at"] > now + 300:
        anomalies.append("the mandate was issued in the future")
    ahead = [str(p) for p in log_paths if p.stat().st_mtime > now + 300]
    if ahead:
        anomalies.append("logs modified in the future: " + ", ".join(ahead))
    _check(checks, "clock", "warn" if anomalies else "pass",
           ("; ".join(anomalies) + ". " if anomalies else "no plain anomalies. ")
           + f"Host time is {_iso(now)}; UNARTEX doesn't check NTP, and TTLs, expiry, "
             "and correlation windows all believe this clock, so keep it honest")


def format_doctor(result):
    """The doctor result as text a person can act on, worst news last."""
    lines = [f"[{c['status']:4}] {c['name']}: {c['detail']}" for c in result["checks"]]
    s = result["summary"]
    lines.append(f"\n{s['pass']} pass, {s['warn']} warn, {s['fail']} fail. "
                 + ("Nothing here stops a run." if result["ok"]
                    else "Fix the fails before trusting a run.")
                 + " Doctor changed nothing.")
    return "\n".join(lines) + "\n"


# ----------------------------------------------------------------- systemd

_UNIT_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:_.@-]*$")
_USER = re.compile(r"^[a-z_][a-z0-9_-]*\$?$")
_TIMESPAN = re.compile(r"^(\d+(?:\.\d+)?\s*(?:us|ms|s|sec|second|seconds|min|minute|minutes|"
                       r"h|hr|hour|hours|d|day|days|w|week|weeks)\s*)+$")


def _exec_quote(value):
    """Quote one ExecStart argument the way systemd reads it."""
    value = str(value)
    if not value or any(c in value for c in ' \t"\'\\$%'):
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%") + '"'
    return value


def _path_setting(value):
    """A path for ReadWritePaths= and friends: spaces as \\x20, no specifiers."""
    return str(value).replace("%", "%%").replace(" ", "\\x20")


def render_systemd(state_dir, user="unartex", interval="1min", *, privileged=False,
                   python="/usr/bin/python3", python_path=None, exec_start_post=(),
                   supplementary_groups=(), allow_network=False, unit_name="unartex"):
    """Hardened service+timer text for `run --once`, returned not installed.

    Returns {"<unit_name>.service": text, "<unit_name>.timer": text}. The
    service does exactly one pass; anything that should follow a pass --
    an adapters sync that applies the blocklist, shipping the audit chain
    off-box -- goes in `exec_start_post` as complete absolute command
    lines, because those are the operator's wiring and this function
    shouldn't guess their names. Note that shipping needs the network,
    which the default unit refuses; pass allow_network=True with it.

    `privileged=False` is the recommended shape and the default: an
    unprivileged user, no capabilities, the filesystem read-only apart
    from the state directory. Applying a firewall ruleset needs real
    privilege, and `privileged=True` grants it (root, CAP_NET_ADMIN,
    netlink) -- but understand the trade. The watchers parse
    attacker-controlled log lines all day, and running that parser as root
    so a later step can call nft makes every parser bug a root bug. The
    split worth doing is this unit unprivileged, plus a small privileged
    applier that reads the state files (data with expiry times) and
    touches nothing else. privileged=True exists because some operators
    will do it in one unit anyway, and a considered unit beats a hasty one.

    interval is a systemd time span ("1min", "90s") or an int of seconds.
    """
    state = Path(state_dir).expanduser()
    if not state.is_absolute():
        raise ValueError(f"state_dir must be absolute for systemd, got {state_dir!r}")
    if not _UNIT_NAME.match(unit_name):
        raise ValueError(f"unit_name {unit_name!r} isn't a valid unit name")
    if not privileged and not _USER.match(user):
        raise ValueError(f"user {user!r} isn't a plain account name")
    if _is_int(interval):
        if interval <= 0:
            raise ValueError("interval must be positive")
        span = f"{interval}s"
    elif isinstance(interval, str) and _TIMESPAN.match(interval.strip()):
        span = interval.strip()
    else:
        raise ValueError(f"interval {interval!r} isn't a systemd time span or seconds")
    if not Path(python).is_absolute():
        raise ValueError("python must be an absolute path; a service's PATH isn't your shell's")
    post = []
    for line in exec_start_post:
        if not isinstance(line, str) or "\n" in line or not line.strip():
            raise ValueError(f"exec_start_post entries are single command lines, got {line!r}")
        first = line.strip().lstrip("-@+!").split()[0]
        if not Path(first).is_absolute():
            raise ValueError(f"exec_start_post command {first!r} must be an absolute path")
        post.append(line.strip())
    for group in supplementary_groups:
        if not _USER.match(group):
            raise ValueError(f"supplementary group {group!r} isn't a plain group name")

    families = ["AF_UNIX"]
    if privileged:
        families.append("AF_NETLINK")  # nftables talks netlink, not sockets
    if allow_network:
        families += ["AF_INET", "AF_INET6"]
    under_home = str(state).startswith(("/home/", "/root/", "/run/user/")) or str(state) == "/root"

    s = []
    s.append("# Generated by UNARTEX for review. Nothing installed this; you do,")
    s.append("# after reading it. Check the user exists, the state directory is")
    s.append("# theirs, and the logs in config.json are readable by them")
    s.append("# (auth.log is often 0640 root:adm -- SupplementaryGroups=adm).")
    if privileged:
        s.append("#")
        s.append("# PRIVILEGED VARIANT, chosen explicitly. Root plus CAP_NET_ADMIN so")
        s.append("# an ExecStartPost applier can touch the firewall. The cost: the")
        s.append("# log parsers also run as root, and they read attacker-controlled")
        s.append("# strings all day. Prefer the unprivileged unit plus a small")
        s.append("# privileged applier that only reads the state files.")
    if post and not allow_network:
        s.append("#")
        s.append("# ExecStartPost lines are present but the network is still refused")
        s.append("# below. A local adapters sync is fine with that; shipping the")
        s.append("# audit chain off-box needs allow_network=True when rendering.")
    s += ["", "[Unit]",
          "Description=UNARTEX defensive pass (watch, correlate, gate, contain)",
          "After=network.target",
          "Documentation=https://github.com/unartex/UNARTEX",
          "", "[Service]", "Type=oneshot"]
    if privileged:
        s.append("User=root")
    else:
        s.append(f"User={user}")
        s.append(f"Group={user}")
    if supplementary_groups:
        s.append("SupplementaryGroups=" + " ".join(supplementary_groups))
    if python_path:
        pp = Path(python_path).expanduser()
        if not pp.is_absolute():
            raise ValueError("python_path must be absolute")
        s.append(f"Environment=PYTHONPATH={_path_setting(pp)}")
        s.append(f"WorkingDirectory={_path_setting(pp)}")
    s.append(f"ExecStart={_exec_quote(python)} -m unartex run --state {_exec_quote(state)} --once")
    s += [f"ExecStartPost={line}" for line in post]
    s += ["",
          "# Hardening. One pass needs to read logs and write its own state;",
          "# everything else is refused because it isn't needed.",
          "NoNewPrivileges=true",
          "ProtectSystem=strict",
          f"ReadWritePaths={_path_setting(state)}"]
    if under_home:
        s.append("# ProtectHome is deliberately absent: the state directory lives")
        s.append("# under a home directory, and hiding home would hide the state.")
        s.append("# Moving state to /var/lib/unartex lets you add ProtectHome=true.")
    else:
        s.append("ProtectHome=true")
    s += ["PrivateTmp=true",
          "PrivateDevices=true",
          "ProtectKernelTunables=true",
          "ProtectKernelModules=true",
          "ProtectKernelLogs=true",
          "ProtectControlGroups=true",
          "ProtectClock=true",
          "ProtectHostname=true",
          "# ProcSubset=pid is deliberately absent: the listener watcher reads",
          "# /proc/net/tcp, which that setting would take away.",
          "RestrictAddressFamilies=" + " ".join(families),
          "RestrictRealtime=true",
          "RestrictSUIDSGID=true",
          "LockPersonality=true",
          "MemoryDenyWriteExecute=true",
          "RemoveIPC=true",
          "SystemCallArchitectures=native",
          "SystemCallFilter=@system-service",
          "SystemCallErrorNumber=EPERM",
          "UMask=0077",
          "TimeoutStartSec=5min"]
    if privileged:
        s += ["CapabilityBoundingSet=CAP_NET_ADMIN CAP_DAC_READ_SEARCH",
              "AmbientCapabilities=CAP_NET_ADMIN"]
    else:
        s += ["CapabilityBoundingSet=", "AmbientCapabilities="]
    s.append("")

    timer = "\n".join([
        "# Generated by UNARTEX for review, same as the service.",
        "# The interval plus your log freshness sets detection-to-containment",
        "# time, so don't pick an hour and expect minute-scale response.",
        "",
        "[Unit]",
        f"Description=Run UNARTEX every {span}",
        "",
        "[Timer]",
        f"Unit={unit_name}.service",
        "OnBootSec=1min",
        f"OnUnitActiveSec={span}",
        "AccuracySec=5s",
        # Persistent would fire a catch-up pass for downtime; a pass reads
        # the logs as they are, so there's nothing to catch up on.
        "Persistent=false",
        "",
        "[Install]",
        "WantedBy=timers.target",
        ""])
    return {f"{unit_name}.service": "\n".join(s), f"{unit_name}.timer": timer}


# ----------------------------------------------------------------- dry run

def dry_run(st):
    """What a real pass would propose, with nothing written anywhere.

    This deliberately doesn't call core.gate, and the reason is worth
    spelling out: the gate isn't a pure function. It audits every verdict
    and, on an allow, consumes the envelope's nonce. A "dry run" through
    the real gate would salt the signed chain with verdicts for actions
    that never happened and burn nonces, which is exactly the kind of
    almost-true record this project exists to avoid. So no envelope is
    minted here at all. Instead the preview re-checks, read-only, every
    gate condition that doesn't belong to a specific envelope: mandate and
    revocation signatures, revocation, component, mandate expiry, the
    action vocabulary and preauthorization, TTL bounds, target validity
    (including the loopback refusal), hourly caps, and the denial circuit
    breaker.

    Caps and the breaker are simulated in proposal order, because a real
    run audits as it goes -- the twenty-first block in an hour is denied
    even if the first twenty happened thirty seconds earlier in the same
    pass. What isn't previewed is what's fresh in a real run anyway: the
    proposer signature, the argument hash, envelope expiry, and nonce
    replay. "Eligible" therefore means the mandate admits this proposal as
    things stand, not a promise about an envelope that doesn't exist yet.

    Returns {"signals", "proposals": [{"action", "target", "evidence",
    "ttl_seconds", "eligible", "reasons", "already_active"}...],
    "would_sweep": expired containment a real run would reverse first,
    "notes": [...]}. The tests hash the state directory before and after.
    """
    signals = core.run_watchers(st)
    proposed = core.correlate(st, signals)
    mandate_doc = st._read("mandate.json", {}) or {}
    mandate = mandate_doc.get("payload", {})
    rev = st._read("revocations.json", {"payload": {"revoked": []}}) or {}
    containment = (st._read("containment.json", {"active": []}) or {}).get("active", [])
    entries = st.audit_entries()
    now = core.now()

    standing = []  # conditions that refuse every proposal equally
    if not mandate:
        standing.append("no signed mandate")
    else:
        if not core._check_signed(st, mandate_doc, "commander"):
            standing.append("mandate signature invalid")
        if "correlator" not in mandate.get("components", []):
            standing.append("component not in mandate")
        if now > mandate.get("expires_at", 0):
            standing.append("mandate expired")
    if not core._check_signed(st, rev, "commander"):
        standing.append("revocation list signature invalid")
    revoked = set(rev.get("payload", {}).get("revoked", []))
    if "correlator" in revoked or mandate.get("id") in revoked:
        standing.append("component or mandate revoked")

    ttl = int(mandate.get("default_ttl_seconds") or 0)
    max_ttl = int(mandate.get("max_ttl_seconds") or 0)
    # Simulated ledgers, seeded from the real chain and advanced as the
    # preview admits or refuses each proposal.
    recent_actions = Counter(e["data"].get("action") for e in entries
                             if e["type"] == "action" and e["ts"] > now - 3600)
    recent_denials = sum(1 for e in entries if e["type"] == "verdict"
                         and not e["data"].get("allow") and e["ts"] > now - 600)
    active = {(c.get("action"), c.get("target")) for c in containment
              if c.get("expires_at", 0) > now}

    proposals = []
    for action, target, why in proposed:
        reasons = list(standing)
        if action not in core.ACTIONS:
            reasons.append(f"action not in the enumerated vocabulary: {action!r}")
        elif mandate and action not in mandate.get("actions", []):
            reasons.append("action not preauthorized by the mandate")
        if mandate and (ttl > max_ttl or ttl <= 0):
            reasons.append("TTL outside mandate")
        if action in ("block_source", "throttle_source"):
            if not core._is_ip(str(target)):
                reasons.append("containment target is not an address")
            elif ipaddress.ip_address(target).is_loopback:
                reasons.append("refusing to contain loopback")
        elif action in ("suspend_identity", "freeze_outbound") and not str(target).strip():
            reasons.append("containment target is empty")
        cap = (mandate.get("caps_per_hour") or {}).get(action)
        if cap is not None and recent_actions[action] >= cap:
            reasons.append(f"hourly cap reached for {action} ({cap})")
        if recent_denials >= 25:
            reasons.append("circuit breaker: denial cluster in the last 10 minutes")
        eligible = not reasons
        if eligible:
            recent_actions[action] += 1
        else:
            recent_denials += 1
        proposals.append({"action": action, "target": target, "evidence": why,
                          "ttl_seconds": ttl or None, "eligible": eligible,
                          "reasons": reasons,
                          "already_active": (action, target) in active})
    return {
        "signals": signals,
        "proposals": proposals,
        "would_sweep": [c for c in containment if c.get("expires_at", 0) <= now],
        "notes": ["Preview only: no envelope minted, no nonce consumed, no audit "
                  "entry written, no containment applied or reversed.",
                  "Eligibility re-checks the mandate conditions read-only, with caps "
                  "and the circuit breaker simulated in proposal order. Envelope-"
                  "fresh checks (proposer signature, argument hash, nonce replay) "
                  "aren't previewed because there's no envelope yet."],
    }


# ------------------------------------------------------------------ report

def _iso(ts):
    try:
        return datetime.fromtimestamp(int(ts), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError, OSError):
        return f"ts={ts!r}"


def _counted(counter, render):
    return [render(key, n) for key, n in sorted(counter.items(), key=lambda kv: (-kv[1], str(kv[0])))]


def report(st, hours=24):
    """A plain-text period report, facts from the signed chain alone.

    The chain is verified first and the result leads the report, because
    counts drawn from a broken chain are decoration. Active containment is
    derived from action and reversal entries rather than read from
    containment.json -- the state file is what the stack consumes, but the
    chain is the record, and a report should come from the record. That
    derivation scans the whole chain, not just the period, since a block
    applied yesterday can still be active today.

    One honesty note is printed in the report itself: repeated passes
    re-record ongoing signals, so entry counts measure the record, not
    distinct incidents. Distinct sources are given alongside.
    """
    if not isinstance(hours, (int, float)) or isinstance(hours, bool) or hours <= 0:
        raise ValueError(f"hours must be positive, got {hours!r}")
    now = core.now()
    start = int(now - hours * 3600)
    entries = st.audit_entries()
    period = [e for e in entries if start <= e.get("ts", 0) <= now]
    by_type = {}
    for e in period:
        by_type.setdefault(e["type"], []).append(e)
    chain = st.verify_audit()

    out = [f"UNARTEX report -- {_iso(start)} to {_iso(now)} ({hours:g}h, UTC)",
           f"Audit chain: {chain['entries']} entries total, {len(period)} in this period; "
           + ("verifies clean." if chain["ok"] else
              "DOES NOT VERIFY: " + "; ".join(chain["problems"][:5])
              + ". Everything below is what the chain says, not what's true."),
           "Counts are chain entries. Repeated passes re-record ongoing signals, "
           "so entries measure the record, not distinct incidents.", ""]

    signals = by_type.get("signal", [])
    out.append(f"Signals: {len(signals)} entr{'y' if len(signals) == 1 else 'ies'}")
    families = Counter(e["data"].get("family", "?") for e in signals)
    for family, n in sorted(families.items()):
        mine = [e["data"] for e in signals if e["data"].get("family") == family]
        kinds = Counter(f"{d.get('kind', '?')}/{d.get('strength', '?')}" for d in mine)
        sources = sorted({str(d.get("source", "?")) for d in mine})
        out.append(f"  {family}: {n} entries, {len(sources)} distinct source(s); "
                   + ", ".join(f"{k} x{v}" for k, v in sorted(kinds.items())))
        out.append(f"    sources: {', '.join(sources[:20])}"
                   + (f", and {len(sources) - 20} more" if len(sources) > 20 else ""))
    if not signals:
        out.append("  none recorded in this period")

    proposals = by_type.get("proposal", [])
    out += ["", f"Proposals: {len(proposals)}"]
    grouped = Counter((e["data"].get("action", "?"), str(e["data"].get("target", "?")))
                      for e in proposals)
    out += _counted(grouped, lambda k, n: f"  {k[0]} {k[1]}" + (f"  x{n}" if n > 1 else "")) \
        or ["  none"]

    verdicts = by_type.get("verdict", [])
    allows = [e for e in verdicts if e["data"].get("allow")]
    denials = [e for e in verdicts if not e["data"].get("allow")]
    out += ["", f"Gate verdicts: {len(allows)} allow, {len(denials)} deny"]
    grouped = Counter((e["data"].get("action", "?"), str(e["data"].get("target", "?")))
                      for e in allows)
    out += _counted(grouped, lambda k, n: f"  ALLOW {k[0]} {k[1]}" + (f"  x{n}" if n > 1 else ""))
    grouped = Counter((e["data"].get("action", "?"), str(e["data"].get("target", "?")),
                       "; ".join(e["data"].get("reasons", [])) or "no reasons recorded")
                      for e in denials)
    out += _counted(grouped, lambda k, n: f"  DENY  {k[0]} {k[1]}: {k[2]}"
                    + (f"  x{n}" if n > 1 else ""))
    if not verdicts:
        out.append("  the gate wasn't asked anything in this period")

    actions = by_type.get("action", [])
    out += ["", f"Actions applied in this period: {len(actions)}"]
    for e in actions:
        d = e["data"]
        out.append(f"  {_iso(e['ts'])}  {d.get('action')} {d.get('target')}  "
                   f"ttl {d.get('ttl_seconds')}s, expires {_iso(d.get('expires_at', 0))}")
    if not actions:
        out.append("  none")

    # Active now, from the whole chain: the latest action per (action,
    # target) that hasn't expired and hasn't been reversed since.
    latest, reversed_at = {}, {}
    for e in entries:
        d = e.get("data", {})
        key = (d.get("action"), str(d.get("target")))
        if e["type"] == "action":
            latest[key] = e
        elif e["type"] == "reversal":
            reversed_at[key] = e["ts"]
    active = [e for key, e in latest.items()
              if e["data"].get("expires_at", 0) > now
              and reversed_at.get(key, -1) < e["ts"]]
    out += ["", f"Active containment now (derived from the whole chain): {len(active)}"]
    for e in sorted(active, key=lambda e: (str(e["data"].get("action")), str(e["data"].get("target")))):
        d = e["data"]
        out.append(f"  {d.get('action')} {d.get('target')}  applied {_iso(e['ts'])}, "
                   f"reverses itself {_iso(d.get('expires_at', 0))}")
    if not active:
        out.append("  none")

    origins = {}
    for e in by_type.get("origin", []):
        d = e["data"]
        entry = origins.setdefault(str(d.get("source", "?")), {"entries": 0, "latest": d})
        entry["entries"] += 1
        entry["latest"] = d  # chain order, so the last one seen is the latest
    out += ["", f"Origins in this period: {len(origins)} source(s)"]
    for source in sorted(origins):
        d, o = origins[source]["latest"], origins[source]["latest"].get("origin", {})
        out.append(f"  {source}: score {d.get('score')}, tier {d.get('tier')}, "
                   f"families {', '.join(d.get('families', [])) or 'none'}"
                   + (f"  ({origins[source]['entries']} entries)" if origins[source]["entries"] > 1 else ""))
        if o:
            out.append(f"    first seen {o.get('first_seen_iso', '?')} in {o.get('first_family', '?')}, "
                       f"first target {o.get('first_target', '?')}; {o.get('events', '?')} "
                       f"pre-auth events over {o.get('span_seconds', '?')}s, "
                       f"by family {o.get('events_by_family', {})}")
        if d.get("canary_touches"):
            out.append(f"    canary/honeypot touches: {len(d['canary_touches'])}")
    if not origins:
        out.append("  none recorded; origins appear when a source reaches the record score")

    other = [(t, by_type[t]) for t in ("reversal", "revocation", "mandate", "init") if by_type.get(t)]
    out += ["", "Other chain events in this period:"]
    if not other:
        out.append("  none")
    for kind, items in other:
        for e in items:
            d = e["data"]
            detail = {"reversal": f"{d.get('action')} {d.get('target')} ({d.get('reason', '?')})",
                      "revocation": f"revoked {d.get('revoked')}",
                      "mandate": f"mandate {d.get('id')}",
                      "init": f"state initialized, version {d.get('version', '?')}"}[kind]
            out.append(f"  {_iso(e['ts'])}  {kind}: {detail}")
    out += ["", "That's the chain, not an interpretation of it. What the signals mean "
                 "for this host is the operator's call, with the logs in front of them."]
    return "\n".join(out) + "\n"
