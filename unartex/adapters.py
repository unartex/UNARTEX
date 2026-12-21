# Copyright (C) 2026 The UNARTEX Project
# SPDX-License-Identifier: AGPL-3.0-only
"""Enforcement adapters: the hands, kept on a short and visible leash.

core.py records containment as state files and calls the firewall, mail,
and account adapters deliberate stubs. This module is the real wiring for
those three seams, and it keeps the same posture the stubs were protecting:

- Dry-run is the default. ``sync_adapters`` with ``apply=False`` runs no
  command and writes no file; it returns the exact plan (argv lists,
  scripts, file contents) so an operator can read every word first.
  Nothing touches the host until somebody passes ``apply=True``.
- The adapters consume only active containment -- entries the gate already
  allowed, minus anything expired. They re-validate every target anyway,
  because a hand that trusts its input file is one edited JSON away from
  being somebody else's hand. Loopback, networks, wildcards, and anything
  that isn't strictly an address, a username, or a sender are refused and
  reported, never escaped into a script and hoped for the best.
- Everything managed here is namespaced and reversible. The firewall
  adapters flush only their own sets and chain, never the operator's
  rules. Blocks carry native timeouts, so a block expires in the kernel
  even if UNARTEX never runs again. The account adapter records what it
  locked and unlocks only its own locks.
- No shell is ever involved. Commands are argv lists; scripts go in on
  stdin. The runner is injectable, which is how the tests prove all of
  this without root, a network, or a real firewall.

Honest limits, stated rather than implied: ``usermod -L`` locks the
password, and SSH keys still work unless your sshd or PAM says otherwise --
pair it with the deny-list your application reads, or with sshd policy you
control. The nftables throttle is an aggregate rate across throttled
sources (they're all suspects sharing one small allowance); the ipset
variant meters per source with hashlimit. These adapters are tested
against a fake runner and exact script contents, not against a live
kernel, so prove them in a lab or a VM snapshot before production, exactly
as core.py's stubs demanded.

Configuration lives under ``config["adapters"]``. Every adapter is off
unless its ``enabled`` is true; absent config means an empty plan.

    {
      "adapters": {
        "nftables": {
          "enabled": false,
          "binary": "nft",               // name or path, no whitespace
          "setup": true,                 // (re)create table/sets/chain each sync
          "hook_priority": -10,          // input hook priority, -500..500
          "throttle_rate_per_minute": 60,
          "throttle_burst": 20
        },
        "iptables": {
          "enabled": false,
          "iptables_binary": "iptables",
          "ip6tables_binary": "ip6tables",
          "ipset_binary": "ipset",
          "setup": true,                 // sets, UNARTEX chain, INPUT jump
          "throttle_rate_per_minute": 60,
          "throttle_burst": 20
        },
        "postfix": {
          "enabled": false,
          "access_path": "/etc/postfix/unartex-sender-access",  // required
          "default_domain": "example.com",  // expands bare usernames; optional
          "reject_message": "outbound sending temporarily frozen",
          "postmap": true,               // run postmap after writing
          "reload": false,               // run `postfix reload` after postmap
          "postmap_binary": "postmap",
          "postfix_binary": "postfix"
        },
        "accounts": {
          "enabled": false,
          "unix": false,                 // usermod lock/unlock; explicit opt-in
          "min_uid": 1000,               // floor is 1000 however this is set
          "usermod_binary": "usermod",
          "passwd_binary": "passwd",
          "deny_list_path": "/var/lib/myapp/unartex-deny.json"  // optional
        }
      }
    }

Wire the Postfix file in yourself, for example with
``check_sender_access hash:/etc/postfix/unartex-sender-access`` in
``smtpd_sender_restrictions`` (or the submission service's restrictions,
which is usually where an outbound freeze belongs). The adapter writes the
map; it doesn't edit main.cf behind your back.
"""

from __future__ import annotations

import ipaddress
import json
import os
import pwd
import re
import subprocess
import tempfile
from pathlib import Path

from . import core

NFT_TABLE = ("inet", "unartex")
NFT_SETS = {("block_source", 4): "block_v4", ("block_source", 6): "block_v6",
            ("throttle_source", 4): "throttle_v4", ("throttle_source", 6): "throttle_v6"}
IPSET_SETS = {("block_source", 4): "unartex-block-v4", ("block_source", 6): "unartex-block-v6",
              ("throttle_source", 4): "unartex-throttle-v4",
              ("throttle_source", 6): "unartex-throttle-v6"}
IPT_CHAIN = "UNARTEX"
ADAPTER_STATE = "adapter-state.json"
MIN_UID_FLOOR = 1000

_USERNAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,31}$")
_LOCAL = re.compile(r"^[A-Za-z0-9_%+-]+(\.[A-Za-z0-9_%+-]+)*$")  # no * or !: access-map wildcards aren't mailboxes
_DOMAIN = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                     r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
_MESSAGE = re.compile(r"^[A-Za-z0-9 .,_:()/'-]{1,120}$")
_IP_ACTIONS = ("block_source", "throttle_source")


# ------------------------------------------------------------------ runner

def default_runner(argv, input=None):
    """Run one argv list, no shell, bounded time. Returns (rc, out, err).

    A missing binary is rc 127 and a timeout is rc 124, reported as data
    rather than raised, so one absent tool doesn't abort the other
    adapters' work."""
    try:
        p = subprocess.run(list(argv), input=input, text=True,
                           capture_output=True, timeout=30, check=False)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError as e:
        return 127, "", f"binary not found: {e.filename or argv[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"timed out after 30s: {argv[0]}"
    except OSError as e:
        return 126, "", str(e)


def _run(runner, report, argv, stdin=None, purpose=""):
    rc, out, err = runner(list(argv), stdin)
    result = {"argv": list(argv), "purpose": purpose, "rc": rc,
              "stdout": (out or "")[-2000:], "stderr": (err or "")[-2000:]}
    report["results"].append(result)
    return result


def _planned(report, argv, stdin=None, purpose="", conditional=None):
    cmd = {"argv": list(argv), "stdin": stdin, "purpose": purpose}
    if conditional:
        cmd["conditional"] = conditional
    report["commands"].append(cmd)
    return cmd


def _fail(report, what, result):
    report["errors"].append(f"{what} failed (rc {result['rc']}): "
                            f"{result['stderr'].strip()[:300] or 'no stderr'}")


# -------------------------------------------------------------- validation
# The gate validated these targets once, when the evidence was fresh. The
# adapters validate them again, at the moment of use, and more strictly:
# the gate only had to be sure a target meant something, while a script
# has to be sure a target can't mean anything else.

def _ip_target(target):
    """Canonical address string, or a reason. Networks don't parse as
    addresses, which is the point: containment names one source."""
    try:
        ip = ipaddress.ip_address(target)
    except ValueError:
        return None, "not a single IP address"
    if ip.is_loopback:
        return None, "refusing to contain loopback"
    if ip.is_unspecified:
        return None, "refusing the unspecified address"
    if ip.is_multicast:
        return None, "refusing a multicast address"
    return ip, None


def _sender(target, default_domain=None):
    """A Postfix sender key: a strict address, or a bare username expanded
    with the configured domain. Wildcards and bare domains are refused --
    a freeze names an account, not a neighborhood."""
    if "@" not in target:
        if not _USERNAME.match(target):
            return None, "sender is neither an address nor a username"
        if not default_domain:
            return None, "bare username and no default_domain configured"
        target = f"{target}@{default_domain}"
    local, _, domain = target.rpartition("@")
    if not _LOCAL.match(local) or len(local) > 64:
        return None, "sender local part isn't a plain mailbox name"
    if not _DOMAIN.match(domain):
        return None, "sender domain isn't a plain domain"
    return f"{local}@{domain.lower()}", None


def _binary(options, key, default):
    value = options.get(key, default)
    if not isinstance(value, str) or not value or any(c.isspace() for c in value):
        raise ValueError(f"{key} must be a binary name or path with no whitespace")
    return value


def _bounded_int(options, key, default, lo, hi):
    value = options.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int) or not lo <= value <= hi:
        raise ValueError(f"{key} must be an integer in {lo}..{hi}")
    return value


def _normalize(raw_entries, now_ts):
    """Active, validated, deduplicated containment. Expired entries are
    counted and dropped; malformed or dangerous ones are refused by name.
    A block outranks a throttle for the same source, same as the
    correlator has it."""
    entries, refused, expired = {}, [], 0
    for raw in raw_entries if isinstance(raw_entries, list) else []:
        if not isinstance(raw, dict):
            refused.append({"action": None, "target": str(raw)[:128],
                            "reason": "containment entry isn't an object"})
            continue
        action, target, expires = raw.get("action"), raw.get("target"), raw.get("expires_at")
        shown = str(target)[:128]
        if action not in core.ACTIONS or action == "snapshot_evidence":
            if action != "snapshot_evidence":
                refused.append({"action": str(action)[:64], "target": shown,
                                "reason": "action not in the containment vocabulary"})
            continue
        if isinstance(expires, bool) or not isinstance(expires, (int, float)):
            refused.append({"action": action, "target": shown,
                            "reason": "expires_at isn't a timestamp"})
            continue
        if expires <= now_ts:
            expired += 1
            continue
        if not isinstance(target, str) or not target or len(target) > 254:
            refused.append({"action": action, "target": shown, "reason": "target isn't a name"})
            continue
        if action in _IP_ACTIONS:
            ip, why = _ip_target(target)
            if why:
                refused.append({"action": action, "target": shown, "reason": why})
                continue
            target = str(ip)
        elif action == "suspend_identity":
            if not _USERNAME.match(target):
                refused.append({"action": action, "target": shown,
                                "reason": "identity isn't a plain username"})
                continue
        elif action == "freeze_outbound":
            # Syntax only here; whether a bare username can become a sender
            # depends on the mail adapter's own configuration.
            if "@" in target:
                _, why = _sender(target)
            else:
                why = None if _USERNAME.match(target) else "sender isn't a plain username"
            if why:
                refused.append({"action": action, "target": shown, "reason": why})
                continue
        key = (action, target)
        if key not in entries or expires > entries[key]["expires_at"]:
            entries[key] = {"action": action, "target": target,
                            "expires_at": int(expires), "ttl_seconds": int(expires) - now_ts}
    blocked = {t for a, t in entries if a == "block_source"}
    active = [e for (a, t), e in entries.items()
              if not (a == "throttle_source" and t in blocked)]
    active.sort(key=lambda e: (e["action"], e["target"]))
    return {"entries": active, "refused": refused, "expired": expired}


def active_containment(st, now_ts=None):
    """Validated active containment from the state directory.

    Returns {"entries": [...], "refused": [...], "expired": n}. Each entry
    carries action, canonical target, expires_at, and ttl_seconds computed
    against ``now_ts``."""
    now_ts = core.now() if now_ts is None else int(now_ts)
    doc = st._read("containment.json", {"active": []}) or {}
    return _normalize(doc.get("active", []), now_ts)


def _ip_entries(entries, now_ts):
    """Re-validate address entries for script builders, so a caller who
    hands a script builder raw containment gets the same refusals the
    full sync would have made."""
    clean = _normalize(list(entries), now_ts)["entries"]
    grouped = {key: [] for key in NFT_SETS}
    for e in clean:
        if e["action"] in _IP_ACTIONS:
            grouped[(e["action"], ipaddress.ip_address(e["target"]).version)].append(e)
    for group in grouped.values():
        group.sort(key=lambda e: int(ipaddress.ip_address(e["target"])))
    return grouped


# ---------------------------------------------------------------- nftables

def nftables_setup_script(options=None):
    """The managed table, sets, and chain. Idempotent: the chain is flushed
    and rebuilt, the sets (and their live timeouts) are left alone."""
    options = options or {}
    priority = _bounded_int(options, "hook_priority", -10, -500, 500)
    rate = _bounded_int(options, "throttle_rate_per_minute", 60, 1, 100000)
    burst = _bounded_int(options, "throttle_burst", 20, 1, 10000)
    lines = ["# UNARTEX managed table. Everything here is ours; nothing else is touched.",
             "add table inet unartex"]
    for (action, version), name in sorted(NFT_SETS.items()):
        kind = "ipv4_addr" if version == 4 else "ipv6_addr"
        lines.append(f"add set inet unartex {name} {{ type {kind} ; flags timeout ; }}")
    lines += [f"add chain inet unartex input {{ type filter hook input priority {priority} ; policy accept ; }}",
              "flush chain inet unartex input",
              "add rule inet unartex input ip saddr @block_v4 drop",
              "add rule inet unartex input ip6 saddr @block_v6 drop",
              f"add rule inet unartex input ip saddr @throttle_v4 limit rate over {rate}/minute burst {burst} packets drop",
              f"add rule inet unartex input ip6 saddr @throttle_v6 limit rate over {rate}/minute burst {burst} packets drop"]
    return "\n".join(lines) + "\n"


def nftables_sync_script(entries, now_ts=None):
    """Flush only the managed sets, then add the validated elements with
    native timeouts. One nft transaction, so the kernel never sees a
    half-synced blocklist."""
    now_ts = core.now() if now_ts is None else int(now_ts)
    grouped = _ip_entries(entries, now_ts)
    lines = ["# UNARTEX containment sync. Managed sets only."]
    for key in sorted(NFT_SETS):
        lines.append(f"flush set inet unartex {NFT_SETS[key]}")
    for key in sorted(NFT_SETS):
        if grouped[key]:
            elements = ", ".join(f"{e['target']} timeout {e['ttl_seconds']}s"
                                 for e in grouped[key])
            lines.append(f"add element inet unartex {NFT_SETS[key]} {{ {elements} }}")
    return "\n".join(lines) + "\n"


def _sync_nftables(options, entries, now_ts, apply, runner, report):
    binary = _binary(options, "binary", "nft")
    scripts = []
    if options.get("setup", True):
        scripts.append(("nftables setup", nftables_setup_script(options)))
    scripts.append(("nftables sync", nftables_sync_script(entries, now_ts)))
    report["scripts"] = {name: text for name, text in scripts}
    for name, text in scripts:
        _planned(report, [binary, "-f", "-"], stdin=text, purpose=name)
    if not apply:
        return
    for name, text in scripts:
        result = _run(runner, report, [binary, "-f", "-"], stdin=text, purpose=name)
        if result["rc"] != 0:
            _fail(report, name, result)
            return  # no sync on top of a setup the kernel refused


# ---------------------------------------------------------- iptables/ipset

def _ipt_families(options):
    return [(4, _binary(options, "iptables_binary", "iptables"), "inet"),
            (6, _binary(options, "ip6tables_binary", "ip6tables"), "inet6")]


def ipset_setup_commands(options=None):
    """Argv lists that create the managed sets and chain, in order. The
    INPUT jump is conditional at apply time (check, then insert only if
    missing), so this list shows the check and the insert it may lead to."""
    options = options or {}
    rate = _bounded_int(options, "throttle_rate_per_minute", 60, 1, 100000)
    burst = _bounded_int(options, "throttle_burst", 20, 1, 10000)
    ipset = _binary(options, "ipset_binary", "ipset")
    commands = []
    for version, binary, family in _ipt_families(options):
        for action in _IP_ACTIONS:
            commands.append([ipset, "create", "-exist", IPSET_SETS[(action, version)],
                             "hash:ip", "family", family, "timeout", "0"])
        commands.append([binary, "-w", "-N", IPT_CHAIN])
        commands.append([binary, "-w", "-F", IPT_CHAIN])
        commands.append([binary, "-w", "-A", IPT_CHAIN, "-m", "set", "--match-set",
                         IPSET_SETS[("block_source", version)], "src", "-j", "DROP"])
        commands.append([binary, "-w", "-A", IPT_CHAIN, "-m", "set", "--match-set",
                         IPSET_SETS[("throttle_source", version)], "src",
                         "-m", "hashlimit", "--hashlimit-above", f"{rate}/min",
                         "--hashlimit-burst", str(burst), "--hashlimit-mode", "srcip",
                         "--hashlimit-name", f"unartex-v{version}", "-j", "DROP"])
        commands.append([binary, "-w", "-C", "INPUT", "-j", IPT_CHAIN])
        commands.append([binary, "-w", "-I", "INPUT", "1", "-j", IPT_CHAIN])
    return commands


def ipset_sync_script(entries, now_ts=None):
    """An ``ipset restore`` script: flush only the managed sets, add the
    validated elements with per-element timeouts."""
    now_ts = core.now() if now_ts is None else int(now_ts)
    grouped = _ip_entries(entries, now_ts)
    lines = []
    for key in sorted(IPSET_SETS):
        lines.append(f"flush {IPSET_SETS[key]}")
    for key in sorted(IPSET_SETS):
        for e in grouped[key]:
            lines.append(f"add {IPSET_SETS[key]} {e['target']} timeout {e['ttl_seconds']}")
    return "\n".join(lines) + "\n"


def _sync_iptables(options, entries, now_ts, apply, runner, report):
    ipset = _binary(options, "ipset_binary", "ipset")
    setup = ipset_setup_commands(options) if options.get("setup", True) else []
    script = ipset_sync_script(entries, now_ts)
    report["scripts"] = {"ipset sync": script}
    for argv in setup:
        conditional = None
        if "-I" in argv:
            conditional = "only if the preceding -C check found no jump"
        elif "-N" in argv:
            conditional = "failure tolerated: the chain may already exist"
        _planned(report, argv, purpose="iptables setup", conditional=conditional)
    _planned(report, [ipset, "restore", "-!"], stdin=script, purpose="ipset sync")
    if not apply:
        return
    i = 0
    while i < len(setup):
        argv = setup[i]
        if "-C" in argv:
            # Check, then insert the jump only when it's actually missing.
            # Re-inserting blindly would stack a duplicate jump per sync.
            check = _run(runner, report, argv, purpose="iptables setup (check jump)")
            if check["rc"] != 0:
                result = _run(runner, report, setup[i + 1], purpose="iptables setup (insert jump)")
                if result["rc"] != 0:
                    _fail(report, " ".join(setup[i + 1][:3]), result)
                    return
            i += 2
            continue
        result = _run(runner, report, argv, purpose="iptables setup")
        if result["rc"] != 0 and "-N" not in argv:
            _fail(report, " ".join(argv[:4]), result)
            return
        i += 1
    result = _run(runner, report, [ipset, "restore", "-!"], stdin=script, purpose="ipset sync")
    if result["rc"] != 0:
        _fail(report, "ipset restore", result)


# ----------------------------------------------------------------- postfix

def postfix_access_contents(entries, options=None, now_ts=None):
    """Sender-access map text from active outbound freezes.

    Returns (contents, refused). A freeze that can't become a plain sender
    address -- a bare username with no configured domain, say -- comes back
    in ``refused`` with its reason instead of quietly vanishing."""
    options = options or {}
    now_ts = core.now() if now_ts is None else int(now_ts)
    message = options.get("reject_message", "outbound sending temporarily frozen")
    if not isinstance(message, str) or not _MESSAGE.match(message):
        raise ValueError("reject_message must be one plain line of text")
    domain = options.get("default_domain")
    if domain is not None and not (isinstance(domain, str) and _DOMAIN.match(domain)):
        raise ValueError("default_domain isn't a plain domain")
    lines = ["# Managed by UNARTEX from active outbound freezes. Do not edit;",
             "# the next sync rewrites this file. Entries expire with containment."]
    refused, seen = [], set()
    for e in _normalize(list(entries), now_ts)["entries"]:
        if e["action"] != "freeze_outbound":
            continue
        sender, why = _sender(e["target"], domain)
        if why:
            refused.append({"action": e["action"], "target": e["target"], "reason": why})
            continue
        if sender not in seen:
            seen.add(sender)
            lines.append(f"{sender}\tREJECT {message}")
    return "\n".join(lines) + "\n", refused


def _atomic_write(path, contents, mode=0o644):
    path = Path(path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(contents)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return path


def _sync_postfix(options, entries, now_ts, apply, runner, report):
    raw_path = options.get("access_path")
    if not isinstance(raw_path, str) or not raw_path:
        raise ValueError("postfix.access_path is required")
    path = str(Path(raw_path).expanduser())
    contents, refused = postfix_access_contents(entries, options, now_ts)
    report["refused"].extend(refused)
    report["files"] = [{"path": path, "contents": contents, "written": False}]
    commands = []
    if options.get("postmap", True):
        commands.append(([_binary(options, "postmap_binary", "postmap"), path], "postmap"))
    if options.get("reload", False):
        commands.append(([_binary(options, "postfix_binary", "postfix"), "reload"],
                         "postfix reload"))
    for argv, purpose in commands:
        _planned(report, argv, purpose=purpose)
    if not apply:
        return
    _atomic_write(path, contents)
    report["files"][0]["written"] = True
    for argv, purpose in commands:
        result = _run(runner, report, argv, purpose=purpose)
        if result["rc"] != 0:
            _fail(report, purpose, result)
            return  # a reload on top of a failed postmap serves the old map


# ---------------------------------------------------------------- accounts

def app_deny_list_contents(entries, now_ts=None):
    """The generic application deny-list: JSON, because an application
    shouldn't have to guess whether a line is a comment. Check
    ``expires_at`` when you read it, so a stale file can't deny forever."""
    now_ts = core.now() if now_ts is None else int(now_ts)
    denied = [{"identity": e["target"], "expires_at": e["expires_at"]}
              for e in _normalize(list(entries), now_ts)["entries"]
              if e["action"] == "suspend_identity"]
    denied.sort(key=lambda d: d["identity"])
    return json.dumps({"generated_at": now_ts, "managed_by": "unartex",
                       "denied": denied}, indent=2, sort_keys=True) + "\n"


def _default_pwd_lookup(username):
    try:
        return pwd.getpwnam(username)
    except KeyError:
        return None


def _uid_of(record):
    if record is None:
        return None
    if isinstance(record, dict):
        uid = record.get("pw_uid", record.get("uid"))
    else:
        uid = getattr(record, "pw_uid", None)
    return uid if isinstance(uid, int) and not isinstance(uid, bool) else None


def _unix_candidates(options, entries, report, pwd_lookup):
    """Suspended identities the Unix adapter may touch. Root and system
    accounts are refused however the config is written: containment that
    can lock the operator out of their own host isn't containment."""
    min_uid = max(MIN_UID_FLOOR, _bounded_int(options, "min_uid", 1000, 0, 10 ** 9))
    allowed = {}
    for e in entries:
        if e["action"] != "suspend_identity":
            continue
        name = e["target"]
        if name == "root":
            why = "refusing to lock root"
        else:
            uid = _uid_of(pwd_lookup(name))
            if uid is None:
                why = "no such local account"
            elif uid < min_uid:
                why = f"uid {uid} is below {min_uid} (system account)"
            else:
                allowed[name] = {"uid": uid, "expires_at": e["expires_at"]}
                continue
        report["refused"].append({"action": "suspend_identity", "target": name, "reason": why})
    return allowed


def _sync_accounts(st, options, entries, now_ts, apply, runner, report, pwd_lookup):
    deny_path = options.get("deny_list_path")
    if deny_path is not None:
        if not isinstance(deny_path, str) or not deny_path:
            raise ValueError("accounts.deny_list_path must be a path")
        path = str(Path(deny_path).expanduser())
        report["files"] = [{"path": path, "contents": app_deny_list_contents(entries, now_ts),
                            "written": False}]
    state = st._read(ADAPTER_STATE, {"unix_locked": {}}) or {"unix_locked": {}}
    locked = dict(state.get("unix_locked") or {})
    report["unix_locked"] = sorted(locked)

    to_lock, to_unlock = {}, []
    if options.get("unix", False):
        usermod = _binary(options, "usermod_binary", "usermod")
        passwd = _binary(options, "passwd_binary", "passwd")
        wanted = _unix_candidates(options, entries, report, pwd_lookup)
        # Reversal covers exactly what this adapter locked and recorded.
        # An account somebody else locked stays locked; that decision
        # wasn't ours to make, so it isn't ours to unmake.
        to_unlock = sorted(name for name in locked if name not in wanted)
        to_lock = {n: v for n, v in wanted.items() if n not in locked}
        report["unix_wanted"] = sorted(wanted)
        for name in to_unlock:
            _planned(report, [usermod, "-U", name], purpose="unlock account we locked")
        for name in sorted(to_lock):
            _planned(report, [passwd, "-S", name], purpose="read prior password state")
            _planned(report, [usermod, "-L", name], purpose="lock suspended account",
                     conditional="only if the prior state is a usable password (P)")
    else:
        wanted, usermod, passwd = {}, None, None

    if not apply:
        return
    if report["files"]:
        _atomic_write(report["files"][0]["path"], report["files"][0]["contents"])
        report["files"][0]["written"] = True
    if not options.get("unix", False):
        return

    changed = False
    for name in to_unlock:
        if not _USERNAME.match(name) or name == "root":
            report["errors"].append(f"adapter state names {name!r}; refusing to touch it")
            continue
        uid = _uid_of(pwd_lookup(name))
        if uid is None or uid < MIN_UID_FLOOR:
            report["errors"].append(f"{name}: account gone or now a system uid; "
                                    "keeping the lock record for the operator")
            continue
        result = _run(runner, report, [usermod, "-U", name],
                      purpose="unlock account we locked")
        if result["rc"] == 0:
            del locked[name]
            changed = True
        else:
            _fail(report, f"unlock {name}", result)  # record stays; next sync retries
    for name in sorted(to_lock):
        status = _run(runner, report, [passwd, "-S", name],
                      purpose="read prior password state")
        fields = status["stdout"].split()
        prior = fields[1] if status["rc"] == 0 and len(fields) > 1 else None
        if prior != "P":
            # Already locked, passwordless, or unreadable. Locking it now
            # would let a later reversal claim a decision we didn't make.
            report["refused"].append({
                "action": "suspend_identity", "target": name,
                "reason": f"prior password state is {prior or 'unreadable'}, not P; "
                          "leaving it exactly as found"})
            continue
        result = _run(runner, report, [usermod, "-L", name],
                      purpose="lock suspended account")
        if result["rc"] == 0:
            locked[name] = {"uid": to_lock[name]["uid"], "prior_status": prior,
                            "locked_at": now_ts, "expires_at": to_lock[name]["expires_at"]}
            changed = True
        else:
            _fail(report, f"lock {name}", result)
    for name, info in wanted.items():
        if name in locked and locked[name].get("expires_at") != info["expires_at"]:
            locked[name]["expires_at"] = info["expires_at"]
            changed = True
    if changed:
        state["unix_locked"] = locked
        st._write(ADAPTER_STATE, state, mode=0o600)
    report["unix_locked"] = sorted(locked)


# -------------------------------------------------------------------- sync

_ADAPTERS = ("nftables", "iptables", "postfix", "accounts")


def sync_adapters(st, config, apply=False, runner=None, now_ts=None, pwd_lookup=None):
    """Plan (and, only when ``apply`` is true, perform) one adapter sync.

    ``config`` is the whole UNARTEX config dict; the schema for its
    ``adapters`` key is in this module's docstring. ``runner`` is
    ``runner(argv: list, input: str | None) -> (rc, out, err)`` and
    defaults to :func:`default_runner`. ``now_ts`` and ``pwd_lookup``
    exist so tests can be exact without touching the host.

    The report is JSON-serializable: counts, global refusals, and per
    adapter the planned commands (argv, stdin, purpose), scripts, files
    with their full contents, command results, refusals, and errors.
    An applied sync writes an ``adapter_sync`` entry to the signed audit
    chain; a dry run leaves no trace anywhere, because reading a plan
    shouldn't change the world."""
    now_ts = core.now() if now_ts is None else int(now_ts)
    runner = default_runner if runner is None else runner
    pwd_lookup = _default_pwd_lookup if pwd_lookup is None else pwd_lookup
    config = st.config if config is None else config
    configured = (config or {}).get("adapters") or {}

    containment = active_containment(st, now_ts)
    entries = containment["entries"]
    report = {
        "apply": bool(apply),
        "generated_at": now_ts,
        "active": {a: sum(1 for e in entries if e["action"] == a)
                   for a in sorted({e["action"] for e in entries})},
        "expired": containment["expired"],
        "refused": containment["refused"],
        "adapters": {},
        "ok": True,
    }
    for name in _ADAPTERS:
        options = configured.get(name)
        if not isinstance(options, dict) or not options.get("enabled"):
            continue
        sub = report["adapters"][name] = {"enabled": True, "commands": [], "scripts": {},
                                          "files": [], "results": [], "refused": [],
                                          "errors": []}
        try:
            if name == "nftables":
                _sync_nftables(options, entries, now_ts, apply, runner, sub)
            elif name == "iptables":
                _sync_iptables(options, entries, now_ts, apply, runner, sub)
            elif name == "postfix":
                _sync_postfix(options, entries, now_ts, apply, runner, sub)
            else:
                _sync_accounts(st, options, entries, now_ts, apply, runner, sub, pwd_lookup)
        except (ValueError, OSError) as e:
            sub["errors"].append(str(e))
        if sub["errors"]:
            report["ok"] = False
    unknown = sorted(set(configured) - set(_ADAPTERS))
    if unknown:
        report["unknown_adapters"] = unknown
        report["ok"] = False

    if apply:
        summary = {
            "active": report["active"], "expired": report["expired"],
            "refused": len(report["refused"]),
            "adapters": {name: {"commands_run": len(sub["results"]),
                                "nonzero": sum(1 for r in sub["results"] if r["rc"] != 0),
                                "files_written": [f["path"] for f in sub["files"]
                                                  if f["written"]],
                                "refused": len(sub["refused"]), "errors": sub["errors"]}
                         for name, sub in report["adapters"].items()},
            "ok": report["ok"],
        }
        try:
            st.audit("adapter_sync", summary)
        except Exception as e:  # an unauditable apply must say so, loudly
            report["ok"] = False
            report["audit_error"] = f"{type(e).__name__}: {e}"
    return report
