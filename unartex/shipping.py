# Copyright (C) 2026 The UNARTEX Project
# SPDX-License-Identifier: AGPL-3.0-only
"""Off-box audit evidence shipping: the chain shouldn't die with the host.

The audit chain proves what happened, but a signed file on the box that
got wiped proves it to nobody. This module ships the chain somewhere the
operator chose -- incrementally, by sequence number, with a signed
manifest on every bundle and a heartbeat even when there's nothing new,
because silence from a host and a host with nothing to report must never
look the same from the receiving end.

Rules the code below keeps, in the order it keeps them:

1. **Verify first, ship second.** A chain that fails ``verify_audit`` is
   refused outright: nothing is written, nothing is sent, no state moves.
   Shipping a broken chain as if it were evidence would launder it.
2. **State only advances on success.** Each transport remembers the last
   sequence and head it actually delivered. A failed rsync or a dead
   syslog host leaves that transport exactly where it was, and the next
   run re-ships the same range. Transports are independent; one lagging
   doesn't hold the others back or get dragged forward by them.
3. **Re-shipping is harmless.** A bundle of entries has a deterministic
   name and id derived from the host, the sequence range, and the head
   hash. Crash between writing and recording state, run again, and you
   produce the same bundle -- a directory target that already holds it
   says so instead of overwriting, which is also what an append-only
   mount needs.
4. **Divergence is refused, not repaired.** If a transport's recorded
   head no longer matches the chain at that sequence -- the chain was
   rewritten, or the state file was -- that transport stops and says why.
   Quietly resyncing would destroy exactly the evidence shipping exists
   to preserve.

Config lives under ``config['shipping']``::

    "shipping": {
      "host_id": "edge-1",            // names this host in bundles; default "local"
      "transports": [
        {"name": "vault", "type": "directory",
         "path": "/mnt/append-only/unartex"},

        {"name": "offbox", "type": "rsync",
         "destination": "audit@collector.example:/srv/unartex/",
         "ssh_options": ["-p", "2222", "-i", "/home/unartex/.ssh/audit"],
         "rsync_path": "rsync",       // optional
         "staging_dir": "/var/lib/unartex/outbox",   // optional; default <state>/shipping-outbox/<name>
         "timeout_seconds": 120},     // optional

        {"name": "siem", "type": "syslog",
         "host": "logs.example", "port": 514,
         "protocol": "tcp",           // "tcp" (default, octet-counted) or "udp"
         "facility": 16,              // optional; 16 = local0
         "timeout_seconds": 10}       // optional
      ]
    }

Any transport may carry ``"enabled": false`` to park it without losing
its place in the chain. Directory is the transport to trust most: atomic
writes, trivially append-only, and the receiver needs no daemon. Rsync
stages the same bundle file locally and pushes it over SSH with an argv
list -- no shell, ever, and destinations or SSH options that smuggle in
whitespace or a leading dash are refused before anything runs. Syslog
sends RFC 5424 messages (signed manifest, one message per entry, an end
marker) to the one host the operator configured; UDP can drop or
truncate large messages in transit, which is why TCP is the default and
why the manifest carries an entry count and hash either way.

A bundle is one JSON document: ``{"manifest": <gate-signed>, "entries":
[...]}``. The manifest names the format, kind (``entries`` or
``heartbeat``), host, sequence range, entry count, chain head, the hash
the range builds on, and a hash of the entries themselves. It also
carries the gate public key for convenience -- pin the key you expect
out of band and pass it to ``verify_bundle``, because a bundle vouching
for its own key is just a bundle talking about itself.

Shipping deliberately doesn't write to the audit chain. Auditing a
shipment would change the chain being shipped and break the idempotence
above; ``shipping.json`` in the state directory is the local record, and
a CLI that wants a chain entry can add one after shipping returns, to be
carried by the next run.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from . import core, crypto

FORMAT = "unartex-audit-bundle/1"
_SAFE = re.compile(r"[^A-Za-z0-9._-]+")
_TRANSPORT_TYPES = ("directory", "rsync", "syslog")


def _safe(name, fallback="local"):
    return _SAFE.sub("-", str(name or "")).strip("-.") or fallback


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# ------------------------------------------------------------------ bundles

def _bundle(st, host_id, entries, chain, ts):
    """entries may be empty; that's a heartbeat, not an error. The head
    and last sequence always describe the whole chain, so a receiver can
    tell 'nothing new' from 'nothing arrived' and spot a gap either way."""
    head = chain["head"]
    last_seq = chain["entries"] - 1 if chain["entries"] else -1
    kind = "entries" if entries else "heartbeat"
    identity = {"format": FORMAT, "kind": kind, "host_id": host_id,
                "from_seq": entries[0]["seq"] if entries else None,
                "to_seq": entries[-1]["seq"] if entries else None,
                "head": head}
    if not entries:
        identity["created_at"] = ts  # each heartbeat is its own fact
    payload = {
        **identity,
        "bundle_id": _sha(core.canonical(identity)),
        "created_at": ts,
        "entry_count": len(entries),
        "last_seq": last_seq,
        "prev_head": entries[0]["prev"] if entries else head,
        "entries_sha256": _sha(core.canonical(entries)),
        "gate_pub": st.pub("gate").hex(),
    }
    manifest = core._signed(st, "gate", payload)
    tag = (head or "empty")[:12]
    if entries:
        filename = (f"unartex-{_safe(host_id)}-{entries[0]['seq']:06d}-"
                    f"{entries[-1]['seq']:06d}-{tag}.json")
    else:
        filename = (f"unartex-{_safe(host_id)}-heartbeat-{last_seq:06d}-"
                    f"{tag}-{ts}.json")
    return {"manifest": manifest, "entries": entries}, filename


def verify_bundle(bundle, expected_pub=None):
    """Check a received bundle without trusting it: manifest signature,
    entries hash, contiguous sequences, chain links, and every entry's
    own hash and gate signature. Pass expected_pub (hex or bytes, pinned
    out of band) for the check to mean anything about origin."""
    problems = []
    try:
        manifest = bundle["manifest"]
        p = manifest["payload"]
        entries = bundle["entries"]
    except Exception:
        return {"ok": False, "problems": ["malformed bundle"], "manifest": None}
    pub = bytes.fromhex(expected_pub) if isinstance(expected_pub, str) else expected_pub
    if pub is None:
        try:
            pub = bytes.fromhex(p["gate_pub"])
        except Exception:
            pub = b""
        problems.append("no expected_pub pinned; signature checked against the "
                        "key inside the bundle, which proves integrity, not origin")
    elif p.get("gate_pub") != pub.hex():
        problems.append("bundle gate_pub does not match the pinned key")
    try:
        if not crypto.verify(pub, core.canonical(p), bytes.fromhex(manifest["sig"])):
            problems.append("manifest signature invalid")
    except Exception:
        problems.append("manifest signature invalid")
    if p.get("format") != FORMAT:
        problems.append(f"unknown format {p.get('format')!r}")
    if p.get("entry_count") != len(entries):
        problems.append("entry_count does not match the entries present")
    if _sha(core.canonical(entries)) != p.get("entries_sha256"):
        problems.append("entries hash mismatch")
    if entries:
        if p.get("from_seq") != entries[0]["seq"] or p.get("to_seq") != entries[-1]["seq"]:
            problems.append("sequence range does not match the entries present")
        if p.get("head") != entries[-1]["hash"]:
            problems.append("manifest head is not the last entry's hash")
        prev = p.get("prev_head")
        for i, e in enumerate(entries):
            if e["seq"] != entries[0]["seq"] + i:
                problems.append(f"entry {i}: sequence gap")
            if e["prev"] != prev:
                problems.append(f"entry {i}: broken chain link")
            body = {k: e[k] for k in ("seq", "ts", "type", "data", "prev")}
            if _sha(core.canonical(body)) != e["hash"]:
                problems.append(f"entry {i}: hash mismatch (tampered or corrupted)")
            elif not crypto.verify(pub, bytes.fromhex(e["hash"]), bytes.fromhex(e["sig"])):
                problems.append(f"entry {i}: bad signature")
            prev = e["hash"]
    elif p.get("kind") != "heartbeat":
        problems.append("empty bundle that doesn't call itself a heartbeat")
    fatal = [x for x in problems if not x.startswith("no expected_pub")]
    return {"ok": not fatal, "problems": problems, "manifest": p}


# ------------------------------------------------------------------ transports

def _write_bundle_file(directory, filename, bundle):
    """Atomic create. An existing file holding the same bundle is success
    without a rewrite (append-only targets, crash-and-retry); an existing
    file holding something else is a refusal, never an overwrite."""
    directory = Path(directory).expanduser()
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / filename
    bundle_id = bundle["manifest"]["payload"]["bundle_id"]
    if target.exists():
        try:
            existing = json.loads(target.read_text())["manifest"]["payload"]["bundle_id"]
        except Exception:
            existing = None
        if existing == bundle_id:
            return {"path": str(target), "already_present": True}
        raise ValueError(f"{target} already exists with different contents; "
                         "refusing to overwrite shipped evidence")
    tmp = directory / f".{filename}.tmp-{os.getpid()}"
    try:
        with tmp.open("w") as f:
            f.write(json.dumps(bundle, indent=2, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o644)
        tmp.replace(target)
    finally:
        if tmp.exists():
            tmp.unlink()
    return {"path": str(target), "already_present": False}


def _checked_token(value, label):
    value = str(value or "")
    if not value or value.startswith("-") or any(c.isspace() or ord(c) < 32 for c in value):
        raise ValueError(f"{label} is empty, starts with a dash, or contains "
                         f"whitespace/control characters: {value[:64]!r}")
    return value


def _rsync_argv(transport, staged_path):
    destination = _checked_token(transport.get("destination"), "rsync destination")
    options = transport.get("ssh_options") or []
    if not isinstance(options, list):
        raise ValueError("ssh_options must be a list of separate arguments")
    for o in options:
        o = str(o)
        if any(c.isspace() or ord(c) < 32 for c in o):
            raise ValueError(f"ssh option contains whitespace/control characters: {o[:64]!r}")
    ssh = " ".join(["ssh"] + [str(o) for o in options])
    timeout = int(transport.get("timeout_seconds", 120))
    # --ignore-existing mirrors the directory rule on the far end: a bundle
    # that's already there isn't rewritten. argv list, no shell anywhere.
    return [str(transport.get("rsync_path") or "rsync"),
            "--archive", "--ignore-existing", f"--timeout={timeout}",
            "-e", ssh, "--", str(staged_path), destination]


def _default_runner(argv, timeout=180):
    return subprocess.run(argv, shell=False, capture_output=True, text=True,
                          timeout=timeout)


def _run(runner, argv):
    result = runner(argv)
    if isinstance(result, int):
        return result, ""
    if isinstance(result, dict):
        return int(result.get("returncode", 1)), str(result.get("stderr", ""))[:500]
    return int(getattr(result, "returncode", 1)), str(getattr(result, "stderr", "") or "")[:500]


def _syslog_messages(transport, bundle):
    p = bundle["manifest"]["payload"]
    facility = int(transport.get("facility", 16))
    if not 0 <= facility <= 23:
        raise ValueError(f"syslog facility out of range: {facility}")
    pri = facility * 8 + 6  # info
    stamp = datetime.fromtimestamp(p["created_at"], timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")
    host = _safe(p["host_id"])

    def message(msgid, obj):
        body = json.dumps(obj, sort_keys=True, separators=(",", ":"))
        return f"<{pri}>1 {stamp} {host} unartex - {msgid} - {body}".encode()

    messages = [message("UNARTEX_MANIFEST",
                        {"type": "unartex_manifest", "manifest": bundle["manifest"]})]
    messages += [message("UNARTEX_ENTRY",
                         {"type": "unartex_entry", "bundle_id": p["bundle_id"],
                          "entry": e}) for e in bundle["entries"]]
    messages.append(message("UNARTEX_END",
                            {"type": "unartex_bundle_end", "bundle_id": p["bundle_id"],
                             "entry_count": p["entry_count"], "head": p["head"]}))
    return messages


def _default_sender(host, port, protocol, messages, timeout=10):
    """The only socket in UNARTEX, and it goes to exactly one place: the
    syslog host the operator wrote in their own config."""
    if protocol == "udp":
        family, _type, _proto, _name, address = socket.getaddrinfo(
            host, port, type=socket.SOCK_DGRAM)[0]
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            for m in messages:
                if len(m) > 65000:
                    raise ValueError("syslog message too large for one UDP datagram; "
                                     "use tcp for this transport")
                s.sendto(m, address)
    else:
        with socket.create_connection((host, port), timeout=timeout) as s:
            for m in messages:  # RFC 6587 octet counting; entries may hold anything JSON can
                s.sendall(f"{len(m)} ".encode() + m)


def _deliver(st, transport, bundle, filename, runner, sender):
    kind = transport.get("type")
    if kind == "directory":
        if not transport.get("path"):
            raise ValueError("directory transport needs a path")
        return _write_bundle_file(transport["path"], filename, bundle)
    if kind == "rsync":
        staging = transport.get("staging_dir") or (
            st.root / "shipping-outbox" / _safe(transport.get("name"), "rsync"))
        staged = _write_bundle_file(staging, filename, bundle)
        argv = _rsync_argv(transport, staged["path"])
        run = runner or (lambda a: _default_runner(
            a, timeout=int(transport.get("timeout_seconds", 120)) + 60))
        code, stderr = _run(run, argv)
        if code != 0:
            raise RuntimeError(f"rsync exited {code}" + (f": {stderr.strip()}" if stderr.strip() else ""))
        return {**staged, "argv": argv, "destination": argv[-1]}
    if kind == "syslog":
        host = _checked_token(transport.get("host"), "syslog host")
        port = int(transport.get("port", 514))
        if not 1 <= port <= 65535:
            raise ValueError(f"syslog port out of range: {port}")
        protocol = str(transport.get("protocol", "tcp")).lower()
        if protocol not in ("tcp", "udp"):
            raise ValueError(f"syslog protocol must be tcp or udp: {protocol!r}")
        messages = _syslog_messages(transport, bundle)
        send = sender or (lambda h, p, pr, m: _default_sender(
            h, p, pr, m, timeout=int(transport.get("timeout_seconds", 10))))
        send(host, port, protocol, messages)
        return {"host": host, "port": port, "protocol": protocol,
                "messages": len(messages)}
    raise ValueError(f"unknown transport type {kind!r} "
                     f"(known: {', '.join(_TRANSPORT_TYPES)})")


# ------------------------------------------------------------------ shipping

def shipping_settings(st, config=None):
    """Accept the whole config, just its shipping section, or nothing
    (read the state). Returns the section, or {} when unconfigured."""
    if config is None:
        config = st.config or {}
    if isinstance(config, dict) and isinstance(config.get("shipping"), dict):
        return config["shipping"]
    if isinstance(config, dict) and ("transports" in config or "host_id" in config):
        return config
    return {}


def ship(st, config=None, runner=None, sender=None, dry_run=False):
    """Ship every configured transport its missing range, or a heartbeat.

    runner(argv) replaces the rsync subprocess (return an int, a dict
    with returncode/stderr, or a CompletedProcess); sender(host, port,
    protocol, messages) replaces the syslog socket. Tests and operators
    with their own plumbing use both; the defaults touch only the
    destinations in the operator's config. dry_run verifies the chain
    and reports exactly what would move, writing and sending nothing.

    Returns a JSON-serialisable report. ``ok`` is False if the chain was
    refused, nothing is configured, or any enabled transport failed --
    the per-transport entries say which, and why.
    """
    section = shipping_settings(st, config)
    transports = section.get("transports") or []
    host_id = str(section.get("host_id") or "local")
    ts = core.now()
    report = {"ok": False, "dry_run": bool(dry_run), "ts": ts, "host_id": host_id,
              "transports": []}

    chain = st.verify_audit()
    report.update({"entries_total": chain["entries"], "head": chain["head"],
                   "chain_ok": chain["ok"]})
    if not chain["ok"]:
        report.update({"refused": True,
                       "reason": "audit chain verification failed; refusing to ship "
                                 "a broken chain as evidence",
                       "problems": chain["problems"]})
        return report
    if not transports:
        report["reason"] = ("no shipping transports configured "
                            "(config['shipping']['transports'] is empty)")
        return report

    entries = st.audit_entries()
    state = st._read("shipping.json", {"transports": {}}) or {"transports": {}}
    state.setdefault("transports", {})
    seen, ok = set(), True
    for transport in transports:
        if not isinstance(transport, dict):
            ok = False
            report["transports"].append({"name": None, "type": None, "ok": False,
                                         "status": "failed",
                                         "error": "transport is not an object"})
            continue
        name = str(transport.get("name") or transport.get("type") or "transport")
        result = {"name": name, "type": transport.get("type"), "ok": False}
        report["transports"].append(result)
        if name in seen:
            ok = False
            result.update({"status": "failed",
                           "error": "duplicate transport name; state is kept by name"})
            continue
        seen.add(name)
        if not transport.get("enabled", True):
            result.update({"ok": True, "status": "skipped", "entries": 0})
            continue
        prior = state["transports"].get(name) or {}
        try:
            last_seq = int(prior.get("last_seq", -1))
        except (TypeError, ValueError):
            last_seq = -2
        if (last_seq < -1 or (entries and last_seq >= len(entries))
                or (not entries and last_seq >= 0)):
            ok = False
            result.update({"status": "refused", "entries": 0,
                           "error": f"recorded last_seq {last_seq} doesn't fit a chain "
                                    f"of {len(entries)} entries; not resyncing quietly"})
            continue
        if last_seq >= 0 and prior.get("head") != entries[last_seq]["hash"]:
            ok = False
            result.update({"status": "refused", "entries": 0,
                           "error": "recorded head doesn't match the chain at "
                                    f"seq {last_seq}; the chain or shipping.json was "
                                    "rewritten, and that divergence is evidence"})
            continue
        new = entries[last_seq + 1:]
        bundle, filename = _bundle(st, host_id, new, chain, ts)
        p = bundle["manifest"]["payload"]
        result.update({"entries": len(new), "from_seq": p["from_seq"],
                       "to_seq": p["to_seq"], "head": chain["head"],
                       "bundle_id": p["bundle_id"], "bundle": filename,
                       "kind": p["kind"]})
        if dry_run:
            result.update({"ok": True, "status": "dry_run"})
            continue
        try:
            delivery = _deliver(st, transport, bundle, filename, runner, sender)
        except Exception as exc:  # one transport's failure isn't the others' problem
            ok = False
            result.update({"status": "failed", "error": f"{type(exc).__name__}: {exc}"[:500]})
            continue
        result.update({"ok": True,
                       "status": "shipped" if new else "heartbeat", **delivery})
        state["transports"][name] = {
            "last_seq": new[-1]["seq"] if new else last_seq,
            "head": chain["head"],
            "last_bundle": filename,
            "last_bundle_id": p["bundle_id"],
            "last_shipped_at": ts,
            "type": transport.get("type"),
        }
        # Record each success as it lands: a crash on transport three
        # shouldn't make transport one re-prove itself, even though it could.
        st._write("shipping.json", state)
    report["ok"] = ok
    return report
