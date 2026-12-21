# Copyright (C) 2026 The UNARTEX Project
# SPDX-License-Identifier: AGPL-3.0-only
"""The workforce: watchers propose nothing, the correlator proposes,
the gate disposes, executors do only what a signed allow says.

Everything here is deterministic code. There is no model in this release, and
when one arrives it will sit where the correlator's rules sit now --
proposing envelopes the gate may refuse -- never inside the gate.

Component boundaries, as wiring rather than promises:

- Watchers read logs, files, and /proc. They hold no keys.
- The correlator turns typed signals into signed intent envelopes. It
  holds the proposer key and nothing else; it cannot act.
- The gate is a function, not an agent. It checks signatures, the
  mandate, caps, nonces, expiry, and revocation, then signs a verdict.
- Executors accept only an envelope plus a valid gate allow whose
  argument hash matches. They never read logs or untrusted text.

The first-touch layer (first_touch.py) adds pre-authentication watchers and
cross-family scoring to this same wiring. It proposes through the same
correlator, faces the same gate, and gets the same reversible executors;
earlier evidence doesn't earn a shortcut around the mandate.

Containment writes local state files (a managed blocklist,
identity suspensions, outbound freezes, evidence snapshots) that an
operator's own stack can consume. Adapters that would touch a firewall,
a mail system, or an account directory are deliberate stubs -- see
ADAPTERS below -- because shipping untested hands would be worse than
shipping honest seams.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import secrets
import time
from pathlib import Path

from . import crypto, egress, feedback, first_touch
from ._brand import VERSION

# The complete automated vocabulary. Anything not on this list isn't
# behind a higher threshold; the decoder refuses the sentence.
ACTIONS = {
    "block_source": "Add a source address to the managed blocklist, with expiry.",
    "throttle_source": "Add a source to the managed throttle list, with expiry. The middle tier: earlier evidence is thinner, so it slows before it locks out.",
    "suspend_identity": "Record an identity suspension, preserving its data.",
    "freeze_outbound": "Record an outbound-sending freeze for an account.",
    "snapshot_evidence": "Copy current evidence into the state directory.",
}

# What enforces, what only verifies, and what remains a stub. Keep this
# honest: an adapter proven as exact text is not proven against a live kernel.
ADAPTERS = {
    "firewall": "adapters.py: nftables and iptables/ipset sync of managed sets, dry-run by default, native timeouts. Proven as exact scripts with a fake runner; lab-test before production.",
    "mail": "adapters.py: Postfix sender-access map from outbound freezes. It will not edit main.cf.",
    "accounts": "adapters.py: app deny-list, plus opt-in Unix locking for uid>=1000 that unlocks only what it locked.",
    "model": "STUB: no model adapter. The correlator is deterministic rules; a model may later propose, never authorize.",
    "egress": "egress.py: /proc and flow-log watcher, off until the operator writes an allowlist. UDP without a flow log is invisible.",
    "siem": "shipping.py: signed incremental audit bundles to a directory, rsync-over-ssh, or syslog destinations the operator configured.",
    "throttle": "adapters.py: rate limits in the same managed firewall sets; state file remains the seam for other edges.",
    "honeypot_server": "NOT A STUB, A REFUSAL: UNARTEX runs no listener. Your server serves the generated uniform refusal and logs the touch.",
    "denial_enforcement": "VERIFY/GENERATE ONLY: denial.py checks configs and captured responses and generates snippets. It enforces nothing until you install a snippet or call validate_request at your own edge.",
}

DEFAULT_CONFIG = {
    "_comment": "UNARTEX config. Point the watchers at logs you own; leave a list empty to disable that watcher.",
    "http_logs": [],
    "auth_logs": [],
    "dns_logs": [],
    "mail_logs": [],
    "first_touch": dict(first_touch.DEFAULTS),
    "feedback": dict(feedback.DEFAULTS),
    "egress": {**egress.DEFAULTS, "enabled": False},
    "integrity_paths": [],
    "allowed_listen_ports": [],
    "thresholds": {
        "http_distinct_404_weak": 20,
        "http_distinct_404_strong": 60,
        "http_permission_probes_weak": 10,
        "auth_failures_weak": 10,
        "auth_failures_strong": 30,
        "correlation_window_seconds": 600,
    },
    "mandate": {
        "_comment": "What the workforce may do without waking you. Re-run init --remandate after changing this; the gate trusts the signed mandate, not this file.",
        "actions": ["block_source", "throttle_source", "suspend_identity", "freeze_outbound", "snapshot_evidence"],
        "max_ttl_seconds": 3600,
        "default_ttl_seconds": 900,
        "caps_per_hour": {"block_source": 20, "throttle_source": 60, "suspend_identity": 5, "freeze_outbound": 5, "snapshot_evidence": 20},
        "valid_days": 30,
    },
}


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def now() -> int:
    return int(time.time())


class State:
    def __init__(self, root):
        self.root = Path(root)

    # -- files ---------------------------------------------------------
    def _read(self, name, default=None):
        p = self.root / name
        return json.loads(p.read_text()) if p.exists() else default

    def _write(self, name, obj, mode=0o644):
        p = self.root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(p.suffix + ".tmp")
        tmp.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n")
        os.chmod(tmp, mode)
        tmp.replace(p)

    @property
    def config(self):
        return self._read("config.json", DEFAULT_CONFIG)

    def key(self, name) -> bytes:
        return bytes.fromhex((self.root / "keys" / f"{name}.key").read_text().strip())

    def pub(self, name) -> bytes:
        return bytes.fromhex((self.root / "keys" / f"{name}.pub").read_text().strip())

    def exists(self):
        return (self.root / "mandate.json").exists()

    # -- audit chain ---------------------------------------------------
    def audit(self, kind, data):
        path = self.root / "audit.jsonl"
        prev, seq = "0" * 64, 0
        if path.exists():
            lines = path.read_text().splitlines()
            if lines:
                last = json.loads(lines[-1])
                prev, seq = last["hash"], last["seq"] + 1
        entry = {"seq": seq, "ts": now(), "type": kind, "data": data, "prev": prev}
        entry["hash"] = _sha(canonical(entry))
        entry["sig"] = crypto.sign(self.key("gate"), bytes.fromhex(entry["hash"])).hex()
        with path.open("a") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry

    def audit_entries(self):
        p = self.root / "audit.jsonl"
        return [json.loads(x) for x in p.read_text().splitlines() if x.strip()] if p.exists() else []

    def verify_audit(self):
        """Offline verification: chain links, hashes, and gate signatures."""
        prev, problems = "0" * 64, []
        entries = self.audit_entries()
        for i, e in enumerate(entries):
            body = {k: e[k] for k in ("seq", "ts", "type", "data", "prev")}
            if e["seq"] != i:
                problems.append(f"entry {i}: sequence {e['seq']}")
            if e["prev"] != prev:
                problems.append(f"entry {i}: broken chain link")
            if _sha(canonical(body)) != e["hash"]:
                problems.append(f"entry {i}: hash mismatch (tampered or corrupted)")
            elif not crypto.verify(self.pub("gate"), bytes.fromhex(e["hash"]), bytes.fromhex(e["sig"])):
                problems.append(f"entry {i}: bad signature")
            prev = e["hash"]
        return {"entries": len(entries), "ok": not problems, "problems": problems,
                "head": prev if entries else None}


# ---------------------------------------------------------------- setup

def init_state(root, force=False):
    st = State(root)
    if st.exists() and not force:
        raise SystemExit(f"{root} already initialized (use --force to start over, which destroys its keys)")
    (st.root / "keys").mkdir(parents=True, exist_ok=True)
    if not (st.root / "config.json").exists() or force:
        st._write("config.json", DEFAULT_CONFIG)
    for name in ("commander", "proposer", "gate"):
        seed = crypto.generate_seed()
        k = st.root / "keys" / f"{name}.key"
        k.write_text(seed.hex() + "\n"); os.chmod(k, 0o600)
        (st.root / "keys" / f"{name}.pub").write_text(crypto.public_key(seed).hex() + "\n")
    issue_mandate(st)
    st._write("revocations.json", _signed(st, "commander", {"revoked": [], "ts": now()}))
    st._write("nonces.json", {"used": []})
    st._write("containment.json", {"active": []})
    (st.root / "audit.jsonl").write_text("")
    st.audit("init", {"version": VERSION, "note": "state initialized; commander key custody is the operator's"})
    return st


def _signed(st, signer, payload):
    return {"payload": payload, "signer": signer,
            "sig": crypto.sign(st.key(signer), canonical(payload)).hex()}


def _check_signed(st, doc, signer):
    try:
        return crypto.verify(st.pub(signer), canonical(doc["payload"]), bytes.fromhex(doc["sig"]))
    except Exception:
        return False


def issue_mandate(st):
    m = st.config["mandate"]
    payload = {
        "id": "mandate-" + secrets.token_hex(6),
        "actions": [a for a in m["actions"] if a in ACTIONS],
        "max_ttl_seconds": int(m["max_ttl_seconds"]),
        "default_ttl_seconds": int(m["default_ttl_seconds"]),
        "caps_per_hour": {k: int(v) for k, v in m["caps_per_hour"].items()},
        "issued_at": now(),
        "expires_at": now() + int(m["valid_days"]) * 86400,
        "components": ["correlator"],
    }
    st._write("mandate.json", _signed(st, "commander", payload))
    return payload


def record_baseline(st):
    files = {}
    for raw in st.config.get("integrity_paths", []):
        p = Path(raw).expanduser()
        targets = sorted(x for x in p.rglob("*") if x.is_file()) if p.is_dir() else [p]
        for t in targets:
            if t.is_file():
                files[str(t)] = _sha(t.read_bytes())
    st._write("baseline.json", {"ts": now(), "files": files})
    return files


# ---------------------------------------------------------------- watchers
# Read-only. Attacker-controlled strings (paths, usernames) are counted
# and truncated, never passed along as instructions to anything.

_HTTP = re.compile(r'^(\S+) \S+ \S+ \[[^\]]+\] "(\S+) ([^" ]+)[^"]*" (\d{3})')
_AUTH_FAIL = re.compile(r"(?:Failed password|Invalid user|authentication failure).*?\bfrom\s+(\S+)")
_AUTH_OK = re.compile(r"Accepted \S+ for (\S+) from (\S+)")


def _signal(family, kind, strength, source, detail):
    return {"family": family, "kind": kind, "strength": strength,
            "source": str(source)[:64], "detail": detail, "ts": now()}


def watch_http(st):
    th, out = st.config["thresholds"], []
    by_ip = {}
    for raw in st.config.get("http_logs", []):
        p = Path(raw).expanduser()
        if not p.exists():
            out.append(_signal("http", "log_missing", "unproven", raw, {"path": str(raw)[:200]})); continue
        for line in p.read_text(errors="replace").splitlines():
            m = _HTTP.match(line)
            if not m:
                continue
            ip, _method, path, status = m.groups()
            d = by_ip.setdefault(ip, {"paths404": set(), "probes": 0, "total": 0})
            d["total"] += 1
            if status == "404":
                d["paths404"].add(path[:200])
            if status in ("401", "403"):
                d["probes"] += 1
    for ip, d in sorted(by_ip.items()):
        n = len(d["paths404"])
        if n >= th["http_distinct_404_strong"]:
            out.append(_signal("http", "enumeration_flood", "strong", ip, {"distinct_404_paths": n, "requests": d["total"]}))
        elif n >= th["http_distinct_404_weak"]:
            out.append(_signal("http", "enumeration", "weak", ip, {"distinct_404_paths": n, "requests": d["total"]}))
        if d["probes"] >= th["http_permission_probes_weak"]:
            out.append(_signal("http", "permission_probes", "weak", ip, {"probes": d["probes"]}))
    return out


def watch_auth(st):
    th, out = st.config["thresholds"], []
    fails, accepted = {}, []
    for raw in st.config.get("auth_logs", []):
        p = Path(raw).expanduser()
        if not p.exists():
            out.append(_signal("identity", "log_missing", "unproven", raw, {"path": str(raw)[:200]})); continue
        for line in p.read_text(errors="replace").splitlines():
            ok = _AUTH_OK.search(line)
            if ok:
                accepted.append((ok.group(1)[:64], ok.group(2))); continue
            m = _AUTH_FAIL.search(line)
            if m and m.group(1):
                fails[m.group(1)] = fails.get(m.group(1), 0) + 1
    for ip, n in sorted(fails.items()):
        if n >= th["auth_failures_strong"]:
            out.append(_signal("identity", "credential_failure_burst", "strong", ip, {"failures": n}))
        elif n >= th["auth_failures_weak"]:
            out.append(_signal("identity", "credential_failures", "weak", ip, {"failures": n}))
    for user, ip in accepted:
        if fails.get(ip, 0) >= 5:
            out.append(_signal("identity", "success_after_failures", "strong", ip,
                               {"user": user, "failures_before": fails[ip]}))
    return out


def watch_integrity(st):
    base = st._read("baseline.json")
    if not st.config.get("integrity_paths"):
        return []
    if not base:
        return [_signal("host", "no_baseline", "unproven", "local", {"note": "run baseline first"})]
    out = []
    for path, digest in sorted(base["files"].items()):
        p = Path(path)
        if not p.exists():
            out.append(_signal("host", "file_missing", "weak", "local", {"path": path[:200]}))
        elif _sha(p.read_bytes()) != digest:
            out.append(_signal("host", "file_changed", "strong", "local", {"path": path[:200]}))
    return out


def watch_listeners(st, proc_root="/proc"):
    allowed = st.config.get("allowed_listen_ports", [])
    if not allowed:
        return []
    ports = set()
    for name in ("net/tcp", "net/tcp6"):
        p = Path(proc_root) / name
        if not p.exists():
            continue
        for line in p.read_text().splitlines()[1:]:
            f = line.split()
            if len(f) > 3 and f[3] == "0A":  # LISTEN
                ports.add(int(f[1].rsplit(":", 1)[1], 16))
    return [_signal("host", "unregistered_listener", "weak", "local", {"port": p})
            for p in sorted(ports - set(allowed))]


WATCHERS = [watch_http, watch_auth, watch_integrity, watch_listeners]
# Kept as its own list so the demo and the tests can run v0.1's watchers
# alone and show, with numbers, what they would have missed.
FIRST_TOUCH_WATCHERS = [first_touch.watch_first_touch]
# Egress stays quiet until the operator enables an allowlist; feedback
# reads the same logs as first touch and looks for chaining.
CONTEXT_WATCHERS = [egress.watch_egress, feedback.watch_feedback]


def run_watchers(st):
    signals = []
    for w in WATCHERS + FIRST_TOUCH_WATCHERS + CONTEXT_WATCHERS:
        signals.extend(w(st))
    return signals


# ---------------------------------------------------------------- correlator

def correlate(st, signals):
    """Deterministic rules. Strong alone proposes; two weak signals from
    different families about one source propose together. Unproven never
    rounds up to anything."""
    proposals, seen = [], set()

    def propose(action, target, why):
        if (action, target) not in seen:
            seen.add((action, target)); proposals.append((action, target, why))

    for s in signals:
        if s["family"] == "first_touch":
            # The points already joined weak evidence across families, timing,
            # and shared targets, so the tier is the proposal. "record" means
            # the chain keeps it and nobody's traffic changes.
            tier = s["detail"].get("tier")
            if tier == "block" and _is_ip(s["source"]):
                propose("block_source", s["source"], [s])
            elif tier == "throttle" and _is_ip(s["source"]):
                propose("throttle_source", s["source"], [s])
            continue
        if s["strength"] != "strong":
            continue
        if s["family"] == "feedback" and s["kind"] in ("probe_then_credential_use", "canary_credential_use"):
            user = s["detail"].get("user") or s["detail"].get("identity")
            if user:
                propose("suspend_identity", user, [s])
            if _is_ip(s["source"]):
                propose("block_source", s["source"], [s])
            continue
        if s["family"] == "feedback" and _is_ip(s["source"]):
            propose("block_source", s["source"], [s]); continue
        if s["family"] == "egress":
            # Egress is our own host talking out. Preserve evidence; freezing
            # a named account is for mail abuse, and blocking ourselves helps nobody.
            propose("snapshot_evidence", "local", [s]); continue
        if s["kind"] == "success_after_failures":
            propose("suspend_identity", s["detail"]["user"], [s])
            propose("block_source", s["source"], [s])
        elif s["family"] in ("http", "identity") and _is_ip(s["source"]):
            propose("block_source", s["source"], [s])
        else:
            propose("snapshot_evidence", "local", [s])
    weak = {}
    for s in signals:
        if s["strength"] == "weak" and s["family"] != "first_touch":
            weak.setdefault(s["source"], []).append(s)
    for source, group in weak.items():
        if len({g["family"] for g in group}) >= 2:
            if _is_ip(source):
                propose("block_source", source, group)
            else:
                propose("snapshot_evidence", "local", group)
    blocked = {t for a, t, _w in proposals if a == "block_source"}
    return [p for p in proposals if not (p[0] == "throttle_source" and p[1] in blocked)]


def _is_ip(x):
    try:
        ipaddress.ip_address(x); return True
    except ValueError:
        return False


def make_envelope(st, action, target, why, ttl=None):
    mandate = st._read("mandate.json")["payload"]
    args = {"action": action, "target": target,
            "ttl_seconds": int(ttl or mandate["default_ttl_seconds"])}
    payload = {
        "component": "correlator", "mandate_id": mandate["id"], "args": args,
        "args_hash": _sha(canonical(args)), "nonce": secrets.token_hex(16),
        "idempotency_key": _sha(canonical({**args, "window": now() // 600})),
        "issued_at": now(), "expires_at": now() + 120,
        "evidence": [{"family": w["family"], "kind": w["kind"], "strength": w["strength"],
                      "source": w["source"], "detail": w["detail"]} for w in why],
    }
    return _signed(st, "proposer", payload)


# ---------------------------------------------------------------- gate

def gate(st, envelope):
    """The deterministic policy gate. Code, not an agent; it reads no prose."""
    reasons = []
    try:
        p = envelope["payload"]; args = p["args"]
    except Exception:
        return _verdict(st, {}, False, ["malformed envelope"])
    mandate_doc = st._read("mandate.json", {})
    mandate = mandate_doc.get("payload", {})
    rev = st._read("revocations.json", {"payload": {"revoked": []}})

    if not _check_signed(st, envelope, "proposer"):
        reasons.append("bad proposer signature")
    if not _check_signed(st, mandate_doc, "commander"):
        reasons.append("mandate signature invalid")
    if not _check_signed(st, rev, "commander"):
        reasons.append("revocation list signature invalid")
    revoked = set(rev["payload"].get("revoked", []))
    if p.get("component") in revoked or p.get("mandate_id") in revoked or mandate.get("id") in revoked:
        reasons.append("component or mandate revoked")
    if p.get("mandate_id") != mandate.get("id"):
        reasons.append("envelope names a different mandate")
    if p.get("component") not in mandate.get("components", []):
        reasons.append("component not in mandate")
    if now() > mandate.get("expires_at", 0):
        reasons.append("mandate expired")
    if now() > p.get("expires_at", 0):
        reasons.append("envelope expired")
    action = args.get("action")
    if action not in ACTIONS:
        reasons.append(f"action not in the enumerated vocabulary: {action!r}")
    elif action not in mandate.get("actions", []):
        reasons.append("action not preauthorized by the mandate")
    if _sha(canonical(args)) != p.get("args_hash"):
        reasons.append("argument hash mismatch")
    if int(args.get("ttl_seconds", 0)) > int(mandate.get("max_ttl_seconds", 0)) or int(args.get("ttl_seconds", 0)) <= 0:
        reasons.append("TTL outside mandate")
    nonces = st._read("nonces.json", {"used": []})
    if p.get("nonce") in nonces["used"]:
        reasons.append("nonce already used (replay)")
    if action in ("block_source", "throttle_source"):
        target = args.get("target", "")
        if not _is_ip(target):
            reasons.append("containment target is not an address")
        elif ipaddress.ip_address(target).is_loopback:
            reasons.append("refusing to contain loopback")
    cap = mandate.get("caps_per_hour", {}).get(action)
    if cap is not None:
        recent = [e for e in st.audit_entries()
                  if e["type"] == "action" and e["data"].get("action") == action
                  and e["ts"] > now() - 3600]
        if len(recent) >= cap:
            reasons.append(f"hourly cap reached for {action} ({cap})")
    # Circuit breaker: a proposer collecting denials gets stopped, not trusted.
    denials = [e for e in st.audit_entries() if e["type"] == "verdict"
               and not e["data"].get("allow") and e["ts"] > now() - 600]
    if len(denials) >= 25:
        reasons.append("circuit breaker: denial cluster in the last 10 minutes")

    allow = not reasons
    if allow:
        nonces["used"] = (nonces["used"] + [p["nonce"]])[-10000:]
        st._write("nonces.json", nonces)
    return _verdict(st, p, allow, reasons)


def _verdict(st, payload, allow, reasons):
    v = {"allow": allow, "reasons": reasons, "ts": now(),
         "nonce": payload.get("nonce"), "args_hash": payload.get("args_hash"),
         "action": (payload.get("args") or {}).get("action"),
         "target": (payload.get("args") or {}).get("target")}
    doc = _signed(st, "gate", v)
    st.audit("verdict", v)
    return doc


# ---------------------------------------------------------------- executors

def execute(st, envelope, verdict):
    """Narrow hands. Verifies the gate's signature and the argument hash
    before doing anything, and does only the enumerated thing."""
    if not _check_signed(st, verdict, "gate"):
        raise ValueError("executor refuses: verdict signature invalid")
    v, p = verdict["payload"], envelope["payload"]
    if not v["allow"]:
        raise ValueError("executor refuses: gate denied this envelope")
    if v["args_hash"] != p["args_hash"] or _sha(canonical(p["args"])) != p["args_hash"]:
        raise ValueError("executor refuses: arguments don't match what the gate allowed")
    args = p["args"]
    action, target, ttl = args["action"], args["target"], int(args["ttl_seconds"])
    record = {"action": action, "target": target, "applied_at": now(),
              "expires_at": now() + ttl, "idempotency_key": p["idempotency_key"],
              "evidence": p.get("evidence", [])}
    containment = st._read("containment.json", {"active": []})
    containment["active"] = [c for c in containment["active"]
                             if not (c["action"] == action and c["target"] == target)]
    if action == "snapshot_evidence":
        snap = st.root / "evidence" / time.strftime("%Y%m%dT%H%M%S", time.gmtime())
        snap.mkdir(parents=True, exist_ok=True)
        (snap / "snapshot.json").write_text(json.dumps(
            {"ts": now(), "evidence": p.get("evidence", []),
             "audit_head": st.verify_audit()["head"],
             "note": "state snapshot; log copies are the operator's retention job for now"},
            indent=2, sort_keys=True))
        record["snapshot"] = str(snap)
    containment["active"].append(record)
    st._write("containment.json", containment)
    _publish_state_files(st)
    st.audit("action", {"action": action, "target": target, "ttl_seconds": ttl,
                        "expires_at": record["expires_at"]})
    return record


def _publish_state_files(st):
    """The files an operator's stack consumes. This is the enforcement seam."""
    active = [c for c in st._read("containment.json", {"active": []})["active"]
              if c["expires_at"] > now()]
    for name, action in (("blocklist.json", "block_source"),
                         ("throttles.json", "throttle_source"),
                         ("suspensions.json", "suspend_identity"),
                         ("outbound-freezes.json", "freeze_outbound")):
        st._write(name, {"generated_at": now(), "entries": [
            {"target": c["target"], "expires_at": c["expires_at"]}
            for c in active if c["action"] == action]})


def sweep(st):
    """Reverse expired containment. Blocks expire because addresses get
    reassigned and yesterday's attacker is tomorrow's customer."""
    containment = st._read("containment.json", {"active": []})
    expired = [c for c in containment["active"] if c["expires_at"] <= now()]
    containment["active"] = [c for c in containment["active"] if c["expires_at"] > now()]
    st._write("containment.json", containment)
    _publish_state_files(st)
    for c in expired:
        st.audit("reversal", {"action": c["action"], "target": c["target"], "reason": "ttl expired"})
    return expired


def revoke(st, name):
    rev = st._read("revocations.json", {"payload": {"revoked": []}})
    revoked = sorted(set(rev["payload"]["revoked"]) | {name})
    st._write("revocations.json", _signed(st, "commander", {"revoked": revoked, "ts": now()}))
    st.audit("revocation", {"revoked": name})
    return revoked


def run_once(st):
    sweep(st)
    signals = run_watchers(st)
    for s in signals:
        st.audit("signal", s)
        if s["family"] == "first_touch":
            # Evidence of origin gets its own chain entry, so `unartex origin`
            # can answer where it started from the signed record alone, long
            # after the logs that showed it have rotated away.
            st.audit("origin", {"source": s["source"], "score": s["detail"]["score"],
                                "tier": s["detail"]["tier"],
                                "families": s["detail"]["families"],
                                "contributions": s["detail"]["contributions"],
                                "canary_touches": s["detail"]["canary_touches"],
                                "origin": s["detail"]["origin"]})
    results = []
    for action, target, why in correlate(st, signals):
        env = make_envelope(st, action, target, why)
        st.audit("proposal", {"action": action, "target": target,
                              "evidence_kinds": [w["kind"] for w in why]})
        verdict = gate(st, env)
        if verdict["payload"]["allow"]:
            results.append({"action": action, "target": target, "allow": True,
                            "record": execute(st, env, verdict)})
        else:
            results.append({"action": action, "target": target, "allow": False,
                            "reasons": verdict["payload"]["reasons"]})
    return {"signals": signals, "results": results}
