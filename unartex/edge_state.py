# Copyright (C) 2026 The UNARTEX Project
# SPDX-License-Identifier: AGPL-3.0-only
"""Signed containment for the optional edge extension.

The Python core stays the authority. It holds the mandate, the gate key,
and the containment state; the edge (a Rust core with a thin Go binding,
in ``edge/``) holds none of those things. This module is the only bridge:
it exports the blocks and throttles the gate already allowed as a short-
lived document signed with the gate key, and the edge verifies that
signature against a gate public key the operator gave it. The edge can't
mint containment, extend it, or authorize anything of its own, because
the only containment it will apply is what a valid signature covers.

The document is deliberately small and its shape is exact::

    {"payload": {"issued_at": ..., "expires_at": ..., "mandate_id": ...,
                 "blocks": [{"target": ..., "expires_at": ...}, ...],
                 "throttles": [{"target": ..., "expires_at": ...}, ...]},
     "signer": "gate", "sig": "<hex>"}

Exactness does real work here. The gate key also signs verdicts, whose
payload has a different shape, so refusing any payload that isn't exactly
these fields, with exactly these types, is what stops one kind of signed
document being replayed as another. The signature covers
``core.canonical(payload)`` -- sorted keys, tight separators, ASCII
escapes -- and the Rust verifier reproduces those bytes itself rather
than trusting whatever formatting the file arrived in.

Three decisions are worth stating plainly, because an operator will rely
on them:

- **An expired mandate exports nothing.** ``export_edge_state`` raises
  instead of signing an already-expired tombstone. It can afford to: the
  document's expiry is the earlier of the mandate's expiry and a short
  export TTL, so any document already at the edge stops applying no
  later than the mandate does. There is no gap for a tombstone to close,
  and a gate that keeps signing after its mandate ends is a worse habit
  than a loud refusal the operator's refresh job will surface.
- **Expiry is the instant something stops, not the last instant it
  works.** A document or an entry applies only while ``expires_at > now``,
  which matches how the core publishes containment and sweeps it, and is
  a hair stricter than the gate's own mandate check. The edge never gets
  to be looser than the core.
- **Bad state doesn't fall back to stale state.** ``decide`` below is the
  reference the Rust core must match, vector for vector. A malformed
  request is refused on grammar alone, whatever the state looks like.
  A well-formed request against malformed, tampered, or expired state
  gets ``state_invalid`` -- not the last good blocklist, and not a quiet
  allow. The host chooses what ``state_invalid`` means for its traffic;
  the example host in ``edge/`` fails closed.

One trust boundary to keep in view: the exporter signs what's in the
local containment state, after checking the mandate, revocations, and
every entry's shape. It doesn't re-prove each entry against the audit
chain. Signing attests "the gate's host exported this, under this
mandate, until this time" -- which is why the exporter belongs on the
host you already trust with the gate key, and the public key is the only
thing that travels to the edge.
"""

from __future__ import annotations

import ipaddress
import json
import re

from . import core, crypto, denial

DEFAULT_TTL_SECONDS = 300
# A short TTL is the point: a leaked or stale document dies on its own in
# minutes, and revocation reaches the edge at the next refresh. An hour is
# the ceiling, not a suggestion.
MAX_TTL_SECONDS = 3600
MAX_ENTRIES = 100_000

_PAYLOAD_KEYS = {"issued_at", "expires_at", "mandate_id", "blocks", "throttles"}
_ENTRY_KEYS = {"target", "expires_at"}
_DOC_KEYS = {"payload", "signer", "sig"}
_HEX = re.compile(r"[0-9a-fA-F]+")


def _is_int(value):
    # bool is an int subclass in Python and a distinct JSON type everywhere
    # else. The Rust verifier refuses it; the reference must too.
    return isinstance(value, int) and not isinstance(value, bool)


def _parse_target(text):
    """An IP address, or None. Zone ids are refused: ``fe80::1%eth0``
    names an interface on one host, and the edge isn't that host."""
    if not isinstance(text, str) or "%" in text:
        return None
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


# ------------------------------------------------------------------ export

def export_edge_state(st, ttl_seconds=DEFAULT_TTL_SECONDS, at=None):
    """Sign the current blocks and throttles for the edge, or refuse.

    Refusal is a ``ValueError`` with the reason, never a degraded document:
    an invalid or revoked mandate, an expired mandate, or containment the
    gate couldn't have allowed (a target that isn't an address, loopback)
    all mean something's wrong on the trusted host, and papering over it
    with a partial export would hide exactly the signal the operator needs.

    What the export does quietly, because the mandate is supreme and none
    of it is news: entries already expired are left out, actions the
    current mandate doesn't authorize are left out (re-mandating without
    ``block_source`` should stop blocks applying, not crash the refresh),
    duplicates collapse to the latest expiry, targets are written in
    canonical form, and every expiry is clipped to the document's own.
    Identities and outbound freezes never appear here at all. The edge
    sees addresses, so addresses are all it gets.
    """
    at = core.now() if at is None else int(at)
    if not _is_int(ttl_seconds) or not 0 < ttl_seconds <= MAX_TTL_SECONDS:
        raise ValueError(f"export TTL must be 1..{MAX_TTL_SECONDS} seconds")

    mandate_doc = st._read("mandate.json")
    if not mandate_doc or not core._check_signed(st, mandate_doc, "commander"):
        raise ValueError("edge export refuses: mandate signature invalid")
    mandate = mandate_doc["payload"]
    rev = st._read("revocations.json", {"payload": {"revoked": []}})
    if not core._check_signed(st, rev, "commander"):
        raise ValueError("edge export refuses: revocation list signature invalid")
    if mandate.get("id") in set(rev["payload"].get("revoked", [])):
        raise ValueError("edge export refuses: mandate revoked")
    if at < int(mandate["issued_at"]):
        raise ValueError("edge export refuses: mandate not yet in force")
    if at >= int(mandate["expires_at"]):
        raise ValueError("edge export refuses: mandate expired; documents "
                         "already at the edge expire no later than it does")

    expires_at = min(int(mandate["expires_at"]), at + ttl_seconds)
    lists = {"blocks": {}, "throttles": {}}
    action_to_list = {"block_source": "blocks", "throttle_source": "throttles"}
    for entry in st._read("containment.json", {"active": []})["active"]:
        name = action_to_list.get(entry.get("action"))
        if name is None or entry["action"] not in mandate.get("actions", []):
            continue
        if not _is_int(entry.get("expires_at")):
            raise ValueError("edge export refuses: containment entry without an integer expiry")
        if entry["expires_at"] <= at:
            continue
        target = _parse_target(entry.get("target"))
        if target is None or target.is_loopback:
            raise ValueError("edge export refuses: containment target the gate "
                             f"couldn't have allowed: {entry.get('target')!r}")
        key = str(target)
        lists[name][key] = max(lists[name].get(key, 0), min(entry["expires_at"], expires_at))

    payload = {
        "issued_at": at,
        "expires_at": expires_at,
        "mandate_id": mandate["id"],
        "blocks": [{"target": t, "expires_at": lists["blocks"][t]}
                   for t in sorted(lists["blocks"])],
        "throttles": [{"target": t, "expires_at": lists["throttles"][t]}
                      for t in sorted(lists["throttles"])],
    }
    return core._signed(st, "gate", payload)


# ------------------------------------------------------------------ verify

def _malformed(doc):
    """Structural check, before any cryptography. Returns True if the
    document isn't exactly the shape, types, and bounds the exporter
    writes -- including a loopback target, which the gate refuses to
    contain, so a signed document naming one wasn't produced honestly."""
    if not isinstance(doc, dict) or set(doc) != _DOC_KEYS:
        return True
    if not isinstance(doc["signer"], str):
        return True
    sig = doc["sig"]
    if not isinstance(sig, str) or len(sig) != 128 or not _HEX.fullmatch(sig):
        return True
    p = doc["payload"]
    if not isinstance(p, dict) or set(p) != _PAYLOAD_KEYS:
        return True
    if not _is_int(p["issued_at"]) or not _is_int(p["expires_at"]):
        return True
    if not 0 <= p["issued_at"] < 2**63 or not 0 <= p["expires_at"] < 2**63:
        return True
    if p["expires_at"] <= p["issued_at"]:
        return True
    if not isinstance(p["mandate_id"], str) or not 1 <= len(p["mandate_id"]) <= 128:
        return True
    for name in ("blocks", "throttles"):
        entries = p[name]
        if not isinstance(entries, list) or len(entries) > MAX_ENTRIES:
            return True
        for e in entries:
            if not isinstance(e, dict) or set(e) != _ENTRY_KEYS:
                return True
            if not _is_int(e["expires_at"]) or not 0 <= e["expires_at"] < 2**63:
                return True
            target = _parse_target(e["target"])
            if target is None or target.is_loopback:
                return True
    return False


def verify_edge_state(doc, gate_public_key, at=None):
    """Check a document the way the edge must. ``doc`` is a dict or JSON
    text/bytes; the key is bytes or hex, and it comes from the operator,
    never from the document itself.

    Returns ``{"ok": True, "payload": ...}`` or ``{"ok": False, "reason":
    ...}`` where the reason is one of ``malformed``, ``wrong_signer``,
    ``bad_signature``, ``not_yet_valid``, ``expired`` -- checked in that
    order, so the Rust core and this reference can't disagree about which
    complaint a doubly-broken document earns. There's no clock-skew
    allowance: the exporter and the edge both need honest clocks, and a
    fudge factor here would be one more number nobody could justify.
    """
    at = core.now() if at is None else int(at)
    if isinstance(doc, (str, bytes, bytearray)):
        try:
            # UTF-8 explicitly: json.loads would also sniff UTF-16, and the
            # Rust verifier wouldn't, which is exactly the kind of quiet
            # disagreement the shared vectors exist to prevent.
            doc = json.loads(bytes(doc).decode("utf-8")
                             if isinstance(doc, (bytes, bytearray)) else doc)
        except (ValueError, UnicodeDecodeError):
            return {"ok": False, "reason": "malformed"}
    if _malformed(doc):
        return {"ok": False, "reason": "malformed"}
    if doc["signer"] != "gate":
        return {"ok": False, "reason": "wrong_signer"}
    if isinstance(gate_public_key, str):
        if len(gate_public_key) != 64 or not _HEX.fullmatch(gate_public_key):
            raise ValueError("gate public key must be 32 bytes, as bytes or 64 hex characters")
        gate_public_key = bytes.fromhex(gate_public_key)
    if not crypto.verify(gate_public_key, core.canonical(doc["payload"]),
                         bytes.fromhex(doc["sig"])):
        return {"ok": False, "reason": "bad_signature"}
    if at < doc["payload"]["issued_at"]:
        return {"ok": False, "reason": "not_yet_valid"}
    if at >= doc["payload"]["expires_at"]:
        return {"ok": False, "reason": "expired"}
    return {"ok": True, "payload": doc["payload"]}


# ------------------------------------------------------------------ decide

def decide(doc, gate_public_key, method, target, version, source, at=None,
           allowed_methods=denial.DEFAULT_METHODS, max_target=2048):
    """The reference decision. The Rust core is tested against vectors
    generated from this function, so this is where the meaning lives.

    Order is the whole design. Grammar first: a request that isn't a
    sentence in the grammar is refused on that alone, whether the state
    is perfect, expired, or absent, because answering it at all is what
    teaches a prober where the edges are. Then state: with no document
    (``doc is None``, grammar-only mode) a well-formed request is allowed,
    while a document that's malformed, tampered, or expired yields
    ``state_invalid`` rather than quietly applying or quietly dropping
    its blocks. Only valid state gets to block or throttle, blocks win
    over throttles for the same address, and each entry's own expiry is
    honored inside the document's.

    Addresses compare as addresses, not strings, so ``2001:0db8::1`` and
    ``2001:db8::1`` are one source. An IPv4-mapped IPv6 source is not
    folded into IPv4 here -- ``::ffff:203.0.113.7`` doesn't match a block
    on ``203.0.113.7`` -- because only the host knows whether its stack
    presents peers that way; the example host normalizes before asking.
    A source that isn't an address at all raises ``ValueError`` once
    grammar has passed: that's a host bug, not a decision.
    """
    at = core.now() if at is None else int(at)
    violations = denial.validate_request(method, target, version,
                                         allowed_methods=allowed_methods,
                                         max_target=max_target)
    if violations:
        return {"decision": "refuse_grammar", "violations": violations, "reason": None}
    if doc is None:
        return {"decision": "allow", "violations": [], "reason": None}
    checked = verify_edge_state(doc, gate_public_key, at=at)
    if not checked["ok"]:
        return {"decision": "state_invalid", "violations": [], "reason": checked["reason"]}
    addr = _parse_target(source)
    if addr is None:
        raise ValueError(f"source is not an IP address: {source!r}")
    payload = checked["payload"]
    for name, decision in (("blocks", "blocked"), ("throttles", "throttled")):
        if any(_parse_target(e["target"]) == addr and e["expires_at"] > at
               for e in payload[name]):
            return {"decision": decision, "violations": [], "reason": None}
    return {"decision": "allow", "violations": [], "reason": None}
