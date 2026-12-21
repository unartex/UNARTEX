# Copyright (C) 2026 The UNARTEX Project
# SPDX-License-Identifier: AGPL-3.0-only
"""Generate edge/vectors.json from the Python implementation.

This script is the reason the edge can claim one implementation instead of
three. Nobody hand-writes an expected verdict here: grammar cases run
through ``unartex.denial.validate_request`` and containment cases through
``unartex.edge_state.decide``, with documents produced by the real exporter
over a real (temporary, fixed-key) state directory. The Rust tests and the
Go binding tests then assert the same verdicts from the same file, so a
grammar rule that drifts in any language fails a test instead of becoming
a disagreement between two edges in production.

Regenerate after any deliberate grammar or state change, and review the
diff the way you'd review code, because that's what it is::

    python3 edge/tools/generate_vectors.py

The keys below are fixed test keys, published on purpose so the vectors are
reproducible. They authenticate nothing anywhere; don't reuse them.
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from unartex import core, crypto, denial, edge_state  # noqa: E402

TEST_SEEDS = {
    "commander": bytes(range(0, 32)),
    "proposer": bytes(range(32, 64)),
    "gate": bytes(range(64, 96)),
}
OTHER_GATE_SEED = bytes(range(96, 128))
AT = 1_800_000_000          # fixed clock; every case names its own "now"

DEFAULT = list(denial.DEFAULT_METHODS)


def grammar_cases():
    """(name, method, target, version, allowed_methods, max_target).

    allowed_methods None means no allowlist check, exactly as passing None
    to validate_request does; the default list is spelled out in the file
    so the other languages don't have to assume it.
    """
    cases = []

    def add(name, method="GET", target="/", version="HTTP/1.1",
            allowed=DEFAULT, max_target=2048):
        cases.append((name, method, target, version, allowed, max_target))

    # Well-formed, including the ones a blocklist would get wrong.
    add("valid_root")
    add("valid_path", target="/index.html")
    add("valid_query", method="POST", target="/api/v1/items?x=1&y=2")
    add("valid_encoded_slash_in_query", target="/search?q=a%2Fb")
    add("valid_double_encoded_in_query", target="/r?next=%252fhome")
    add("valid_backslash_in_query", target="/r?p=C:\\temp")
    add("valid_empty_segment_in_query", target="/r?u=https://example.com//x")
    add("valid_dot_segments_in_query", target="/r?p=../a/./b")
    add("valid_encoded_nul_in_query", target="/r?x=%00")
    add("valid_percent_encoded_utf8", target="/caf%C3%A9")
    add("valid_lowercase_percent", target="/caf%c3%a9")
    add("valid_encoded_dot_in_filename", target="/file%2etxt")
    add("valid_triple_dot_segment", target="/a/%2e%2e%2e/b")
    add("valid_dot_lookalikes", target="/..a/a../.../.hidden")
    add("valid_well_known", target="/.well-known/security.txt")
    add("valid_double_encoded_space", target="/a%2520b")
    add("valid_options_asterisk", method="OPTIONS", target="*")
    add("valid_http2", version="HTTP/2")
    add("valid_http3_0", version="HTTP/3.0")
    add("valid_no_version", version="")
    add("valid_empty_query", target="/?")
    add("valid_double_question", target="/a??b")
    add("valid_exactly_max_target", target="/" + "a" * 2047)
    add("valid_unreserved", method="HEAD", target="/a-b_c.d~e")
    add("valid_semicolon_segment", target="/a/..;/b")
    add("valid_custom_method", method="PROPFIND", allowed=["GET", "PROPFIND"])
    add("valid_no_allowlist", method="TRACE", allowed=None)
    add("valid_empty_allowlist_is_no_allowlist", method="TRACE", allowed=[])
    add("valid_exactly_custom_max", target="/123456789", max_target=10)
    # The grammar counts characters, not bytes, and it only knows the
    # double encodings it names. Both facts get pinned here rather than
    # fixed quietly in one language.
    add("unicode_length_counts_characters", target="/" + "é" * 10, max_target=11)
    add("triple_encoding_not_named_by_grammar", target="/a%25252fb")

    # Method and version.
    add("method_missing", method="")
    add("method_one_letter", method="G")
    add("method_lowercase", method="get")
    add("method_with_digit", method="GET1")
    add("method_eleven_letters", method="ABCDEFGHIJK")
    add("method_with_space", method="GE T")
    add("method_non_ascii", method="GÉT")
    add("method_ten_letters_not_allowed", method="ABCDEFGHIJ")
    add("method_two_letters_not_allowed", method="AB")
    add("method_trace_not_allowed", method="TRACE")
    add("method_connect_not_allowed", method="CONNECT", target="example.com:443")
    add("method_not_in_custom_allowlist", method="POST", allowed=["GET", "HEAD"])
    add("version_unknown_1_2", version="HTTP/1.2")
    add("version_unknown_4", version="HTTP/4")
    add("version_lowercase", version="http/1.1")
    add("version_trailing_space", version="HTTP/1.1 ")

    # Target shape and the early returns, where order matters most.
    add("target_missing", target="")
    add("target_missing_after_bad_method_and_version", method="get", target="",
        version="HTTP/9")
    add("target_too_long", target="/" + "a" * 2048)
    add("target_too_long_custom_max", target="/1234567890", max_target=10)
    add("target_too_long_max_zero", max_target=0)
    add("asterisk_get", target="*")
    add("asterisk_trace", method="TRACE", target="*")
    add("asterisk_options_bad_version", method="OPTIONS", target="*", version="HTTP/9")
    add("absolute_form", target="http://example.com/a")
    add("authority_form", target="example.com:443")
    add("relative_form", target="a/b")
    add("query_only", target="?x=1")
    add("double_asterisk", target="**")
    add("backslash_unc_is_absolute_form_first", target="\\\\server\\share")
    add("absolute_form_with_fragment_and_bad_percent",
        target="http://example.com/a%zz#frag")

    # Characters and percent encoding, anywhere in the target.
    add("control_space", target="/a b")
    add("control_tab", target="/a\tb")
    add("control_nul", target="/a\x00b")
    add("control_1f", target="/a\x1fb")
    add("del_is_control_and_non_ascii", target="/a\x7fb")
    add("non_ascii_letter", target="/café")
    add("non_ascii_emoji", target="/a\U0001f600b")
    add("non_ascii_80", target="/a\x80b")
    add("fragment", target="/a#frag")
    add("fragment_after_query", target="/a?x=1#y")
    add("bad_percent_at_end", target="/a%")
    add("bad_percent_one_digit", target="/a%2")
    add("bad_percent_letters", target="/a%zz")
    add("bad_percent_second_digit", target="/a%2g")
    add("bad_percent_in_query", target="/a?x=%zz")
    add("bad_percent_double_percent", target="/a%%20b")

    # Path structure. Only the path is held to these.
    add("backslash_in_path", target="/a\\b")
    add("empty_segment_root", target="//")
    add("empty_segment_middle", target="/a//b")
    add("empty_segment_trailing", target="/a//")
    add("empty_segment_before_query", target="//?x=1")
    add("encoded_nul_in_path", target="/a%00b")
    add("encoded_slash_lower", target="/a%2fb")
    add("encoded_slash_upper", target="/a%2Fb")
    add("encoded_backslash", target="/a%5Cb")
    add("double_encoded_nul", target="/a%2500b")
    add("double_encoded_dot", target="/a%252eb")
    add("double_encoded_slash", target="/a%252fb")
    add("double_encoded_backslash_upper", target="/a%255Cb")
    add("dot_segment_single", target="/a/./b")
    add("dot_segment_double", target="/a/../b")
    add("dot_segment_trailing", target="/a/.")
    add("dot_segment_encoded", target="/%2e%2e/admin")
    add("dot_segment_encoded_upper", target="/%2E/")
    add("dot_segment_mixed_left", target="/.%2e/x")
    add("dot_segment_mixed_right", target="/%2e./x")
    add("encoded_dot_bad_percent_neighbour", target="/%%2e%2e/x")
    add("encoded_dot_truncated_neighbour", target="/%2e%2/x")

    # Everything at once: the violation order is part of the contract.
    add("many_violations_in_order", method="get", version="HTTP/9",
        target="/a//..\\%2f%252e%zz b#frag")
    add("too_long_and_structural", target="/../" + "a" * 2048)
    add("control_and_non_ascii_and_fragment", target="/a b\x7fé#x")
    return cases


def build_state(root, mandate_expires=AT + 30 * 86400):
    """A real state directory with fixed keys and a fixed mandate."""
    st = core.State(root)
    (st.root / "keys").mkdir(parents=True)
    for name, seed in TEST_SEEDS.items():
        (st.root / "keys" / f"{name}.key").write_text(seed.hex() + "\n")
        (st.root / "keys" / f"{name}.pub").write_text(crypto.public_key(seed).hex() + "\n")
    mandate = {"id": "mandate-vectors01",
               "actions": ["block_source", "throttle_source"],
               "max_ttl_seconds": 3600, "default_ttl_seconds": 900,
               "caps_per_hour": {}, "issued_at": AT - 86400,
               "expires_at": mandate_expires, "components": ["correlator"]}
    st._write("mandate.json", core._signed(st, "commander", mandate))
    st._write("revocations.json", core._signed(st, "commander", {"revoked": [], "ts": AT}))
    return st


def sign_payload(payload, seed=TEST_SEEDS["gate"]):
    """Sign a payload the exporter would never write, so the verifier's
    structural checks get tested against valid signatures, not just
    against tampering."""
    return {"payload": payload, "signer": "gate",
            "sig": crypto.sign(seed, core.canonical(payload)).hex()}


def containment_cases(st, dying_st):
    st._write("containment.json", {"active": [
        {"action": "block_source", "target": "203.0.113.7", "expires_at": AT + 900},
        {"action": "block_source", "target": "198.51.100.9", "expires_at": AT + 60},
        {"action": "block_source", "target": "2001:db8::1", "expires_at": AT + 900},
        {"action": "block_source", "target": "192.0.2.50", "expires_at": AT + 900},
        {"action": "throttle_source", "target": "192.0.2.50", "expires_at": AT + 900},
        {"action": "throttle_source", "target": "203.0.113.99", "expires_at": AT + 900},
        {"action": "suspend_identity", "target": "deploy", "expires_at": AT + 900},
    ]})
    doc = edge_state.export_edge_state(st, ttl_seconds=300, at=AT)

    # A mandate with two minutes left: the export TTL asks for five, the
    # mandate wins, and the document dies exactly when the mandate does.
    dying_st._write("containment.json", {"active": [
        {"action": "block_source", "target": "203.0.113.7", "expires_at": AT + 900}]})
    dying = edge_state.export_edge_state(dying_st, ttl_seconds=300, at=AT)

    tampered_payload = copy.deepcopy(doc)
    tampered_payload["payload"]["blocks"].append(
        {"target": "192.0.2.1", "expires_at": AT + 300})
    tampered_sig = copy.deepcopy(doc)
    tampered_sig["sig"] = ("0" if doc["sig"][0] != "0" else "1") + doc["sig"][1:]
    wrong_signer = dict(doc, signer="commander")
    missing_field = copy.deepcopy(doc)
    del missing_field["payload"]["throttles"]
    extra_field = copy.deepcopy(doc)
    extra_field["payload"]["note"] = "trust me"
    base = copy.deepcopy(doc["payload"])

    def signed_variant(**changes):
        p = copy.deepcopy(base)
        p.update(changes)
        return sign_payload(p)

    cases = []

    def add(name, document=doc, document_json=None, gate_key=None, method="GET",
            target="/", version="HTTP/1.1", source="192.0.2.1", now=AT + 10,
            allowed=DEFAULT, max_target=2048):
        cases.append({
            "name": name,
            "document": document if document_json is None else None,
            "document_json": document_json,
            "gate_public_key_hex": gate_key,
            "method": method, "target": target, "version": version,
            "source": source, "now": now,
            "allowed_methods": allowed, "max_target": max_target,
        })

    add("blocked_v4", source="203.0.113.7")
    add("throttled_v4", source="203.0.113.99")
    add("allow_clean_source")
    add("block_wins_over_throttle", source="192.0.2.50")
    add("entry_just_before_its_expiry", source="198.51.100.9", now=AT + 59)
    add("entry_expired_at_its_expiry", source="198.51.100.9", now=AT + 60)
    add("blocked_v6_other_spelling", source="2001:0db8:0000:0000:0000:0000:0000:0001")
    add("v4_mapped_source_not_folded", source="::ffff:203.0.113.7")
    add("grammar_refused_even_when_blocked", source="203.0.113.7", target="/a/../b")
    add("grammar_refused_clean_source", target="/a%2fb")
    add("document_just_before_expiry", source="203.0.113.7", now=AT + 299)
    add("document_expired_stale_block_not_applied", source="203.0.113.7", now=AT + 300)
    add("mandate_capped_document_still_live", document=dying,
        source="203.0.113.7", now=AT + 119)
    add("expired_mandate_stops_applying", document=dying,
        source="203.0.113.7", now=AT + 120)
    add("not_yet_valid", now=AT - 1)
    add("tampered_payload", document=tampered_payload, source="192.0.2.1")
    add("tampered_signature", document=tampered_sig, source="203.0.113.7")
    add("wrong_gate_key", gate_key=crypto.public_key(OTHER_GATE_SEED).hex(),
        source="203.0.113.7")
    add("wrong_signer", document=wrong_signer)
    add("malformed_json", document_json='{"payload": ')
    add("malformed_not_an_object", document_json='["gate"]')
    add("malformed_missing_field", document=missing_field)
    add("malformed_extra_field", document=extra_field)
    add("malformed_signed_bad_target",
        document=signed_variant(blocks=[{"target": "not-an-address",
                                         "expires_at": AT + 300}]))
    add("malformed_signed_loopback",
        document=signed_variant(blocks=[{"target": "127.0.0.1",
                                         "expires_at": AT + 300}]))
    add("malformed_signed_zone_id",
        document=signed_variant(blocks=[{"target": "fe80::1%eth0",
                                         "expires_at": AT + 300}]))
    add("malformed_signed_float_timestamp",
        document=signed_variant(expires_at=AT + 300.0))
    add("malformed_signed_bool_timestamp", document=signed_variant(issued_at=True))
    add("malformed_signed_empty_mandate_id", document=signed_variant(mandate_id=""))
    add("malformed_signed_expiry_not_after_issue",
        document=signed_variant(expires_at=AT))
    add("malformed_signed_entry_extra_field",
        document=signed_variant(blocks=[{"target": "203.0.113.7",
                                         "expires_at": AT + 300, "rate": 5}]))
    add("malformed_short_signature", document=dict(doc, sig=doc["sig"][:64]))
    add("grammar_refused_even_when_state_invalid", document=tampered_sig,
        target="/a/../b")
    add("grammar_only_allow", document=None, source="203.0.113.7")
    add("grammar_only_refuse", document=None, target="http://example.com/")
    add("custom_grammar_with_containment", method="TRACE", allowed=None,
        source="203.0.113.99")
    # The signature covers Python's canonical JSON, ASCII escapes and all,
    # so the Rust verifier has to reproduce those bytes exactly -- quotes,
    # controls, DEL, accents, and a surrogate pair included.
    add("canonical_escaping_in_mandate_id",
        document=signed_variant(
            mandate_id='mandate-"\\\n\t\x01\x7fé\U0001f600'),
        source="203.0.113.7")
    add("uppercase_signature_hex", document=dict(doc, sig=doc["sig"].upper()),
        source="203.0.113.7")
    return cases


def main():
    with TemporaryDirectory() as tmp:
        st = build_state(Path(tmp) / "state")
        dying_st = build_state(Path(tmp) / "dying", mandate_expires=AT + 120)
        gate_key = crypto.public_key(TEST_SEEDS["gate"]).hex()

        grammar = []
        for name, method, target, version, allowed, max_target in grammar_cases():
            grammar.append({
                "name": name, "method": method, "target": target,
                "version": version, "allowed_methods": allowed,
                "max_target": max_target,
                "violations": denial.validate_request(
                    method, target, version,
                    allowed_methods=None if allowed is None else tuple(allowed),
                    max_target=max_target),
            })

        containment = []
        for case in containment_cases(st, dying_st):
            doc = case["document_json"] if case["document_json"] is not None \
                else case["document"]
            allowed = case["allowed_methods"]
            case["expected"] = edge_state.decide(
                doc, case["gate_public_key_hex"] or gate_key,
                case["method"], case["target"], case["version"], case["source"],
                at=case["now"],
                allowed_methods=None if allowed is None else tuple(allowed),
                max_target=case["max_target"])
            containment.append(case)

    vectors = {
        "version": 1,
        "generated_by": "edge/tools/generate_vectors.py, from "
                        "unartex.denial.validate_request and "
                        "unartex.edge_state (exporter included)",
        "note": "Fixed published test keys; they authenticate nothing. "
                "Regenerate with the script and review the diff.",
        "gate_public_key_hex": gate_key,
        "grammar": grammar,
        "containment": containment,
    }
    out = REPO / "edge" / "vectors.json"
    out.write_text(json.dumps(vectors, indent=2, ensure_ascii=True) + "\n")
    print(f"{out}: {len(grammar)} grammar, {len(containment)} containment")


if __name__ == "__main__":
    main()
