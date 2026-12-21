# Copyright (C) 2026 The UNARTEX Project
# SPDX-License-Identifier: AGPL-3.0-only
"""The signed edge export, and the vectors that bind three languages to it.

Two kinds of claim live here. The export tests say what the trusted host
will and won't sign. The vector tests say edge/vectors.json still matches
this Python implementation exactly -- which matters because the Rust core
and the Go binding assert the same file, so the file is only proof of one
implementation while this end of it keeps passing.
"""

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from unartex import core, crypto, denial, edge_state

REPO = Path(__file__).resolve().parent.parent
AT = 1_800_000_000


def allowed(case):
    return None if case["allowed_methods"] is None else tuple(case["allowed_methods"])


class VectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = json.loads((REPO / "edge" / "vectors.json").read_text())

    def test_grammar_vectors_match_python(self):
        self.assertGreaterEqual(len(self.vectors["grammar"]), 100)
        for case in self.vectors["grammar"]:
            with self.subTest(case=case["name"]):
                self.assertEqual(
                    denial.validate_request(case["method"], case["target"],
                                            case["version"],
                                            allowed_methods=allowed(case),
                                            max_target=case["max_target"]),
                    case["violations"])

    def test_containment_vectors_match_python(self):
        self.assertGreaterEqual(len(self.vectors["containment"]), 30)
        for case in self.vectors["containment"]:
            with self.subTest(case=case["name"]):
                doc = case["document_json"] if case["document_json"] is not None \
                    else case["document"]
                self.assertEqual(
                    edge_state.decide(
                        doc,
                        case["gate_public_key_hex"] or self.vectors["gate_public_key_hex"],
                        case["method"], case["target"], case["version"],
                        case["source"], at=case["now"],
                        allowed_methods=allowed(case),
                        max_target=case["max_target"]),
                    case["expected"])

    def test_vectors_cover_every_violation_and_decision(self):
        # A vector file that quietly lost a rule would still pass the tests
        # above, in every language. This is the test that notices.
        violations = {v for c in self.vectors["grammar"] for v in c["violations"]}
        self.assertEqual(violations, {
            "method_not_a_token", "method_not_allowed", "version_unknown",
            "target_missing", "target_too_long", "control_character",
            "non_ascii_unencoded", "fragment_in_request",
            "bad_percent_encoding", "asterisk_form",
            "absolute_or_authority_form", "backslash_in_path",
            "empty_path_segment", "encoded_structure_in_path",
            "double_encoding_in_path", "dot_segment"})
        decisions = {c["expected"]["decision"] for c in self.vectors["containment"]}
        self.assertEqual(decisions, {"allow", "refuse_grammar", "blocked",
                                     "throttled", "state_invalid"})
        reasons = {c["expected"]["reason"] for c in self.vectors["containment"]}
        self.assertTrue({"malformed", "wrong_signer", "bad_signature",
                         "not_yet_valid", "expired"} <= reasons)


class ExportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.st = core.init_state(Path(self.tmp.name) / "state")
        mandate = self.st._read("mandate.json")["payload"]
        mandate.update(issued_at=AT - 86400, expires_at=AT + 30 * 86400)
        self.st._write("mandate.json", core._signed(self.st, "commander", mandate))
        self.mandate = mandate
        self.contain([
            ("block_source", "203.0.113.7", AT + 900),
            ("throttle_source", "203.0.113.99", AT + 900),
        ])

    def tearDown(self):
        self.tmp.cleanup()

    def contain(self, entries):
        self.st._write("containment.json", {"active": [
            {"action": a, "target": t, "expires_at": e} for a, t, e in entries]})

    def remandate(self, **changes):
        self.mandate.update(changes)
        self.st._write("mandate.json",
                       core._signed(self.st, "commander", self.mandate))

    def export(self, **kw):
        return edge_state.export_edge_state(self.st, at=AT, **kw)

    def test_document_shape_signature_and_round_trip(self):
        doc = self.export()
        self.assertEqual(set(doc), {"payload", "signer", "sig"})
        self.assertEqual(doc["signer"], "gate")
        self.assertEqual(set(doc["payload"]),
                         {"issued_at", "expires_at", "mandate_id", "blocks", "throttles"})
        self.assertEqual(doc["payload"]["mandate_id"], self.mandate["id"])
        self.assertEqual(doc["payload"]["expires_at"], AT + 300)
        self.assertTrue(crypto.verify(self.st.pub("gate"),
                                      core.canonical(doc["payload"]),
                                      bytes.fromhex(doc["sig"])))
        checked = edge_state.verify_edge_state(doc, self.st.pub("gate").hex(), at=AT)
        self.assertTrue(checked["ok"])
        # JSON text verifies the same as the dict, whatever the formatting.
        self.assertTrue(edge_state.verify_edge_state(
            json.dumps(doc, indent=4), self.st.pub("gate"), at=AT)["ok"])

    def test_expiry_is_the_earlier_of_mandate_and_ttl(self):
        self.remandate(expires_at=AT + 120)
        doc = self.export(ttl_seconds=300)
        self.assertEqual(doc["payload"]["expires_at"], AT + 120)
        self.assertTrue(all(e["expires_at"] <= AT + 120
                            for e in doc["payload"]["blocks"]))

    def test_expired_mandate_exports_nothing(self):
        # The choice documented in edge_state: refuse loudly, because any
        # document already at the edge expires no later than the mandate.
        self.remandate(expires_at=AT)
        with self.assertRaisesRegex(ValueError, "mandate expired"):
            self.export()

    def test_revoked_or_tampered_mandate_exports_nothing(self):
        core.revoke(self.st, self.mandate["id"])
        with self.assertRaisesRegex(ValueError, "revoked"):
            self.export()

    def test_tampered_mandate_signature(self):
        doc = self.st._read("mandate.json")
        doc["payload"]["expires_at"] += 10**7
        self.st._write("mandate.json", doc)
        with self.assertRaisesRegex(ValueError, "mandate signature"):
            self.export()

    def test_ttl_bounds(self):
        for ttl in (0, -5, 3601, True, "300"):
            with self.assertRaises(ValueError):
                self.export(ttl_seconds=ttl)

    def test_only_addresses_travel_and_expired_entries_stay_home(self):
        self.contain([
            ("block_source", "203.0.113.7", AT + 900),
            ("block_source", "198.51.100.9", AT),            # expired exactly now
            ("suspend_identity", "deploy", AT + 900),
            ("freeze_outbound", "deploy", AT + 900),
            ("snapshot_evidence", "local", AT + 900),
        ])
        doc = self.export()
        self.assertEqual([e["target"] for e in doc["payload"]["blocks"]],
                         ["203.0.113.7"])
        self.assertEqual(doc["payload"]["throttles"], [])
        self.assertNotIn("deploy", json.dumps(doc))

    def test_unauthorized_action_stops_applying(self):
        self.remandate(actions=["throttle_source"])
        doc = self.export()
        self.assertEqual(doc["payload"]["blocks"], [])
        self.assertEqual(len(doc["payload"]["throttles"]), 1)

    def test_duplicates_collapse_and_targets_canonicalize(self):
        self.contain([
            ("block_source", "2001:0db8::1", AT + 100),
            ("block_source", "2001:db8:0:0::1", AT + 200),
        ])
        doc = self.export()
        self.assertEqual(doc["payload"]["blocks"],
                         [{"target": "2001:db8::1", "expires_at": AT + 200}])

    def test_containment_the_gate_couldnt_allow_refuses_the_export(self):
        for target in ("127.0.0.1", "::1", "not-an-address", "fe80::1%eth0"):
            self.contain([("block_source", target, AT + 900)])
            with self.assertRaisesRegex(ValueError, "couldn't have allowed"):
                self.export()

    def test_verify_reasons(self):
        doc = self.export()
        key = self.st.pub("gate")
        self.assertEqual(edge_state.verify_edge_state(doc, key, at=AT + 300)["reason"],
                         "expired")
        self.assertEqual(edge_state.verify_edge_state(doc, key, at=AT - 1)["reason"],
                         "not_yet_valid")
        self.assertEqual(edge_state.verify_edge_state(b"\xff\xfe", key, at=AT)["reason"],
                         "malformed")
        tampered = json.loads(json.dumps(doc))
        tampered["payload"]["blocks"] = []
        self.assertEqual(edge_state.verify_edge_state(tampered, key, at=AT)["reason"],
                         "bad_signature")
        with self.assertRaises(ValueError):
            edge_state.verify_edge_state(doc, "zz", at=AT)

    def test_decide_source_must_be_an_address(self):
        doc = self.export()
        with self.assertRaises(ValueError):
            edge_state.decide(doc, self.st.pub("gate"), "GET", "/", "HTTP/1.1",
                              "some-hostname", at=AT)
        # Grammar still wins: a malformed request doesn't need a source.
        self.assertEqual(edge_state.decide(doc, self.st.pub("gate"), "GET",
                                           "/a/../b", "HTTP/1.1",
                                           "some-hostname", at=AT)["decision"],
                         "refuse_grammar")


if __name__ == "__main__":
    unittest.main()
