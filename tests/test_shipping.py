# Copyright (C) 2026 The UNARTEX Project
# SPDX-License-Identifier: AGPL-3.0-only
"""Audit shipping against a real signed chain and fake transports.

Directory transports write into a temp directory; rsync gets an injectable
runner that records argv instead of running it, and syslog gets a sender
that records messages instead of opening a socket. No network anywhere.
"""

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from unartex import core, shipping


class ShippingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        root = Path(self.tmp.name)
        self.st = core.init_state(root / "state")   # seq 0: init
        self.vault = root / "vault"
        self.st.audit("signal", {"kind": "enumeration", "source": "203.0.113.7"})
        self.st.audit("verdict", {"allow": True, "action": "block_source"})

    def tearDown(self):
        self.tmp.cleanup()

    def config(self, *transports, host_id="edge-1"):
        return {"shipping": {"host_id": host_id, "transports": list(transports)}}

    def directory(self, name="vault", path=None):
        return {"name": name, "type": "directory", "path": str(path or self.vault)}

    def rsync(self, name="offbox", **extra):
        return {"name": name, "type": "rsync",
                "destination": "audit@collector.example:/srv/unartex/", **extra}

    def syslog(self, name="siem", **extra):
        return {"name": name, "type": "syslog", "host": "logs.example",
                "port": 514, "protocol": "tcp", **extra}

    def bundles(self, path=None):
        return sorted((path or self.vault).glob("unartex-*.json"))

    def state(self):
        return json.loads((self.st.root / "shipping.json").read_text())

    # the happy path -----------------------------------------------------
    def test_directory_shipping_is_incremental_by_seq(self):
        report = shipping.ship(self.st, config=self.config(self.directory()))
        self.assertTrue(report["ok"], report)
        first = report["transports"][0]
        self.assertEqual((first["status"], first["from_seq"], first["to_seq"],
                          first["entries"]), ("shipped", 0, 2, 3))
        self.assertEqual(self.state()["transports"]["vault"]["last_seq"], 2)
        self.assertEqual(self.state()["transports"]["vault"]["head"],
                         self.st.verify_audit()["head"])

        self.st.audit("action", {"action": "block_source", "target": "203.0.113.7"})
        self.st.audit("sweep", {"expired": 0})
        report = shipping.ship(self.st, config=self.config(self.directory()))
        second = report["transports"][0]
        self.assertEqual((second["from_seq"], second["to_seq"], second["entries"]),
                         (3, 4, 2))
        files = self.bundles()
        self.assertEqual(len(files), 2)
        bundle = json.loads(Path(second["path"]).read_text())
        self.assertEqual([e["seq"] for e in bundle["entries"]], [3, 4])
        manifest = bundle["manifest"]["payload"]
        self.assertEqual(manifest["prev_head"], self.st.audit_entries()[2]["hash"])
        self.assertEqual(manifest["head"], self.st.verify_audit()["head"])

    def test_nothing_new_still_sends_a_signed_heartbeat(self):
        shipping.ship(self.st, config=self.config(self.directory()))
        report = shipping.ship(self.st, config=self.config(self.directory()))
        result = report["transports"][0]
        self.assertEqual((result["status"], result["entries"], result["kind"]),
                         ("heartbeat", 0, "heartbeat"))
        self.assertEqual(self.state()["transports"]["vault"]["last_seq"], 2)
        bundle = json.loads(Path(result["path"]).read_text())
        self.assertEqual(bundle["entries"], [])
        self.assertEqual(bundle["manifest"]["payload"]["last_seq"], 2)
        self.assertEqual(bundle["manifest"]["payload"]["head"],
                         self.st.verify_audit()["head"])
        self.assertTrue(shipping.verify_bundle(
            bundle, expected_pub=self.st.pub("gate").hex())["ok"])

    def test_manifest_signature_verifies_and_tampering_fails(self):
        report = shipping.ship(self.st, config=self.config(self.directory()))
        bundle = json.loads(Path(report["transports"][0]["path"]).read_text())
        pub = self.st.pub("gate").hex()
        checked = shipping.verify_bundle(bundle, expected_pub=pub)
        self.assertTrue(checked["ok"], checked)
        self.assertEqual(checked["problems"], [])
        self.assertEqual(bundle["manifest"]["signer"], "gate")

        rewritten = json.loads(json.dumps(bundle))
        rewritten["entries"][1]["data"] = {"rewritten": True}
        self.assertFalse(shipping.verify_bundle(rewritten, expected_pub=pub)["ok"])

        relabelled = json.loads(json.dumps(bundle))
        relabelled["manifest"]["payload"]["host_id"] = "someone-else"
        checked = shipping.verify_bundle(relabelled, expected_pub=pub)
        self.assertFalse(checked["ok"])
        self.assertTrue(any("signature" in p for p in checked["problems"]))

        # A different host's gate key doesn't pass just because the bundle
        # carries a key that likes its own signature.
        other = core.init_state(Path(self.tmp.name) / "other")
        self.assertFalse(shipping.verify_bundle(
            bundle, expected_pub=other.pub("gate").hex())["ok"])
        unpinned = shipping.verify_bundle(bundle)
        self.assertTrue(unpinned["ok"])
        self.assertTrue(any("not origin" in p for p in unpinned["problems"]))

    def test_crash_and_reship_produces_the_same_bundle_once(self):
        report = shipping.ship(self.st, config=self.config(self.directory()))
        name = report["transports"][0]["bundle"]
        (self.st.root / "shipping.json").unlink()   # shipped, then died before recording
        again = shipping.ship(self.st, config=self.config(self.directory()))
        result = again["transports"][0]
        self.assertTrue(again["ok"], again)
        self.assertEqual(result["bundle"], name)
        self.assertTrue(result["already_present"])
        self.assertEqual(len(self.bundles()), 1)
        self.assertEqual(self.state()["transports"]["vault"]["last_seq"], 2)

    def test_existing_file_with_different_contents_is_never_overwritten(self):
        self.vault.mkdir(parents=True)
        dry = shipping.ship(self.st, config=self.config(self.directory()), dry_run=True)
        target = self.vault / dry["transports"][0]["bundle"]
        target.write_text('{"planted": true}\n')
        report = shipping.ship(self.st, config=self.config(self.directory()))
        self.assertFalse(report["ok"])
        self.assertIn("refusing to overwrite", report["transports"][0]["error"])
        self.assertEqual(json.loads(target.read_text()), {"planted": True})
        self.assertFalse((self.st.root / "shipping.json").exists())

    # refusals -----------------------------------------------------------
    def test_broken_chain_is_refused_outright(self):
        path = self.st.root / "audit.jsonl"
        lines = path.read_text().splitlines()
        entry = json.loads(lines[1])
        entry["data"] = {"rewritten": True}
        lines[1] = json.dumps(entry, sort_keys=True)
        path.write_text("\n".join(lines) + "\n")
        sent = []
        report = shipping.ship(self.st, config=self.config(self.directory(),
                                                            self.syslog()),
                               sender=lambda *a: sent.append(a))
        self.assertFalse(report["ok"])
        self.assertTrue(report["refused"])
        self.assertEqual(report["transports"], [])
        self.assertTrue(report["problems"])
        self.assertEqual(self.bundles(), [])
        self.assertEqual(sent, [])
        self.assertFalse((self.st.root / "shipping.json").exists())

    def test_diverged_state_is_refused_not_resynced(self):
        shipping.ship(self.st, config=self.config(self.directory()))
        state = self.state()
        state["transports"]["vault"]["head"] = "0" * 64
        (self.st.root / "shipping.json").write_text(json.dumps(state))
        self.st.audit("sweep", {"expired": 0})
        report = shipping.ship(self.st, config=self.config(self.directory()))
        self.assertFalse(report["ok"])
        self.assertEqual(report["transports"][0]["status"], "refused")
        self.assertEqual(self.state()["transports"]["vault"]["last_seq"], 2)
        self.assertEqual(len(self.bundles()), 1)

    def test_no_transports_configured_says_so(self):
        report = shipping.ship(self.st, config={"shipping": {"transports": []}})
        self.assertFalse(report["ok"])
        self.assertIn("no shipping transports", report["reason"])

    def test_rsync_destination_cannot_smuggle_options(self):
        for destination in ("-e", "host:/path with spaces", "host:/x\nrm -rf /"):
            transport = self.rsync()
            transport["destination"] = destination
            report = shipping.ship(self.st, config=self.config(transport),
                                   runner=lambda argv: 0)
            self.assertFalse(report["ok"], destination)
            self.assertEqual(report["transports"][0]["status"], "failed")

    # failures and independence ------------------------------------------
    def test_failed_rsync_doesnt_advance_and_retry_ships_same_range(self):
        calls = []

        def failing(argv):
            calls.append(argv)
            return {"returncode": 23, "stderr": "connection refused"}

        report = shipping.ship(self.st, config=self.config(self.rsync()),
                               runner=failing)
        self.assertFalse(report["ok"])
        self.assertIn("rsync exited 23", report["transports"][0]["error"])
        self.assertFalse((self.st.root / "shipping.json").exists())

        report = shipping.ship(self.st, config=self.config(self.rsync()),
                               runner=lambda argv: calls.append(argv) or 0)
        result = report["transports"][0]
        self.assertTrue(report["ok"], report)
        self.assertEqual((result["from_seq"], result["to_seq"]), (0, 2))
        self.assertTrue(result["already_present"])   # staged bundle reused as-is
        self.assertEqual(calls[0], calls[1])

    def test_transports_are_independent(self):
        report = shipping.ship(
            self.st, config=self.config(self.directory(), self.rsync()),
            runner=lambda argv: 1)
        self.assertFalse(report["ok"])
        self.assertEqual([t["status"] for t in report["transports"]],
                         ["shipped", "failed"])
        self.st.audit("sweep", {"expired": 0})
        report = shipping.ship(
            self.st, config=self.config(self.directory(), self.rsync()),
            runner=lambda argv: 0)
        # The vault only needed the new entry; rsync still owed everything.
        self.assertEqual([(t["from_seq"], t["to_seq"]) for t in report["transports"]],
                         [(3, 3), (0, 3)])

    def test_unknown_transport_fails_alone(self):
        report = shipping.ship(self.st, config=self.config(
            {"name": "mystery", "type": "carrier-pigeon"}, self.directory()))
        self.assertFalse(report["ok"])
        self.assertEqual([t["status"] for t in report["transports"]],
                         ["failed", "shipped"])

    def test_disabled_transport_keeps_its_place(self):
        parked = {**self.directory(), "enabled": False}
        report = shipping.ship(self.st, config=self.config(parked))
        self.assertTrue(report["ok"])
        self.assertEqual(report["transports"][0]["status"], "skipped")
        self.assertEqual(self.bundles(), [])

    # transport shapes -----------------------------------------------------
    def test_rsync_runs_an_argv_list_with_no_shell(self):
        calls = []
        transport = self.rsync(ssh_options=["-p", "2222",
                                            "-i", "/home/unartex/.ssh/audit"])
        report = shipping.ship(self.st, config=self.config(transport),
                               runner=lambda argv: calls.append(argv) or 0)
        self.assertTrue(report["ok"], report)
        argv = calls[0]
        self.assertIsInstance(argv, list)
        self.assertEqual(argv[0], "rsync")
        self.assertIn("--ignore-existing", argv)
        self.assertEqual(argv[argv.index("-e") + 1],
                         "ssh -p 2222 -i /home/unartex/.ssh/audit")
        self.assertEqual(argv[-1], "audit@collector.example:/srv/unartex/")
        staged = Path(argv[-2])
        self.assertTrue(staged.exists())
        self.assertEqual(staged.parent, self.st.root / "shipping-outbox" / "offbox")
        bundle = json.loads(staged.read_text())
        self.assertTrue(shipping.verify_bundle(
            bundle, expected_pub=self.st.pub("gate").hex())["ok"])

    def test_syslog_sends_manifest_entries_and_end_marker(self):
        sent = []
        report = shipping.ship(
            self.st, config=self.config(self.syslog()),
            sender=lambda h, p, pr, m: sent.append((h, p, pr, m)))
        self.assertTrue(report["ok"], report)
        host, port, protocol, messages = sent[0]
        self.assertEqual((host, port, protocol), ("logs.example", 514, "tcp"))
        self.assertEqual(len(messages), 5)   # manifest + 3 entries + end
        texts = [m.decode() for m in messages]
        self.assertTrue(all(t.startswith("<134>1 ") and " edge-1 unartex - " in t
                            for t in texts))
        self.assertIn("UNARTEX_MANIFEST", texts[0])
        self.assertIn("UNARTEX_END", texts[-1])
        manifest = json.loads(texts[0].split(" - ", 2)[-1])["manifest"]
        entries = [json.loads(t.split(" - ", 2)[-1])["entry"] for t in texts[1:-1]]
        # What the SIEM received reassembles into a bundle that verifies.
        self.assertTrue(shipping.verify_bundle(
            {"manifest": manifest, "entries": entries},
            expected_pub=self.st.pub("gate").hex())["ok"])
        self.assertEqual(self.state()["transports"]["siem"]["last_seq"], 2)

        # And a quiet run is a heartbeat, not silence.
        shipping.ship(self.st, config=self.config(self.syslog()),
                      sender=lambda h, p, pr, m: sent.append((h, p, pr, m)))
        self.assertEqual(len(sent[1][3]), 2)

    def test_syslog_failure_doesnt_advance(self):
        def dead(host, port, protocol, messages):
            raise OSError("network is unreachable")

        report = shipping.ship(self.st, config=self.config(self.syslog()),
                               sender=dead)
        self.assertFalse(report["ok"])
        self.assertFalse((self.st.root / "shipping.json").exists())

    def test_dry_run_writes_and_sends_nothing(self):
        touched = []
        report = shipping.ship(
            self.st, config=self.config(self.directory(), self.rsync(),
                                        self.syslog()),
            runner=lambda argv: touched.append(argv) or 0,
            sender=lambda *a: touched.append(a), dry_run=True)
        self.assertTrue(report["ok"] and report["dry_run"])
        self.assertEqual([t["status"] for t in report["transports"]],
                         ["dry_run"] * 3)
        self.assertEqual([(t["from_seq"], t["to_seq"]) for t in report["transports"]],
                         [(0, 2)] * 3)
        self.assertEqual(touched, [])
        self.assertFalse(self.vault.exists())
        self.assertFalse((self.st.root / "shipping.json").exists())
        self.assertFalse((self.st.root / "shipping-outbox").exists())
        json.dumps(report)

    def test_config_may_come_from_the_state(self):
        cfg = self.st.config
        cfg["shipping"] = self.config(self.directory())["shipping"]
        self.st._write("config.json", cfg)
        self.assertTrue(shipping.ship(self.st)["ok"])
        self.assertEqual(len(self.bundles()), 1)

    def test_shipping_doesnt_write_to_the_chain_it_ships(self):
        before = self.st.verify_audit()
        shipping.ship(self.st, config=self.config(self.directory()))
        self.assertEqual(self.st.verify_audit(), before)


if __name__ == "__main__":
    unittest.main()
