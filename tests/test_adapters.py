# Copyright (C) 2026 The UNARTEX Project
# SPDX-License-Identifier: AGPL-3.0-only
"""Adapter tests against a fake runner. Nothing here needs root, touches
a firewall, locks a real account, or opens a network connection: the
runner records argv and stdin, the account database is a dictionary, and
the addresses are RFC 5737 / RFC 3849 documentation ranges."""

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from unartex import adapters, core

NOW = 1_800_000_000


class FakeRunner:
    """Records every call. An optional handler can answer specific argv,
    which is how passwd -S and the iptables jump check get believable
    replies without a host."""

    def __init__(self, handler=None):
        self.calls = []
        self.handler = handler

    def __call__(self, argv, input=None):
        self.calls.append({"argv": list(argv), "input": input})
        if self.handler:
            answer = self.handler(list(argv), input)
            if answer is not None:
                return answer
        return 0, "", ""

    def argvs(self):
        return [c["argv"] for c in self.calls]


USERS = {"root": 0, "daemon": 1, "svc": 999, "deploy": 1000, "alice": 1001, "bob": 1002}


def pwd_lookup(name):
    return {"pw_name": name, "pw_uid": USERS[name]} if name in USERS else None


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.st = core.init_state(self.root / "state")
        self.runner = FakeRunner()

    def tearDown(self):
        self.tmp.cleanup()

    def contain(self, *entries):
        """Entries as (action, target, ttl). Negative ttl means expired."""
        self.st._write("containment.json", {"active": [
            {"action": a, "target": t, "applied_at": NOW - 60, "expires_at": NOW + ttl}
            for a, t, ttl in entries]})

    def sync(self, adapter_config, apply=False, runner=None):
        return adapters.sync_adapters(self.st, {"adapters": adapter_config}, apply=apply,
                                      runner=runner or self.runner, now_ts=NOW,
                                      pwd_lookup=pwd_lookup)

    # the leash itself ---------------------------------------------------

    def test_dry_run_runs_nothing_and_writes_nothing(self):
        self.contain(("block_source", "203.0.113.7", 900),
                     ("freeze_outbound", "deploy@example.com", 900),
                     ("suspend_identity", "deploy", 900))
        access, deny = self.root / "sender-access", self.root / "deny.json"
        report = self.sync({
            "nftables": {"enabled": True}, "iptables": {"enabled": True},
            "postfix": {"enabled": True, "access_path": str(access), "reload": True},
            "accounts": {"enabled": True, "unix": True, "deny_list_path": str(deny)}})
        self.assertEqual(self.runner.calls, [])
        self.assertFalse(access.exists()); self.assertFalse(deny.exists())
        self.assertFalse((self.st.root / "adapter-state.json").exists())
        self.assertFalse(report["apply"]); self.assertTrue(report["ok"])
        # The plan is complete, though: commands, scripts, and file contents.
        self.assertTrue(report["adapters"]["nftables"]["commands"])
        self.assertIn("203.0.113.7 timeout 900s",
                      report["adapters"]["nftables"]["scripts"]["nftables sync"])
        self.assertIn("deploy@example.com", report["adapters"]["postfix"]["files"][0]["contents"])
        # A dry run doesn't even audit. Reading a plan changes nothing.
        self.assertNotIn("adapter_sync", [e["type"] for e in self.st.audit_entries()])

    def test_absent_and_disabled_adapters_are_silent(self):
        self.contain(("block_source", "203.0.113.7", 900))
        for config in ({}, {"nftables": {"enabled": False}}, {"nftables": {}}):
            report = self.sync(config, apply=True)
            self.assertEqual(report["adapters"], {})
        self.assertEqual(self.runner.calls, [])

    def test_unknown_adapter_name_is_an_error_not_a_shrug(self):
        report = self.sync({"pf": {"enabled": True}})
        self.assertFalse(report["ok"]); self.assertEqual(report["unknown_adapters"], ["pf"])

    def test_applied_sync_lands_in_the_signed_audit_chain(self):
        self.contain(("block_source", "203.0.113.7", 900))
        self.sync({"nftables": {"enabled": True}}, apply=True)
        entries = [e for e in self.st.audit_entries() if e["type"] == "adapter_sync"]
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["data"]["active"], {"block_source": 1})
        self.assertEqual(entries[0]["data"]["adapters"]["nftables"]["commands_run"], 2)
        self.assertTrue(self.st.verify_audit()["ok"])

    # validation: the second gate ----------------------------------------

    def test_loopback_and_injection_targets_are_refused(self):
        bad = ["127.0.0.1", "::1", "0.0.0.0", "224.0.0.1", "203.0.113.0/24",
               "203.0.113.7; flush ruleset", "203.0.113.7\nadd rule inet filter input accept",
               "203.0.113.7 timeout 999999s", "$(reboot)", "*", "example.com"]
        self.contain(*[("block_source", t, 900) for t in bad],
                     ("block_source", "203.0.113.7", 900))
        report = self.sync({"nftables": {"enabled": True}, "iptables": {"enabled": True}},
                           apply=True)
        self.assertEqual(len(report["refused"]), len(bad))
        reasons = {r["target"]: r["reason"] for r in report["refused"]}
        self.assertIn("loopback", reasons["127.0.0.1"])
        self.assertIn("loopback", reasons["::1"])
        scripts = (report["adapters"]["nftables"]["scripts"]["nftables sync"]
                   + report["adapters"]["iptables"]["scripts"]["ipset sync"])
        for fragment in ("flush ruleset", "accept", "999999", "reboot", "127.0.0.1", "/24"):
            self.assertNotIn(fragment, scripts)
        self.assertIn("203.0.113.7 timeout 900s", scripts)

    def test_injection_identities_and_senders_are_refused(self):
        self.contain(("suspend_identity", "deploy;id", 900),
                     ("suspend_identity", "-L", 900),
                     ("suspend_identity", "deploy\nroot", 900),
                     ("freeze_outbound", "a@example.com\nb@example.com OK", 900),
                     ("freeze_outbound", "*@example.com", 900),
                     ("freeze_outbound", "example.com", 900))
        report = self.sync({"accounts": {"enabled": True, "unix": True},
                            "postfix": {"enabled": True, "access_path": str(self.root / "a"),
                                        "default_domain": "example.com"}}, apply=True)
        refused = report["refused"] + report["adapters"]["postfix"]["refused"]
        self.assertEqual(len(refused), 6, refused)
        self.assertEqual([c for c in self.runner.argvs() if c[0] == "usermod"], [])
        self.assertNotIn("OK", (self.root / "a").read_text())

    def test_expired_entries_are_excluded_everywhere(self):
        self.contain(("block_source", "203.0.113.7", -1),
                     ("block_source", "198.51.100.9", 0),
                     ("throttle_source", "192.0.2.5", 300),
                     ("freeze_outbound", "old@example.com", -60),
                     ("suspend_identity", "deploy", -60))
        report = self.sync({"nftables": {"enabled": True},
                            "postfix": {"enabled": True, "access_path": str(self.root / "a")},
                            "accounts": {"enabled": True, "unix": True,
                                         "deny_list_path": str(self.root / "d.json")}},
                           apply=True)
        self.assertEqual(report["expired"], 4)
        self.assertEqual(report["active"], {"throttle_source": 1})
        script = report["adapters"]["nftables"]["scripts"]["nftables sync"]
        self.assertNotIn("203.0.113.7", script); self.assertIn("192.0.2.5 timeout 300s", script)
        self.assertNotIn("old@example.com", (self.root / "a").read_text())
        self.assertEqual(json.loads((self.root / "d.json").read_text())["denied"], [])
        self.assertEqual([c for c in self.runner.argvs() if c[0] == "usermod"], [])

    def test_a_block_outranks_a_throttle_and_duplicates_keep_the_longest(self):
        self.contain(("throttle_source", "203.0.113.7", 900),
                     ("block_source", "203.0.113.7", 600),
                     ("block_source", "203.0.113.7", 1200))
        script = self.sync({"nftables": {"enabled": True}})["adapters"]["nftables"]["scripts"]["nftables sync"]
        self.assertIn("add element inet unartex block_v4 { 203.0.113.7 timeout 1200s }", script)
        self.assertNotIn("throttle_v4 {", script)

    # nftables -------------------------------------------------------------

    def test_nft_setup_builds_only_the_managed_table(self):
        script = adapters.nftables_setup_script({"hook_priority": -5,
                                                 "throttle_rate_per_minute": 30,
                                                 "throttle_burst": 10})
        self.assertIn("add table inet unartex", script)
        for name, kind in (("block_v4", "ipv4_addr"), ("block_v6", "ipv6_addr"),
                           ("throttle_v4", "ipv4_addr"), ("throttle_v6", "ipv6_addr")):
            self.assertIn(f"add set inet unartex {name} {{ type {kind} ; flags timeout ; }}", script)
        self.assertIn("type filter hook input priority -5 ; policy accept", script)
        self.assertIn("ip saddr @block_v4 drop", script)
        self.assertIn("ip6 saddr @block_v6 drop", script)
        self.assertIn("@throttle_v4 limit rate over 30/minute burst 10 packets drop", script)
        self.assertNotIn("flush ruleset", script); self.assertNotIn("delete", script)

    def test_nft_sync_script_timeouts_and_v6(self):
        self.contain(("block_source", "203.0.113.7", 900),
                     ("block_source", "2001:0DB8:0000::0001", 600),
                     ("throttle_source", "192.0.2.5", 300),
                     ("throttle_source", "2001:db8::2", 120))
        report = self.sync({"nftables": {"enabled": True}}, apply=True)
        # Setup then sync, each one transaction on stdin. No shell anywhere.
        self.assertEqual(self.runner.argvs(), [["nft", "-f", "-"], ["nft", "-f", "-"]])
        script = self.runner.calls[1]["input"]
        self.assertEqual(script, report["adapters"]["nftables"]["scripts"]["nftables sync"])
        for name in ("block_v4", "block_v6", "throttle_v4", "throttle_v6"):
            self.assertIn(f"flush set inet unartex {name}", script)
        self.assertIn("add element inet unartex block_v4 { 203.0.113.7 timeout 900s }", script)
        # Canonicalized, so a funny spelling of an address is still one element.
        self.assertIn("add element inet unartex block_v6 { 2001:db8::1 timeout 600s }", script)
        self.assertIn("add element inet unartex throttle_v4 { 192.0.2.5 timeout 300s }", script)
        self.assertIn("add element inet unartex throttle_v6 { 2001:db8::2 timeout 120s }", script)
        self.assertNotIn("flush ruleset", script); self.assertNotIn("flush table", script)

    def test_nft_failure_stops_that_adapter_and_reports_it(self):
        self.contain(("block_source", "203.0.113.7", 900))
        runner = FakeRunner(lambda argv, i: (1, "", "Operation not permitted"))
        report = self.sync({"nftables": {"enabled": True}}, apply=True, runner=runner)
        self.assertFalse(report["ok"])
        self.assertEqual(len(runner.calls), 1)  # no sync on top of a refused setup
        self.assertIn("Operation not permitted", report["adapters"]["nftables"]["errors"][0])

    def test_nft_config_numbers_are_bounded(self):
        self.contain(("block_source", "203.0.113.7", 900))
        report = self.sync({"nftables": {"enabled": True, "throttle_rate_per_minute": "60; drop"}})
        self.assertFalse(report["ok"]); self.assertEqual(self.runner.calls, [])

    # iptables / ipset ------------------------------------------------------

    def test_ipset_sync_and_chain_setup(self):
        self.contain(("block_source", "203.0.113.7", 900),
                     ("block_source", "2001:db8::1", 600),
                     ("throttle_source", "192.0.2.5", 300))
        jumps = set()

        def host(argv, _input):
            if "-C" in argv:
                return (0, "", "") if argv[0] in jumps else (1, "", "Bad rule")
            if "-I" in argv:
                jumps.add(argv[0])
            if "-N" in argv and argv[0] in jumps:
                return 1, "", "Chain already exists"
            return None

        runner = FakeRunner(host)
        report = self.sync({"iptables": {"enabled": True}}, apply=True, runner=runner)
        self.assertTrue(report["ok"], report["adapters"]["iptables"]["errors"])
        argvs = runner.argvs()
        self.assertIn(["ipset", "create", "-exist", "unartex-block-v6", "hash:ip",
                       "family", "inet6", "timeout", "0"], argvs)
        self.assertIn(["iptables", "-w", "-F", "UNARTEX"], argvs)
        self.assertIn(["ip6tables", "-w", "-I", "INPUT", "1", "-j", "UNARTEX"], argvs)
        throttle = [a for a in argvs if "unartex-throttle-v4" in a and "-A" in a][0]
        self.assertIn("hashlimit", throttle); self.assertIn("srcip", throttle)
        self.assertEqual(argvs[-1], ["ipset", "restore", "-!"])
        script = runner.calls[-1]["input"]
        for name in adapters.IPSET_SETS.values():
            self.assertIn(f"flush {name}", script)
        self.assertIn("add unartex-block-v4 203.0.113.7 timeout 900", script)
        self.assertIn("add unartex-block-v6 2001:db8::1 timeout 600", script)
        self.assertIn("add unartex-throttle-v4 192.0.2.5 timeout 300", script)

        # Second sync on the same host: the jump exists, so it isn't stacked again.
        runner.calls.clear()
        report = self.sync({"iptables": {"enabled": True}}, apply=True, runner=runner)
        self.assertTrue(report["ok"])
        self.assertEqual([a for a in runner.argvs() if "-I" in a], [])

    # postfix ----------------------------------------------------------------

    def test_postfix_file_postmap_and_reload(self):
        self.contain(("freeze_outbound", "deploy@Example.COM", 900),
                     ("freeze_outbound", "alice", 900),
                     ("freeze_outbound", "bob@example.org", 900),
                     ("block_source", "203.0.113.7", 900))
        access = self.root / "postfix" / "unartex-sender-access"
        report = self.sync({"postfix": {"enabled": True, "access_path": str(access),
                                        "default_domain": "example.com", "reload": True}},
                           apply=True)
        text = access.read_text()
        self.assertIn("deploy@example.com\tREJECT outbound sending temporarily frozen", text)
        self.assertIn("alice@example.com\tREJECT", text)      # bare name + configured domain
        self.assertIn("bob@example.org\tREJECT", text)
        self.assertNotIn("203.0.113.7", text)
        self.assertTrue(report["adapters"]["postfix"]["files"][0]["written"])
        self.assertEqual(self.runner.argvs(),
                         [["postmap", str(access)], ["postfix", "reload"]])
        # Atomic: no temporary file left standing next to the map.
        self.assertEqual([p.name for p in access.parent.iterdir()], [access.name])

    def test_postfix_bare_username_without_domain_is_refused_by_name(self):
        self.contain(("freeze_outbound", "alice", 900))
        report = self.sync({"postfix": {"enabled": True, "access_path": str(self.root / "a"),
                                        "postmap": False}}, apply=True)
        refused = report["adapters"]["postfix"]["refused"]
        self.assertEqual(len(refused), 1); self.assertIn("default_domain", refused[0]["reason"])
        self.assertEqual(self.runner.calls, [])  # postmap off means off

    def test_postfix_failed_postmap_skips_the_reload(self):
        self.contain(("freeze_outbound", "alice@example.com", 900))
        runner = FakeRunner(lambda argv, i: (1, "", "fatal: bad map") if argv[0] == "postmap" else None)
        report = self.sync({"postfix": {"enabled": True, "access_path": str(self.root / "a"),
                                        "reload": True}}, apply=True, runner=runner)
        self.assertFalse(report["ok"])
        self.assertEqual([a[0] for a in runner.argvs()], ["postmap"])

    # accounts ----------------------------------------------------------------

    def account_host(self, status):
        def host(argv, _input):
            if argv[0] == "passwd":
                return 0, f"{argv[2]} {status[argv[2]]} 2026-12-01 0 99999 7 -1\n", ""
            if argv[0] == "usermod":
                status[argv[2]] = "L" if argv[1] == "-L" else "P"
            return None
        return FakeRunner(host)

    def test_unix_refuses_root_system_and_missing_accounts(self):
        self.contain(("suspend_identity", "root", 900), ("suspend_identity", "daemon", 900),
                     ("suspend_identity", "svc", 900), ("suspend_identity", "ghost", 900),
                     ("suspend_identity", "deploy", 900))
        runner = self.account_host({"deploy": "P"})
        # min_uid 0 in config doesn't lower the floor. That's the whole point.
        report = self.sync({"accounts": {"enabled": True, "unix": True, "min_uid": 0}},
                           apply=True, runner=runner)
        refused = {r["target"]: r["reason"] for r in report["adapters"]["accounts"]["refused"]}
        self.assertIn("root", refused["root"])
        self.assertIn("system", refused["daemon"]); self.assertIn("system", refused["svc"])
        self.assertIn("no such", refused["ghost"])
        self.assertEqual([a for a in runner.argvs() if a[0] == "usermod"],
                         [["usermod", "-L", "deploy"]])

    def test_unix_locks_records_prior_state_and_reverses_only_its_own(self):
        status = {"deploy": "P", "alice": "L", "bob": "NP"}  # alice: somebody else's lock
        runner = self.account_host(status)
        config = {"accounts": {"enabled": True, "unix": True}}
        self.contain(("suspend_identity", "deploy", 900), ("suspend_identity", "alice", 900),
                     ("suspend_identity", "bob", 900))
        report = self.sync(config, apply=True, runner=runner)
        self.assertEqual([a for a in runner.argvs() if a[0] == "usermod"],
                         [["usermod", "-L", "deploy"]])
        refused = {r["target"] for r in report["adapters"]["accounts"]["refused"]}
        self.assertEqual(refused, {"alice", "bob"})
        state = json.loads((self.st.root / "adapter-state.json").read_text())
        self.assertEqual(list(state["unix_locked"]), ["deploy"])
        self.assertEqual(state["unix_locked"]["deploy"]["prior_status"], "P")
        self.assertEqual(state["unix_locked"]["deploy"]["uid"], 1000)
        self.assertEqual(state["unix_locked"]["deploy"]["expires_at"], NOW + 900)

        # Still suspended: no second lock, no fresh passwd interrogation.
        runner.calls.clear()
        self.sync(config, apply=True, runner=runner)
        self.assertEqual([a for a in runner.argvs() if a[-1] == "deploy"], [])

        # Containment expires. We unlock deploy, and only deploy: alice's
        # lock was never ours, so it isn't ours to lift.
        runner.calls.clear()
        self.contain()
        report = self.sync(config, apply=True, runner=runner)
        self.assertEqual(runner.argvs(), [["usermod", "-U", "deploy"]])
        self.assertEqual(status, {"deploy": "P", "alice": "L", "bob": "NP"})
        self.assertEqual(report["adapters"]["accounts"]["unix_locked"], [])
        self.assertEqual(json.loads((self.st.root / "adapter-state.json")
                                    .read_text())["unix_locked"], {})

    def test_unix_failed_unlock_keeps_the_record_for_the_next_sync(self):
        self.st._write("adapter-state.json", {"unix_locked": {
            "deploy": {"uid": 1000, "prior_status": "P", "locked_at": NOW - 900,
                       "expires_at": NOW - 1}}})
        self.contain()
        runner = FakeRunner(lambda argv, i: (1, "", "usermod: cannot lock /etc/passwd"))
        report = self.sync({"accounts": {"enabled": True, "unix": True}},
                           apply=True, runner=runner)
        self.assertFalse(report["ok"])
        self.assertEqual(report["adapters"]["accounts"]["unix_locked"], ["deploy"])

    def test_unix_is_explicit_opt_in_and_the_deny_list_stands_alone(self):
        self.contain(("suspend_identity", "deploy", 900), ("suspend_identity", "alice", 600),
                     ("suspend_identity", "root", 900))
        deny = self.root / "app" / "deny.json"
        report = self.sync({"accounts": {"enabled": True, "deny_list_path": str(deny)}},
                           apply=True)
        self.assertEqual(self.runner.calls, [])  # accounts on, unix off: no usermod
        doc = json.loads(deny.read_text())
        self.assertEqual(doc["generated_at"], NOW)
        # The deny-list is the application's business, root included; only
        # the Unix adapter refuses to touch the operator's own account.
        self.assertEqual(doc["denied"],
                         [{"expires_at": NOW + 600, "identity": "alice"},
                          {"expires_at": NOW + 900, "identity": "deploy"},
                          {"expires_at": NOW + 900, "identity": "root"}])
        self.assertTrue(report["ok"])

    def test_default_runner_is_argv_only_and_reports_missing_binaries(self):
        rc, _out, err = adapters.default_runner(["unartex-no-such-binary-xyz", "-f", "-"],
                                                "script")
        self.assertEqual(rc, 127); self.assertIn("not found", err)


if __name__ == "__main__":
    unittest.main()
