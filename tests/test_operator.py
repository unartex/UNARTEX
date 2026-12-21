# Copyright (C) 2026 The UNARTEX Project
# SPDX-License-Identifier: AGPL-3.0-only
"""The operator's path: discover, doctor, systemd units, dry run, report.

Everything runs in temp directories with RFC 5737 addresses. Discover gets
a fake filesystem root rather than the real /var/log, because a test that
depends on the host's logs proves nothing about the code. The load-bearing
tests are the read-only ones: doctor and dry_run get the whole state tree
hashed before and after, since "changes nothing" is the promise.
"""

import hashlib
import json
import os
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

from unartex import core, operator


def snapshot_tree(root):
    """Every file under root: contents, mode, and mtime."""
    out = {}
    for p in sorted(Path(root).rglob("*")):
        if p.is_file():
            info = p.stat()
            out[str(p.relative_to(root))] = (
                hashlib.sha256(p.read_bytes()).hexdigest(),
                info.st_mode, info.st_mtime_ns, info.st_size)
    return out


def http_flood(ip, n=80, start=0):
    return [f'{ip} - - [20/Dec/2026:10:00:{i % 60:02d} +0000] '
            f'"GET /probe-{start + i} HTTP/1.1" 404 162 "-" "agent"'
            for i in range(n)]


def make_state(root, first_touch_enabled=False):
    """Initialized state with real (synthetic) logs and a baseline."""
    work = Path(root) / "logs"
    work.mkdir(parents=True, exist_ok=True)
    watched = work / "app.conf"
    watched.write_text("mode = production\n")
    st = core.init_state(Path(root) / "state")
    cfg = st.config
    for key, name in (("http_logs", "access.log"), ("auth_logs", "auth.log"),
                      ("dns_logs", "query.log"), ("mail_logs", "mail.log")):
        (work / name).write_text("one ordinary line\n")
        cfg[key] = [str(work / name)]
    cfg["integrity_paths"] = [str(watched)]
    cfg["first_touch"] = {**cfg["first_touch"], "enabled": first_touch_enabled}
    st._write("config.json", cfg)
    core.record_baseline(st)
    return st, work


def check_named(result, prefix):
    matches = [c for c in result["checks"] if c["name"].startswith(prefix)]
    assert matches, f"no check starting {prefix!r} in {[c['name'] for c in result['checks']]}"
    return matches


class DiscoverTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def plant(self, rel, text="a log line\n", mode=None):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        if mode is not None:
            os.chmod(p, mode)
        return p

    def test_finds_the_usual_layout_and_skips_the_rest(self):
        nginx = self.plant("var/log/nginx/access.log")
        site = self.plant("var/log/nginx/example.access.log")
        self.plant("var/log/nginx/error.log")
        self.plant("var/log/nginx/access.log.1")
        self.plant("var/log/nginx/access.log.2.gz")
        auth = self.plant("var/log/auth.log", mode=0o640)
        mail = self.plant("var/log/mail.log")
        dns = self.plant("var/log/named/query.log")
        self.plant("var/log/dnsmasq.log")
        out = operator.discover([self.root])
        self.assertEqual(out["config"]["http_logs"], [str(nginx), str(site)])
        self.assertEqual(out["config"]["auth_logs"], [str(auth)])
        self.assertEqual(out["config"]["mail_logs"], [str(mail)])
        self.assertEqual(out["config"]["dns_logs"], [str(dns)])
        joined = " ".join(out["notes"])
        self.assertIn("recursive resolver", joined)
        self.assertIn("SupplementaryGroups=adm", joined)  # auth.log is 0640
        found = {f["path"]: f for f in out["found"]}
        self.assertEqual(found[str(auth)]["mode"], "0640")
        self.assertFalse(found[str(nginx)]["empty"])

    def test_rhel_layout_and_empty_logs(self):
        self.plant("var/log/httpd/access_log")
        self.plant("var/log/secure", text="")
        self.plant("var/log/maillog")
        out = operator.discover([self.root])
        self.assertEqual(len(out["config"]["http_logs"]), 1)
        self.assertEqual(len(out["config"]["auth_logs"]), 1)
        self.assertIn("currently empty", " ".join(out["notes"]))

    def test_unreadable_and_missing_are_not_suggested(self):
        self.plant("var/log/auth.log", mode=0o000)
        out = operator.discover([self.root])
        self.assertEqual(out["config"]["auth_logs"], [])
        self.assertIn("Journald-only", " ".join(out["notes"]))

    def test_overlapping_roots_and_globs_dedupe(self):
        self.plant("var/log/nginx/access.log")
        out = operator.discover([self.root, self.root])
        self.assertEqual(len(out["config"]["http_logs"]), 1)
        self.assertEqual(len(out["found"]), 1)

    def test_caddy_format_is_called_out(self):
        self.plant("var/log/caddy/access.log", text='{"level":"info"}\n')
        out = operator.discover([self.root])
        self.assertEqual(len(out["config"]["http_logs"]), 1)
        self.assertIn("combined/common", " ".join(out["notes"]))

    def test_empty_box_says_so(self):
        out = operator.discover([self.root])
        self.assertTrue(all(not v for v in out["config"].values()))
        self.assertIn("No readable candidate logs", " ".join(out["notes"]))


class DoctorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.st, self.work = make_state(self.tmp.name, first_touch_enabled=True)

    def tearDown(self):
        self.tmp.cleanup()

    def edit_config(self, **changes):
        cfg = self.st.config
        cfg.update(changes)
        self.st._write("config.json", cfg)
        return cfg

    def test_clean_install_passes(self):
        result = operator.doctor(self.st)
        self.assertTrue(result["ok"], operator.format_doctor(result))
        self.assertEqual(result["summary"]["fail"], 0)
        self.assertEqual(result["summary"]["warn"], 0, operator.format_doctor(result))

    def test_doctor_changes_nothing(self):
        (self.work / "access.log").write_text("")  # give it something to warn about
        before = snapshot_tree(self.st.root)
        operator.doctor(self.st)
        self.assertEqual(snapshot_tree(self.st.root), before)

    def test_missing_log_fails_empty_log_warns(self):
        self.edit_config(http_logs=[str(self.work / "gone.log")])
        (self.work / "auth.log").write_text("")
        result = operator.doctor(self.st)
        self.assertFalse(result["ok"])
        self.assertEqual(check_named(result, "http_logs:")[0]["status"], "fail")
        self.assertEqual(check_named(result, "auth_logs:")[0]["status"], "warn")

    def test_loose_key_permissions_fail(self):
        os.chmod(self.st.root / "keys" / "gate.key", 0o644)
        result = operator.doctor(self.st)
        check = check_named(result, "key gate")[0]
        self.assertEqual(check["status"], "fail")
        self.assertIn("0600", check["detail"])

    def test_mandate_expiry_warns_then_fails(self):
        cfg = self.st.config
        cfg["mandate"]["valid_days"] = 3
        self.st._write("config.json", cfg)
        core.issue_mandate(self.st)
        self.assertEqual(check_named(operator.doctor(self.st), "mandate expiry")[0]["status"], "warn")
        cfg["mandate"]["valid_days"] = -1
        self.st._write("config.json", cfg)
        core.issue_mandate(self.st)
        self.assertEqual(check_named(operator.doctor(self.st), "mandate expiry")[0]["status"], "fail")

    def test_tampered_mandate_and_chain_fail(self):
        doc = json.loads((self.st.root / "mandate.json").read_text())
        doc["payload"]["max_ttl_seconds"] = 999999
        (self.st.root / "mandate.json").write_text(json.dumps(doc))
        result = operator.doctor(self.st)
        self.assertEqual(check_named(result, "mandate signature")[0]["status"], "fail")
        lines = (self.st.root / "audit.jsonl").read_text().splitlines()
        entry = json.loads(lines[0])
        entry["data"]["note"] = "nothing to see here"
        (self.st.root / "audit.jsonl").write_text(json.dumps(entry) + "\n")
        self.assertEqual(check_named(operator.doctor(self.st), "audit chain")[0]["status"], "fail")

    def test_config_drift_from_signed_mandate_warns(self):
        cfg = self.st.config
        cfg["mandate"]["caps_per_hour"]["block_source"] = 500
        self.st._write("config.json", cfg)  # edited, never re-issued
        check = check_named(operator.doctor(self.st), "config vs signed")[0]
        self.assertEqual(check["status"], "warn")
        self.assertIn("caps_per_hour", check["detail"])

    def test_missing_baseline_fails_when_integrity_is_set(self):
        (self.st.root / "baseline.json").unlink()
        self.assertEqual(check_named(operator.doctor(self.st), "integrity")[0]["status"], "fail")

    def test_threshold_and_first_touch_sanity(self):
        cfg = self.st.config
        cfg["thresholds"]["http_distinct_404_weak"] = 999
        del cfg["thresholds"]["auth_failures_strong"]
        cfg["first_touch"]["block_score"] = 1
        cfg["first_touch"]["exempt_sources"] = ["not-an-address"]
        self.st._write("config.json", cfg)
        result = operator.doctor(self.st)
        self.assertEqual(check_named(result, "thresholds")[0]["status"], "fail")
        self.assertEqual(check_named(result, "first_touch")[0]["status"], "fail")

    def test_adapter_and_shipping_sanity_if_present(self):
        self.assertFalse([c for c in operator.doctor(self.st)["checks"]
                          if c["name"].startswith(("adapter", "shipping"))])
        self.edit_config(
            adapters={"nftables": {"enabled": True, "binary": "/nonexistent/nft",
                                   "hook_priority": 9999},
                      "postfix": {"enabled": True},
                      "accounts": {"enabled": False},
                      "telepathy": {"enabled": True}},
            shipping={"host_id": "edge-1", "transports": [
                {"name": "vault", "type": "directory"},
                {"name": "vault", "type": "syslog", "host": "logs.example",
                 "port": 99999, "protocol": "udp"},
                {"name": "offbox", "type": "rsync",
                 "destination": "audit@collector.example:/srv/unartex/",
                 "ssh_options": ["-i", "/nonexistent/audit-key"]}]})
        result = operator.doctor(self.st)
        nft = check_named(result, "adapter nftables")[0]
        self.assertEqual(nft["status"], "fail")
        self.assertIn("isn't on this box", nft["detail"])
        self.assertIn("hook_priority", nft["detail"])
        self.assertEqual(check_named(result, "adapter postfix")[0]["status"], "fail")
        self.assertEqual(check_named(result, "adapter accounts")[0]["status"], "pass")
        self.assertEqual(check_named(result, "adapter telepathy")[0]["status"], "warn")
        shipping = check_named(result, "shipping")
        self.assertTrue(any("duplicate transport" in c["detail"] for c in shipping))
        self.assertTrue(any("needs path" in c["detail"] for c in shipping))
        self.assertTrue(any("ssh identity" in c["detail"] for c in shipping))
        self.assertTrue(all(c["status"] == "fail" for c in shipping
                            if "duplicate" in c["detail"] or "needs path" in c["detail"]))

    def test_malformed_config_is_a_finding_not_a_crash(self):
        (self.st.root / "config.json").write_text("{ this is not json")
        result = operator.doctor(self.st)
        self.assertFalse(result["ok"])
        self.assertEqual(check_named(result, "config.json")[0]["status"], "fail")

    def test_clock_anomaly_warns_and_ntp_is_not_claimed(self):
        future = time.time() + 86400
        os.utime(self.work / "access.log", (future, future))
        check = check_named(operator.doctor(self.st), "clock")[0]
        self.assertEqual(check["status"], "warn")
        self.assertIn("doesn't check NTP", check["detail"])

    def test_revoked_correlator_warns(self):
        core.revoke(self.st, "correlator")
        check = check_named(operator.doctor(self.st), "revocations")[0]
        self.assertEqual(check["status"], "warn")
        self.assertIn("watching and recording continue", check["detail"])


class SystemdTests(unittest.TestCase):
    def test_default_unit_is_unprivileged_and_hardened(self):
        units = operator.render_systemd("/var/lib/unartex")
        self.assertEqual(sorted(units), ["unartex.service", "unartex.timer"])
        service = units["unartex.service"]
        for expected in ("Type=oneshot", "User=unartex", "NoNewPrivileges=true",
                         "ProtectSystem=strict", "ReadWritePaths=/var/lib/unartex",
                         "ProtectHome=true", "PrivateTmp=true", "CapabilityBoundingSet=\n",
                         "RestrictAddressFamilies=AF_UNIX\n",
                         "ExecStart=/usr/bin/python3 -m unartex run --state /var/lib/unartex --once"):
            self.assertIn(expected, service)
        self.assertNotIn("AF_INET", service)
        self.assertNotIn("ExecStartPost", service)
        timer = units["unartex.timer"]
        self.assertIn("OnUnitActiveSec=1min", timer)
        self.assertIn("WantedBy=timers.target", timer)

    def test_privileged_variant_names_the_trade(self):
        service = operator.render_systemd("/var/lib/unartex", privileged=True)["unartex.service"]
        self.assertIn("User=root", service)
        self.assertIn("CAP_NET_ADMIN", service)
        self.assertIn("AF_NETLINK", service)
        self.assertIn("attacker-controlled", service)  # the cost, in the file itself

    def test_exec_start_post_and_network(self):
        units = operator.render_systemd(
            "/var/lib/unartex", interval=90, allow_network=True,
            exec_start_post=["/usr/local/bin/unartex-apply --state /var/lib/unartex",
                             "-/usr/local/bin/unartex-ship"])
        service = units["unartex.service"]
        self.assertLess(service.index("ExecStart="), service.index("ExecStartPost="))
        self.assertIn("ExecStartPost=-/usr/local/bin/unartex-ship", service)
        self.assertIn("AF_INET", service)
        self.assertIn("OnUnitActiveSec=90s", units["unartex.timer"])

    def test_state_under_home_drops_protect_home_with_a_reason(self):
        service = operator.render_systemd("/home/op/.unartex")["unartex.service"]
        self.assertNotIn("\nProtectHome=true", service)
        self.assertIn("ProtectHome is deliberately absent", service)

    def test_bad_inputs_raise_instead_of_rendering(self):
        for kwargs in ({"state_dir": "relative/state"},
                       {"state_dir": "/var/lib/u", "interval": "sometimes"},
                       {"state_dir": "/var/lib/u", "interval": 0},
                       {"state_dir": "/var/lib/u", "user": "root; rm -rf /"},
                       {"state_dir": "/var/lib/u", "python": "python3"},
                       {"state_dir": "/var/lib/u", "exec_start_post": ["relative-cmd"]},
                       {"state_dir": "/var/lib/u",
                        "exec_start_post": ["/bin/true\nExecStartPre=/bin/evil"]}):
            with self.assertRaises(ValueError, msg=str(kwargs)):
                operator.render_systemd(**kwargs)

    def test_paths_with_spaces_are_quoted_and_escaped(self):
        service = operator.render_systemd("/var/lib/my unartex")["unartex.service"]
        self.assertIn('--state "/var/lib/my unartex" --once', service)
        self.assertIn("ReadWritePaths=/var/lib/my\\x20unartex", service)


class DryRunTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.st, self.work = make_state(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def flood(self, *ips):
        lines = []
        for i, ip in enumerate(ips):
            lines += http_flood(ip, start=i * 1000)
        (self.work / "access.log").write_text("\n".join(lines) + "\n")

    def remandate(self, **mandate_changes):
        cfg = self.st.config
        cfg["mandate"].update(mandate_changes)
        self.st._write("config.json", cfg)
        core.issue_mandate(self.st)

    def test_preview_shows_proposals_and_writes_absolutely_nothing(self):
        self.flood("203.0.113.7")
        before = snapshot_tree(self.st.root)
        audit_before = (self.st.root / "audit.jsonl").read_bytes()
        nonces_before = (self.st.root / "nonces.json").read_bytes()
        out = operator.dry_run(self.st)
        self.assertEqual(snapshot_tree(self.st.root), before)
        self.assertEqual((self.st.root / "audit.jsonl").read_bytes(), audit_before)
        self.assertEqual((self.st.root / "nonces.json").read_bytes(), nonces_before)
        self.assertTrue(out["signals"])
        self.assertEqual(len(out["proposals"]), 1)
        proposal = out["proposals"][0]
        self.assertEqual((proposal["action"], proposal["target"]),
                         ("block_source", "203.0.113.7"))
        self.assertTrue(proposal["eligible"], proposal["reasons"])
        self.assertEqual(proposal["ttl_seconds"], 900)
        # And the real run still works afterwards, nonce unburned.
        real = core.run_once(self.st)
        self.assertTrue(real["results"][0]["allow"])

    def test_caps_are_simulated_in_proposal_order(self):
        caps = dict(self.st.config["mandate"]["caps_per_hour"], block_source=1)
        self.remandate(caps_per_hour=caps)
        self.flood("203.0.113.7", "198.51.100.9")
        out = operator.dry_run(self.st)
        eligible = [p for p in out["proposals"] if p["eligible"]]
        refused = [p for p in out["proposals"] if not p["eligible"]]
        self.assertEqual(len(eligible), 1, out["proposals"])
        self.assertEqual(len(refused), 1)
        self.assertIn("hourly cap reached", "; ".join(refused[0]["reasons"]))

    def test_loopback_and_unpreauthorized_and_expired(self):
        self.flood("127.0.0.1")
        out = operator.dry_run(self.st)
        self.assertFalse(out["proposals"][0]["eligible"])
        self.assertIn("refusing to contain loopback", out["proposals"][0]["reasons"])

        self.remandate(actions=["snapshot_evidence"])
        self.flood("203.0.113.7")
        out = operator.dry_run(self.st)
        self.assertIn("action not preauthorized by the mandate",
                      out["proposals"][0]["reasons"])

        self.remandate(actions=core.DEFAULT_CONFIG["mandate"]["actions"], valid_days=-1)
        out = operator.dry_run(self.st)
        self.assertIn("mandate expired", out["proposals"][0]["reasons"])

    def test_revocation_and_circuit_breaker(self):
        self.flood("203.0.113.7")
        for _ in range(25):
            self.st.audit("verdict", {"allow": False, "reasons": ["earlier trouble"],
                                      "action": "block_source", "target": "192.0.2.1"})
        out = operator.dry_run(self.st)
        self.assertIn("circuit breaker", "; ".join(out["proposals"][0]["reasons"]))
        core.revoke(self.st, "correlator")
        out = operator.dry_run(self.st)
        self.assertIn("component or mandate revoked", out["proposals"][0]["reasons"])

    def test_would_sweep_and_already_active(self):
        self.flood("203.0.113.7")
        core.run_once(self.st)  # really contain it
        out = operator.dry_run(self.st)
        self.assertTrue(out["proposals"][0]["already_active"])
        self.assertEqual(out["would_sweep"], [])
        later = core.now() + 100000
        with mock.patch("unartex.core.now", return_value=later):
            out = operator.dry_run(self.st)
        self.assertEqual(len(out["would_sweep"]), 1)
        self.assertFalse(out["proposals"][0]["already_active"])

    def test_quiet_logs_propose_nothing(self):
        out = operator.dry_run(self.st)
        self.assertEqual(out["proposals"], [])
        self.assertIn("no nonce consumed", " ".join(out["notes"]))


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.st, self.work = make_state(self.tmp.name)
        (self.work / "access.log").write_text("\n".join(http_flood("203.0.113.7")) + "\n")

    def tearDown(self):
        self.tmp.cleanup()

    def test_report_carries_the_chain_facts(self):
        core.run_once(self.st)
        text = operator.report(self.st, hours=24)
        for expected in ("verifies clean", "http:", "enumeration_flood/strong",
                         "203.0.113.7", "Proposals: 1", "1 allow, 0 deny",
                         "ALLOW block_source 203.0.113.7",
                         "Active containment now", "reverses itself",
                         "entries measure the record"):
            self.assertIn(expected, text)

    def test_denials_keep_their_reasons(self):
        core.revoke(self.st, "correlator")
        core.run_once(self.st)
        text = operator.report(self.st)
        self.assertIn("DENY  block_source 203.0.113.7", text)
        self.assertIn("component or mandate revoked", text)
        self.assertIn("revocation: revoked correlator", text)
        self.assertIn("Active containment now (derived from the whole chain): 0", text)

    def test_active_containment_comes_from_the_chain_not_the_state_file(self):
        core.run_once(self.st)
        self.st._write("containment.json", {"active": []})  # state file lies
        self.assertIn("block_source 203.0.113.7  applied", operator.report(self.st))
        later = core.now() + 100000  # past the TTL, still inside a wide period
        with mock.patch("unartex.core.now", return_value=later):
            text = operator.report(self.st, hours=48)
        self.assertIn("Active containment now (derived from the whole chain): 0", text)
        self.assertIn("Actions applied in this period: 1", text)

    def test_origins_render_from_chain_entries(self):
        self.st.audit("origin", {
            "source": "198.51.100.9", "score": 16, "tier": "block",
            "families": ["dns", "http"], "contributions": [], "canary_touches": [{}],
            "origin": {"first_seen": core.now() - 3600, "first_seen_iso": "2026-12-20T09:00:00Z",
                       "first_family": "dns", "first_target": "wp-admin.example.com",
                       "events": 41, "span_seconds": 3600,
                       "events_by_family": {"dns": 12, "http": 29}}})
        text = operator.report(self.st)
        self.assertIn("198.51.100.9: score 16, tier block", text)
        self.assertIn("first target wp-admin.example.com", text)
        self.assertIn("canary/honeypot touches: 1", text)

    def test_period_filter_and_broken_chain_warning(self):
        core.run_once(self.st)
        later = core.now() + 3 * 86400
        with mock.patch("unartex.core.now", return_value=later):
            text = operator.report(self.st, hours=1)
        self.assertIn("0 in this period", text)
        self.assertIn("none recorded in this period", text)
        lines = (self.st.root / "audit.jsonl").read_text().splitlines()
        entry = json.loads(lines[-1])
        entry["data"] = {"action": "block_source", "target": "192.0.2.5"}
        (self.st.root / "audit.jsonl").write_text("\n".join(lines[:-1] + [json.dumps(entry)]) + "\n")
        self.assertIn("DOES NOT VERIFY", operator.report(self.st))

    def test_bad_hours_raise(self):
        with self.assertRaises(ValueError):
            operator.report(self.st, hours=0)


if __name__ == "__main__":
    unittest.main()
