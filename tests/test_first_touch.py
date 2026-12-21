# Copyright (C) 2026 The UNARTEX Project
# SPDX-License-Identifier: AGPL-3.0-only
"""First touch: probes v0.1 missed, benign traffic it must not contain,
and the misses we know about, kept in the suite on purpose.

Everything is synthetic (unartex/synthetic.py), in temp directories, with
RFC 5737 addresses. No network, no offensive tooling, nobody probed. We
wrote both the detector and the scenarios, so these tests prove mechanisms
rather than a detection rate -- the README says the same thing where a
reader will actually see it.
"""

import json
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from unartex import core, denial, first_touch, synthetic


class FirstTouchCase(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.st = core.init_state(self.root / "state")
        self.now = int(time.time())

    def tearDown(self):
        self.tmp.cleanup()

    def load(self, scenarios, honeypots=("/backup/",)):
        paths = synthetic.write_logs(self.root / "logs", scenarios)
        cfg = self.st.config
        cfg.update(http_logs=[paths["http"]], auth_logs=[paths["auth"]],
                   dns_logs=[paths["dns"]], mail_logs=[paths["mail"]],
                   integrity_paths=[])
        self.st._write("config.json", cfg)
        for path in honeypots:
            denial.register_canary(self.st, "honeypot_path", label="honeypot", value=path)
        return paths

    def v01_signals(self):
        out = []
        for watcher in core.WATCHERS:
            out.extend(watcher(self.st))
        return out

    def assessed(self):
        return {a["source"]: a for a in first_touch.assess(self.st)}


class ProbeTests(FirstTouchCase):
    """Before and after, per scenario, with the before actually measured."""

    def check(self, scenario, score, tier, action):
        self.load([scenario])
        self.assertEqual(self.v01_signals(), [],
                         "v0.1's watchers should see nothing in this scenario")
        source = scenario["sources"][0]
        a = self.assessed()[source]
        self.assertEqual((a["score"], a["tier"]), (score, tier), a["contributions"])
        out = core.run_once(self.st)
        mine = [r for r in out["results"] if r["target"] == source]
        self.assertEqual([(r["action"], r["allow"]) for r in mine], [(action, True)])
        return a, out

    def test_slow_probe_across_four_logs(self):
        a, _ = self.check(synthetic.slow_probe(self.now), 17, "block", "block_source")
        self.assertEqual(a["families"], ["auth", "dns", "http", "mail"])
        # No family reaches containment alone; the join is the whole point.
        for family in a["families"]:
            self.assertLess(sum(c["points"] for c in a["contributions"]
                                if c["family"] == family), 9)
        self.assertEqual(a["origin"]["first_family"], "dns")
        self.assertEqual(a["origin"]["first_target"], "host-0.example.com")
        self.assertEqual(a["origin"]["events"], 25)

    def test_grammar_scanner_with_only_four_404s(self):
        a, _ = self.check(synthetic.grammar_scanner(self.now), 23, "block", "block_source")
        rules = {c["rule"] for c in a["contributions"]}
        self.assertTrue({"grammar_violations", "dotfile_or_backup_shapes",
                         "verb_spread", "scanner_shape"} <= rules)

    def test_one_honeypot_touch_is_enough(self):
        a, _ = self.check(synthetic.honeypot_touch(self.now), 20, "block", "block_source")
        self.assertEqual(len(a["canary_touches"]), 1)
        self.assertEqual(a["canary_touches"][0]["kind"], "honeypot_path")

    def test_pre_flood_ramp_caught_mid_ramp(self):
        a, _ = self.check(synthetic.pre_flood_ramp(self.now), 15, "block", "block_source")
        self.assertIn("pre_flood_ramp", {c["rule"] for c in a["contributions"]})

    def test_distributed_cohort_throttled_not_blocked(self):
        scenario = synthetic.distributed_cohort(self.now)
        self.load([scenario])
        self.assertEqual(self.v01_signals(), [])
        assessed = self.assessed()
        self.assertEqual({assessed[s]["score"] for s in scenario["sources"]}, {11})
        out = core.run_once(self.st)
        self.assertEqual(len(out["results"]), 10)
        self.assertTrue(all(r["action"] == "throttle_source" and r["allow"]
                            for r in out["results"]))
        throttles = json.loads((self.st.root / "throttles.json").read_text())
        self.assertEqual(len(throttles["entries"]), 10)
        self.assertEqual(json.loads((self.st.root / "blocklist.json").read_text())["entries"], [])

    def test_all_probes_together_still_invisible_to_v01(self):
        self.load(synthetic.probe_scenarios(self.now) + [synthetic.benign_traffic(self.now)])
        self.assertEqual(self.v01_signals(), [])
        out = core.run_once(self.st)
        contained = {r["target"] for r in out["results"] if r["allow"]}
        for scenario in synthetic.probe_scenarios(self.now):
            self.assertTrue(set(scenario["sources"]) <= contained, scenario["name"])

    def test_record_tier_records_and_does_not_contain(self):
        logs = {"http": [], "auth": [], "mail": [],
                "dns": [synthetic.dns_json(self.now - 600 + i * 60, "203.0.113.30",
                                           f"h{i}.example.com") for i in range(6)]}
        logs["auth"] = [synthetic.auth_invalid(self.now - 200 + i * 60,
                                               "203.0.113.30", f"ghost-{i}")
                        for i in range(2)]
        self.load([{"name": "thin", "sources": ["203.0.113.30"], "logs": logs}])
        a = self.assessed()["203.0.113.30"]
        self.assertEqual((a["score"], a["tier"]), (6, "record"))
        out = core.run_once(self.st)
        self.assertEqual(out["results"], [])
        self.assertIsNotNone(first_touch.origin_report(self.st, "203.0.113.30"))


class BenignTests(FirstTouchCase):
    def test_benign_corpus_contains_nobody(self):
        benign = synthetic.benign_traffic(self.now)
        self.load(synthetic.probe_scenarios(self.now) + [benign])
        assessed = self.assessed()
        out = core.run_once(self.st)
        contained = {r["target"] for r in out["results"]}
        self.assertEqual(contained & set(benign["sources"]), set())
        self.assertTrue(all(assessed[s]["tier"] == "none" for s in benign["sources"]))

    def test_the_actual_benign_scores(self):
        self.load([synthetic.benign_traffic(self.now)])
        a = self.assessed()
        self.assertEqual(a["192.0.2.10"]["score"], 0)   # browser
        self.assertEqual(a["192.0.2.11"]["score"], 2)   # three typos, then success
        self.assertEqual(a["192.0.2.12"]["score"], 0)   # 180 health checks, one path
        self.assertEqual(a["192.0.2.13"]["score"], 0)   # API client
        self.assertEqual(a["192.0.2.14"]["score"], 0)   # polite, metronomic crawler
        self.assertEqual(a["192.0.2.15"]["score"], 0)   # mistyped recipient
        # Eight people, the same two broken links: the cohort rule's likeliest
        # false positive, held off by the error-ratio guard.
        self.assertTrue(all(a[f"192.0.2.{30 + n}"]["score"] == 0 for n in range(8)))

    def test_health_checker_needs_no_allowlist(self):
        self.load([synthetic.benign_traffic(self.now)])
        self.assertEqual(self.st.config["first_touch"]["exempt_sources"], [])
        self.assertEqual(self.assessed()["192.0.2.12"]["origin"]["events"], 180)

    def test_exemptions_work_when_you_want_them(self):
        self.load([synthetic.grammar_scanner(self.now)])
        cfg = self.st.config
        cfg["first_touch"]["exempt_sources"] = ["203.0.113.0/24"]
        self.st._write("config.json", cfg)
        self.assertEqual(first_touch.assess(self.st), [])

    def test_authenticated_requests_are_not_first_touch(self):
        logs = {"auth": [], "dns": [], "mail": [], "http": [
            synthetic.http_line(self.now - 300 + i * 5, "192.0.2.20", "GET",
                                f"/account/item-{i}", 404, user="real-user")
            for i in range(15)]}
        self.load([{"name": "authed", "sources": ["192.0.2.20"], "logs": logs}])
        self.assertEqual(first_touch.assess(self.st), [])


class CanaryTests(FirstTouchCase):
    def test_decoy_username_in_an_auth_log_proves_the_decoy_was_read(self):
        planted = denial.plant_decoy_file(self.st, self.root / "decoy.conf")
        user = planted["username_canary"]["value"]
        self.assertIn(user, (self.root / "decoy.conf").read_text())
        logs = {"http": [], "dns": [], "mail": [],
                "auth": [synthetic.auth_invalid(self.now - 60, "203.0.113.31", user)]}
        self.load([{"name": "decoy", "sources": ["203.0.113.31"], "logs": logs}])
        a = self.assessed()["203.0.113.31"]
        self.assertEqual(a["tier"], "block")
        self.assertEqual(a["canary_touches"][0]["kind"], "username")

    def test_dns_and_mail_canaries(self):
        name = denial.register_canary(self.st, "dns_name", domain="example.com")
        rcpt = denial.register_canary(self.st, "mail_recipient", domain="example.com")
        logs = {"http": [], "auth": [],
                "dns": [synthetic.dns_json(self.now - 60, "203.0.113.32", name["value"])],
                "mail": [synthetic.mail_rejected(self.now - 30, "203.0.113.33",
                                                 rcpt["value"])]}
        self.load([{"name": "canaries", "sources": [], "logs": logs}])
        a = self.assessed()
        self.assertEqual(a["203.0.113.32"]["tier"], "block")
        self.assertEqual(a["203.0.113.33"]["tier"], "block")

    def test_honeypot_surfaces_are_generated_not_served(self):
        made = denial.make_honeypot(self.st, self.root / "honeypot")
        out = Path(made["out"])
        for server in ("nginx", "apache", "caddy"):
            text = (out / f"unartex-denial.{server}.conf").read_text()
            self.assertIn("UNARTEX does not", text)
            self.assertIn("/backup/", text)
        self.assertTrue((out / "README.md").exists())
        self.assertTrue((out / "decoy-service.conf").exists())


class AuthorityTests(FirstTouchCase):
    """Earlier evidence doesn't earn a shortcut around the mandate."""

    def test_a_mandate_without_throttle_denies_throttling(self):
        self.load([synthetic.distributed_cohort(self.now)])
        cfg = self.st.config
        cfg["mandate"]["actions"] = [a for a in cfg["mandate"]["actions"]
                                     if a != "throttle_source"]
        self.st._write("config.json", cfg)
        core.issue_mandate(self.st)
        out = core.run_once(self.st)
        self.assertTrue(out["results"])
        self.assertTrue(all(not r["allow"] for r in out["results"]))
        self.assertTrue(any("not preauthorized" in reason
                            for r in out["results"] for reason in r["reasons"]))

    def test_revocation_stops_first_touch_containment_too(self):
        self.load([synthetic.slow_probe(self.now)])
        core.revoke(self.st, "correlator")
        out = core.run_once(self.st)
        self.assertTrue(all(not r["allow"] for r in out["results"]))
        # Observation stays open when action fails closed.
        self.assertIsNotNone(first_touch.origin_report(self.st, "203.0.113.21"))

    def test_throttles_reverse_themselves(self):
        env = core.make_envelope(self.st, "throttle_source", "203.0.113.21", [], ttl=1)
        core.execute(self.st, env, core.gate(self.st, env))
        self.assertEqual(len(json.loads(
            (self.st.root / "throttles.json").read_text())["entries"]), 1)
        time.sleep(1.2)
        self.assertEqual(len(core.sweep(self.st)), 1)
        self.assertEqual(json.loads(
            (self.st.root / "throttles.json").read_text())["entries"], [])

    def test_origin_survives_the_logs(self):
        paths = self.load([synthetic.slow_probe(self.now)])
        core.run_once(self.st)
        for path in paths.values():
            Path(path).unlink()
        report = first_touch.origin_report(self.st, "203.0.113.21")
        self.assertEqual(report["origin"]["first_family"], "dns")
        self.assertEqual(report["origin"]["first_target"], "host-0.example.com")
        self.assertEqual(report["score"], 17)
        self.assertEqual([a["action"] for a in report["actions"]], ["block_source"])
        self.assertTrue(self.st.verify_audit()["ok"])


class ParserTests(FirstTouchCase):
    def test_bind_query_log_and_malformed_http(self):
        from datetime import datetime, timezone
        stamp = datetime.fromtimestamp(self.now - 120, timezone.utc).strftime(
            "%d-%b-%Y %H:%M:%S.000")
        logs = {"auth": [], "mail": [],
                "dns": [f"{stamp} client @0x7f 203.0.113.40#53000 (h{i}.example.com): "
                        f"query: h{i}.example.com IN AXFR +E(0) (192.0.2.1)"
                        for i in range(2)],
                "http": []}
        paths = self.load([{"name": "bind", "sources": [], "logs": logs}])
        # A junk request line, the kind a TLS client makes on a plain port.
        from datetime import datetime as dt
        apache = dt.fromtimestamp(self.now - 60, timezone.utc).strftime(
            "%d/%b/%Y:%H:%M:%S +0000")
        Path(paths["http"]).write_text(
            f'203.0.113.41 - - [{apache}] "\\x16\\x03\\x01" 400 0 "-" "-"\n')
        a = self.assessed()
        self.assertIn("zone_transfer_attempt",
                      {c["rule"] for c in a["203.0.113.40"]["contributions"]})
        self.assertEqual(a["203.0.113.41"]["contributions"][0]["rule"],
                         "grammar_violations")

    def test_undated_lines_are_skipped_not_guessed(self):
        logs = {"http": [], "dns": [], "mail": [],
                "auth": ["sshd[1]: Invalid user ghost from 203.0.113.42 port 1"]}
        self.load([{"name": "undated", "sources": [], "logs": logs}])
        self.assertEqual(first_touch.assess(self.st), [])


class DenialTests(unittest.TestCase):
    def test_grammar_accepts_ordinary_requests(self):
        for line in ("GET / HTTP/1.1",
                     "GET /docs/page-1?next=%2Faccount%2Fhome HTTP/1.1",
                     "POST /api/items HTTP/2.0",
                     "GET /.well-known/security.txt HTTP/1.1",
                     "HEAD /healthz HTTP/1.0"):
            self.assertEqual(denial.parse_request_line(line)["violations"], [], line)

    def test_grammar_rejects_what_the_system_doesnt_speak(self):
        cases = {"GET /a/%2e%2e/b HTTP/1.1": "dot_segment",
                 "GET /x%00y HTTP/1.1": "encoded_structure_in_path",
                 "GET /a//b HTTP/1.1": "empty_path_segment",
                 "GET /a/%252f/b HTTP/1.1": "double_encoding_in_path",
                 "TRACE / HTTP/1.1": "method_not_allowed",
                 "GET http://example.net/ HTTP/1.1": "absolute_or_authority_form",
                 "GET /a\\b HTTP/1.1": "backslash_in_path",
                 "junk": "malformed_request_line"}
        for line, code in cases.items():
            self.assertIn(code, denial.parse_request_line(line)["violations"], line)

    def test_leaky_responses_fail_and_uniform_ones_pass(self):
        leaky = [
            {"label": "missing", "kind": "missing", "status": 404,
             "headers": {"Server": "nginx/1.24.0"}, "body": "404 Not Found\nnginx/1.24.0"},
            {"label": "forbidden", "kind": "forbidden", "status": 403,
             "headers": {"X-Powered-By": "Something"}, "body": "403 Forbidden"}]
        statuses = {c["check"]: c["status"] for c in denial.check_responses(leaky)}
        self.assertEqual(set(statuses.values()), {"fail"})
        uniform = [{"label": k, "kind": k, "status": 404, "headers": {},
                    "body": "Not found."}
                   for k in ("missing", "forbidden", "dotfile", "honeypot")]
        statuses = {c["check"]: c["status"] for c in denial.check_responses(uniform)}
        self.assertEqual(set(statuses.values()), {"pass"})

    def test_thin_evidence_is_unproven_not_passing(self):
        one = [{"label": "missing", "kind": "missing", "status": 404,
                "headers": {}, "body": "Not found."}]
        statuses = {c["check"]: c["status"] for c in denial.check_responses(one)}
        self.assertEqual(statuses["uniform_refusal"], "unproven")
        self.assertEqual(denial.check_responses([])[0]["status"], "unproven")
        self.assertEqual(denial.check_server_config("", "lighttpd")[0]["status"],
                         "unproven")

    def test_generated_snippets_pass_their_own_check(self):
        for server in ("nginx", "apache", "caddy"):
            text = denial.denial_config(server, honeypot_paths=["/backup/"])
            self.assertTrue(all(c["status"] == "pass"
                                for c in denial.check_server_config(text, server)),
                            server)
            self.assertIn("does not", text)  # says it hasn't been installed

    def test_a_bare_config_fails_honestly(self):
        checks = denial.check_server_config("server { listen 80; autoindex on; }",
                                            "nginx")
        self.assertTrue(any(c["status"] == "fail" for c in checks))
        self.assertEqual({c["check"]: c["status"] for c in checks}["no_autoindex"],
                         "fail")


class KnownMissTests(FirstTouchCase):
    """Scenarios that embarrass the detector, kept permanently.

    A regression suite that only contains passes is a scrapbook. These two
    assert the miss, so if a later change catches them, someone has to update
    the docs deliberately rather than discover the claim drifted.
    """

    def test_one_address_per_question_is_missed(self):
        logs = {"auth": [], "dns": [], "mail": [], "http": [
            synthetic.http_line(self.now - 1800 + i * 40, f"198.51.100.{60 + i}",
                                "GET", f"/catalog/item-{i}", 404)
            for i in range(30)]}
        self.load([{"name": "drip", "sources": [], "logs": logs}])
        self.assertEqual([a for a in first_touch.assess(self.st)
                          if a["tier"] != "none"], [])

    def test_a_drip_slower_than_the_lookback_is_missed(self):
        # The slow probe again, but stretched so most of it predates the
        # 24-hour window. Raising the window is an operator choice with a
        # false-positive cost, not a free fix.
        scenario = synthetic.slow_probe(self.now - 3 * 86400)
        self.load([scenario])
        self.assertEqual(first_touch.assess(self.st), [])


if __name__ == "__main__":
    unittest.main()
