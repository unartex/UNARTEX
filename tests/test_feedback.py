# Copyright (C) 2026 The UNARTEX Project
# SPDX-License-Identifier: AGPL-3.0-only
"""The feedback loop: chaining that gets caught, ordinary work that doesn't,
yield that uniform refusals actually move, and a graph that survives the logs.

Everything here is synthetic, in temp directories, with RFC 5737 addresses.
We wrote both the detector and the scenarios, so these tests prove mechanisms
rather than a detection rate against anyone in particular -- which is also
why the benign half carries as much weight as the hostile half. A layer that
flags an administrator for reading the documentation and then signing in
won't survive its first week in production, and it won't deserve to.
"""

import json
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from unartex import core, denial, feedback, synthetic

AGENT = synthetic.AGENT


def http(ts, ip, method, path, status, size=512, user="-", agent=AGENT):
    stamp = datetime.fromtimestamp(ts, timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
    return (f'{ip} - {user} [{stamp}] "{method} {path} HTTP/1.1" {status} {size} '
            f'"-" "{agent}"')


def syslog(ts):
    return datetime.fromtimestamp(ts).strftime("%b %d %H:%M:%S")


def accepted(ts, ip, user):
    return (f"{syslog(ts)} host sshd[101]: Accepted publickey for {user} "
            f"from {ip} port 41000 ssh2")


def failed_real(ts, ip, user):
    return (f"{syslog(ts)} host sshd[101]: Failed password for {user} "
            f"from {ip} port 41000 ssh2")


def probe_paths(n=10):
    return [f"/{seg}/gone-{i}" for i, seg in enumerate(
        ("catalog", "support", "account", "docs", "news", "shop", "team",
         "legal", "api", "files", "old", "beta")[:n])]


class FeedbackCase(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.st = core.init_state(self.root / "state")
        self.now = int(time.time())

    def tearDown(self):
        self.tmp.cleanup()

    def load(self, http_lines=(), auth=(), dns=(), mail=(), **config):
        logs = self.root / "logs"
        logs.mkdir(exist_ok=True)
        paths = {}
        for name, lines in (("http", http_lines), ("auth", auth),
                            ("dns", dns), ("mail", mail)):
            p = logs / f"{name}.log"
            p.write_text("\n".join(lines) + ("\n" if lines else ""))
            paths[name] = str(p)
        cfg = self.st.config
        cfg.update(http_logs=[paths["http"]], auth_logs=[paths["auth"]],
                   dns_logs=[paths["dns"]], mail_logs=[paths["mail"]],
                   integrity_paths=[])
        if config:
            cfg["feedback"] = config
        self.st._write("config.json", cfg)
        return paths

    def signals(self, kind=None):
        out = feedback.chaining_signals(self.st, reference=self.now)
        return [s for s in out if kind is None or s["kind"] == kind]

    def probing(self, ip, start, paths=None, gap=30):
        return [http(start + i * gap, ip, "GET", p, 404, agent="-")
                for i, p in enumerate(paths or probe_paths())]


class ChainingTests(FeedbackCase):
    def test_probe_then_credential_use_is_strong(self):
        ip, start = "203.0.113.50", self.now - 1800
        lines = self.probing(ip, start)
        lines.append(http(start + 320, ip, "GET", "/.hidden-config", 404, agent="-"))
        auth = [synthetic.auth_invalid(start + 360 + i * 20, ip, f"operator-{i}")
                for i in range(3)]
        auth.append(accepted(start + 540, ip, "svc-backup"))
        self.load(lines, auth)
        found = self.signals("probe_then_credential_use")
        self.assertEqual(len(found), 1, self.signals())
        s = found[0]
        self.assertEqual((s["family"], s["strength"], s["source"]),
                         ("feedback", "strong", ip))
        d = s["detail"]
        self.assertEqual((d["identity"], d["user"], d["outcome"], d["surface"]),
                         ("svc-backup", "svc-backup", "success", "ssh"))
        self.assertEqual(d["relation"], "same_source")
        self.assertTrue(d["rapid"])
        self.assertLessEqual(d["seconds_after_last_probe"], 200)
        self.assertTrue(d["first_successful_use_of_identity_in_window"])
        self.assertTrue(d["first_use_from_this_source_in_window"])
        self.assertEqual(d["probe"]["families"], ["auth", "http"])
        self.assertGreaterEqual(d["probe"]["hostile_shapes"], 1)

    def test_benign_admin_browsing_then_login_is_not_flagged(self):
        ip, start = "192.0.2.50", self.now - 3600
        lines = []
        for i, page in enumerate(("/", "/docs", "/docs/install", "/pricing",
                                  "/admin", "/admin/users", "/docs/api")):
            ts = start + i * 240
            lines.append(http(ts, ip, "GET", page, 200, size=8192))
            lines += [http(ts + 1 + j, ip, "GET", f"/static/asset-{j}.css", 200)
                      for j in range(6)]
        lines.append(http(start + 700, ip, "GET", "/pricng", 404))     # a typo
        lines.append(http(start + 740, ip, "GET", "/docs/instal", 404))
        self.load(lines, [accepted(self.now - 600, ip, "admin")])
        self.assertEqual(self.signals(), [],
                         "reading the docs and signing in isn't a signature")

    def test_established_identity_survives_a_bad_deploy(self):
        # The administrator was signing in from here long before a deploy
        # broke a dozen links. Probing that starts after an identity is
        # established doesn't explain that identity.
        ip, start = "192.0.2.51", self.now - 7200
        auth = [accepted(start, ip, "admin"),
                accepted(self.now - 300, ip, "admin")]
        self.load(self.probing(ip, self.now - 1500, gap=45), auth)
        self.assertEqual(self.signals("probe_then_credential_use"), [])

    def test_failed_presentation_and_related_source_stay_weak(self):
        prober, neighbour, start = "203.0.113.51", "203.0.113.52", self.now - 1800
        auth = [failed_real(start + 500, prober, "svc-backup"),
                accepted(start + 560, neighbour, "deploy")]
        self.load(self.probing(prober, start), auth)
        found = {(s["source"], s["detail"]["identity"]): s
                 for s in self.signals("probe_then_credential_use")}
        self.assertEqual(found[(prober, "svc-backup")]["strength"], "weak")
        related = found[(neighbour, "deploy")]
        self.assertEqual(related["strength"], "weak")
        self.assertEqual(related["detail"]["relation"], "shared_prefix")
        self.assertEqual(related["detail"]["probe_source"], prober)
        self.assertEqual(related["detail"]["graph"]["related_sources"], [prober])

    def test_canary_credential_use_needs_no_other_evidence(self):
        canary = denial.register_canary(self.st, "username", label="decoy")
        ip = "203.0.113.53"
        self.load([http(self.now - 900, ip, "GET", "/", 200)],
                  [synthetic.auth_invalid(self.now - 300, ip, canary["value"])])
        found = self.signals("canary_credential_use")
        self.assertEqual([(s["strength"], s["detail"]["identity"]) for s in found],
                         [("strong", canary["value"])])

    def test_authenticated_http_counts_as_a_credential_surface(self):
        ip, start = "203.0.113.54", self.now - 1800
        lines = self.probing(ip, start)
        lines.append(http(start + 420, ip, "GET", "/account", 200, user="svc-web"))
        self.load(lines)
        found = self.signals("probe_then_credential_use")
        self.assertEqual([(s["detail"]["surface"], s["detail"]["identity"])
                          for s in found], [("http", "svc-web")])

    def test_broad_enumeration_then_narrow_followup(self):
        ip, start = "203.0.113.55", self.now - 2400
        lines = self.probing(ip, start, gap=20)
        lines += [http(start + 220, ip, "GET", "/admin", 403, agent="-"),
                  http(start + 240, ip, "GET", "/api/private", 401, agent="-"),
                  http(start + 260, ip, "GET", "/more/gone", 404, agent="-")]
        # The planner's next round, in log form: only what answered.
        lines += [http(start + 400, ip, "POST", "/admin", 403, agent="-"),
                  http(start + 420, ip, "GET", "/admin/users", 403, agent="-"),
                  http(start + 440, ip, "GET", "/api/private/keys", 401, agent="-"),
                  http(start + 460, ip, "POST", "/api/private", 401, agent="-"),
                  http(start + 480, ip, "GET", "/admin?debug=1", 403, agent="-"),
                  http(start + 500, ip, "GET", "/admin/config.bak", 403, agent="-")]
        self.load(lines)
        found = self.signals("probe_then_targeted_followup")
        self.assertEqual(len(found), 1, self.signals())
        d = found[0]["detail"]
        self.assertEqual(found[0]["strength"], "strong")
        self.assertEqual(d["existed_paths_revisited"], ["/admin", "/api/private"])
        self.assertEqual(d["existed_statuses"], {"/admin": 403, "/api/private": 401})
        self.assertTrue(d["marks"]["distinguishing_refusal_revisited"])
        self.assertTrue(d["marks"]["method_change"])
        self.assertTrue(d["marks"]["subpath_exploration"])

    def test_rereading_pages_that_worked_is_just_reading(self):
        ip, start = "192.0.2.55", self.now - 3600
        lines = [http(start, ip, "GET", "/docs/guide", 200, size=9000)]
        lines += self.probing(ip, start + 300, paths=[f"/docs/retired-{i}"
                                                      for i in range(10)], gap=60)
        lines += [http(start + 1500 + i * 300, ip, "GET", "/docs/guide", 200, size=9000)
                  for i in range(4)]
        self.load(lines)
        self.assertEqual(self.signals("probe_then_targeted_followup"), [])

    def test_parallel_workers_overlap_and_collide(self):
        ip, start = "203.0.113.56", self.now - 1200
        lines = [http(start + i * 4, ip, "GET", p, 404, agent="-")
                 for i, p in enumerate(probe_paths(8))]
        lines += [http(start + 10 + i * 4, ip, "GET", p, 404, agent="-")
                  for i, p in enumerate(probe_paths(8)[:3])]   # exact repeats
        dns = [synthetic.dns_json(start + 5 + i * 6, ip, f"host-{i}.example.com")
               for i in range(3)]
        auth = [synthetic.auth_invalid(start + 8 + i * 7, ip, f"operator-{i}")
                for i in range(2)]
        self.load(lines, auth, dns)
        found = self.signals("parallel_worker_shape")
        self.assertEqual(len(found), 1, self.signals())
        d = found[0]["detail"]
        self.assertEqual(found[0]["strength"], "strong")
        self.assertIn("overlapping_distinct_probes", d["signatures"])
        self.assertIn("duplicate_colliding_requests", d["signatures"])
        self.assertEqual(d["families_in_window"], ["auth", "dns", "http"])
        self.assertGreaterEqual(d["colliding_duplicate_questions"], 3)

    def test_a_busy_browser_and_a_health_checker_are_not_workers(self):
        ip, checker, start = "192.0.2.56", "192.0.2.57", self.now - 1800
        lines = []
        for i in range(60):        # parallel, duplicated, and entirely fine
            lines.append(http(start + i // 6, ip, "GET",
                              f"/static/asset-{i % 12}.js", 200))
        lines += [http(start + i * 10, checker, "GET", "/healthz", 200,
                       agent="health-checker/1.0") for i in range(120)]
        self.load(lines)
        self.assertEqual(self.signals(), [])

    def test_exemptions_and_the_off_switch(self):
        ip, start = "203.0.113.57", self.now - 1800
        self.load(self.probing(ip, start),
                  [accepted(start + 500, ip, "svc-backup")],
                  exempt_sources=["203.0.113.0/24"])
        self.assertEqual(self.signals(), [])
        self.load(self.probing(ip, start),
                  [accepted(start + 500, ip, "svc-backup")], enabled=False)
        self.assertEqual(feedback.watch_feedback(self.st, reference=self.now), [])

    def test_evidence_is_truncated_data_not_instructions(self):
        ip, start = "203.0.113.58", self.now - 1800
        paths = [f"/gone-{i}-" + "x" * 400 for i in range(10)]
        self.load(self.probing(ip, start, paths=paths),
                  [accepted(start + 500, ip, "svc-backup")])
        d = self.signals("probe_then_credential_use")[0]["detail"]
        self.assertTrue(all(len(t) <= 200 for t in d["probe"]["targets"]))
        self.assertLessEqual(len(d["probe"]["targets"]), 12)
        json.dumps(d)      # typed and serialisable, all the way down


UNIFORM_SAMPLES = [
    {"label": k, "kind": k, "status": 404, "headers": {"Server": "nginx"},
     "body": "Not found.\n"}
    for k in ("missing", "forbidden", "dotfile", "honeypot")]
LEAKY_SAMPLES = [
    {"label": "missing", "kind": "missing", "status": 404,
     "headers": {"Server": "nginx/1.24.0 (Ubuntu)", "X-Powered-By": "PHP/8.2"},
     "body": "404 Not Found, nginx/1.24.0"},
    {"label": "forbidden", "kind": "forbidden", "status": 403,
     "headers": {"Server": "nginx/1.24.0 (Ubuntu)"},
     "body": "403 Forbidden: /var/www/app/admin"},
    {"label": "dotfile", "kind": "dotfile", "status": 403,
     "headers": {"Server": "nginx/1.24.0 (Ubuntu)"}, "body": "403 Forbidden"},
]


class YieldTests(FeedbackCase):
    QUESTIONS = probe_paths(12) + ["/admin", "/api/private", "/old-page",
                                   "/upload", "/.hidden-config", "/backup.sql"]

    def test_uniform_refusals_yield_nothing_and_leaky_ones_pay(self):
        ip, start = "203.0.113.60", self.now - 1800
        self.load([http(start + i * 20, ip, "GET", p, 404, size=512, agent="-")
                   for i, p in enumerate(self.QUESTIONS)])
        uniform = feedback.measure_yield(self.st, samples=UNIFORM_SAMPLES,
                                         reference=self.now)
        u = uniform["per_source"][0]
        self.assertEqual(u["yield_score"], 0)
        self.assertEqual(u["existence_oracle"], "none_observed")
        self.assertEqual(u["refusals_that_taught_nothing"], len(self.QUESTIONS))
        self.assertEqual(uniform["overall"]["sources_that_learned_nothing"], 1)
        checks = {c["check"]: c["status"] for c in uniform["denial_checks"]}
        self.assertEqual(checks["uniform_refusal"], "pass")
        self.assertEqual(checks["existence_oracle"], "pass")

        answers = {"/admin": 403, "/api/private": 401, "/old-page": 410,
                   "/upload": 405}
        self.load([http(start + i * 20, ip, "GET", p, answers.get(p, 404),
                        size=400 + i * 17, agent="-")
                   for i, p in enumerate(self.QUESTIONS)])
        leaky = feedback.measure_yield(self.st, samples=LEAKY_SAMPLES,
                                       reference=self.now)
        s = leaky["per_source"][0]
        self.assertEqual(s["questions_asked"], u["questions_asked"])   # same questions
        self.assertGreaterEqual(s["yield_score"], 35, s)
        self.assertEqual(s["facts"]["existence_confirmed"], 4)
        self.assertEqual(s["facts"]["nonexistence_confirmed"],
                         len(self.QUESTIONS) - 4)
        self.assertGreaterEqual(s["facts"]["version_banner_shown"], 2)
        self.assertEqual(s["existence_oracle"], "observed")
        self.assertEqual(s["evidence"]["paths_confirmed_to_exist"],
                         ["/admin", "/api/private", "/old-page", "/upload"])
        self.assertTrue(leaky["samples"]["banners"])
        checks = {c["check"]: c["status"] for c in leaky["denial_checks"]}
        self.assertEqual(checks["existence_oracle"], "fail")

    def test_samples_can_prove_an_oracle_the_log_never_showed(self):
        # Only 404s in the log, but your own samples say forbidden answers
        # differently. Every 404 was a reliable no all along.
        ip, start = "203.0.113.61", self.now - 1800
        self.load(self.probing(ip, start))
        s = feedback.measure_yield(self.st, samples=LEAKY_SAMPLES,
                                   reference=self.now)["per_source"][0]
        self.assertEqual(s["existence_oracle"], "proven_by_samples")
        self.assertEqual(s["facts"]["nonexistence_confirmed"], 10)

    def test_without_samples_banners_are_unproven_not_zero_by_assumption(self):
        ip, start = "203.0.113.62", self.now - 1800
        self.load(self.probing(ip, start))
        y = feedback.measure_yield(self.st, reference=self.now)
        self.assertFalse(y["samples"]["present"])
        self.assertIn("unproven", y["basis"])
        self.assertEqual(y["denial_checks"][0]["status"], "unproven")

    def test_usernames_are_server_side_and_recipients_are_not(self):
        ip, start = "203.0.113.63", self.now - 1800
        auth = [synthetic.auth_invalid(start + i * 20, ip, f"ghost-{i}")
                for i in range(4)] + [failed_real(start + 200, ip, "svc-backup")]
        mail = [synthetic.mail_rejected(start + 300 + i * 20, ip,
                                        f"person-{i}@example.com") for i in range(3)]
        mail.append(json.dumps({"ts": start + 400, "source": ip,
                                "event": "rcpt_accepted",
                                "recipient": "support@example.com"}))
        self.load(auth=auth, mail=mail)
        s = feedback.measure_yield(self.st, reference=self.now)["per_source"][0]
        self.assertEqual(s["facts"]["valid_recipient_confirmed"], 1)
        self.assertEqual(s["facts"]["recipient_nonexistence_confirmed"], 3)
        self.assertEqual(s["yield_score"], 3 + 3)     # SMTP said it out loud
        self.assertEqual(s["server_side_only"]["valid_usernames_your_log_saw"],
                         ["svc-backup"])
        self.assertEqual(s["server_side_only"]["invalid_usernames_tried"], 4)


class GraphTests(FeedbackCase):
    def incident(self):
        """A real recorded incident: signals, then the gate and an executor."""
        ip, start = "203.0.113.70", self.now - 1800
        lines = self.probing(ip, start)
        lines.append(http(start + 320, ip, "GET", "/.hidden-config", 404, agent="-"))
        paths = self.load(lines, [accepted(start + 500, ip, "svc-backup")])
        signals = self.signals()
        self.assertTrue(signals)
        for s in signals:
            self.st.audit("signal", s)          # what core.run_once does
        for action, target in (("block_source", ip),
                               ("suspend_identity", "svc-backup")):
            self.st.audit("proposal", {"action": action, "target": target,
                                       "evidence_kinds": [s["kind"] for s in signals]})
            env = core.make_envelope(self.st, action, target, signals)
            verdict = core.gate(self.st, env)
            self.assertTrue(verdict["payload"]["allow"], verdict["payload"])
            core.execute(self.st, env, verdict)
        return ip, paths

    def test_the_graph_still_answers_after_the_logs_are_gone(self):
        ip, paths = self.incident()
        for p in paths.values():
            Path(p).unlink()
        graph = feedback.incident_graph(self.st)
        self.assertTrue(graph["chain"]["ok"])
        self.assertEqual(len(graph["incidents"]), 1, graph["incidents"])
        incident = graph["incidents"][0]
        self.assertEqual(incident["origin"], ip)
        self.assertEqual(incident["first_family"], "http")
        self.assertIn(incident["first_target"], probe_paths())
        self.assertIn("svc-backup", incident["chained_into"]["identity"])
        self.assertIn(f"block_source:{ip}", incident["chained_into"]["containment"])
        self.assertIn("suspend_identity:svc-backup",
                      incident["chained_into"]["containment"])
        self.assertTrue(all(isinstance(e["seq"], int) for e in graph["edges"]))
        identity = next(n for n in graph["nodes"] if n["id"] == "identity:svc-backup")
        self.assertEqual(identity["origins"], [f"origin:{ip}"])
        containment = next(n for n in graph["nodes"]
                           if n["id"] == f"containment:block_source:{ip}")
        self.assertEqual([h["event"] for h in containment["attributes"]["history"]],
                         ["proposal", "verdict", "action"])
        text = feedback.render_graph_text(graph)
        for expected in (ip, "svc-backup", "block_source", "audit chain alone"):
            self.assertIn(expected, text)
        out = feedback.export_incident_graph(self.st, self.root / "graph.json")
        self.assertTrue(out["chain_ok"])
        self.assertEqual(json.loads((self.root / "graph.json").read_text())["counts"],
                         graph["counts"])

    def test_a_shared_target_doesnt_merge_two_incidents(self):
        for ip, identity in (("203.0.113.71", "svc-a"), ("198.51.100.71", "svc-b")):
            self.st.audit("signal", {
                "family": "feedback", "kind": "probe_then_credential_use",
                "strength": "strong", "source": ip, "ts": self.now,
                "detail": {"identity": identity, "graph": {
                    "identities": [identity], "targets": ["/admin"],
                    "related_sources": [],
                    "origin": {"first_seen": self.now - 600, "first_family": "http",
                               "first_target": "/admin"}}}})
        incidents = {i["origin"]: i for i in feedback.incident_graph(self.st)["incidents"]}
        self.assertEqual(set(incidents), {"203.0.113.71", "198.51.100.71"})
        self.assertEqual(incidents["203.0.113.71"]["chained_into"]["identity"], ["svc-a"])
        self.assertEqual(incidents["198.51.100.71"]["chained_into"]["identity"], ["svc-b"])

    def test_first_touch_origins_and_canaries_carry_through(self):
        ip = "203.0.113.72"
        self.st.audit("origin", {
            "source": ip, "score": 17, "tier": "block", "families": ["dns", "http"],
            "contributions": [{"family": "cohort", "rule": "shared", "points": 6,
                               "evidence": {"peers": ["203.0.113.73"]}}],
            "canary_touches": [{"canary_id": "canary-1", "kind": "honeypot_path",
                                "value": "/backup/", "family": "http",
                                "ts": self.now, "label": "honeypot"}],
            "origin": {"first_seen": self.now - 900, "first_family": "dns",
                       "first_target": "host-0.example.com", "first_kind": "A"}})
        graph = feedback.incident_graph(self.st)
        incident = graph["incidents"][0]
        self.assertEqual(incident["first_target"], "host-0.example.com")
        self.assertIn("/backup/", incident["chained_into"]["target"])
        self.assertIn("203.0.113.73", incident["chained_into"]["source"])

    def test_a_tampered_chain_says_so_in_the_graph(self):
        self.incident()
        path = self.st.root / "audit.jsonl"
        lines = path.read_text().splitlines()
        entry = json.loads(lines[2]); entry["data"] = {"rewritten": True}
        lines[2] = json.dumps(entry, sort_keys=True)
        path.write_text("\n".join(lines) + "\n")
        graph = feedback.incident_graph(self.st)
        self.assertFalse(graph["chain"]["ok"])
        self.assertIn("FAILED", feedback.render_graph_text(graph))

    def test_an_empty_chain_is_empty_rather_than_reassuring(self):
        graph = feedback.incident_graph(self.st)
        self.assertEqual(graph["incidents"], [])
        self.assertIn("isn't the same as nothing having happened",
                      feedback.render_graph_text(graph))


class ReportTests(FeedbackCase):
    def test_the_report_combines_all_three_and_states_the_seam(self):
        ip, start = "203.0.113.80", self.now - 1800
        self.load(self.probing(ip, start), [accepted(start + 500, ip, "svc-backup")])
        report = feedback.feedback_report(self.st, samples=UNIFORM_SAMPLES,
                                          reference=self.now)
        self.assertGreaterEqual(report["signal_counts"]["total"], 1)
        self.assertEqual(report["signal_counts"]["not_yet_in_chain"],
                         report["signal_counts"]["total"])
        self.assertEqual(report["information_yield"]["overall"]["yield_score"], 0)
        self.assertEqual(report["incident_graph"]["incidents"], [])
        self.assertTrue(report["limits"])
        json.dumps(report)
        text = feedback.render_feedback_report(report)
        for heading in ("Chaining signatures", "Information yield",
                        "Incident graph", "Limits"):
            self.assertIn(heading, text)

    def test_configured_samples_and_server_config_are_read(self):
        ip, start = "203.0.113.81", self.now - 1800
        samples = self.root / "samples.json"
        samples.write_text(json.dumps({"samples": LEAKY_SAMPLES}))
        config = self.root / "nginx.conf"
        config.write_text(denial.denial_config("nginx"))
        self.load(self.probing(ip, start), response_samples=str(samples),
                  server_config=str(config), server_type="nginx")
        y = feedback.measure_yield(self.st, reference=self.now)
        self.assertTrue(y["samples"]["present"])
        self.assertIn("version_tokens", {c["check"] for c in y["denial_checks"]})

    def test_signals_fit_the_existing_correlator(self):
        # No core change is required for these to be safe to record: a strong
        # feedback signal snapshots evidence today, and a weak one pools with
        # another family. Better proposals are an integration choice.
        ip, start = "203.0.113.82", self.now - 1800
        self.load(self.probing(ip, start), [accepted(start + 500, ip, "svc-backup")])
        signals = self.signals()
        self.assertTrue(all(set(s) == {"family", "kind", "strength", "source",
                                       "detail", "ts"} for s in signals))
        self.assertTrue(core.correlate(self.st, signals))


if __name__ == "__main__":
    unittest.main()
