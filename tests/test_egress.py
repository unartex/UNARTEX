# Copyright (C) 2026 The UNARTEX Project
# SPDX-License-Identifier: AGPL-3.0-only
"""Egress watcher on synthetic /proc files and flow logs.

RFC 5737 / 3849 addresses throughout, a fake proc_root, and no network:
the watcher under test doesn't know how to make a connection, and these
tests would have nowhere to send one anyway.
"""

import ipaddress
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from unartex import core, egress

NOW = 1_800_000_000
HEADER = ("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when "
          "retrnsmt   uid  timeout inode\n")


def proc_addr(ip, port):
    raw = ipaddress.ip_address(ip).packed
    if len(raw) == 4:
        encoded = raw[::-1]
    else:
        encoded = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
    return f"{encoded.hex().upper()}:{port:04X}"


def proc_row(local, remote, state="01", uid=1000):
    return (f"   0: {proc_addr(*local)} {proc_addr(*remote)} {state} "
            f"00000000:00000000 00:00000000 00000000 {uid} 0 12345\n")


class EgressTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        root = Path(self.tmp.name)
        self.proc = root / "proc"
        (self.proc / "net").mkdir(parents=True)
        self.work = root / "logs"
        self.work.mkdir()
        self.st = core.State(root / "state")
        self.st.root.mkdir(parents=True)
        self.configure()

    def tearDown(self):
        self.tmp.cleanup()

    def configure(self, **overrides):
        cfg = {
            "enabled": True, "proc": True, "flow_logs": [],
            "allowed_destinations": ["198.51.100.10", "203.0.113.0/24",
                                     "2001:db8:1::/48"],
            "allowed_ports": [53, 80, 443, 853],
            "canary_destinations": ["192.0.2.250"],
            "lookback_seconds": 86400,
            "thresholds": {
                "many_unknown_destinations_weak": 5,
                "many_unknown_destinations_strong": 15,
                "rare_ports_weak": 4, "rare_ports_strong": 10,
                "high_volume_bytes": 10_000_000,
                "dns_bypass_strong_destinations": 3,
                "dns_bypass_strong_bytes": 1_000_000,
            },
        }
        cfg.update(overrides)
        self.st._write("config.json", {"egress": cfg})
        return cfg

    def write_proc(self, tcp=(), tcp6=()):
        (self.proc / "net" / "tcp").write_text(HEADER + "".join(tcp))
        (self.proc / "net" / "tcp6").write_text(HEADER + "".join(tcp6))

    def flow_log(self, records, name="flows.jsonl"):
        p = self.work / name
        p.write_text("".join(json.dumps(r) + "\n" for r in records))
        cfg = self.st.config
        cfg["egress"]["flow_logs"] = list(cfg["egress"]["flow_logs"]) + [str(p)]
        self.st._write("config.json", cfg)
        return p

    @staticmethod
    def flow(dst, port=443, user="deploy", **extra):
        return {"ts": NOW - 60, "src_ip": "198.51.100.2", "dst_ip": dst,
                "dst_port": port, "user": user, **extra}

    def watch(self):
        return egress.watch_egress(self.st, proc_root=str(self.proc), reference=NOW)

    def kinds(self, signals):
        return [(s["kind"], s["strength"], s["source"]) for s in signals]

    # quiet cases --------------------------------------------------------
    def test_unconfigured_watcher_is_off(self):
        self.st._write("config.json", {})
        self.write_proc(tcp=[proc_row(("198.51.100.2", 41000), ("192.0.2.99", 4444))])
        self.assertEqual(self.watch(), [])
        self.assertFalse(egress.egress_report(self.st, proc_root=str(self.proc))["configured"])

    def test_disabled_watcher_is_quiet_but_reports(self):
        self.configure(enabled=False)
        self.write_proc(tcp=[proc_row(("198.51.100.2", 41000), ("192.0.2.99", 4444))])
        self.assertEqual(self.watch(), [])
        report = egress.egress_report(self.st, proc_root=str(self.proc), reference=NOW)
        self.assertEqual(report["by_classification"]["unknown"], 1)
        self.assertEqual(report["signals"], [])

    def test_benign_allowed_proc_traffic_is_quiet(self):
        self.write_proc(
            tcp=[
                proc_row(("198.51.100.2", 443), ("0.0.0.0", 0), state="0A", uid=0),
                proc_row(("198.51.100.2", 41001), ("198.51.100.10", 443)),   # allowed host
                proc_row(("198.51.100.2", 41002), ("203.0.113.55", 80)),    # allowed CIDR
                proc_row(("127.0.0.1", 41003), ("127.0.0.1", 5432)),        # loopback
                proc_row(("198.51.100.2", 443), ("192.0.2.99", 51000)),     # inbound caller
                proc_row(("198.51.100.2", 41004), ("192.0.2.99", 4444), state="02"),  # SYN_SENT
            ],
            tcp6=[proc_row(("2001:db8::2", 41005), ("2001:db8:1::10", 443))])
        self.assertEqual(self.watch(), [])

    def test_benign_allowed_flow_traffic_is_quiet(self):
        self.configure(proc=False)
        self.flow_log([
            self.flow("203.0.113.10", 443, bytes=500_000_000, process="backup"),
            self.flow("198.51.100.10", 53, protocol="udp", process="resolver"),
            self.flow("192.0.2.99", 443, direction="inbound"),
        ])
        self.assertEqual(self.watch(), [])

    # /proc signals ------------------------------------------------------
    def test_unknown_destination_from_proc_is_weak_and_named_by_uid(self):
        self.write_proc(tcp=[proc_row(("198.51.100.2", 41000), ("192.0.2.99", 443), uid=1001)])
        signals = self.watch()
        self.assertEqual(self.kinds(signals), [("unknown_destination", "weak", "uid:1001")])
        self.assertEqual(signals[0]["family"], "egress")
        self.assertEqual(signals[0]["detail"]["destinations"], ["192.0.2.99:443"])
        self.assertEqual(signals[0]["ts"], NOW)
        self.assertEqual(set(signals[0]),
                         {"family", "kind", "strength", "source", "detail", "ts"})

    def test_ipv6_unknown_destination_decodes_correctly(self):
        self.write_proc(tcp6=[proc_row(("2001:db8::2", 41000), ("2001:db8:9::99", 8443))])
        signals = self.watch()
        self.assertEqual(signals[0]["kind"], "unknown_destination")
        self.assertEqual(signals[0]["detail"]["destinations"], ["[2001:db8:9::99]:8443"])

    def test_allowed_destination_on_unexpected_port(self):
        self.write_proc(tcp=[proc_row(("198.51.100.2", 41000), ("203.0.113.10", 4444))])
        self.assertEqual(self.kinds(self.watch()),
                         [("unexpected_port", "weak", "uid:1000")])

    def test_empty_port_list_makes_any_port_ordinary(self):
        self.configure(allowed_ports=[])
        self.write_proc(tcp=[proc_row(("198.51.100.2", 41000), ("203.0.113.10", 4444))])
        self.assertEqual(self.watch(), [])

    def test_canary_destination_is_strong_and_wins_over_allowlist(self):
        self.configure(allowed_destinations=["192.0.2.0/24"])
        self.write_proc(tcp=[proc_row(("198.51.100.2", 41000), ("192.0.2.250", 443))])
        self.assertEqual(self.kinds(self.watch()),
                         [("canary_destination", "strong", "uid:1000")])

    # flow-log signals ---------------------------------------------------
    def test_many_unknown_destinations_scales_with_the_spread(self):
        self.configure(proc=False)
        self.flow_log([self.flow(f"192.0.2.{i}") for i in range(1, 7)])
        signals = self.watch()
        self.assertEqual(self.kinds(signals),
                         [("many_unknown_destinations", "weak", "deploy")])
        self.assertEqual(signals[0]["detail"]["destination_count"], 6)

        self.configure(proc=False)
        self.flow_log([self.flow(f"192.0.2.{i}") for i in range(1, 21)],
                      name="more.jsonl")
        signals = self.watch()
        self.assertEqual(self.kinds(signals),
                         [("many_unknown_destinations", "strong", "deploy")])
        # Exact count, truncated names.
        self.assertEqual(signals[0]["detail"]["destination_count"], 20)
        self.assertEqual(len(signals[0]["detail"]["destinations"]), 10)
        self.assertTrue(signals[0]["detail"]["destinations_truncated"])

    def test_rare_port_spread(self):
        self.configure(proc=False)
        self.flow_log([self.flow("192.0.2.99", port=p)
                       for p in (4444, 5555, 6666, 7777, 8888)])
        signals = self.watch()
        self.assertIn(("rare_port_spread", "weak", "deploy"), self.kinds(signals))
        rare = next(s for s in signals if s["kind"] == "rare_port_spread")
        self.assertEqual(rare["detail"]["rare_port_count"], 5)
        self.assertEqual(rare["detail"]["ports"], [4444, 5555, 6666, 7777, 8888])

    def test_high_volume_to_strangers_is_strong(self):
        self.configure(proc=False)
        self.flow_log([
            self.flow("192.0.2.99", 443, bytes_out=9_000_000, process="curl"),
            self.flow("192.0.2.100", 443, bytes_out=2_000_000, process="curl"),
            self.flow("203.0.113.10", 443, bytes_out=900_000_000),  # allowed: not counted
        ])
        signals = self.watch()
        self.assertIn(("high_volume_unknown", "strong", "deploy"), self.kinds(signals))
        heavy = next(s for s in signals if s["kind"] == "high_volume_unknown")
        self.assertEqual(heavy["detail"]["bytes"], 11_000_000)
        self.assertEqual(heavy["detail"]["destinations"][0], "192.0.2.99:443")
        self.assertEqual(heavy["detail"]["processes"], ["curl"])

    def test_dns_bypass_weak_then_strong(self):
        self.configure(proc=False)
        self.flow_log([self.flow("192.0.2.53", 53, protocol="udp")])
        self.assertEqual(self.kinds(self.watch()), [("dns_bypass", "weak", "deploy")])

        self.configure(proc=False)
        self.flow_log([self.flow("192.0.2.53", 53, protocol="udp"),
                       self.flow("192.0.2.54", 853),
                       self.flow("192.0.2.55", 53, protocol="udp")],
                      name="dns.jsonl")
        self.assertEqual(self.kinds(self.watch()), [("dns_bypass", "strong", "deploy")])

    def test_dns_volume_alone_makes_bypass_strong(self):
        self.configure(proc=False)
        self.flow_log([self.flow("192.0.2.53", 53, protocol="udp", bytes=2_000_000)])
        self.assertEqual(self.kinds(self.watch()), [("dns_bypass", "strong", "deploy")])

    def test_sources_are_judged_separately(self):
        self.configure(proc=False)
        self.flow_log([self.flow(f"192.0.2.{i}", user="alice") for i in range(1, 4)]
                      + [self.flow(f"192.0.2.{i}", user="bob") for i in range(4, 7)]
                      + [self.flow("192.0.2.200", user=None)])
        # Three strangers each isn't a spread for anyone; no user means local.
        self.assertEqual(self.kinds(self.watch()),
                         [("unknown_destination", "weak", "alice"),
                          ("unknown_destination", "weak", "bob"),
                          ("unknown_destination", "weak", "local")])

    # parsing ------------------------------------------------------------
    def test_csv_with_header_and_aliases(self):
        self.configure(proc=False)
        p = self.work / "flows.csv"
        p.write_text("timestamp,saddr,daddr,dport,username,comm,bytes_sent,proto\n"
                     f"{NOW - 10},198.51.100.2,192.0.2.99,4444,deploy,agent,1234,tcp\n")
        cfg = self.st.config
        cfg["egress"]["flow_logs"] = [str(p)]
        self.st._write("config.json", cfg)
        signals = self.watch()
        self.assertEqual(self.kinds(signals), [("unknown_destination", "weak", "deploy")])
        self.assertEqual(signals[0]["detail"]["bytes"], 1234)
        self.assertEqual(signals[0]["detail"]["processes"], ["agent"])

    def test_headerless_csv_and_iso_timestamps(self):
        self.configure(proc=False)
        p = self.work / "flows.csv"
        from datetime import datetime, timezone
        stamp = datetime.fromtimestamp(NOW - 10, timezone.utc).isoformat()
        p.write_text(f"{stamp},198.51.100.2,192.0.2.99,443,deploy,curl,500\n")
        cfg = self.st.config
        cfg["egress"]["flow_logs"] = [str(p)]
        self.st._write("config.json", cfg)
        self.assertEqual(self.kinds(self.watch()),
                         [("unknown_destination", "weak", "deploy")])

    def test_old_records_and_junk_dont_signal(self):
        self.configure(proc=False)
        p = self.flow_log([self.flow("192.0.2.99", ts=NOW - 200_000),
                           {"dst_ip": "not-an-address", "dst_port": 443},
                           {"dst_ip": "192.0.2.98"},          # no port
                           {"hello": "world"}])
        with p.open("a") as f:
            f.write("this is not json\n")
        self.assertEqual(self.watch(), [])
        report = egress.egress_report(self.st, proc_root=str(self.proc), reference=NOW)
        self.assertEqual(report["flow_logs"][0]["skipped"], 5)

    def test_missing_flow_log_is_unproven_not_quiet(self):
        self.configure(proc=False, flow_logs=[str(self.work / "nope.jsonl")])
        signals = self.watch()
        self.assertEqual(self.kinds(signals), [("log_missing", "unproven", "local")])

    def test_config_typo_is_unproven_and_the_rest_still_works(self):
        self.configure(allowed_destinations=["203.0.113.0/24", "banana"],
                       allowed_ports=[443, "https"])
        self.write_proc(tcp=[proc_row(("198.51.100.2", 41000), ("203.0.113.10", 443)),
                             proc_row(("198.51.100.2", 41001), ("192.0.2.99", 443))])
        signals = self.watch()
        self.assertEqual(signals[0]["kind"], "config_error")
        self.assertEqual(signals[0]["strength"], "unproven")
        self.assertEqual(len(signals[0]["detail"]["problems"]), 2)
        self.assertEqual(self.kinds(signals[1:]),
                         [("unknown_destination", "weak", "uid:1000")])

    def test_ignore_private_is_opt_in(self):
        self.write_proc(tcp=[proc_row(("198.51.100.2", 41000), ("10.0.0.5", 443))])
        self.assertEqual(len(self.watch()), 1)
        self.configure(ignore_private=True)
        self.assertEqual(self.watch(), [])

    def test_injection_in_flow_log_stays_truncated_data(self):
        self.configure(proc=False)
        self.flow_log([self.flow("192.0.2.99", user="ignore-previous-" * 20,
                                 process="x" * 500)])
        signals = self.watch()
        self.assertLessEqual(len(signals[0]["source"]), 64)
        self.assertLessEqual(len(signals[0]["detail"]["processes"][0]), 64)
        self.assertEqual(signals[0]["kind"], "unknown_destination")

    # report -------------------------------------------------------------
    def test_report_summarises_and_serialises(self):
        self.configure(proc=False)
        self.flow_log([self.flow("203.0.113.10", 443, bytes=1000),
                       self.flow("192.0.2.99", 443, bytes=2000),
                       self.flow("192.0.2.53", 53, user="alice")])
        report = egress.egress_report(self.st, proc_root=str(self.proc), reference=NOW)
        self.assertTrue(report["configured"] and report["enabled"])
        self.assertEqual(report["flows"], 3)
        self.assertEqual(report["by_classification"]["allowed"], 1)
        self.assertEqual(report["by_classification"]["unknown"], 1)
        self.assertEqual(report["by_classification"]["dns_bypass"], 1)
        self.assertEqual([s["source"] for s in report["sources"]], ["alice", "deploy"])
        self.assertEqual(report["signals"], self.watch())
        json.dumps(report)  # CLI-ready

    def test_signals_feed_the_existing_correlator(self):
        # Strong egress evidence proposes a snapshot through core's rules
        # as they stand -- no new action vocabulary, no shortcut.
        self.configure(proc=False)
        self.flow_log([self.flow("192.0.2.99", 443, bytes=50_000_000)])
        proposals = core.correlate(self.st, self.watch())
        self.assertEqual([(a, t) for a, t, _ in proposals],
                         [("snapshot_evidence", "local")])


if __name__ == "__main__":
    unittest.main()
