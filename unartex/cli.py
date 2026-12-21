# Copyright (C) 2026 The UNARTEX Project
# SPDX-License-Identifier: AGPL-3.0-only
"""Command line. One command shows the whole loop: `unartex demo`."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from pathlib import Path

from ._brand import NAME, TAGLINE, VERSION
from . import adapters, core, denial, egress, feedback, first_touch, edge_state, operator, shipping, synthetic


def _print_run(out):
    signals = out["signals"]
    if not signals:
        print("Watchers: nothing to report.")
    for s in signals:
        print(f"  [{s['strength']:8}] {s['family']}/{s['kind']}  {s['source']}  {s['detail']}")
    for r in out["results"]:
        if r["allow"]:
            mins = (r["record"]["expires_at"] - r["record"]["applied_at"]) // 60
            print(f"Gate ALLOW -> {r['action']} {r['target']} (reverses itself in {mins} min)")
        else:
            print(f"Gate DENY  -> {r['action']} {r['target']}: {'; '.join(r['reasons'])}")
    if signals and not out["results"]:
        print("Correlator: no proposal met the rules. Recorded, not acted on.")


def demo(state=None):
    """Synthetic planted faults on a target you own: a temp directory.

    No network, no scanning, no real logs. Documentation-range addresses
    (RFC 5737) stand in for sources.
    """
    root = Path(state) if state else Path(tempfile.mkdtemp(prefix="unartex-demo-"))
    work = root / "synthetic"
    work.mkdir(parents=True, exist_ok=True)
    watched = work / "app.conf"
    watched.write_text("mode = production\n")
    st = core.init_state(root / "state", force=True)
    cfg = st.config
    cfg["http_logs"] = [str(work / "access.log")]
    cfg["auth_logs"] = [str(work / "auth.log")]
    cfg["integrity_paths"] = [str(watched)]
    cfg["first_touch"] = {**cfg["first_touch"], "enabled": False}  # act one is v0.1's loop
    st._write("config.json", cfg)
    core.record_baseline(st)

    print(f"{NAME} {VERSION} demo -- {TAGLINE}\n")
    print("Act one, the v0.1 loop. Planting faults in synthetic logs (RFC 5737 addresses, no network):")
    print("  1. one source enumerating 80 distinct paths that don't exist")
    print("  2. the same source failing SSH 35 times, then succeeding as 'deploy'")
    print("  3. a second source probing permissions and passwords, weakly, twice")
    print("  4. a watched config file changed after the baseline\n")
    http = [f'203.0.113.7 - - [20/Dec/2026:10:00:{i%60:02d} +0000] "GET /probe-{i} HTTP/1.1" 404 162 "-" "agent"'
            for i in range(80)]
    http += [f'198.51.100.9 - - [20/Dec/2026:10:01:{i:02d} +0000] "GET /admin/{i} HTTP/1.1" 403 162 "-" "agent"'
             for i in range(12)]
    http.append('192.0.2.5 - - [20/Dec/2026:10:02:00 +0000] "GET / HTTP/1.1" 200 512 "-" "browser"')
    (work / "access.log").write_text("\n".join(http) + "\n")
    auth = [f"Dec 20 10:00:{i%60:02d} host sshd[1]: Failed password for deploy from 203.0.113.7 port 40{i:03d} ssh2"
            for i in range(35)]
    auth.append("Dec 20 10:01:30 host sshd[1]: Accepted password for deploy from 203.0.113.7 port 40999 ssh2")
    auth += [f"Dec 20 10:02:{i:02d} host sshd[1]: Failed password for admin from 198.51.100.9 port 41{i:03d} ssh2"
             for i in range(12)]
    (work / "auth.log").write_text("\n".join(auth) + "\n")
    watched.write_text("mode = production\ndebug = true  # nobody approved this\n")

    _print_run(core.run_once(st))

    print("\nNow the part that matters -- what a hijacked proposer can't do:")
    env = core.make_envelope(st, "block_source", "203.0.113.7", [])
    v = core.gate(st, env)
    print(f"  legitimate envelope: {'ALLOW' if v['payload']['allow'] else 'DENY'}")
    v2 = core.gate(st, env)
    print(f"  same envelope replayed: DENY ({'; '.join(v2['payload']['reasons'])})")
    forged = core.make_envelope(st, "block_source", "203.0.113.7", [])
    forged["payload"]["args"]["target"] = "192.0.2.5"
    v3 = core.gate(st, forged)
    print(f"  target swapped after signing: DENY ({'; '.join(v3['payload']['reasons'])})")
    print("  'delete_data' isn't in the vocabulary at all, at any confidence.")

    check = st.verify_audit()
    print(f"\nAudit chain: {check['entries']} signed entries, "
          f"{'verifies clean' if check['ok'] else check['problems']}")
    demo_first_touch(root)
    print(f"\nState kept at {root} if you want to read it.")
    print("\nThat's mechanisms, proven on synthetic faults we wrote ourselves.")
    print("It isn't a detection rate and it isn't a claim about real attackers;")
    print("the README's limits section says why, at length.")
    return 0


def demo_first_touch(root):
    """Act two: the probes v0.1's thresholds would have missed, with numbers.

    All five probe scenarios and the benign corpus go into one set of logs,
    because that's how they'd actually arrive. The v0.1 watchers run first,
    alone, so the before number is measured rather than asserted.
    """
    scenarios = synthetic.probe_scenarios()
    benign = synthetic.benign_traffic()
    work = root / "first-touch"
    st = core.init_state(work / "state", force=True)
    paths = synthetic.write_logs(work / "logs", scenarios + [benign])
    cfg = st.config
    cfg.update(http_logs=[paths["http"]], auth_logs=[paths["auth"]],
               dns_logs=[paths["dns"]], mail_logs=[paths["mail"]],
               integrity_paths=[])
    st._write("config.json", cfg)
    denial.register_canary(st, "honeypot_path", label="honeypot", value="/backup/")

    print("\nAct two, first touch: meeting the probe where it starts.")
    print("Five synthetic probes and a benign corpus, mixed into one set of logs:\n")
    for sc in scenarios:
        print(f"  {sc['name']:20} {sc['summary']}")
    print(f"  {'benign':20} {benign['summary']}")

    before = []
    for watcher in core.WATCHERS:
        before.extend(watcher(st))
    print(f"\nBefore -- v0.1's four watchers alone: {len(before)} signal(s), "
          f"{len(core.correlate(st, before))} proposal(s).")
    print("Every probe above is in those logs. None of them is loud in any one log.")

    assessed = {a["source"]: a for a in first_touch.assess(st)}
    out = core.run_once(st)
    actions = {r["target"]: r for r in out["results"]}
    print("\nAfter -- first-touch scoring across families, timing, and shared targets:")
    print(f"  {'scenario':20} {'score':>5}  {'tier':8} action (gate verdict, TTL)")
    for sc in scenarios:
        for source in sc["sources"][:1]:
            a = assessed[source]
            r = actions.get(source, {})
            label = sc["name"] + (f" x{len(sc['sources'])}" if len(sc["sources"]) > 1 else "")
            print(f"  {label:20} {a['score']:>5}  {a['tier']:8} "
                  f"{r.get('action', 'none')} ({'ALLOW' if r.get('allow') else 'DENY'}, "
                  f"{(r['record']['expires_at'] - r['record']['applied_at']) // 60 if r.get('allow') else 0} min) "
                  f"families={','.join(a['families'])}")
            if len(sc["sources"]) > 1:
                cohort = [assessed[x] for x in sc["sources"]]
                print(f"      all {len(cohort)} scored {min(a['score'] for a in cohort)}-"
                      f"{max(a['score'] for a in cohort)}; "
                      f"{sum(1 for x in sc['sources'] if actions.get(x, {}).get('allow'))} "
                      f"throttled, none blocked -- " + ", ".join(
                          f"{c['rule']} +{c['points']}" for c in a["contributions"]))
            if len(sc["sources"]) == 1:
                print("      " + ", ".join(f"{c['rule']} +{c['points']}"
                                           for c in a["contributions"]))

    print("\nThe false-positive side, same logs, same run:")
    names = {"192.0.2.10": "browser", "192.0.2.11": "mistyper (3 typos)",
             "192.0.2.12": "health checker (180 req)", "192.0.2.13": "API client",
             "192.0.2.14": "polite crawler", "192.0.2.15": "mistyped recipient"}
    for source, label in names.items():
        a = assessed[source]
        print(f"  {label:26} score {a['score']:>2}  tier {a['tier']:8} containment: none")
    deploy = [assessed[s] for s in benign["sources"][6:]]
    print(f"  {'8 people, 2 broken links':26} score {max(a['score'] for a in deploy):>2}  "
          f"tier none     containment: none (the cohort rule's likeliest false positive)")
    print(f"  Benign sources contained: "
          f"{sum(1 for s in benign['sources'] if s in actions)} of {len(benign['sources'])}")

    origin = first_touch.origin_report(st, scenarios[0]["sources"][0])
    o = origin["origin"]
    print(f"\nEvidence of origin, read back from the signed chain alone:")
    print(f"  {origin['source']} started {o['first_seen_iso']} in {o['first_family']}, "
          f"first target {o['first_target']}")
    print(f"  {o['events']} pre-auth events over {o['span_seconds'] // 3600}h"
          f"{o['span_seconds'] % 3600 // 60:02d}m, by family {o['events_by_family']}; "
          f"score {origin['score']}, actions {[a['action'] for a in origin.get('actions', [])]}")

    leaky = denial.check_responses([
        {"label": "missing", "kind": "missing", "status": 404,
         "headers": {"Server": "nginx/1.24.0"}, "body": "404 Not Found\nnginx/1.24.0"},
        {"label": "forbidden", "kind": "forbidden", "status": 403,
         "headers": {"Server": "nginx/1.24.0"}, "body": "403 Forbidden"}])
    print("\nInformation denial, verify-only, on samples an operator captured:")
    for c in leaky:
        print(f"  [{c['status']:8}] {c['check']}: {c['detail']}")
    print("  `unartex denial-config` generates the snippet that fixes this shape;")
    print("  UNARTEX doesn't install it or reload anything, and it says so in the file.")
    check = st.verify_audit()
    print(f"\nFirst-touch audit chain: {check['entries']} signed entries, "
          f"{'verifies clean' if check['ok'] else check['problems']}")
    return st


def main(argv=None):
    p = argparse.ArgumentParser(prog="unartex", description=f"{NAME}: {TAGLINE}")
    p.add_argument("--version", action="version", version=f"{NAME} {VERSION}")
    sub = p.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("demo", help="planted-fault demonstration, no setup needed")
    d.add_argument("--state", help="keep the demo state here instead of a temp dir")
    for name, help_ in [("init", "create config, keys, and a signed mandate"),
                        ("run", "watch, correlate, gate, contain"),
                        ("status", "what's contained, what's revoked, chain head"),
                        ("verify-audit", "verify the signed audit chain offline"),
                        ("baseline", "record the integrity baseline"),
                        ("sweep", "reverse expired containment now"),
                        ("revoke", "revoke a component or mandate, effective immediately")]:
        s = sub.add_parser(name, help=help_)
        s.add_argument("--state", default="~/.unartex")
        if name == "init":
            s.add_argument("--force", action="store_true")
            s.add_argument("--remandate", action="store_true", help="re-issue the mandate from config.json")
        if name == "run":
            s.add_argument("--once", action="store_true")
            s.add_argument("--interval", type=int, default=60)
        if name == "revoke":
            s.add_argument("name", help="e.g. correlator, or a mandate id")
    for name, help_ in [("first-touch", "score every pre-auth source in your logs, benign zeros included"),
                        ("origin", "where did it start? answered from the signed chain alone"),
                        ("canary", "register or list canary tokens; optionally plant a decoy file"),
                        ("honeypot", "register honeypot paths and write the surfaces to install")]:
        s_ = sub.add_parser(name, help=help_)
        s_.add_argument("--state", default="~/.unartex")
        if name == "origin":
            s_.add_argument("source", nargs="?", help="one address, or omit for all")
        if name == "canary":
            s_.add_argument("--kind", choices=denial.CANARY_KINDS, default="http_path")
            s_.add_argument("--label", default="")
            s_.add_argument("--value", help="exact value (honeypot paths); omit to generate a token")
            s_.add_argument("--domain", default="example.com", help="your domain, for DNS and mail canaries")
            s_.add_argument("--plant", metavar="FILE", help="write a decoy config file holding canaries")
            s_.add_argument("--list", action="store_true")
        if name == "honeypot":
            s_.add_argument("--out", default="./unartex-honeypot")
            s_.add_argument("--path", action="append", dest="paths",
                            help="a guessable path you don't use; repeat as needed")
    dc = sub.add_parser("denial-config", help="generate a uniform-refusal server snippet (generated, not installed)")
    dc.add_argument("--server", choices=("nginx", "apache", "caddy"), default="nginx")
    dc.add_argument("--state", help="include honeypot paths registered in this state")
    dc.add_argument("--out", help="write here instead of printing")
    dk = sub.add_parser("denial-check", help="verify-only: check a server config and/or captured response samples")
    dk.add_argument("--server", choices=("nginx", "apache", "caddy"), default="nginx")
    dk.add_argument("--config", help="a server config file you own")
    dk.add_argument("--responses", help="JSON samples you captured; UNARTEX never fetches anything")
    g = sub.add_parser("grammar", help="run one request line through the deterministic grammar")
    g.add_argument("request", help='e.g. "GET /index HTTP/1.1"')

    # v0.3: adapters, egress, shipping, operator path, feedback loop
    def _state(name, help_):
        q = sub.add_parser(name, help=help_); q.add_argument("--state", default="~/.unartex"); return q
    q=_state("adapters","plan or apply firewall/mail/account enforcement of active containment")
    q.add_argument("--apply", action="store_true", help="actually run it; default is a full dry-run plan")
    q=_state("egress","outbound destinations judged against your allowlist (read-only)")
    q=_state("ship","ship signed audit bundles to destinations you configured")
    q.add_argument("--dry-run", action="store_true")
    q=_state("doctor","check config, logs, keys, mandate, and chain; changes nothing")
    q=_state("dry-run","signals and proposals with mandate eligibility; writes nothing")
    q=_state("report","period report from the signed chain alone"); q.add_argument("--hours",type=int,default=24)
    q=_state("feedback","chaining signatures and what probing learned"); q.add_argument("--json",action="store_true")
    q=_state("feedback-graph","incident graph from the signed chain alone")
    q.add_argument("--json",action="store_true"); q.add_argument("--out")
    q=_state("edge-export","signed containment document for the Rust/Go edge")
    q.add_argument("--out"); q.add_argument("--ttl",type=int,default=edge_state.DEFAULT_TTL_SECONDS)
    q=_state("yield","information yield: what a probe learned from your answers")
    q=sub.add_parser("discover",help="find candidate logs on this box; prints a config fragment, writes nothing")
    q=_state("systemd","render hardened systemd service+timer (generated, not installed)")
    q.add_argument("--out",default="./unartex-systemd"); q.add_argument("--user",default="unartex")
    q.add_argument("--interval",default="1min"); q.add_argument("--privileged",action="store_true")
    q.add_argument("--allow-network",action="store_true"); q.add_argument("--post",action="append",default=[])
    a = p.parse_args(argv)
    if a.cmd == "grammar":
        parsed = denial.parse_request_line(a.request)
        print("well-formed" if not parsed["violations"]
              else "rejected: " + ", ".join(parsed["violations"]))
        return 0 if not parsed["violations"] else 1
    if a.cmd == "denial-config":
        honeypots = []
        if a.state and core.State(Path(a.state).expanduser()).exists():
            st0 = core.State(Path(a.state).expanduser())
            honeypots = [c["value"] for c in denial.load_canaries(st0)
                         if c["kind"] == "honeypot_path"]
        text = denial.denial_config(a.server, honeypot_paths=honeypots)
        if a.out:
            Path(a.out).expanduser().write_text(text)
            print(f"Wrote {a.out}. Review it before installing; UNARTEX hasn't applied anything.")
        else:
            print(text, end="")
        return 0
    if a.cmd == "denial-check":
        checks = []
        if a.config:
            checks += denial.check_server_config(
                Path(a.config).expanduser().read_text(errors="replace"), a.server)
        if a.responses:
            checks += denial.check_responses(denial.load_samples(a.responses))
        if not checks:
            print("Give --config, --responses, or both.", file=sys.stderr); return 2
        for c in checks:
            print(f"[{c['status']:8}] {c['check']}: {c['detail']}")
        print("\nVerify-only. Text and samples can't prove a running server loaded "
              "this config or that an edge in front of it didn't add the version back.")
        return 1 if any(c["status"] == "fail" for c in checks) else 0
    if a.cmd == "demo":
        return demo(a.state)
    if a.cmd == "discover":
        found = operator.discover()
        for n in found["notes"]: print(n)
        print(json.dumps(found["config"], indent=2))
        print("\nPaste what you agree with into config.json. Nothing was written.")
        return 0
    root = Path(a.state).expanduser()
    if a.cmd == "init":
        if a.remandate and core.State(root).exists():
            st = core.State(root); m = core.issue_mandate(st)
            st.audit("mandate", {"id": m["id"]}); print(f"New signed mandate {m['id']}."); return 0
        st = core.init_state(root, force=a.force)
        print(f"Initialized {root}")
        print("Next: edit config.json to point at logs you own, then `unartex baseline` and `unartex run --once`.")
        print("The commander key in keys/ is the authority root. Move it somewhere you'd keep a signing key;")
        print("the workforce doesn't need it day to day, only for mandates and revocations.")
        return 0
    st = core.State(root)
    if not st.exists():
        print(f"No state at {root}. Run `unartex init --state {root}` first.", file=sys.stderr); return 2
    if a.cmd == "baseline":
        files = core.record_baseline(st); print(f"Baseline recorded for {len(files)} file(s)."); return 0
    if a.cmd == "run":
        while True:
            _print_run(core.run_once(st))
            if a.once:
                return 0
            time.sleep(a.interval)
    if a.cmd == "status":
        active = st._read("containment.json", {"active": []})["active"]
        rev = st._read("revocations.json", {"payload": {"revoked": []}})["payload"]["revoked"]
        print(json.dumps({"active_containment": active, "revoked": rev,
                          "audit": st.verify_audit()}, indent=2)); return 0
    if a.cmd == "verify-audit":
        c = st.verify_audit()
        print(f"{c['entries']} entries: {'OK' if c['ok'] else c['problems']}  head={c['head']}")
        return 0 if c["ok"] else 1
    if a.cmd == "sweep":
        print(f"Reversed {len(core.sweep(st))} expired containment(s)."); return 0
    if a.cmd == "first-touch":
        rows = first_touch.assess(st)
        if not rows:
            print("No dated pre-authentication events in the lookback window. "
                  "Check that dns_logs/mail_logs/http_logs/auth_logs point at logs you own.")
            return 0
        for r in rows:
            o = r["origin"]
            print(f"{r['source']:18} score {r['score']:>3}  {r['tier']:8} "
                  f"first {o['first_seen_iso']} {o['first_family']} {o['first_target']}  "
                  + ", ".join(f"{c['rule']} +{c['points']}" for c in r["contributions"]))
        print("\nScores only; `unartex run --once` is what proposes, gates, and records.")
        return 0
    if a.cmd == "origin":
        report = first_touch.origin_report(st, a.source)
        if not report:
            print("No origin entries in the chain yet. They appear when a source "
                  "reaches the record score during `unartex run`.")
            return 0
        print(json.dumps(report, indent=2)); return 0
    if a.cmd == "canary":
        if a.list:
            print(json.dumps(denial.load_canaries(st), indent=2)); return 0
        if a.plant:
            planted = denial.plant_decoy_file(st, a.plant, label=a.label or "decoy")
            print(f"Decoy written to {planted['path']}, holding username canary "
                  f"{planted['username_canary']['value']} and a file token.")
            print("Those credentials authenticate nowhere. Plant the file where only an "
                  "intruder would read it, never where a real process will try to use it.")
            return 0
        entry = denial.register_canary(st, a.kind, label=a.label, value=a.value,
                                       domain=a.domain)
        print(json.dumps(entry, indent=2))
        print("Registered. A random token isn't found by scanning, so plant it where "
              "only an intruder would read it; any touch in your logs then proves the decoy was read.")
        return 0
    if a.cmd == "honeypot":
        made = denial.make_honeypot(st, a.out, paths=a.paths)
        print(f"Honeypot paths registered: {', '.join(made['paths'])}")
        print(f"Surfaces written to {made['out']} (snippets for nginx/apache/caddy, a decoy file, a README).")
        print("Confirm none of those paths is real on your system before installing a snippet. "
              "UNARTEX runs no listener; your server logs the touch and the watcher reads it.")
        return 0

    if a.cmd == "discover":
        found = operator.discover()
        for n in found["notes"]: print(n)
        print(json.dumps(found["config"], indent=2))
        print("\nPaste what you agree with into config.json. Nothing was written.")
        return 0
    if a.cmd == "adapters":
        rep = adapters.sync_adapters(st, st.config, apply=a.apply)
        print(json.dumps(rep, indent=2))
        if not a.apply: print("\nDry run: nothing ran, nothing was written. --apply does it.", file=sys.stderr)
        return 0 if rep.get("ok", True) else 1
    if a.cmd == "egress":
        print(json.dumps(egress.egress_report(st), indent=2)); return 0
    if a.cmd == "ship":
        rep = shipping.ship(st, dry_run=a.dry_run); print(json.dumps(rep, indent=2))
        return 0 if rep.get("ok", True) else 1
    if a.cmd == "doctor":
        rep = operator.doctor(st); print(operator.format_doctor(rep)); return 0 if rep["ok"] else 1
    if a.cmd == "dry-run":
        print(json.dumps(operator.dry_run(st), indent=2)); return 0
    if a.cmd == "report":
        print(operator.report(st, hours=a.hours)); return 0
    if a.cmd == "feedback":
        rep = feedback.feedback_report(st)
        print(json.dumps(rep, indent=2) if a.json else feedback.render_feedback_report(rep)); return 0
    if a.cmd == "edge-export":
        doc = edge_state.export_edge_state(st, ttl_seconds=a.ttl)
        text = json.dumps(doc, indent=2)
        if a.out: Path(a.out).expanduser().write_text(text+"\n"); print(f"Wrote {a.out}; it stops applying when it expires, so refresh it on a timer.")
        else: print(text)
        return 0
    if a.cmd == "yield":
        print(json.dumps(feedback.measure_yield(st), indent=2)); return 0
    if a.cmd == "feedback-graph":
        graph = feedback.incident_graph(st)
        if a.out: feedback.export_incident_graph(st, a.out); print(f"Wrote {a.out}")
        print(feedback.graph_json(graph) if a.json else feedback.render_graph_text(graph)); return 0
    if a.cmd == "systemd":
        units = operator.render_systemd(str(root), user=a.user, interval=a.interval,
            privileged=a.privileged, allow_network=a.allow_network, exec_start_post=tuple(a.post))
        out = Path(a.out).expanduser(); out.mkdir(parents=True, exist_ok=True)
        for name, text in units.items(): (out/name).write_text(text)
        print(f"Wrote {', '.join(units)} to {out}. Generated, not installed; read them first."); return 0
    if a.cmd == "revoke":
        print(f"Revoked. The gate now refuses: {', '.join(core.revoke(st, a.name))}"); return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
