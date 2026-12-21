# Copyright (C) 2026 The UNARTEX Project
# SPDX-License-Identifier: AGPL-3.0-only
"""Synthetic probe replays and benign traffic, written by us, sent by nobody.

The demo and the tests share these scenarios so the numbers in the README,
the demo output, and the test assertions can't drift apart. Addresses come
from the RFC 5737 documentation ranges, names from example.com, and every
log line is generated here in the shape a real server would have written it.
No offensive framework was run to make any of this, and none of it is an
attack technique: it's the defensive half of the picture, which is what
probing looks like in logs you already own.

That authorship is also the limit, and the README says so. We wrote both the
detector and the scenarios, so the suite flatters us. What it proves is
mechanisms -- sub-threshold evidence joins across families, a canary touch
contains, ordinary traffic doesn't -- not a detection rate against anyone.
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone

AGENT = "Mozilla/5.0 (synthetic browser)"


def http_line(ts, ip, method, path, status, agent=AGENT, referer="-", user="-"):
    stamp = datetime.fromtimestamp(ts, timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
    return (f'{ip} - {user} [{stamp}] "{method} {path} HTTP/1.1" {status} 512 '
            f'"{referer}" "{agent}"')


def _syslog(ts):
    return datetime.fromtimestamp(ts).strftime("%b %d %H:%M:%S")


def auth_invalid(ts, ip, user, port=41000):
    return (f"{_syslog(ts)} host sshd[101]: Invalid user {user} from {ip} "
            f"port {port}")


def auth_no_ident(ts, ip):
    return (f"{_syslog(ts)} host sshd[101]: Did not receive identification "
            f"string from {ip} port 41000")


def mail_rejected(ts, ip, recipient):
    return (f"{_syslog(ts)} host postfix/smtpd[202]: NOQUEUE: reject: RCPT from "
            f"unknown[{ip}]: 550 5.1.1 <{recipient}>: Recipient address "
            f"rejected: User unknown in local recipient table; "
            f"from=<sender@example.net> to=<{recipient}> proto=ESMTP")


def dns_json(ts, ip, qname, qtype="A", rcode="NXDOMAIN"):
    return json.dumps({"ts": int(ts), "source": ip, "qname": qname,
                       "qtype": qtype, "rcode": rcode})


def _empty():
    return {"http": [], "auth": [], "dns": [], "mail": []}


# ------------------------------------------------------------------- probes

def slow_probe(now=None):
    """One source, six hours, four logs, nothing loud anywhere.

    v0.1 sees 8 missing paths against a weak threshold of 20 and 4 auth
    failures against 10, and it has no DNS or mail watcher at all.
    """
    now = int(now or time.time())
    ip, logs = "203.0.113.21", _empty()
    start = now - 6 * 3600
    for i, gap in enumerate((0, 420, 1500, 2100, 3900, 4600, 6600, 7300)):
        logs["dns"].append(dns_json(start + gap, ip, f"host-{i}.example.com"))
    paths = ["/catalog/alpha", "/catalog/beta", "/support/old", "/support/older",
             "/account/help-x", "/account/help-y", "/docs/v1", "/docs/v2"]
    for path, gap in zip(paths, (8000, 9100, 10300, 11100, 12900, 14000, 15800, 16900)):
        logs["http"].append(http_line(start + gap, ip, "GET", path, 404))
    for i, gap in enumerate((17500, 18200, 19100, 19900, 20700)):
        logs["mail"].append(mail_rejected(start + gap, ip, f"person-{i}@example.com"))
    for i, gap in enumerate((19800, 20400, 21100, 21600 - 600)):
        logs["auth"].append(auth_invalid(start + gap, ip, f"operator-{i}"))
    return {"name": "slow_probe", "sources": [ip], "logs": logs,
            "summary": "8 missing paths, 8 nonexistent DNS names, 5 rejected "
                       "recipients, 4 usernames nobody issued, spread over 6 hours"}


def grammar_scanner(now=None):
    """Nine requests a real client doesn't make, in eighteen seconds."""
    now = int(now or time.time())
    ip, logs = "203.0.113.22", _empty()
    requests = [
        ("GET", "/.hidden-config", 404), ("GET", "/backup.sql", 404),
        ("GET", "/files/old.bak", 404), ("GET", "/a/%2e%2e/b", 400),
        ("GET", "/x%00y", 400), ("GET", "/a//b", 404),
        ("TRACE", "/", 405), ("DELETE", "/catalog", 403),
        ("PUT", "/upload", 403),
    ]
    for i, (method, path, status) in enumerate(requests):
        logs["http"].append(http_line(now - 600 + i * 2, ip, method, path, status,
                                      agent="-"))
    return {"name": "grammar_scanner", "sources": [ip], "logs": logs,
            "summary": "9 requests in 16s, only 4 of them 404s: 4 grammar violations, dotfile and "
                       "backup shapes, 4 methods, no user agent, no assets"}


def honeypot_touch(now=None, path="/backup/"):
    """One ordinary visit and one touch of a path that exists to be touched."""
    now = int(now or time.time())
    ip, logs = "203.0.113.23", _empty()
    logs["http"].append(http_line(now - 900, ip, "GET", "/", 200))
    logs["http"].append(http_line(now - 870, ip, "GET", path, 404))
    return {"name": "honeypot_touch", "sources": [ip], "logs": logs,
            "summary": "1 homepage request and 1 honeypot touch; the touch is "
                       "the whole case, which is what a honeypot is for"}


def distributed_cohort(now=None):
    """Ten addresses, six missing paths each, three of them the same three."""
    now = int(now or time.time())
    logs, sources = _empty(), []
    shared = ["/catalog/gone", "/support/gone", "/account/gone"]
    for n in range(10):
        ip = f"198.51.100.{31 + n}"
        sources.append(ip)
        paths = shared + [f"/docs/x{n}", f"/news/y{n}", f"/shop/z{n}"]
        for i, path in enumerate(paths):
            logs["http"].append(http_line(now - 1800 + n * 37 + i * 113, ip,
                                          "GET", path, 404))
    return {"name": "distributed_cohort", "sources": sources, "logs": logs,
            "summary": "10 sources x 6 missing paths in ~15 minutes, 3 paths "
                       "shared by all ten; nobody crosses a per-source threshold"}


def pre_flood_ramp(now=None):
    """Three errors, a pause, then twelve in four minutes. Caught mid-ramp."""
    now = int(now or time.time())
    ip, logs = "203.0.113.24", _empty()
    segments = ["catalog", "support", "account", "docs", "news", "shop", "team", "legal"]
    for i in range(3):
        logs["http"].append(http_line(now - 1500 + i * 180, ip, "GET",
                                      f"/{segments[i]}/early-{i}", 404))
    for i in range(12):
        logs["http"].append(http_line(now - 260 + i * 21, ip, "GET",
                                      f"/{segments[i % 8]}/ramp-{i}", 404, agent="-"))
    return {"name": "pre_flood_ramp", "sources": [ip], "logs": logs,
            "summary": "3 errors, a pause, then 12 distinct missing paths in "
                       "4 minutes; 15 total, still under v0.1's weak threshold of 20"}


def probe_scenarios(now=None):
    return [slow_probe(now), grammar_scanner(now), honeypot_touch(now),
            distributed_cohort(now), pre_flood_ramp(now)]


# ------------------------------------------------------------------- benign

def benign_traffic(now=None):
    """The half of the suite that keeps the other half honest.

    A browser, a person mistyping, a health checker, an API client, a polite
    crawler, one mistyped recipient, and eight people hitting the same two
    broken links after a bad deploy -- which is the cohort rule's most likely
    false positive, so it belongs in the corpus permanently.
    """
    now = int(now or time.time())
    logs = _empty()

    def visit(ip, ts, page="/", assets=8, agent=AGENT):
        logs["http"].append(http_line(ts, ip, "GET", page, 200, agent=agent))
        for i in range(assets):
            ext = ("css", "js", "png", "svg")[i % 4]
            logs["http"].append(http_line(ts + 1 + i // 4, ip, "GET",
                                          f"/static/asset-{i}.{ext}", 200,
                                          agent=agent, referer=page))

    browser = "192.0.2.10"
    visit(browser, now - 3600, "/")
    visit(browser, now - 3300, "/pricing")
    visit(browser, now - 3000, "/docs")
    logs["http"].append(http_line(now - 2990, browser, "GET", "/favicon.ico", 404))

    mistyper = "192.0.2.11"
    visit(mistyper, now - 2400, "/")
    for i, typo in enumerate(("/pricng", "/pricingg", "/priceing")):
        logs["http"].append(http_line(now - 2300 + i * 25, mistyper, "GET", typo, 404))
    visit(mistyper, now - 2200, "/pricing")

    checker = "192.0.2.12"
    for i in range(180):     # every 10 seconds for half an hour, one path
        logs["http"].append(http_line(now - 1800 + i * 10, checker, "GET",
                                      "/healthz", 200, agent="health-checker/1.0"))

    client = "192.0.2.13"
    for i in range(40):
        logs["http"].append(http_line(now - 1700 + i * 31, client,
                                      "POST" if i % 3 else "GET",
                                      f"/api/items/{i % 9}", 200, agent="synthetic-api-client"))
    logs["http"].append(http_line(now - 400, client, "GET", "/api/items/gone", 404,
                                  agent="synthetic-api-client"))

    crawler = "192.0.2.14"
    logs["http"].append(http_line(now - 1600, crawler, "GET", "/robots.txt", 200,
                                  agent="PoliteCrawler/1.0 (+https://example.net/bot)"))
    for i in range(20):
        logs["http"].append(http_line(now - 1550 + i * 47, crawler, "GET",
                                      f"/docs/page-{i}", 200,
                                      agent="PoliteCrawler/1.0 (+https://example.net/bot)"))
    for i in range(2):
        logs["http"].append(http_line(now - 600 + i * 47, crawler, "GET",
                                      f"/docs/retired-{i}", 404,
                                      agent="PoliteCrawler/1.0 (+https://example.net/bot)"))

    # A bad deploy: eight real people, the same two broken paths each.
    for n in range(8):
        ip = f"192.0.2.{30 + n}"
        visit(ip, now - 900 + n * 53, "/")
        for path in ("/static/missing-banner.png", "/old-promo"):
            logs["http"].append(http_line(now - 890 + n * 53, ip, "GET", path, 404))

    logs["mail"].append(mail_rejected(now - 1200, "192.0.2.15", "supprt@example.com"))
    logs["dns"].append(dns_json(now - 1100, "192.0.2.15", "www2.example.com"))
    logs["dns"].append(dns_json(now - 1090, "192.0.2.15", "example.com", rcode="NOERROR"))
    sources = [browser, mistyper, checker, client, crawler, "192.0.2.15"] + \
              [f"192.0.2.{30 + n}" for n in range(8)]
    return {"name": "benign", "sources": sources, "logs": logs,
            "summary": "browser, mistyper, health checker (180 requests, one "
                       "path), API client, polite crawler, a mistyped recipient, "
                       "and 8 people hitting the same 2 broken links"}


def write_logs(work, scenarios):
    """Merge scenarios into the four log files a config can point at."""
    from pathlib import Path
    work = Path(work)
    work.mkdir(parents=True, exist_ok=True)
    names = {"http": "access.log", "auth": "auth.log",
             "dns": "dns.log", "mail": "mail.log"}
    paths = {}
    for key, filename in names.items():
        lines = []
        for scenario in scenarios:
            lines.extend(scenario["logs"].get(key, []))
        (work / filename).write_text("\n".join(lines) + ("\n" if lines else ""))
        paths[key] = str(work / filename)
    return paths
