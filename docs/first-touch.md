# First touch: meeting the probe where it starts

A destructive automated framework doesn't begin by breaking in. It begins by
asking questions — which names exist, which paths answer, which recipients
and usernames are real, how the edge reacts to a request that isn't quite a
sentence — and only after the answers add up to a map does it pick a point of
penetration and send the swarm of methods through it. That sequence is the
opportunity. There's always a point of origin where the probe begins its
progressive infiltration, and meeting it there means the later stages have
less to work with: a thinner map, a throttled or blocked source, and a record
that says where it started.

v0.1 mostly answered the loud part. Its watchers counted totals per log —
sixty missing paths, thirty failed passwords — so a careful prober who stayed
under every threshold, or spread the questions across DNS, mail, HTTP, and
SSH, simply wasn't in the record. The first-touch layer is the "before"
column made real: pre-authentication watchers, correlation that treats the
earliest contact as the event that matters, information denial so the
questions earn less, graduated containment through the same signed gate, and
evidence of origin in the same signed chain.

Nothing here probes anyone. Every input is a log you own, a config you own, or
a response sample you captured yourself. There's no network code in UNARTEX
at all, and a test greps for it.

## What it reads

Four log families, all of it before any credential needs to have been
presented. Requests that carry an authenticated user are excluded from first
touch on purpose; credential abuse is v0.1's auth watcher, and a real user
having a bad afternoon shouldn't accumulate probe points.

| Family | Evidence | Formats |
|---|---|---|
| HTTP | distinct missing paths, enumeration velocity, path and verb spread, grammar violations, dotfile and backup shapes, scanner shape, a ramp into a flood | common/combined access log, dated |
| DNS | names that don't exist, zone-transfer attempts, unusual query types, long high-entropy labels | BIND query log, or JSON lines |
| Mail | recipients that don't exist, VRFY/EXPN, connections that never sent mail, auth attempts before any mail | Postfix-style SMTP log, or JSON lines |
| Auth | usernames nobody issued, banner grabs, pre-auth disconnects | sshd syslog |

JSON lines exist so you aren't stuck with our choice of server:
`{"ts": ..., "source": ..., "qname": ..., "qtype": ..., "rcode": ...}` for
DNS, `{"ts": ..., "source": ..., "event": ..., "recipient": ...}` for mail,
with `ts` as epoch seconds or ISO 8601.

Two cautions belong here rather than in a footnote. Point the DNS watcher at
authoritative logs for zones you own; a recursive resolver's log is mostly
other people's ordinary questions, and scoring it would be scoring the
internet. And undated lines are skipped, not guessed at. A layer whose whole
argument is timing shouldn't invent timestamps.

## How the scoring works

Each source in the lookback window (24 hours by default) earns points from
named rules, and every point lands in the record with its evidence. The
arithmetic is in `unartex/first_touch.py`, it's deterministic, and there's no
model and no reputation feed anywhere in it.

Three tiers come out of the score:

| Tier | Default | What happens |
|---|---|---|
| record | 5+ | The chain keeps the origin entry. Nobody's traffic changes. |
| throttle | 9+ | Proposes `throttle_source`, reversible, with a TTL. |
| block | 14+, or any canary/honeypot touch | Proposes `block_source`, reversible, with a TTL. |

The middle tier is new, and it's there because earlier evidence is thinner
evidence. A false positive should cost someone fifteen slow minutes, not a
lockout. Both actions still travel as signed proposals through the
deterministic gate, which checks your mandate, caps, revocation, nonces, and
TTL bounds exactly as before. If your mandate predates `throttle_source`, the
gate denies throttling until you re-issue it — that's a test in the suite,
because earlier evidence shouldn't earn a shortcut around the authority you
signed.

Correlation joins three ways:

1. **By source, across families.** Eight missing paths, eight nonexistent DNS
   names, five rejected recipients, and four invented usernames are four
   shrugs in four logs and one obvious probe when they're the same address.
2. **By timing.** Velocity counts distinct missing paths inside a minute, and
   the ramp rule notices when the last five minutes of errors outweigh the
   fifteen before them. That's the quiet signal that precedes a flood, caught
   while the totals still look harmless.
3. **By shared target.** Sources that asked for at least two of the same
   missing paths inside an hour, with almost nothing but errors between them,
   earn cohort points. Nobody crosses a per-source threshold; together they
   aren't ten coincidences.

## Why ordinary traffic doesn't trip it

This matters more than the probe cases, because at small scale a false
containment isn't a statistic — it might be your only real customer that day.

**Errors are the signal; traffic isn't.** Velocity counts distinct missing
paths, not requests, since a browser loading a page is a burst and a health
checker is metronomic forever. Machine-regular timing only counts next to
errors and across many distinct paths, so a checker asking for one healthy
path every ten seconds scores zero without an allowlist, and so does a polite
crawler working through pages that exist. The cohort rule requires a source's
traffic to be mostly errors, which is what separates ten probers from eight of
your users hitting the same two broken links after a bad deploy.

You can still exempt addresses, CIDRs, and exact paths in
`first_touch.exempt_sources` and `exempt_paths`. Do it for your office NAT and
your own monitoring, not because the defaults forced you to.

`unartex first-touch` prints every source in the window, benign zeros
included, so you can see what your traffic actually scores before you let a
run contain anything. Shadow first is still the right order.

## Information denial, and who enforces what

A probe is a question, and most of what it learns, the system volunteered: a
version in a header, a 403 where a 404 would have said less, a stack trace
naming paths, a grammar loose enough that malformed requests reach application
logic and teach the prober where the edges are. `unartex/denial.py` is about
answering less, and the boundary matters enough to put in a table.

| Piece | Enforced, generated, or verified? |
|---|---|
| `validate_request` grammar | Real code, but UNARTEX doesn't sit in your request path. It enforces something only if you call it at your own edge or application, before application logic. The watcher also uses it after the fact, to recognize violations in logs. |
| `unartex denial-config` | Generated. A snippet for nginx, Apache, or Caddy — uniform refusals, no version tokens, method, size and timeout limits, dotfiles as missing, honeypots answering like nothing. Nothing changes until you review it, install it, and reload your server. |
| `unartex denial-check` | Verified only. It reads a config you own and response samples you captured, and reports pass, fail, or unproven. It can't prove a running server loaded that config, or that an edge in front of it didn't add the version back. |
| Canaries and honeypots | Registered and generated by UNARTEX; served (or refused) by your server. UNARTEX runs no listener, deliberately. The watcher reads the touch out of your logs. |

The grammar deserves one sentence of its own: it describes what a request
your system speaks looks like, so it rejects variants nobody has seen before,
where a blocklist only knows yesterday. Only the path is held to the strict
encoding rules, because query strings legitimately carry encoded slashes.

The check that matters most is the existence oracle. If a missing path and an
existing-but-forbidden path answer differently, every probe is a yes/no
question about your topology, answered for free. Capture a handful of samples
however you like — missing, forbidden, dotfile, honeypot — and `denial-check`
will tell you whether a prober can tell them apart. UNARTEX won't fetch them
for you, because a tool with no network code can't be talked into probing
somebody else.

### Canaries and honeypots

They're opposite shapes and both are worth having.

A **canary** is a token that exists nowhere legitimate: a username in a decoy
config file, a recipient you never published, a DNS name in a file no client
fetches, a path only a decoy page links to. Random tokens aren't discovered
by scanning, and that's the point — a touch proves someone read the decoy.
`unartex canary --plant FILE` writes a decoy holding a canary username and
file token; those credentials authenticate nowhere, so plant it where only an
intruder would read it and never where a real process will try to use it.

A **honeypot path** is guessable, unused, and answering with the same uniform
refusal as everything else. `unartex honeypot` registers the paths and writes
the snippets and a decoy. Confirm none of those paths is real on your system
first, because UNARTEX treats any touch as hostile by definition, which is
only fair if it's true. A honeypot that answers 200 with a fake login page
would teach the prober it's special; this one teaches nothing, and the log
line is the whole product.

## Evidence of origin

Every source that reaches the record score gets its own `origin` entry in the
signed, hash-chained audit log: first seen, in which family, first target,
span, events by family, the score, and every rule that contributed.
`unartex origin [source]` answers from the chain alone, on purpose. Logs
rotate, get truncated, and get edited; the chain is the record you can verify
offline, so the origin answer should come from the thing that survives. A test
deletes the logs and then asks.

## The synthetic cases, with numbers

The demo (`python3 -m unartex demo`, act two) mixes five probes and a benign
corpus into one set of logs and runs v0.1's watchers alone first, so the
before number is measured rather than asserted. **Before: 0 signals, 0
proposals.** Every probe below is in those logs; none of them is loud in any
one log.

| Scenario | What it looks like | Score | Result |
|---|---|---|---|
| slow probe | 8 missing paths, 8 nonexistent DNS names, 5 rejected recipients, 4 invented usernames, over ~6 hours | 17 | blocked; no family reaches containment alone |
| grammar scanner | 9 requests in 16s, only 4 of them 404s: 4 grammar violations, dotfile and backup shapes, 4 methods, no user agent, no assets | 23 | blocked |
| honeypot touch | 1 homepage request, 1 honeypot touch | 20 | blocked |
| distributed cohort | 10 sources × 6 missing paths, 3 shared by all ten | 11 each | all 10 throttled, none blocked |
| pre-flood ramp | 3 errors, a pause, then 12 distinct missing paths in 4 minutes (15 total, under v0.1's weak threshold of 20) | 15 | blocked mid-ramp |

Same logs, same run, the other side: browser 0, mistyper with three typos 2,
health checker with 180 requests to one path 0, API client 0, polite crawler
0, mistyped recipient 0, and eight people hitting the same two broken links 0.
**Benign sources contained: 0 of 14.**

We wrote both the detector and the scenarios, so the suite flatters us. That's
not modesty, it's method: these numbers prove mechanisms — sub-threshold
evidence joins, a canary contains, ordinary traffic doesn't — and they aren't
a detection rate against anyone.

## What it misses, stated plainly

- **One address per question.** Thirty sources asking for one missing path
  each produce nothing. The cohort rule needs two shared targets and mostly
  errors, because the alternative is containing your audience. A test asserts
  this miss.
- **A drip slower than the lookback.** Stretch the slow probe over days and
  the window doesn't hold enough of it. Raising the window is your choice,
  with a false-positive cost, not a free fix. Also asserted.
- **Shared addresses.** A NAT or carrier gateway makes many people look like
  one source, in both directions: one prober can get a crowd throttled, and a
  crowd's ordinary errors can look like probing. Exempt addresses you know,
  and keep TTLs short.
- **Crawlers you want, behaving badly.** A search crawler working through a
  large backlog of dead URLs can earn real points. It isn't wrong about the
  shape; it's wrong about the intent, and no deterministic rule reads intent.
- **Surfaces you didn't point it at.** No DNS log, no DNS family. The layer is
  only as wide as your config, and it doesn't go looking for scope on its own.
- **Log lag.** First touch is early in the attack, not instant in time. Your
  run interval plus your log freshness is still the floor on response.
- **Thresholds an attacker has read.** This is open source; assume the points
  table is known. The scoring is tuning. The structure underneath — uniform
  refusals, grammars, canaries, scoped mandates, revocation — is built to hold
  against someone who knows exactly where every alarm sits.

## Commands

| Command | Purpose |
|---|---|
| `unartex first-touch --state DIR` | Score every pre-auth source, benign zeros included; changes nothing |
| `unartex origin --state DIR [source]` | Where it started, from the signed chain alone |
| `unartex canary --state DIR --kind ...` | Register a canary; `--plant FILE` writes a decoy, `--list` shows them |
| `unartex honeypot --state DIR --out DIR` | Register honeypot paths and write the surfaces to install |
| `unartex denial-config --server nginx` | Generate a uniform-refusal snippet (generated, not installed) |
| `unartex denial-check --config F --responses F` | Verify-only checks, pass/fail/unproven |
| `unartex grammar "GET / HTTP/1.1"` | Run one request line through the grammar |
