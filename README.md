# UNARTEX

**Automated defense that can't be talked into anything.**

UNARTEX is a defensive-only command-line tool built as a countermeasure to
destructive agentic frameworks — automated systems that chain reconnaissance,
credential abuse, and exploitation at machine speed, faster than a person
reading logs afterward can answer. It watches your own systems, correlates
what it sees, and applies narrow, reversible containment under authority you
signed in advance. Nothing more than that, and that narrowness is the design.

The governing rule is simple: **authorization is never a model.** In this release
there is no model at all. Correlation is deterministic rules, a deterministic
policy gate decides allow or deny, and a small executor applies only
enumerated, reversible actions with expiry times. A model adapter exists only
as a documented stub (see below), and even in the design for it, a model may
propose — it may never authorize or act.

UNARTEX is written in Python using only the standard library. No dependencies,
no account, no API key, no network calls.

> **Status: v0.2, early and honest about it.** This release proves mechanisms —
> that watchers detect planted faults, that sub-threshold probing joins across
> logs into one scored source, that the gate allows and denies correctly, that
> containment reverses on expiry, and that the audit chain verifies. It has no
> protection-outcome data, no detection-rate measurements, and no production
> incident history. It does not claim to stop any named product or framework.
> Read [What this doesn't prove](#what-this-doesnt-prove) before you rely on it
> for anything.

v0.2 adds the **first-touch layer**, and it's the center of the design now. A
destructive framework finds one point of penetration, then overwhelms the
system with a variety of compromise methods from there — but there's always a
point of origin where the probe begins its progressive infiltration, back when
it's still asking which names, paths, recipients, and usernames exist. Meet it
at that initial point and you counteract the swarm that comes after entry, or
at least you make the swarm work from a thinner map, from a throttled source,
with the origin already in a signed record. [docs/first-touch.md](docs/first-touch.md)
has the whole layer, including what it misses.

## Quickstart

You need Python 3.11 or newer. That's the whole requirement.

Run the demo first. It needs no setup, touches nothing of yours, and shows the
full loop end to end:

```sh
python3 -m unartex demo
```

Act one plants a synthetic fault scenario in a temporary workspace, then runs
the real machinery against it: read-only watchers detect the faults, the
correlator proposes containment, the deterministic gate allows what the
mandate permits and denies what it doesn't, the executor applies reversible
containment, and the signed audit chain is verified at the end.

Act two is first touch, with the before number measured rather than asserted.
Five synthetic probes and a benign corpus go into one set of logs, because
that's how they'd actually arrive. v0.1's four watchers run alone first and
find **0 signals and 0 proposals** — every probe is in those logs, and none of
them is loud in any one log. Then the first-touch layer scores the same logs:

| Probe | Score | Result |
|---|---|---|
| slow probe: 8 missing paths, 8 nonexistent DNS names, 5 rejected recipients, 4 invented usernames, over ~6 hours | 17 | blocked; no family reaches containment alone |
| grammar scanner: 9 requests in 16s, only 4 of them 404s | 23 | blocked |
| honeypot touch: 1 homepage request, 1 touch | 20 | blocked |
| distributed cohort: 10 sources × 6 missing paths, 3 shared | 11 each | all 10 throttled, none blocked |
| pre-flood ramp: 15 missing paths, still under v0.1's weak threshold of 20 | 15 | blocked mid-ramp |

Same logs, same run: browser 0, a person mistyping three times 2, a health
checker with 180 requests to one path 0, API client 0, polite crawler 0, and
eight people hitting the same two broken links after a bad deploy 0. Benign
sources contained: 0 of 14. We wrote both the detector and the scenarios, so
those numbers prove mechanisms rather than a detection rate — the limits
section below says so at length, and the suite keeps two known misses in it
permanently.

No account, no API key, no network. When it finishes, the temporary workspace
is the only thing it ever touched.

To run UNARTEX against your own logs and files:

```sh
# 1. Create state: a readable config.json with documented defaults,
#    Ed25519 keys (0600) for commander/proposer/gate, a signed mandate,
#    (Baseline comes after you edit the config, below.)
python3 -m unartex init --state ./unartex-state

# 2. Edit ./unartex-state/config.json — point the watchers at your logs,
#    choose which files the integrity watcher covers, review the thresholds.
#    The defaults are conservative on purpose.

# 3. Record the integrity baseline for the files you chose.
python3 -m unartex baseline --state ./unartex-state

# 4. One pass: watch, correlate, gate, contain, record.
python3 -m unartex run --state ./unartex-state --once

# 5. See where things stand, and check the record hasn't been tampered with.
python3 -m unartex status --state ./unartex-state
python3 -m unartex verify-audit --state ./unartex-state
```

If you install the package (`pip install .`), the same commands are available
as `unartex demo`, `unartex run`, and so on.

## How it works

Four stages, split on purpose. The systems UNARTEX defends against collapse
deciding and doing into one worker; UNARTEX separates proposing, authorizing,
and executing, because that separation is the product.

```
   YOUR SYSTEMS (logs, files, listeners)        YOU (the commander)
                  │                                        │
                  │  read-only                             │  sign a mandate:
                  ▼                                        │  scope, allowed actions,
   ┌──────────────────────────────┐                        │  caps, TTLs, expiry
   │  WATCHERS  (read-only)       │                        ▼
   │  · HTTP access log           │              ┌──────────────────┐
   │  · auth log                  │              │  SIGNED MANDATE  │
   │  · file integrity vs         │              └────────┬─────────┘
   │    baseline                  │                       │
   │  · listening ports           │                       │
   │  · FIRST TOUCH: pre-auth     │                       │
   │    HTTP/DNS/mail/auth,       │                       │
   │    scored across families    │                       │
   └──────────────┬───────────────┘                       │
                  │  typed signals                        │
                  ▼                                       │
   ┌──────────────────────────────┐                       │
   │  CORRELATOR                  │                       │
   │  deterministic rules;        │                       │
   │  proposes, never commands    │                       │
   └──────────────┬───────────────┘                       │
                  │  signed proposal                      │
                  ▼                                       ▼
   ┌──────────────────────────────────────────────────────────────┐
   │  POLICY GATE  (deterministic code — never a model)           │
   │  checks signature · mandate · caps · revocation · expiry    │
   │  signs every verdict: ALLOW or DENY with reasons             │
   └──────────────┬───────────────────────────────────────────────┘
                  │  allow verdicts only
                  ▼
   ┌──────────────────────────────┐      ┌──────────────────────────────┐
   │  EXECUTOR                    │      │  AUDIT LOG                   │
   │  enumerated actions only,    │─────▶│  signed, hash-chained;       │
   │  each with a TTL and an      │      │  signals, proposals,         │
   │  automatic reversal          │      │  verdicts (denials too),     │
   └──────────────┬───────────────┘      │  actions, reversals          │
                  │                      └──────────────────────────────┘
                  ▼
   LOCAL STATE FILES your stack consumes
   (managed blocklist, suspended identities,
    outbound freezes, evidence snapshots)
```

1. **Watchers** read, and only read. The v0.1 four — HTTP access log, auth log,
   file integrity against a recorded baseline, listening ports — plus first
   touch, which reads pre-authentication evidence across HTTP, DNS, mail, and
   SSH and scores each source by family, timing, and shared targets. They emit typed
   signals. Attacker-controlled strings from logs — paths, user agents,
   account names — travel as quoted, length-limited data fields, never as
   instructions anything interprets.
2. **The correlator** applies deterministic rules to those signals and
   proposes containment. A proposal is not an order. The correlator holds no
   credentials that change state, and it isn't a model; it's rules
   you can read.
3. **The policy gate** is deterministic code. Given a signed proposal, it
   checks the signature, the mandate you signed, caps, revocation, and
   expiry, then signs a verdict: allow, or deny with reasons. Same proposal,
   same policy, same state — same verdict, every time. Denials are recorded
   as evidence, because a cluster of denials is one of the strongest signals
   the system produces.
4. **The executor** applies only what the gate allowed, from a short
   enumerated list (below), each action with a time-to-live and an automatic
   reversal. It doesn't parse logs or read untrusted content at all.

Everything lands in a signed, hash-chained audit log you can verify offline
with `verify-audit`. Someone holding the public key can confirm the record
they're shown matches the record as it was written, without trusting the
machine it came from.

### The containment list

These five actions are the executor's whole vocabulary. There is no sixth
action behind a higher threshold; the decoder refuses sentences it doesn't
know. `throttle_source` arrived with first touch, because earlier evidence is
thinner evidence and a false positive should cost fifteen slow minutes rather
than a lockout.

| Action | What it does | Reversal |
|---|---|---|
| `block_source` | Adds a source address to a managed blocklist file your stack can consume | Entry expires at its TTL; `sweep` removes it |
| `throttle_source` | Adds a source to a managed throttle list — the middle tier | Entry expires at its TTL; `sweep` removes it |
| `suspend_identity` | Records an identity as suspended, preserving its data | Suspension expires at its TTL |
| `freeze_outbound` | Records an outbound-sending freeze for an account | Freeze expires at its TTL |
| `snapshot_evidence` | Copies the relevant evidence into the state directory before anything else touches it | Snapshots aren't reversed; they're records |

Blocks expire because addresses get reassigned, and yesterday's attacker is
tomorrow's customer. Suspensions preserve data because containment that
destroys evidence — or a customer's account — is its own incident.

What the executor never does, at any confidence level: delete data, rotate
credentials, change DNS, modify firewall policy beyond the managed blocklist
file, patch or reboot hosts, send mail, spend money, scan or probe anyone, or
reach toward an attacker's infrastructure in any way. There's no hack-back
here and no offensive capability to turn on. UNARTEX acts only on systems you
put inside your own signed mandate.

### Answering less

A probe is a question, and most of what it learns, the system volunteered: a
version in a header, a 403 where a 404 would have said less, a grammar loose
enough that malformed requests reach application logic. So first touch ships
information denial alongside detection — a deterministic request grammar,
uniform-refusal config snippets for nginx, Apache, and Caddy, checks for
version and topology leakage and for the existence oracle, plus canary tokens
and honeypot surfaces where any touch is hostile by definition.

Be plain about the boundary, because it's easy to oversell. The grammar is
real code, but UNARTEX doesn't sit in your request path, so it enforces
something only if you call it at your own edge. The snippets are generated,
not installed. The checks are verify-only, on a config you own and response
samples you captured — UNARTEX never fetches a URL, since a tool with no
network code can't be talked into probing somebody else. And UNARTEX runs no
honeypot listener; your server logs the touch and the watcher reads it.

Every source that reaches the record score also gets an origin entry in the
signed chain — first seen, in which family, first target, span, and every rule
that contributed. `unartex origin` answers from the chain alone, because logs
rotate and the chain is the record you can verify.

## Commands

| Command | Purpose |
|---|---|
| `unartex demo` | Synthetic planted-fault scenario in a temp workspace, full loop, no setup |
| `unartex init --state DIR` | Create config, keys (0600), and a signed mandate |
| `unartex run --state DIR --once` | One watch → correlate → gate → contain → record pass |
| `unartex run --state DIR --interval N` | Repeat the pass every N seconds |
| `unartex status --state DIR` | Current containments, mandate, and audit head |
| `unartex verify-audit --state DIR` | Verify the signed hash chain offline |
| `unartex revoke --state DIR <component-or-mandate>` | Revoke a component or mandate; the gate stops authorizing it |
| `unartex sweep --state DIR` | Reverse expired containment now |
| `unartex baseline --state DIR` | Record (or re-record) the file-integrity baseline |
| `unartex first-touch --state DIR` | Score every pre-auth source, benign zeros included; changes nothing |
| `unartex origin --state DIR [source]` | Where it started, from the signed chain alone |
| `unartex canary --state DIR` | Register canaries, or `--plant FILE` a decoy holding them |
| `unartex honeypot --state DIR --out DIR` | Register honeypot paths and write the surfaces to install |
| `unartex denial-config --server nginx` | Generate a uniform-refusal snippet (generated, not installed) |
| `unartex denial-check --config F --responses F` | Verify-only leakage and existence-oracle checks |
| `unartex grammar "GET / HTTP/1.1"` | Run one request line through the deterministic grammar |

Full operating detail — configuration, key custody, revocation, and what to do
when UNARTEX contains something — is in [docs/operating.md](docs/operating.md).
First touch has its own guide in [docs/first-touch.md](docs/first-touch.md), the design reasoning lives in [docs/architecture.md](docs/architecture.md),
and the assumptions and failure modes in
[docs/threat-model.md](docs/threat-model.md).

## What's a stub, and what's verify-only

Containment writes local state files — a managed blocklist, suspension
and freeze records — that your existing stack can consume. The following are
documented stubs, clearly marked in the code, and not functional:

- **Model adapter.** No model runs in this release. The stub defines the interface a
  future model would sit behind: it may read typed signals and draft
  proposals, and that's all. Authorization stays with the gate.
- **Firewall adapter.** UNARTEX maintains the blocklist file; it doesn't push
  rules into any firewall itself. Wiring the file into your edge is yours to
  do, deliberately, until an adapter earns trust.
- **Mail adapter.** `freeze_outbound` records the freeze; enforcing it inside
  a mail system is not implemented.
- **Account adapter.** `suspend_identity` records the suspension; applying it
  in an identity provider or application database is not implemented.

- **Throttle enforcement.** Same seam as the blocklist: `throttles.json` is
  real and expiring, and making your edge slow those sources down is your
  wiring.
- **Information denial.** Not a stub, a boundary. The grammar enforces only if
  you call it, the snippets enforce only if you install them, and the checks
  only verify. UNARTEX doesn't sit in your request path and won't pretend to.
- **Honeypot serving.** A refusal rather than a stub. UNARTEX runs no
  listener; your server refuses the path uniformly and logs the touch.
- **Egress and off-box evidence.** Still direction. The first-touch layer reads
  inbound logs you point it at, and the chain still lives on one host.

A stub that pretends to work is worse than no feature, so each of these says
what it is where it lives.

## What this doesn't prove

This section is part of the product, not fine print.

- **No protection-outcome data.** UNARTEX hasn't been measured against real
  attacks in production. The demo and the tests prove the mechanisms work on
  planted faults and synthetic scenarios. That's a real thing to prove, and
  it's not the same thing as proven protection.
- **No detection-rate claims.** Nobody has measured what fraction of attacks
  the watchers catch, or the false-positive rate on a busy production surface.
  Thresholds ship conservative and will need tuning to your traffic.
- **No claim about any named framework.** UNARTEX is built against a class of
  behavior — fast, parallel, automated probing and chaining — and it hasn't
  been tested against any specific offensive product. It isn't affiliated
  with, endorsed by, or derived from any offensive framework or its makers,
  and it doesn't reproduce their code or techniques.
- **We wrote the probes.** The first-touch numbers above come from synthetic
  replays in this repository, generated by the same people who wrote the
  scoring. That suite flatters us by construction. It proves sub-threshold
  evidence joins, a canary contains, and ordinary traffic doesn't; it doesn't
  prove anything about a prober who didn't read our points table, and this is
  open source, so assume a good one has.
- **Known misses, kept as tests.** One address per question produces nothing,
  and a drip slower than the lookback window isn't in the window. Shared NAT
  addresses make many people look like one source in both directions, and a
  crawler you want, working through dead URLs, can earn real points. No
  deterministic rule reads intent. [docs/first-touch.md](docs/first-touch.md)
  lists the rest.
- **First touch is early in the attack, not instant in time.** Your run
  interval plus your log freshness is still the floor on response, and a
  surface you didn't point it at isn't watched.
- **Local state, local trust.** UNARTEX keeps its state, keys, and audit log on
  one machine. The hash chain makes tampering detectable; it doesn't make it
  impossible, and an attacker who fully owns the host owns the tool. Off-box
  evidence shipping is design direction, not a feature yet.
- **It's not a SOC, an endpoint agent, or a shield.** It's a narrow,
  inspectable loop: watch, correlate, gate, contain reversibly, record
  verifiably. If you need fleet management or a 24/7 team, this isn't that,
  and it won't pretend to be.

## Design principles

- **Authorization is never a model.** No model output is an input to an
  allow/deny decision, except as a typed, schema-validated proposal the gate
  checks against a mandate the model can't edit.
- **Readers can't act; actors can't read untrusted content.** Watchers hold no
  write path. The executor accepts only signed proposals with a valid gate
  verdict.
- **Every automated action is narrow, preauthorized, and reversible.** Nothing
  destructive runs automatically, ever.
- **Denials are evidence.** A refused proposal lands in the record with its
  reasons.
- **Fail closed for action, open for observation.** If the gate can't
  authorize, containment stops — but watching and recording continue. A
  defense that goes blind when it can't act has the failure mode backward.
- **Meet it where it starts, and answer less.** The probe is a question. Score
  the asking across every log you own, and make the answers uniform enough
  that asking earns little.
- **Inspectable over impressive.** Standard library only, readable config,
  deterministic rules. You can read the whole thing in an afternoon, and you
  should, before you sign a mandate.

## License

Copyright (C) 2026 The UNARTEX Project.

UNARTEX is free software under the GNU Affero General Public License,
version 3 only (AGPL-3.0-only). The full text is in [LICENSE](LICENSE).
You may run, study, modify, and redistribute it, and if you offer a
modified version to people over a network, those people get the modified
source too. Improvements to a shared defense stay shared; that's the point
of the choice.

The license comes with no warranty, as it says in full.

**Commercial licensing is available on request.** If you want UNARTEX inside
a closed commercial offering, or the AGPL's source-sharing terms don't fit
how you'd deploy it, ask the maintainers — open an issue in this repository
to start that conversation. There's no price list to quote here; terms
depend on the use.

## Contributing and security

[CONTRIBUTING.md](CONTRIBUTING.md) covers how to help, including the rules
that aren't negotiable (defensive only, no model in the authorization path, no
dependencies). To report a vulnerability in UNARTEX itself, see
[SECURITY.md](SECURITY.md) — please don't open a public issue for those.
