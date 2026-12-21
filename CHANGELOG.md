# Changelog

All notable changes to UNARTEX are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) — with the usual
0.x caveat that interfaces may still move, though mandate, audit-log, and
state-file formats will be treated as promises as early as we can manage.

## [Unreleased]

Nothing yet.

## [0.3.0] — 2026-12-20

The comprehensive release: the seams v0.2 named are built, the feedback
loop a planner depends on is measured and denied, and an optional Rust edge
core with a Go binding carries the same grammar into a request path.

### Added
- Enforcement adapters (nftables, iptables/ipset, Postfix, accounts), dry-run by default.
- Egress watcher and signed off-box evidence shipping with heartbeats.
- Feedback-loop layer: chaining signatures, information yield, incident graph from the chain alone.
- Operator path: discover, doctor, true dry run, report, hardened systemd units.
- Edge extension: one Rust core, thin Go binding, shared test vectors across Python/Rust/Go.
- CI on Python 3.11-3.13, plus edge CI.

### Changed
- The defensive-only hygiene test now records its boundary per file: adapters may run the operator's own commands as argv lists, shipping may reach configured destinations, nothing may scan, shell out, or fetch URLs.

## [0.2.0] — 2026-12-20

First touch: meet the probe where it starts. v0.1 answered a system already
being hammered, because its watchers counted totals per log and a careful
prober doesn't have to be loud in any one log. This release reads the asking
that comes before entry — which names, paths, recipients, and usernames exist
— scores it across families, timing, and shared targets, and answers less in
the first place. The seam didn't move: same correlator, same deterministic
gate, same signed mandate, same reversible executors.

### Added

- **Pre-authentication watchers** over logs the operator owns. HTTP:
  enumeration velocity, path and verb spread, grammar violations, dotfile and
  backup shapes, scanner shape, and the ramp that precedes a flood. DNS:
  names that don't exist, zone-transfer attempts, query-type spread,
  long high-entropy labels (BIND or JSON lines). Mail: recipients that don't
  exist, VRFY/EXPN, connections that never sent mail, auth before any mail
  (Postfix-style or JSON lines). SSH: usernames nobody issued, banner grabs,
  pre-auth disconnects. Authenticated requests are excluded on purpose, and
  undated lines are skipped rather than guessed at.
- **First-touch correlation** as deterministic, readable arithmetic. Points
  join by source across families, by timing, and by shared target, so a slow
  probe doesn't hide under per-watcher thresholds and a distributed cohort
  isn't ten coincidences. Three tiers: record, throttle, block, with every
  rule and its evidence in the record.
- **`throttle_source`**, the middle containment tier, writing expiring
  `throttles.json`. Earlier evidence is thinner, so a false positive costs
  slow minutes rather than a lockout. Mandates signed before v0.2 don't
  include it, and the gate denies throttling until the mandate is re-issued.
- **Information denial** in `unartex/denial.py`, with the boundary stated in
  the code and the docs: a deterministic request grammar that enforces only if
  you call it at your own edge, generated uniform-refusal snippets for nginx,
  Apache, and Caddy, and verify-only checks for version and topology leakage
  and for the existence oracle. UNARTEX still has no network code, so it never
  fetches a URL to check it.
- **Canaries and honeypots.** Tokens for paths, DNS names, recipients,
  usernames, and files; a decoy config whose credentials authenticate nowhere;
  guessable honeypot paths that answer exactly like nothing. UNARTEX registers
  and generates them and runs no listener — your server logs the touch.
- **Evidence of origin.** An `origin` entry in the signed chain for every
  source that reaches the record score, and `unartex origin` to answer where
  it started from the chain alone, after the logs have rotated.
- `unartex first-touch`, which scores every source in the window with benign
  zeros included and changes nothing. That's the shadow mode to tune in.
- Demo act two, with the before number measured: five synthetic probes and a
  benign corpus in one set of logs, v0.1's watchers alone finding 0 signals,
  then the same logs scored. Benign sources contained: 0 of 14.

### Changed

- Config gained `dns_logs`, `mail_logs`, and a `first_touch` block. Existing
  configs keep working; empty lists mean that family isn't in the scoring.
- The demo's first act disables first touch explicitly, so it still shows the
  v0.1 loop it claims to show.

### Known limits, some of them as tests

- We wrote both the detector and the synthetic probes, so the numbers prove
  mechanisms rather than a detection rate. Hold-out scenarios would be worth
  more and don't exist yet.
- One address per question is missed, and so is a drip slower than the
  lookback window. Both are asserted in the suite rather than described here
  and forgotten.
- Denial checks can't prove a running server loaded a config, and generated
  snippets enforce nothing until an operator installs them. Throttle and block
  enforcement at an edge is still the operator's wiring, and egress and
  off-box evidence are still direction.

## [0.1.0] — 2026-12-20

The first release. v0.1 proves mechanisms: planted faults detected, gate
verdicts correct on both sides of the mandate line, containment applied and
reversed on expiry, audit chain verified. It carries no protection-outcome
data and no detection-rate claims, and the README says so where people will
actually read it.

### Added

- `demo` — a synthetic planted-fault scenario in a temporary workspace that
  runs the full loop with no account, no API key, and no network: watchers
  detect, the correlator proposes, the gate allows and denies, the executor
  contains reversibly, and the audit chain verifies.
- `init` — readable `config.json` with documented defaults, Ed25519 keys for
  commander/proposer/gate at 0600, a signed conservative mandate, and an
  initial file-integrity baseline.
- Four read-only watchers: HTTP access log, auth log, file integrity against
  baseline, and listening ports. Signals use a fixed schema, with
  attacker-controlled strings quoted and length-limited.
- Deterministic correlation rules. There's no model in v0.1; the model
  adapter is a documented stub behind a line that doesn't move — models may
  eventually propose, and may never authorize.
- A deterministic policy gate that checks signatures, mandate scope, caps,
  revocation, and expiry, then signs every verdict. Denials are recorded as
  evidence.
- Enumerated reversible containment with TTLs: `block_source` in a managed
  blocklist file, `suspend_identity`, `freeze_outbound`, and
  `snapshot_evidence`. Containment writes local state files an operator's
  stack can consume.
- A signed, hash-chained audit log, verifiable offline with `verify-audit`.
- `run` (single pass or interval), `status`, `revoke`, `sweep`, and
  `baseline`.
- Documentation: architecture, threat model with limits at full length, and
  an operating guide covering configuration, key custody, revocation, and
  incident response when something gets contained.

### Known stubs and limits

- Firewall, mail, and account adapters are clearly marked stubs. Containment
  records are real; enforcement inside other systems is the operator's
  wiring until adapters earn their way in.
- State, keys, and audit log live on one host. The chain makes tampering
  detectable; it doesn't survive host takeover, and off-box evidence
  shipping is direction rather than a feature.
- Licensed under AGPL-3.0-only, with commercial licensing available on
  request. See LICENSE and the README.
