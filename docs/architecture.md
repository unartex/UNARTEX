# Architecture

UNARTEX mirrors the coordination shape of destructive agentic frameworks and
inverts the trust. Those systems win on simultaneity: parallel workers, shared
state, and immediate chaining of whatever one worker finds. A person reading
logs tomorrow can't answer that. But mirroring the trust model too — putting a
model in charge of decisions and treating guardrails as prose — would build a
confused deputy with excellent typing speed, pointed at your own systems.

So the architecture splits what offensive frameworks collapse. Proposing,
authorizing, and executing are three separate stages with three separate
kinds of authority, and the seam between them — a deterministic gate that
signs its verdicts — is the core of the design.

## The stages

### Watchers (read-only)

The v0.1 four, each reading one surface and emitting typed signals, plus first touch (below):

- **HTTP access log.** Probing patterns in requests: floods of distinct
  missing paths, permission-probe clusters, near-duplicate requests differing
  incrementally, machine-regular enumeration. Automated chaining leaves a
  shape in an access log even when each individual request looks harmless.
- **Auth log.** Credential abuse: failure bursts, success after a failure
  burst, first use of an identity from an unfamiliar source.
- **File integrity.** Covered files compared against a baseline you recorded
  with `init` or `baseline`. Drift in code, configuration, or key files is a
  strong signal precisely because legitimate change there is rare and usually
  yours.
- **Listening ports.** New listeners nobody registered. A service you didn't
  start, listening on a port you didn't open, deserves a record and probably
  your attention.

Watchers change nothing. They hold no credentials that write, and they
don't even hold a code path that writes anywhere except the signal stream.
That matters because watchers read attacker-controlled strings all day — log
paths, user agents, account names — and the design assumes those strings will
eventually contain a prompt-injection attempt or its deterministic equivalent.
A component that reads untrusted content and can't act is a component where a
successful injection buys very little.

### First touch, the layer in front of the others

The four watchers above count totals per log, which means a prober who stays
under every threshold, or spreads the questions across DNS, mail, HTTP, and
SSH, isn't in the record at all. First touch reads pre-authentication evidence
from all four families and scores each source by named rules, joining by
source, by timing (velocity, and the ramp that precedes a flood), and by
shared target (sources asking for the same missing paths). The earliest
contact is treated as the event that matters, and it gets its own entry in the
chain.

Architecturally it changes nothing about the seam, which is the point. It emits
the same typed signals, the correlator turns a tier into a proposal, the gate
checks the same mandate, and the executor does the same reversible things with
TTLs. Earlier evidence didn't earn a shortcut around authority; it earned one
new action, `throttle_source`, because evidence that early is thinner and a
false positive should cost slow minutes rather than a lockout. Information
denial — grammar, generated uniform-refusal snippets, verify-only checks,
canaries, honeypots — sits beside the loop rather than in it, because UNARTEX
doesn't sit in anyone's request path and shouldn't claim to.
[docs/first-touch.md](first-touch.md) has the detail and the misses.

Signals use a fixed schema: family, surface, source identity where known,
timestamps, counts, and pointers to raw evidence. Attacker-controlled strings
travel as quoted data fields with length limits, never as free text spliced
into something that interprets them.

### Correlator (deterministic rules; proposes, never commands)

The correlator turns signals into proposals. It's rules you can read:
a strong signal on its own can justify a containment proposal, and weaker
signals from different families landing close together on one surface can
justify one jointly, because that clustering is itself the signature of
coordinated automated probing.

Two bounds keep the correlator honest. First, it proposes from the enumerated
action list only, with an exact target and a TTL; a proposal is a signed,
typed object, not a paragraph. Second, the number of open containment
proposals stays small. An incident that seems to need twenty simultaneous
actions is an incident a human should see, not a bigger batch.

This is also where a model would eventually sit, if one ever does. Correlation
judgment — this 404 flood and that credential cluster probably share an
operator — is genuinely something models are good at. The model adapter
is a documented stub that defines the interface and nothing more: typed
signals in, labeled hypotheses and draft proposals out, no credentials, no
commands. Losing every model should degrade hypothesis quality, never
authorization or containment. Today that property is trivially true, since
there's no model to lose.

### Policy gate (deterministic code, never a model)

The gate is code. It doesn't call a model, and it doesn't accept prose. Given
a signed proposal, it checks:

1. The proposer's signature, and whether that component is still live or has
   been revoked.
2. The mandate — is the target in scope, is this action preauthorized, is the
   mandate itself unexpired and unrevoked?
3. Caps — per-action and total limits, so parallel proposals can't spend the
   same authority twice.
4. Freshness — expiry and replay protection, so a captured proposal is
   worthless the second time.

Then it signs a verdict: allow, or deny with reasons. Three properties matter
more than the rest:

- **Verdicts are reproducible.** Same proposal, same policy, same state, same
  verdict, with reasons you can check in a dispute.
- **The gate fails closed for action and open for observation.** If it can't
  establish authority — missing mandate, stale state, bad signature —
  containment stops being authorized, but watching and recording continue.
- **Denials are first-class records.** A cluster of denials, whether from an
  attacker probing the gate or from a malfunctioning component of your own, is
  one of the strongest signals the system produces.

In this release the gate runs in the same process tree as everything else, on one
machine. The design direction is separation — the gate outside the workforce
it guards, so a compromised watcher can't edit the rules it failed to satisfy
— but this release doesn't claim that separation, and the threat model says so.

### Executor (small hands, on purpose)

The executor is the only stage that changes state, and its vocabulary is five
actions: `block_source`, `throttle_source`, `suspend_identity`,
`freeze_outbound`, and `snapshot_evidence`. It accepts nothing but a signed proposal plus a valid
gate allow, and it doesn't parse logs, mail, or model text at all.

Every containment carries a TTL and an automatic reversal unless you extend
it. `sweep` performs the reversals; running UNARTEX on an interval sweeps as
part of the loop. The executor writes local state files — a managed
blocklist your edge can consume, suspension and freeze records, evidence
snapshots. The firewall, mail, and account adapters that would enforce those
records inside other systems are clearly marked stubs.

What the executor never does isn't a policy list, it's a vocabulary limit.
Deleting data, rotating credentials, changing DNS, patching or rebooting,
sending mail, spending money, scanning or probing anyone — these aren't
behind a higher threshold. They aren't in the language.

### Audit log (signed, hash-chained)

Signals, proposals, verdicts including denials, executor results, reversals,
and revocations all land in an append-only, hash-chained log with signatures.
`verify-audit` checks the chain offline.

The property that matters: someone holding the public key can confirm the
record they're shown today matches the record as it was written, without
trusting the machine, the tool, or you. The chain makes quiet editing
detectable. It doesn't prevent a fully compromised host from lying going
forward, which is why off-box shipping is the stated direction rather than a
a feature yet.

### The commander (you)

You sign the mandate, you receive the record, and you own everything
irreversible: data deletion, credential rotation, DNS changes, rebuilds,
notifications, spending. UNARTEX doesn't remove the human from the loop. It
builds the loop so your attention lands where it matters, with the evidence
already snapshotted and the bleeding already contained — reversibly, in case
the tool was wrong.

## Mandates, keys, and revocation

`init` creates three Ed25519 key pairs with 0600 permissions — commander,
proposer, and gate — plus a signed mandate and the initial baseline. The
separation is the point: the proposer can't authorize its own proposals, the
gate can't widen the mandate it checks against, and only the commander's key
speaks for you.

A mandate is signed data, not prose: which surfaces are in scope, which
containment actions are preauthorized, caps, TTL bounds, and expiry. Policy
changes are auditable events, so nobody can quietly widen the tool's authority
after an incident and claim it was always that wide. The default mandate is
conservative — short TTLs, modest caps — because the right way to earn
automation is to start narrow and widen deliberately.

Revocation is one command. `revoke` a component or a mandate and the gate stops
authorizing anything under it. If a watcher misbehaves, you shouldn't need to
find its process; you revoke its standing and the gate does the rest.

## Timing, and what's not claimed

Strong-signal containment runs on the deterministic path alone. A credential
burst plus an integrity diff doesn't wait for anything to find it interesting.
With `--interval N`, detection-to-containment is bounded by your interval and
your log freshness — UNARTEX reads the logs you point it at, so log lag is the
floor, and this doesn't pretend otherwise.

There are no timing guarantees yet, because nobody has measured them
against production load. The demo proves the loop closes; it doesn't prove
how fast it closes on your busiest day.

## Where this goes next (direction, not promises)

- Off-box, append-only evidence shipping, with silence treated as a signal.
- An egress watcher, and hold-out probe scenarios written by someone who
  hasn't seen the scoring. The second one matters more than it sounds.
- Real adapters — firewall first — each earning its way in behind the same
  gate, with the same TTL discipline.
- Retesting: after containment, scripted checks that the block actually
  blocks and the freeze actually freezes, recorded as pass, fail, or unproven.
- The model adapter, if and when it can be added without moving the
  authorization line by a millimeter.

None of that is in v0.2, and the changelog will say plainly when any of it is.
