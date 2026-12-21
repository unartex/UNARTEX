# Operating UNARTEX

This is the day-to-day document: setting up state, reading the configuration,
looking after keys, revoking things, and what to do on the morning UNARTEX has
actually contained something.

One note before the detail. `init` writes a `config.json` whose defaults are
documented in the file itself, and that generated file is the authoritative
reference for exact key names in your version. This document explains what each
part of the configuration governs and how to think about changing it, so the
two stay useful even as keys gain detail.

## Setup

```sh
python3 -m unartex init --state ./unartex-state
```

`init` creates, inside the state directory you name:

- `config.json` — readable, documented defaults, meant to be edited.
- Ed25519 key pairs for the commander, the proposer, and the gate, private
  keys at 0600.
- A signed mandate with conservative defaults.
- No baseline yet, on purpose: you record one with `baseline` after choosing
  which files the integrity watcher covers, so it never baselines a guess.

Pick a state directory that isn't inside a web root, a shared folder, or
anything that gets synced to places you don't control. The state directory
holds private keys and your security record; treat it the way you'd treat an
SSH private key, because that's roughly what it is.

Before your first real run, do three things:

1. Edit `config.json` so the watchers point at your actual logs and the
   integrity watcher covers the files you care about.
2. Re-record the baseline with `baseline` once the coverage is right and the
   host is in a state you trust.
3. Run `run --once` and read what it does before you put it on an interval.
   Automation earns trust in that order.

## Running

```sh
python3 -m unartex run --state ./unartex-state --once        # one pass
python3 -m unartex run --state ./unartex-state --interval 60 # a pass a minute
```

Each pass runs the watchers, correlates signals, sends proposals through the
gate, applies allowed containment, reverses anything expired, and appends all
of it to the audit log. `--once` under your own scheduler (cron, a systemd
timer) and `--interval` in the foreground are both reasonable; the interval
you choose plus your log freshness sets your detection-to-containment time, so
don't pick an hour and expect minute-scale response.

`status` shows current containments, the mandate in force, and the audit head.
`origin` answers where a source started — first seen, which family, first
target, span, and every rule that scored it — from the signed chain alone, so
it still works after the logs rotate.
`verify-audit` checks the signed hash chain offline. Run `verify-audit` on a
schedule of its own, and after any incident — a chain nobody verifies is a
chain that only helps in theory.

## Configuration reference

The configuration has four concerns. The generated `config.json` documents
each key where it lives; here's what you're deciding in each area.

### Watchers

Which HTTP access log, auth log, DNS log, and mail log to read, which files
and directories the integrity watcher covers, and which listening ports are
expected. Anything not listed isn't watched — UNARTEX doesn't go looking for
surfaces on its own, because a tool that discovers its own scope has already
broken the mandate idea.

Point `dns_logs` at authoritative logs for zones you own, not at a recursive
resolver; a resolver's log is mostly other people's ordinary questions.
`mail_logs` takes Postfix-style SMTP logs or JSON lines, and both families
need dated lines, since a layer whose argument is timing shouldn't invent
timestamps. Leave a list empty and that family simply isn't in the scoring,
which is honest but narrower than the design intends.

Cover the files whose silent change would worry you: application code,
configuration, authorized-keys files, scheduled-task definitions, service
units. Leave out files that change constantly in normal operation, or the
integrity watcher will teach you to ignore it, which is the worst outcome a
watcher can have.

### Thresholds

The counts and windows that turn log lines into signals, and the correlation
rules that turn signals into proposals — how many distinct missing paths from
one source count as a probing flood, how many auth failures make a burst, how
close together weak signals from different families must land to count as one
incident.

Defaults are conservative, meaning they favor not containing your customers
over catching everything. Tune against your own traffic: run for a while,
read the audit log's signals and denials, and adjust with evidence. If your
surface has no legitimate browsing population — an API front, a messaging
endpoint — stricter thresholds there are usually right.

### First touch

The `first_touch` block holds the lookback window, the three score tiers
(record 5, throttle 9, block 14 by default), cohort size and window, and your
exemptions. Run `unartex first-touch` before you tune anything: it prints
every source in the window with its score and the rules behind it, benign
zeros included, and it changes nothing. That's your shadow mode, and it's how
you find out what your own monitoring, your office NAT, and the crawler you
actually want score before a run contains anyone.

Exempt addresses you know (`exempt_sources`, CIDRs welcome) and exact health
paths (`exempt_paths`) if you like. The defaults don't require it — a checker
asking for one healthy path scores zero on its own — but knowing your own
infrastructure is still better than hoping a rule recognizes it.

Raising the lookback catches slower drips and accumulates more of your users'
ordinary errors. That's a real trade, not a free fix, so change it with the
record in front of you.

### Canaries, honeypots, and answering less

`unartex canary --plant FILE` writes a decoy config holding credentials that
authenticate nowhere; plant it where only an intruder would read it, never
where a real process will try to use it. `unartex honeypot --out DIR` registers
guessable paths and writes snippets that make them answer exactly like nothing.
Confirm none of those paths is real on your system before installing anything,
because any touch counts as hostile by definition.

`unartex denial-check` reads a server config and response samples you captured
and reports pass, fail, or unproven; `unartex denial-config` generates the
snippet that fixes the shape. Neither installs anything, reloads anything, or
fetches a URL. Review generated config the way you'd review a colleague's,
because that's what it is.

### Mandate

The authority you signed: scope, which of the five containment actions are
preauthorized, caps per action and in total, TTL bounds, and mandate expiry.
This is the section to read twice. The gate enforces exactly what's here,
including any mistake you sign into it. Mandates signed before v0.2 don't
include `throttle_source`, so the gate will deny throttling until you re-issue
with `init --remandate`. That's the mandate working, not a bug.

Start narrow. Short TTLs and modest caps mean a false positive costs minutes,
not a day, and a real incident still gets contained while you look. Widen
deliberately, one decision at a time, after the record shows the tool behaving
the way you expected. Changing the mandate is an auditable event, so the
history of your own decisions stays checkable too.

### State files and consumption

Where containment records land: the managed blocklist, the throttle list, suspension and freeze
records, evidence snapshots, and the canary registry. These files are the enforcement boundary.
Wiring the blocklist into your edge — a web server deny list, a firewall
set your own script refreshes — is yours to do, and it's the single most
valuable integration step, because until then `block_source` is a
well-evidenced record rather than a dropped packet. Whatever consumes these
files should treat them as data with expiry times, and should fail safe if a
file is missing or malformed rather than locking everyone out.

## Key custody

Three keys, three jobs. The proposer key signs proposals, the gate key signs
verdicts, and the commander key speaks for you — it signs mandates and
revocations. Private keys are created at 0600 and never leave the state
directory in normal operation.

- **Back up the state directory** the way you'd back up credentials: encrypted,
  off the host, tested occasionally. Losing the keys means starting over with
  a new mandate and a new chain; the old record stays verifiable only if you
  kept the public keys.
- **Keep a copy of the public keys somewhere else.** They're what let you (or
  a customer, or an auditor) verify the audit log without trusting the host
  it came from.
- **If the commander key may be exposed, treat it as exposed.** Revoke the
  mandate, initialize fresh state, and review the old audit log for mandates
  or revocations you didn't sign. There's no rotation ceremony yet that
  makes a leaked commander key safe to keep using.
- **Don't share state directories between hosts.** Each host gets its own
  keys, mandate, and chain. Shared keys turn one compromise into every
  compromise.

## Revocation

```sh
python3 -m unartex revoke --state ./unartex-state <component-or-mandate>
```

Revoking a component stops the gate from authorizing anything that component
proposes. Revoking the mandate stops automated containment altogether, while
watching and recording continue — fail closed for action, open for
observation.

Reach for revocation when a component is misbehaving, when you suspect a key,
or when you simply want the tool's hands off while you work an incident by
hand. You don't need to find or kill a process first; revocation takes effect
at the gate, which is the one place everything must pass. The revocation
itself lands in the audit log, signed, so the record shows when you pulled the
lever and what it covered.

## When UNARTEX contains something

Sooner or later `status` will show a live containment. Here's the order that
works:

1. **Read the record before you touch anything.** The audit log has the
   signals, the proposal, the gate's verdict with reasons, and the action with
   its TTL. `snapshot_evidence` may already have preserved the relevant log
   excerpts. You want to know what the tool saw before your own investigation
   changes the scene.
2. **Decide whether it's real.** Probing cluster plus credential burst from
   one source is probably exactly what it looks like. A block on an address
   you recognize as your own monitoring, or an integrity diff matching a
   deploy you forgot to re-baseline, is a tuning lesson instead.
3. **If it's real, let the TTL work while you investigate.** Containment
   bought you time; spend it on the questions the tool can't answer. How did
   they get that far? Did any credential actually succeed? What does the
   integrity watcher say about the hours before? Extend containment by
   re-running with the source still active or by your own edge rules if the
   incident outlives the TTL — automated expiry is a safety property, not a
   suggestion that the incident is over.
4. **If it's a false positive, let it expire or sweep it, then tune.** Adjust
   the threshold or the coverage that misfired, re-baseline if the drift was
   yours, and note the decision. The denial and containment history in the
   audit log is your tuning data; use it rather than guessing.
5. **Verify the chain.** `verify-audit` after any incident, while the record
   is fresh. If the chain doesn't verify, stop treating the host's account of
   events as trustworthy and escalate your response accordingly.

And one thing not to do: don't go probing the attacker's address to see who
they are. UNARTEX won't, on purpose, and the mandate you signed doesn't cover
you doing it through other tools either. Defense ends at your own edge; the
record is what you hand to a provider or to law enforcement if it comes to
that.

## Routine care

- `sweep` reverses expired containment on demand; interval runs sweep as part
  of the loop, but a host that was off for a weekend may hold expired records
  worth clearing explicitly.
- `baseline` re-records integrity coverage. Do it after every legitimate
  change to covered files, and only after you've reviewed the diff — a
  baseline recorded over unreviewed drift protects the drift.
- Read the denials occasionally. A rising denial count means something is
  proposing containment the mandate doesn't allow, and both explanations —
  attack pressure or your own misconfiguration — deserve a look.
- Keep the host's clock honest. TTLs, expiry, and correlation windows all
  believe it.
