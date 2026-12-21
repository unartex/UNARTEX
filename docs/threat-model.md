# Threat model

This document says what UNARTEX assumes, what it defends, and — at equal
length — what it doesn't. A security tool that won't state its limits is
asking for trust it hasn't earned.

## The threat it's built against

Destructive agentic frameworks automate the attacker's side of the loop:
parallel workers probe, findings land in shared state, and a planner chains
each finding into the next step within seconds. The exploits themselves are
mostly known ones. The advantage is simultaneity and speed — reconnaissance,
credential abuse, and follow-on probing happening together, at hours when no
person is watching, against operators who don't have a security team.

UNARTEX is built for that operator: someone running a small fleet or a single
important host, who needs the defensive loop — notice, correlate, contain
reversibly, preserve evidence — to close without waiting for them to wake up,
and who also needs the automation to be incapable of doing real damage when
it's wrong or when it's attacked.

## Assumptions

- **You operate what you watch.** UNARTEX acts only inside a mandate you
  signed, on systems you own or are authorized to defend. It has no offensive
  capability: no scanning, no probing, no hack-back, no reaching toward an
  attacker's infrastructure. Blocking a source in your own blocklist is
  defense; UNARTEX does nothing beyond your own edge.
- **Logs exist and are roughly current.** Watchers read the logs you point
  them at. If logging is off, rotated away, or hours behind, detection is
  correspondingly blind or late. Log lag is the floor on response time.
- **The host isn't already owned when you install it.** UNARTEX detects drift
  from a baseline; if the baseline was recorded on a compromised host, it
  will faithfully protect the compromise. Baseline from a state you trust.
- **You protect the keys.** The commander key speaks for you. If someone else
  holds it, they can sign mandates, and no architecture downstream of that
  fact saves you. See key custody in [operating.md](operating.md).
- **Attackers learn the thresholds.** Assume they do. Thresholds are tuning,
  not the control. The controls underneath — scoped mandates, caps,
  revocation, reversible actions, a verifiable record — are built to hold
  against an attacker who knows exactly where every alarm sits.

## What the design defends

**The probe before the entry.** First touch scores pre-authentication asking
across HTTP, DNS, mail, and SSH, so a source that stays under every per-log
threshold still adds up to one scored origin, and a canary or honeypot touch
needs no threshold at all. Uniform refusals, a request grammar, and canaries
mean the questions also earn less. This is earlier defense, not instant
defense: your run interval plus log freshness is still the floor.

**Machine-speed probing and chaining.** Parallel watchers plus deterministic
correlation mean a probing cluster and a credential burst become one incident
with one containment proposal, in the same pass, without a person in the loop.
Containment of strong signals never waits on judgment, human or otherwise.

**Prompt injection and its cousins.** The tool reads attacker-controlled
strings all day. There's no model to inject, and the correlator's
rules don't interpret log content as instruction — strings travel as quoted,
length-limited data in a fixed schema. The design keeps that property if a
model adapter ever lands: the model would hold no credentials, its draft
proposals would still face a gate checking a mandate it can't edit, and the
action list doesn't contain "unblock" as an automated action in the first
place. Reversals happen by TTL expiry or human decision, not by proposal.

**A hijacked or malfunctioning component.** Readers can't act, and the actor
can't read untrusted content. A watcher emitting false signals is bounded by
caps, correlation rules, and denial clusters; it can't contain anything. A
correlator proposing bad containment gets refused and recorded by the gate.
You can revoke either one with a single command, and the gate stops
authorizing it immediately.

**Runaway automation.** Caps per action and in total, TTLs on everything,
conservative defaults, and a short enumerated action list. The worst automated
outcome is bounded, reversible, and recorded — which is the difference between
an inconvenience and an outage you caused yourself.

**Quiet tampering with the record.** The audit log is signed and hash-chained,
and `verify-audit` checks it offline. Editing history breaks the chain
detectably. Denials are in the record too, so the log shows what the tool
refused, not only what it did.

## What it doesn't defend — read this part

- **A fully compromised host.** UNARTEX keeps state, keys, and audit log on one
  machine, and the gate runs alongside the components it guards. An attacker
  with root owns the tool, the keys, and the future of the log. The chain
  still proves what was written before the compromise, which is worth having,
  but UNARTEX is not a control that survives host takeover. Separation and
  off-box evidence are direction, not features yet.
- **Attacks that leave no trace in what it watches.** The watchers cover HTTP,
  DNS, mail, and auth logs, file integrity, and listeners. Anything outside
  those surfaces — a compromised SaaS account, a registrar change, a malicious
  dependency already inside your build, egress from a box that's already
  compromised — is invisible here.
- **Probing spread thin enough.** First touch raises the cost of staying
  invisible; it doesn't remove the option. One address per question produces
  nothing, a drip slower than the lookback window isn't in the window, and
  both misses are asserted as tests so nobody has to take our word for it.
  Shared NAT addresses cut the other way, making many people look like one
  source. A slow, patient, human-shaped attacker remains a real class, and a
  more expensive one than the automated frameworks this tool is built against.
- **Zero-days and novel exploitation.** UNARTEX doesn't know what an exploit
  is. It notices probing shapes, credential abuse, drift, and new listeners.
  A clean single-shot exploit that touches none of those won't trip it until
  its effects do — if they do.
- **Enforcement inside other systems.** Containment writes local state files.
  Until you wire the blocklist into your edge, `block_source` is a record, not
  a dropped packet. The firewall, mail, and account adapters are stubs, and
  the gap between "contained in the record" and "contained in reality" is
  yours to close deliberately.
- **Your own misconfiguration.** A mandate scoped too wide, caps set too high,
  a baseline recorded over drift you didn't review — the gate will faithfully
  enforce the authority you signed, including the mistakes in it.

## Failure modes, stated before they happen

**False positives.** They will happen, so the design prices them in. Blocks
expire, suspensions preserve data, freezes lift, and every automated action
is in the record with its evidence. A tool that contains everything, including
your customers, has failed differently rather than succeeded — tune thresholds
against your legitimate traffic, and treat the false-positive rate as a metric
with the same standing as time-to-contain.

**Logs go silent.** Silence mostly looks like quiet, and that's a
known weakness rather than a hidden one. A box that stops logging during
probing is either broken or owned; treating silence as a strong signal is on
the direction list, and until it lands, your own monitoring should watch log
freshness.

**The gate can't authorize.** Missing or expired mandate, revoked component,
bad signature — containment stops, watching and recording continue. Fail
closed for action, open for observation.

**Clock problems.** TTLs, expiry, and correlation windows all read the system
clock. A host with a badly wrong clock will contain for the wrong durations
and correlate across the wrong windows. Run NTP; the tool assumes you do.

## Evidence standard

This release proves mechanisms: planted faults detected, sub-threshold
probing joined across four logs into one scored source while ordinary traffic
in the same logs contains nobody, gate verdicts correct on both sides of the
mandate line, containment applied and reversed on expiry, audit chain verified
and tampering detected, origin answered after the logs are deleted. The demo
runs that in front of you, and the test suite runs it in CI.

We wrote both the detector and the synthetic probes, so that suite flatters us
by construction. Hold-out scenarios written by someone who hasn't seen the
scoring would be worth more, and we don't have them yet.

What doesn't exist yet: detection rates, false-positive rates on production
traffic, timing under load, or any measurement against a specific offensive
framework. When measurements exist, they'll be published with their method.
Until then, anyone quoting a percentage for this tool — including us, if we
ever slip — is making it up.
