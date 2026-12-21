# The feedback loop: when the answers get used

First touch asks what a probe touched. This layer asks what happened next, because that's where the damage actually is.

The class of automated framework UNARTEX is built against doesn't work in a line. Several workers probe in parallel, what each one finds lands in shared state, and a planner re-plans from whatever the probes taught it. There's no human pause between discovery and use. A credential one worker turns up doesn't wait for a morning standup; it's the next round of work, tried everywhere it might fit, because trying is nearly free and somebody's whole job is asking what the new fact unlocks. That's an operating model rather than a new exploit, and it's how one point of penetration becomes chained compromise.

Three defensive consequences follow, and this module is built on exactly those three:

1. **The sequence is evidence.** A login is ordinary. A login four minutes after qualifying probing from the same address, for an identity that has never signed in from there, is a different sentence entirely.
2. **Uniform refusals starve the loop.** A planner can only chain from facts. If missing, forbidden, dotfile, and honeypot all answer the same status in the same bytes, the shared state fills up with one fact — refused — and there's nothing worth re-planning from.
3. **Contain before there's anything to chain.** First touch does that part. This layer tells you whether it worked, and it keeps the record readable after the logs are gone.

We describe the class of behaviour here and nothing narrower. Forks and variants differ in details that don't change the defense, and a control that only works against one brand name isn't a control.

## Chaining signatures

`feedback.watch_feedback(state)` returns typed signals in the shape the correlator already reads — `family="feedback"`, a kind, a strength, a source, and truncated evidence. It reads the same four log families as first touch, with one deliberate difference: first touch drops authenticated requests and successful sign-ins, because they aren't first touch. Here they're the second half of the sentence, so they're kept.

| Kind | What it means | Strong when |
|---|---|---|
| `probe_then_credential_use` | Qualifying probing, then a credential presented on SSH, authenticated HTTP, or mail, inside the chain window | Same source, the credential succeeded, and the chain was rapid, hostile-shaped, multi-family, or broad |
| `canary_credential_use` | A canary identity was presented | Always. Somebody read the decoy and tried what it held |
| `probe_then_targeted_followup` | Broad enumeration narrowed onto paths that had answered differently | Five or more follow-ups carrying two or more marks, or a credential presented at a path that had refused distinctively |
| `parallel_worker_shape` | Distinct probes overlapped in a tight window, and exact questions collided | Overlap and collisions together, across families or user agents |

### What counts as probing, and why your administrator is safe

Successful ordinary traffic is never a probe here, however much of it there is. Probing means distinct error targets — missing paths, grammar violations, usernames nobody issued, rejected recipients, names that don't exist — and it has to clear a threshold before a login after it means anything at all. A person reading your documentation, mistyping two URLs, and signing in produces no signal. That's a test, not a hope.

Two more guards carry the false-positive side:

- **Established identities stay established.** If an identity was already signing in from a source before the probing started, that probing doesn't explain the credential. Your administrator signing in, a deploy breaking a dozen links, and the same administrator signing in again is a bad afternoon rather than an incident.
- **Related isn't same.** Probing from one address and a credential from its neighbour is worth recording, but a shared /24 can also be a NAT, a VPN exit, or a cloud range full of strangers. Related-source evidence, failed presentations, and slow chains all stay weak, with the evidence attached. Two weak families still correlate through the existing rules.

The targeted-followup rule needs marks beyond repetition, because rereading a page that worked is just reading. It looks for a distinguishing refusal revisited, a method change, subpath exploration under something real, grammar violations, a credential, query variants, or sensitive shapes. Broad first, narrow second, and the narrow part aimed at exactly what answered — that ordering is the signature, since it means somebody used the answers.

Parallel shape is the noisiest of the four and it's labelled that way in its own evidence. Distinct probes across families inside a minute, plus exact duplicates colliding the way uncoordinated workers collide, is a real fingerprint. It's also what a load test or an asset inventory looks like if you forgot to exempt it. Only probe events count, so a browser fetching assets in parallel and a health checker asking for one healthy path forever both score nothing.

## Information yield

`feedback.measure_yield(state, samples=None)` estimates what the questions earned, per source and overall. Until now UNARTEX could generate uniform refusals and check that you'd installed them, but nothing measured whether they were working against the traffic you actually got.

The central move is small and it's the whole measurement: **a 404 only confirms nonexistence if an oracle exists.** If every refusal looks identical, a thousand of them taught the prober one thing, and the score says zero instead of counting a thousand facts. Show the same prober a 403 next to those 404s and every one of them becomes a reliable no, retroactively. That isn't a scoring quirk. That's what an oracle is.

Scored facts, with weights stated in the code so you can argue with them:

- **Existence confirmed (3 each).** Paths that answered 401, 403, 405, or 410. Doors are what a planner chains from, so they weigh more than absences.
- **Nonexistence confirmed (1).** Distinct 404 paths, counted only when an oracle was observed in the log or proven by your samples.
- **Recipients (3 and 1).** SMTP really does say "user unknown" out loud, so both directions are real facts.
- **Banners and topology (5 each).** Versions, powered-by headers, stack traces, filesystem paths, internal addresses — from response samples you captured, judged with `denial.py`'s own patterns. A banner narrows every later question at once, which is why it outweighs a door.
- **Public names (1).** DNS answers by design. Counted, and mostly not yours to withhold.

### The honesty limit, up front

Yield comes from logs you own. It isn't the attacker's view, and a log records what your server knew rather than what the client could tell apart.

Your SSH log distinguishes an invalid user from a bad password for a real one. A modern sshd works hard not to show the client that difference, so valid usernames land in a clearly labelled `server_side_only` bucket and stay out of the score. Counting them as confirmed facts would flatter the measurement in exactly the direction that makes it useless.

No access log carries the Server header, either. Without captured samples, banners report unproven rather than zero-by-assumption, and the basis line in every report says which evidence it had. Point `feedback.response_samples` at samples you captured yourself — UNARTEX has no network code and won't fetch them — and `feedback.server_config` plus `server_type` at a config you own if you want `denial.check_server_config` folded into the same report.

In the test suite, identical questions score 0 against uniform refusals and 35 or more against a server that distinguishes forbidden from missing and signs its work with a version. Same prober, same effort. The difference is entirely yours to choose.

## The incident graph

`feedback.incident_graph(state)` builds nodes and edges from the signed audit chain alone. It reads no log at all, on purpose: logs rotate, get truncated, and get edited by people with an interest in editing them, while the chain is the record you can verify.

Nodes are sources, targets, identities, containments, and origins. Every edge carries the chain sequence that produced it, so any claim in the graph can be traced back to a signed entry rather than trusted. Containments keep their whole history — proposal, verdict with its reasons, action, reversal — because a denial in the record is evidence too, and a graph that only showed what was allowed would be a flattering edit.

Attribution is the point. Each origin owns what its source reached and what reached back at those things: the identity a source presented, and the containment that identity drew. The walk doesn't pass through another source, though. Two addresses that both probed `/admin` get named as related without their identities being merged, because quietly collapsing two incidents into one is worse than listing two.

That gives you the answer first touch promised, extended by one question:

```
Origin 203.0.113.70
  first touched /catalog/gone-0 (http) at 2026-12-20T01:12:00Z
  chain seq 1..9
  signal [1] feedback/probe_then_credential_use (strong)
  chained into identities: svc-backup
  chained into containments: block_source:203.0.113.70, suspend_identity:svc-backup
```

`export_incident_graph(state, path)` writes JSON; `render_graph_text(graph)` gives you the plain-text version above, edges included. If the chain doesn't verify, the graph says so at the top rather than presenting tampered entries as findings. And an empty chain reports empty, with a note that empty isn't the same as nothing having happened — the graph knows only what reached the chain, which is an argument for recording early and shipping the chain off-box.

A test deletes every log file and then asks the graph where it started and what it chained into. That's the requirement, so that's the test.

## The report, and the seam in it

`feedback.feedback_report(state)` combines all three, and it states the gap between them rather than papering over it. Signals describe the logs as they are now; the graph describes what the chain has already recorded. A signal in this report won't be in this graph until a run records it, and `signal_counts.not_yet_in_chain` says how many are in that position. Blending analysis into evidence without labelling it would make the graph look like proof when part of it was still just arithmetic.

`render_feedback_report(report)` is the human version. Both are plain data and plain text; nothing here sends, blocks, or decides.

## Configuration

Everything lives under `feedback` in `config.json`, and every key has a working default, so an existing config needs no edit. The ones you're most likely to touch:

| Key | Default | What it does |
|---|---|---|
| `lookback_seconds` | 86400 | How far back sequence is read |
| `chain_window_seconds` | 3600 | Probing to credential presentation |
| `rapid_chain_seconds` | 600 | Inside this, re-planning looks free |
| `min_probe_distinct_targets` | 5 | Distinct error targets before probing qualifies |
| `min_enumeration_targets` | 8 | Broad, before narrow counts |
| `parallel_window_seconds` | 60 | The overlap window |
| `related_prefix_v4` / `related_prefix_v6` | 24 / 64 | What "related" means on your network |
| `exempt_sources` | `[]` | Added to `first_touch.exempt_sources`; your scanner goes here |
| `response_samples` | `null` | Samples you captured, for banners and the oracle |
| `server_config`, `server_type` | `null` | Fold the denial config check into the report |

Tighten `related_prefix_v4` if you're behind a shared NAT, and exempt your own inventory before you conclude anything from parallel shape. Thresholds are tuning. The structure underneath — uniform refusals, canaries, scoped credentials, a signed chain — is the control.

## What this doesn't do

It doesn't identify a tool, and it doesn't prove intent. A signature is a shape consistent with automated re-planning, and honest traffic can rhyme with parts of it. It can't see a channel you don't log, a prober who uses one address per question and a different one for the credential, or a chain slower than your lookback window — and a patient operator who waits a day between mapping and use is specifically trading the framework's speed for quiet, which is a trade worth forcing even when you can't detect it.

It also doesn't act. Signals go through the same correlator, the same signed mandate, and the same gate as everything else, because earlier or cleverer evidence doesn't earn a shortcut around authorization. Detection without rehearsed, pre-authorized containment is observation, and observation at 03:14 is how you end up with an excellent graph of an incident that finished on schedule.
