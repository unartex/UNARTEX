# Security policy

UNARTEX is a security tool, so a flaw in it is worse than a flaw in most
software: operators sign mandates trusting that the gate can't be talked past
and the record can't be quietly edited. Reports that challenge either property
get taken seriously here.

## Reporting a vulnerability

Please don't open a public issue for a vulnerability in UNARTEX itself.

Use GitHub's private vulnerability reporting for this repository
(**Security → Report a vulnerability**). If that option isn't available to
you, open an issue that says only that you have a security report and how to
reach you — no details, no proof of concept in public — and a maintainer will
follow up through a private channel.

A useful report includes:

- The version or commit you tested.
- Which property breaks: gate authorization, mandate or cap enforcement,
  revocation, audit-chain integrity, key handling, watcher parsing, or
  something else.
- Steps to reproduce, ideally against the demo or a throwaway state directory
  with synthetic logs. Never include real keys, real mandates, or anyone's
  production logs.
- What an attacker gains, and what access they need to start.

## What counts as a vulnerability here

- Anything that gets containment authorized without a valid mandate, past a
  cap, after revocation, or outside the enumerated action list.
- Anything that forges, replays, or alters signed proposals, verdicts, or
  audit entries without breaking verification.
- Attacker-controlled log content escaping its quoted data field — injection
  into configuration, state files, the blocklist, or anything a downstream
  consumer might execute.
- Private keys written with loose permissions, logged, or copied anywhere
  they shouldn't be.
- Path traversal or symlink tricks through the state directory, evidence
  snapshots, or integrity coverage.

Known and documented limits aren't vulnerabilities, though we still want to
hear about them if you think the documentation understates one. v0.1 keeps
keys and state on one host and doesn't survive host takeover;
[docs/threat-model.md](docs/threat-model.md) says so plainly. "Root can read
the keys" is true, documented, and not a finding. "An unprivileged user can"
would be.

## What to expect

This is a small project, and we'd rather promise little and keep it. You'll
get an acknowledgement, an honest assessment of severity, and credit in the
changelog if you want it. Fixes for authorization or audit-integrity flaws
take priority over everything else in the queue. Please give us a reasonable
window to ship a fix before publishing details; if we go quiet on you, that
window doesn't stretch forever, and we won't pretend otherwise.

## Supported versions

v0.1 is the first release. Security fixes land on the latest release; there
are no maintained back-branches yet, and this section will say so plainly
until that changes.

## Testing UNARTEX itself

Attacking your own copy is welcome — planted faults, forged proposals,
tampered chains, hostile log lines. The demo and the test suite are good
starting points, and abuse tests for the gate are among the most valuable
contributions the project can receive. Keep it to systems you own or are
authorized to test; UNARTEX is defensive-only, and nothing in this repository
is a license to probe anyone else.
