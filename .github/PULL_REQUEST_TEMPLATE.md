<!--
Thanks for the change. This template is short on purpose; the checklist is the
part that matters, because each item on it is load-bearing in the threat model.
-->

## What this changes, and why

<!-- The problem first, then the change. Link the issue if there is one. -->

## How it's tested

<!--
New tests, and what they cover. Gate and audit changes need abuse tests —
forged signatures, replays, expired mandates, tampered chains, hostile log
lines — not only happy paths.
-->

## Checklist

- [ ] Defensive only: nothing here scans, probes, or reaches toward anyone else's systems.
- [ ] Authorization stays deterministic: no model output reaches an allow/deny decision.
- [ ] Standard library only: no new dependencies.
- [ ] Any new containment action has a TTL, an automatic reversal, and cap handling.
- [ ] Attacker-controlled strings stay quoted and length-limited; malformed input is skipped, never trusted and never fatal.
- [ ] `python3 -m unittest discover -s tests` passes, and `python3 -m unartex demo` still closes the loop.
- [ ] Documentation updated in this change, including the threat model if a limit moved.
- [ ] No detection-rate or protection claims without published method and data.
- [ ] No real keys, mandates, production logs, or anyone's addresses in code, tests, or fixtures.
