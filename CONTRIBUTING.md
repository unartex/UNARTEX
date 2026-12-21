# Contributing

Thanks for looking. UNARTEX is small on purpose, and the most useful
contributions keep it that way: gate abuse tests, watcher coverage for log
formats real operators have, tuning evidence from real traffic, and
documentation that states a limit more honestly than we did.

## The rules that aren't negotiable

These aren't style preferences. A change that breaks one won't merge, however
good the rest of it is, because each rule is load-bearing in the threat model.

1. **Defensive only.** No scanning, no probing, no hack-back, no capability
   that reaches toward anyone else's systems. UNARTEX acts inside a mandate
   the operator signed for systems they operate, and the code shouldn't
   contain the vocabulary for anything else.
2. **Authorization is never a model.** No model output may become an input to
   an allow/deny decision, beyond a typed, schema-validated proposal the gate
   checks. In v0.1 there's no model at all; the adapter is a stub, and it
   stays behind that line if it ever fills in.
3. **No dependencies.** Standard library only. An operator should be able to
   read the whole tool, and a supply chain is a place for trust to leak. If
   you think a dependency is truly unavoidable, open an issue and make the
   case before writing code.
4. **Enumerated, reversible actions only.** New containment actions need a
   TTL, an automatic reversal, cap handling, and a threat-model update in the
   same change. Nothing destructive runs automatically, ever.
5. **Honest claims.** No detection rates, protection percentages, or
   comparisons against named offensive products without published method and
   data. Documentation changes get held to the same standard as code.

## Getting set up

You need Python 3.11 or newer and nothing else.

```sh
python3 -m unartex demo                  # see the loop close
python3 -m unittest discover -s tests    # run the test suite
```

CI runs the same tests on Python 3.11, 3.12, and 3.13 with no dependencies
installed, so if it passes locally on a clean interpreter, it should pass
there.

## Making a change

- Open an issue first for anything larger than a fix — new watchers, new
  actions, adapter work. The design conversation is cheaper than the rewrite.
- Tests come with the change. Gate and audit changes need abuse tests, not
  just happy paths: forged signatures, replayed proposals, expired mandates,
  tampered chains, hostile log lines.
- Keep watcher parsing defensive. Log content is attacker-controlled; strings
  stay quoted and length-limited, and a malformed line should be skipped and
  counted, never trusted and never fatal.
- Update the documentation in the same change. If behavior moved and the docs
  didn't, the docs now lie, and this project treats that as a bug.
- Match the surrounding code's style. Readable beats clever, everywhere, but
  especially in the gate.

## Especially welcome

- **Gate abuse tests.** Try to get containment authorized that shouldn't be.
  Every attempt the suite doesn't already cover makes the core claim stronger.
- **Tuning evidence.** If you run UNARTEX on real traffic, what the thresholds
  got wrong — in either direction — is data this project doesn't have yet.
  Share shapes and counts, never raw production logs or anyone's addresses.
- **Consumption recipes.** How you wired the managed blocklist into your edge,
  with the failure modes you thought about. Recipes that fail safe are the
  ones worth publishing.
- **Limit documentation.** A case the threat model doesn't cover, stated
  plainly, is a genuine contribution.
- **Hold-out probe scenarios.** We wrote both the first-touch scoring and the
  synthetic probes that test it, so the suite flatters us. A scenario written
  from the signature list in [docs/first-touch.md](docs/first-touch.md) by
  someone who hasn't read the points table — especially one that embarrasses
  the detector — is worth more than another pass. Benign look-alikes count
  double. Synthetic logs only, RFC 5737 addresses, and no exploit code or
  technique detail: the defensive shape in a log is the whole contribution.

## License note

UNARTEX ships under the GNU Affero General Public License, version 3 only
(AGPL-3.0-only), with commercial licensing available on request from the
maintainers. By contributing, you agree your contribution ships under those
same terms — the AGPL for everyone, and the project's commercial licenses
where the maintainers grant them. If that second part doesn't work for you,
open an issue before investing in a large change, so nobody writes a weekend
of code into a disagreement.

## Conduct

Be direct, be specific, assume the other person is operating something real
with limited time. Disagreement about design is welcome and expected;
contempt isn't. Maintainers may close threads that stop being about the work.
