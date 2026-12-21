# The UNARTEX edge extension

**Optional, and deliberately narrow: the request grammar and the containment the gate already signed, enforced before application logic runs.**

The Python core doesn't need any of this. It stays standard-library only, it holds the mandate and the keys, and `validate_request` works fine if you call it from your own Python edge. This directory exists for the hosts where the request path isn't Python, or where it's busy enough that the grammar belongs in compiled code. If neither is you, you can stop reading and lose nothing.

## Why the edge matters

Automated probing is a feedback loop. Parallel probes report what they learned into shared findings, a planner re-plans from that map, and the next round starts where the last one got to. Most of what the loop feeds on is volunteered: a version in a header, a 403 where a 404 would have said less, a malformed request that reaches application logic and teaches the prober where the edges are. A grammar at the edge, answering every refusal with the same bytes and applying the containment the first-touch watcher already earned, is how that loop gets starved — the probes come back with nothing worth chaining. That's the mechanism this is built on. It isn't a measured outcome, and nothing here claims effectiveness against any named product.

Rust is our choice for the core, for ordinary reasons: the grammar runs on every request, so it should be fast and shouldn't allocate its way into a problem, and strict parsing of hostile input is work for a language that makes the strictness cheap to keep. Go hosts get a thin binding over the same core rather than a second implementation, because two grammars will drift, and whoever is probing will find the drift before we do. One implementation decides what a well-formed request is. That's the whole architecture.

```
Python core (trusted host)                 your server
┌──────────────────────────┐               ┌──────────────────────────────┐
│ mandate · gate · keys    │  signed       │ Go middleware (thin binding) │
│ containment state        │──document────▶│        │ cgo                 │
│ edge_state.py exports    │  + gate.pub   │ Rust core: grammar, verify,  │
└──────────────────────────┘               │ containment check            │
                                           └──────────────────────────────┘
```

## What the edge won't do

It decides no authorization of its own and invents no policy. It holds no keys except the gate's public one, which the operator supplies — the document doesn't get to name its own key. Containment is only what a valid signature covers, only while the document and each entry are live. Identities and outbound freezes never appear in the document at all, because the edge sees addresses, so addresses are all it gets.

The decision API keeps its answers distinct, because collapsing them into a boolean would force a policy choice into the one component that isn't allowed to make policy:

| Decision | Meaning |
|---|---|
| `Allow` | Well-formed, and no live containment names the source. |
| `RefuseGrammar(codes)` | Not a sentence in the grammar. The codes match the Python reference, in its order, and they're for your logs. |
| `Blocked` | A live block names the source. Blocks win over throttles. |
| `Throttled` | A live throttle names the source. The document carries the tier and its expiry, not a rate, so what slowing down means is your wiring. |
| `StateInvalid(reason)` | The request is well-formed, but the document is malformed, tampered with, or out of its time. |

Order is the design. **Grammar goes first**: a malformed request is refused on that alone, whether the state is perfect, expired, or absent, because answering it at all is what teaches a prober where the edges are. Then state, and bad state doesn't fall back to stale blocks — an expired mandate stops applying, full stop — and it doesn't quietly allow either. `StateInvalid` hands that choice to the host. The example host fails closed, and the middleware only fails open if you say so out loud in your own code, because an expired document usually means the refresh job died, and failing open turns that into an edge that silently stopped containing anyone while still looking installed.

Expiry is the instant something stops, not the last instant it works: a document or an entry applies only while `expires_at > now`. The document's expiry is the earlier of the mandate's expiry and a short export TTL (five minutes by default, an hour at most), so a leaked or stale document dies on its own and revocation reaches the edge at the next refresh. The exporter refuses outright under an expired, revoked, or tampered mandate rather than signing a tombstone — it can afford to, since any document already at the edge expires no later than the mandate does.

## Using it

Export from the host that holds the gate key. There's no CLI verb for this yet; the library call is the seam, and a cron job or timer running it every minute is the intended shape:

```python
import json
from pathlib import Path
from unartex import core, edge_state

st = core.State(Path("~/.unartex").expanduser())   # your state directory
doc = edge_state.export_edge_state(st) # raises if the mandate won't cover it
with open("edge-state.json", "w") as f:
    json.dump(doc, f)
```

Ship `edge-state.json` and `keys/gate.pub` to the server however you ship config. The public key is the only key material that travels. Then build the core and use the binding:

```sh
cargo build --release --manifest-path edge/rust/Cargo.toml
cd edge/go && go test ./...
go run ./example -document ../../edge-state.json -gate-key <64 hex from gate.pub>
```

`example/main.go` is a complete small server: the middleware in front of an application, a refresh loop that re-reads the document every minute and swaps in whatever verifies, decisions in the log, and one uniform `Not found.` for everything the client isn't entitled to distinguish. A refresh that fails leaves the current document in place; its own expiry is what eventually tells the truth about the job.

Rust hosts can skip Go entirely and use the crate in `rust/` directly. C and C++ hosts get `include/unartex_edge.h` and the same static archive — six functions, strings as pointer-and-length so a NUL in a target reaches the grammar instead of truncating it, results in a struct the caller owns, and panics caught at the boundary.

## The proof is one file

`vectors.json` is generated from the Python implementation by `tools/generate_vectors.py`, and nobody hand-writes an expected verdict in it. Grammar cases run through `denial.validate_request`; containment cases run through the real exporter over a real state directory with fixed published test keys, then through `edge_state.decide`. Python, Rust, and Go all assert the same file — 103 grammar cases covering every violation code, and 38 containment cases covering every decision and reason — so a rule that drifts in any language fails a test instead of becoming a disagreement between two edges in production.

The corners are in there on purpose, including the ones a fresh design might have chosen differently: length counts characters rather than bytes, DEL earns two codes, an empty allowlist means no allowlist, the query gets the encoding checks but not the structural ones, triple encoding isn't named by the grammar and the vector says so, a mandate id full of quotes, controls, and an emoji pins the canonical JSON the signature covers, and signed-but-malformed documents (loopback, zone ids, float timestamps) prove the structural checks aren't just tamper detection. If a rule should change, it changes in Python, the vectors get regenerated, and the failures here say exactly what to port. CI also regenerates the file and fails on a diff, so the vectors can't quietly fall behind the reference.

## Speed, measured and bounded

`cargo run --release --example bench` times the decision in-process. On the machine this was built on — an AMD EPYC 9D25 container, four vCPUs, single-threaded bench, Rust release build — a realistic decision (grammar over a typical API target, signed state loaded) ran about 150–240 ns across runs, call it four to six million a second per core, and verifying a document at refresh time took about 85 µs. Containment lives in hash maps keyed by address, so the decision costs the same whether the gate contained five sources or fifty thousand.

Those numbers belong to that machine and that bench. They don't time a server, a network, cgo's per-call overhead in the Go binding, or anybody's production traffic, and the honest reading is just that the grammar won't be the slow part of your request path. Run the bench on your own hardware before quoting anything.

## Dependencies and platform

Two Rust crates, pinned exactly with `Cargo.lock` beside them: `ed25519-dalek` for signature verification and `serde_json` for parsing. Grammar, canonical JSON, hex, and address handling are this crate's own code or the standard library's, because they're the parts the vectors have to pin down. The Go module has no dependencies beyond cgo and a C compiler.

What's actually been built and tested: Linux on x86_64, Python 3.12, stable Rust, Go 1.23, gcc. CI (`.github/workflows/edge-ci.yml`) repeats it on GitHub's Ubuntu runners. Nobody has built this on macOS, Windows, or ARM yet. The code has no platform-specific corners that we know of, but "should work" is a claim we'll make after someone runs it, not before. The cgo link is static against the Rust archive and dynamic against your libc, so build it where you'll run it, or in something that matches.

## Limits worth knowing before you rely on it

- **The host's parser goes first.** In Go, `net/http` has already accepted the request line before the middleware sees `RequestURI`, and under HTTP/2 it reconstructs that target from the parsed request, so the grammar judges Go's rendering rather than the raw `:path`. The grammar still catches what application logic would have choked on, but it can't refuse bytes the server already normalized away. A Rust host that hands the core the raw line doesn't have this narrowing.
- **Forwarded headers aren't trusted.** The middleware reads `RemoteAddr` and folds IPv4-mapped peers back to IPv4. `X-Forwarded-For` is a claim the client wrote; behind a proxy you control, supply a `SourceIP` function that reads the header that proxy sets, and only from that proxy.
- **A throttle isn't a rate.** The signed document says a source is in the middle tier until a time. The default middleware refuses throttled sources uniformly rather than inventing a number the mandate never signed; a host with a rate limiter puts it in `OnThrottle`.
- **Clocks have to be honest.** There's no skew allowance. A server whose clock runs ahead will call fresh documents expired and, by default, fail closed — loudly, in the log, which is the right direction for that failure to run.
- **The exporter trusts local state.** It checks the mandate, the revocations, and every entry's shape, but it doesn't re-prove each block against the audit chain. Signing attests that the gate's host exported this, under this mandate, until this time. That's why the exporter belongs on the host you already trust with the gate key.
- **The Rust verifier is a hair stricter than the reference.** It refuses small-order Ed25519 points that the pure-Python verifier doesn't bother with. For keys anybody honestly generated they agree, vector for vector; the disagreement, where one exists, runs in the safe direction.
- **Request fields must be UTF-8 at the C boundary.** The grammar itself judges characters, the way Python does. Invalid UTF-8 comes back as a boundary error, and the middleware fails closed on it, because invalid UTF-8 in a request line is hostile or broken and neither earns an allow.

## Layout

```
edge/
  vectors.json          generated from Python; the contract
  tools/                the generator
  rust/                 the core: grammar.rs, state.rs, ffi.rs, tests, bench
  include/              unartex_edge.h
  go/unartexedge/       the binding and the net/http middleware
  go/example/           a small server with a refresh loop
unartex/edge_state.py   export, verify, and the reference decision
tests/test_edge_state.py
```

AGPL-3.0-only, same as the rest of UNARTEX.
