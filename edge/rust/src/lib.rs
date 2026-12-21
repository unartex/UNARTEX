// Copyright (C) 2026 The UNARTEX Project
// SPDX-License-Identifier: AGPL-3.0-only
//! The UNARTEX edge core: one implementation of the request grammar and
//! the signed-containment check, close enough to the wire to answer before
//! application logic runs.
//!
//! Why the edge is worth having at all: automated probing is a feedback
//! loop. Parallel probes report what they learned into shared findings, a
//! planner re-plans from that map, and the next round starts where the last
//! one got to. Every distinctive answer feeds the loop -- a 403 where a 404
//! would have said less, a malformed request that reaches application logic
//! and teaches the prober where the edges are. A grammar at the edge, paired
//! with uniform refusals and the containment the first-touch watcher already
//! earned, is how that loop gets starved: the probes come back with nothing
//! worth chaining. That's a mechanism, not a measured outcome, and this
//! crate doesn't claim more than it can show.
//!
//! Rust is our choice for this core, for ordinary reasons: the grammar runs
//! on every request, so it should be fast and shouldn't allocate its way
//! into a problem, and strict parsing of hostile input is work for a
//! language that makes the strictness cheap to keep. Go hosts get a thin
//! binding over this crate's C boundary rather than a second implementation,
//! because two grammars will drift, and the drift will be found by whoever
//! is probing, not by us.
//!
//! What this crate will not do matters as much. It decides no authorization
//! of its own and invents no policy. Grammar comes from the Python reference,
//! vector for vector; containment is only what a document signed by the
//! operator's gate key says, only while that document and each entry are
//! live. Bad state doesn't fall back to stale blocks and doesn't quietly
//! allow, either -- [`Decision::StateInvalid`] hands the choice to the host,
//! and the example host fails closed. The Python core remains the authority,
//! remains standard-library only, and works fine without any of this.

mod ffi;
pub mod grammar;
pub mod state;

use std::net::IpAddr;

pub use grammar::{validate_request, GrammarConfig, DEFAULT_METHODS};
pub use state::{StateReason, VerifiedState};

/// What the edge says about one request.
///
/// The variants are kept distinct on purpose. Collapsing them into a boolean
/// would force a policy choice -- what invalid state means for live traffic,
/// whether a throttled source gets slowed or refused -- into the one
/// component that isn't allowed to make policy. The host chooses, and it can
/// log the distinction while still answering the client with one uniform
/// refusal for everything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Well-formed, and no live containment names the source.
    Allow,
    /// Not a sentence in the grammar. The codes match the Python reference,
    /// in its order, and they're for the operator's logs, not the response.
    RefuseGrammar(Vec<&'static str>),
    /// A live block names the source.
    Blocked,
    /// A live throttle names the source. The signed document carries the
    /// tier and its expiry, not a rate, so what slowing down means is the
    /// host's wiring.
    Throttled,
    /// The request is well-formed but the containment document is malformed,
    /// tampered with, or out of its time. Its blocks are not applied --
    /// an expired mandate stops applying, full stop -- and the request is
    /// not quietly allowed on the theory that nothing objected.
    StateInvalid(StateReason),
}

impl Decision {
    /// The name the Python reference and the vectors use.
    pub fn as_str(&self) -> &'static str {
        match self {
            Decision::Allow => "allow",
            Decision::RefuseGrammar(_) => "refuse_grammar",
            Decision::Blocked => "blocked",
            Decision::Throttled => "throttled",
            Decision::StateInvalid(_) => "state_invalid",
        }
    }
}

/// A grammar, plus containment that's verified, invalid, or absent.
///
/// An `Edge` doesn't change after construction, so one can serve every
/// thread a host has. Refreshing containment means building a new `Edge`
/// from the new document and swapping it in; the old one keeps answering,
/// correctly, until nobody holds it. Expiry needs no refresh to take
/// effect, because [`Edge::decide`] checks the clock it's given on every
/// request.
#[derive(Clone, Debug)]
pub struct Edge {
    config: GrammarConfig,
    // None is grammar-only, a mode the operator chose. Some(Err(..)) is a
    // document they supplied that didn't verify, which is a different fact
    // and gets a different answer.
    state: Option<Result<VerifiedState, StateReason>>,
}

impl Edge {
    /// Grammar only: no document, so a well-formed request is allowed.
    /// Useful before the refresh job exists, and honest about what it is.
    pub fn grammar_only(config: GrammarConfig) -> Edge {
        Edge {
            config,
            state: None,
        }
    }

    /// Grammar plus a signed document, verified against the gate public key
    /// the operator supplies as 64 hex characters.
    ///
    /// A malformed key is an `Err`, because that's configuration the
    /// operator should fix at startup. A malformed or tampered document is
    /// not: it's kept, as invalid state, so requests get
    /// [`Decision::StateInvalid`] and the host's chosen failure mode applies
    /// to real traffic instead of the process refusing to start at 3 a.m.
    pub fn with_signed_state(
        config: GrammarConfig,
        document: &[u8],
        gate_public_key_hex: &str,
    ) -> Result<Edge, String> {
        let key = state::parse_gate_key(gate_public_key_hex)?;
        Ok(Edge {
            config,
            state: Some(state::verify_document(document, &key)),
        })
    }

    pub fn config(&self) -> &GrammarConfig {
        &self.config
    }

    /// The grammar alone, for hosts that want the codes without a source.
    pub fn validate(&self, method: &str, target: &str, version: &str) -> Vec<&'static str> {
        grammar::validate_request(&self.config, method, target, version)
    }

    /// Why the state won't be applied at `now`, if it won't. `None` covers
    /// both live state and grammar-only mode, so a host that cares about the
    /// difference at startup should know which constructor it called.
    pub fn state_problem(&self, now: i64) -> Option<StateReason> {
        match &self.state {
            None => None,
            Some(Err(reason)) => Some(*reason),
            Some(Ok(state)) => state.time_problem(now),
        }
    }

    /// Decide one request. `now` is Unix seconds, supplied by the host so
    /// tests, replays, and the shared vectors all mean the same thing by it.
    ///
    /// Grammar first: a malformed request is refused on that alone, whether
    /// the state is perfect, expired, or absent, because answering it at all
    /// is what teaches a prober where the edges are. Then state, and only
    /// live state gets to block or throttle, with blocks winning and each
    /// entry's own expiry honored inside the document's. Addresses compare
    /// as addresses, so spellings don't matter; an IPv4-mapped IPv6 source
    /// is not folded into IPv4 here, because only the host knows whether its
    /// stack presents peers that way. The example host normalizes first.
    pub fn decide(
        &self,
        method: &str,
        target: &str,
        version: &str,
        source: IpAddr,
        now: i64,
    ) -> Decision {
        let violations = self.validate(method, target, version);
        if !violations.is_empty() {
            return Decision::RefuseGrammar(violations);
        }
        self.decide_well_formed(source, now)
    }

    /// State and containment, grammar already passed. The C boundary uses
    /// this directly so it can refuse a malformed request before it tries
    /// to parse the source address, which is the order the Python
    /// reference keeps.
    pub(crate) fn decide_well_formed(&self, source: IpAddr, now: i64) -> Decision {
        let state = match &self.state {
            None => return Decision::Allow,
            Some(Err(reason)) => return Decision::StateInvalid(*reason),
            Some(Ok(state)) => state,
        };
        if let Some(reason) = state.time_problem(now) {
            return Decision::StateInvalid(reason);
        }
        if state.blocks.get(&source).is_some_and(|e| *e > now) {
            return Decision::Blocked;
        }
        if state.throttles.get(&source).is_some_and(|e| *e > now) {
            return Decision::Throttled;
        }
        Decision::Allow
    }
}
