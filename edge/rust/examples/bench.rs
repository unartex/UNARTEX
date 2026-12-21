// Copyright (C) 2026 The UNARTEX Project
// SPDX-License-Identifier: AGPL-3.0-only
//! A small, honest throughput check: `cargo run --release --example bench`.
//!
//! It times the decision itself, in-process, on a valid request, a refused
//! probe, and a blocked source under a signed document taken from the
//! shared vectors. It doesn't time a server, a network, or anybody's
//! production traffic, and the number it prints belongs to the machine it
//! ran on. Anyone quoting it should say which machine that was.

use std::hint::black_box;
use std::net::IpAddr;
use std::time::Instant;

use unartex_edge::{Edge, GrammarConfig};

fn time(name: &str, iterations: u64, mut run: impl FnMut()) {
    run(); // warm up whatever the first call has to touch
    let start = Instant::now();
    for _ in 0..iterations {
        run();
    }
    let elapsed = start.elapsed();
    println!(
        "{name:<28} {:>10} decisions  {:>7.1} ns each  {:>10.0} per second",
        iterations,
        elapsed.as_nanos() as f64 / iterations as f64,
        iterations as f64 / elapsed.as_secs_f64(),
    );
}

fn main() {
    let iterations = 2_000_000;
    let clean: IpAddr = "192.0.2.1".parse().unwrap();
    let blocked: IpAddr = "203.0.113.7".parse().unwrap();
    let grammar = Edge::grammar_only(GrammarConfig::default());

    let vectors: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors.json"))
            .expect("vectors.json"),
    )
    .unwrap();
    let document = serde_json::to_vec(&vectors["containment"][0]["document"]).unwrap();
    let key = vectors["gate_public_key_hex"].as_str().unwrap();
    let now = vectors["containment"][0]["now"].as_i64().unwrap();
    let signed = Edge::with_signed_state(GrammarConfig::default(), &document, key).unwrap();

    time("allow (grammar only)", iterations, || {
        black_box(grammar.decide("GET", "/api/v1/items?x=1&y=2", "HTTP/1.1", clean, now));
    });
    time("refuse (dot segment probe)", iterations, || {
        black_box(grammar.decide("GET", "/a/%2e%2e/admin", "HTTP/1.1", clean, now));
    });
    time("allow (signed state)", iterations, || {
        black_box(signed.decide("GET", "/api/v1/items?x=1&y=2", "HTTP/1.1", clean, now));
    });
    time("blocked (signed state)", iterations, || {
        black_box(signed.decide("GET", "/", "HTTP/1.1", blocked, now));
    });
    time("verify document", 20_000, || {
        black_box(Edge::with_signed_state(GrammarConfig::default(), &document, key).unwrap());
    });
}
