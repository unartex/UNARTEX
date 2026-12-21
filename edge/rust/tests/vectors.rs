// Copyright (C) 2026 The UNARTEX Project
// SPDX-License-Identifier: AGPL-3.0-only
//! The shared vectors, asserted from this side.
//!
//! `edge/vectors.json` comes out of the Python implementation, so these
//! tests are the whole claim that the edge is one grammar rather than a
//! lookalike: same inputs, same violation codes in the same order, same
//! decisions and reasons, including the corners nobody would choose twice
//! by accident. If a rule should change, it changes in Python, the vectors
//! get regenerated, and the failure here says exactly what to port.

use std::net::IpAddr;

use serde_json::Value;
use unartex_edge::{Decision, Edge, GrammarConfig};

fn vectors() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("vectors.json"))
        .expect("vectors parse")
}

fn config(case: &Value) -> GrammarConfig {
    GrammarConfig {
        allowed_methods: case["allowed_methods"].as_array().map(|list| {
            list.iter()
                .map(|m| m.as_str().unwrap().to_string())
                .collect()
        }),
        max_target: case["max_target"].as_u64().unwrap() as usize,
    }
}

fn strings(value: &Value) -> Vec<&str> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect()
}

#[test]
fn grammar_vectors_match_python() {
    let vectors = vectors();
    let cases = vectors["grammar"].as_array().unwrap();
    assert!(cases.len() >= 100, "the vector file lost cases");
    for case in cases {
        let got = unartex_edge::validate_request(
            &config(case),
            case["method"].as_str().unwrap(),
            case["target"].as_str().unwrap(),
            case["version"].as_str().unwrap(),
        );
        assert_eq!(got, strings(&case["violations"]), "case {}", case["name"]);
    }
}

#[test]
fn containment_vectors_match_python() {
    let vectors = vectors();
    let cases = vectors["containment"].as_array().unwrap();
    assert!(cases.len() >= 30, "the vector file lost cases");
    for case in cases {
        let key = case["gate_public_key_hex"]
            .as_str()
            .unwrap_or_else(|| vectors["gate_public_key_hex"].as_str().unwrap());
        let edge = if let Some(text) = case["document_json"].as_str() {
            Edge::with_signed_state(config(case), text.as_bytes(), key).unwrap()
        } else if case["document"].is_null() {
            Edge::grammar_only(config(case))
        } else {
            let document = serde_json::to_vec(&case["document"]).unwrap();
            Edge::with_signed_state(config(case), &document, key).unwrap()
        };
        let decision = edge.decide(
            case["method"].as_str().unwrap(),
            case["target"].as_str().unwrap(),
            case["version"].as_str().unwrap(),
            case["source"].as_str().unwrap().parse::<IpAddr>().unwrap(),
            case["now"].as_i64().unwrap(),
        );
        let expected = &case["expected"];
        assert_eq!(
            decision.as_str(),
            expected["decision"].as_str().unwrap(),
            "case {}",
            case["name"]
        );
        match &decision {
            Decision::RefuseGrammar(codes) => {
                assert_eq!(
                    codes,
                    &strings(&expected["violations"]),
                    "case {}",
                    case["name"]
                );
            }
            Decision::StateInvalid(reason) => {
                assert_eq!(
                    reason.as_str(),
                    expected["reason"].as_str().unwrap(),
                    "case {}",
                    case["name"]
                );
            }
            _ => {
                assert!(strings(&expected["violations"]).is_empty());
                assert!(expected["reason"].is_null());
            }
        }
    }
}

#[test]
fn bad_key_and_bad_config_are_startup_errors() {
    assert!(Edge::with_signed_state(GrammarConfig::default(), b"{}", "zz").is_err());
    assert!(GrammarConfig::from_json(br#"{"max_targat": 10}"#).is_err());
    assert!(GrammarConfig::from_json(br#"{"max_target": -1}"#).is_err());
    let defaults = GrammarConfig::from_json(b"").unwrap();
    assert_eq!(defaults.max_target, 2048);
    assert_eq!(defaults.allowed_methods.unwrap().len(), 7);
    let open = GrammarConfig::from_json(br#"{"allowed_methods": null}"#).unwrap();
    assert!(open.allowed_methods.is_none());
}

// The C boundary, exercised as C: a NUL inside the target must reach the
// grammar rather than truncate the string, and boundary junk must come
// back as error codes rather than panics.
mod abi {
    use std::ffi::{c_char, c_void, CStr};

    #[repr(C)]
    pub struct Result {
        pub decision: i32,
        pub reason: i32,
        pub violation_count: u32,
        pub violations: [*const c_char; 16],
    }

    extern "C" {
        pub fn unartex_edge_abi_version() -> i32;
        pub fn unartex_edge_new_grammar_only(config: *const u8, len: usize) -> *mut c_void;
        pub fn unartex_edge_free(edge: *mut c_void);
        pub fn unartex_edge_decide(
            edge: *const c_void,
            method: *const u8,
            method_len: usize,
            target: *const u8,
            target_len: usize,
            version: *const u8,
            version_len: usize,
            source: *const u8,
            source_len: usize,
            now: i64,
            out: *mut Result,
        ) -> i32;
    }

    #[test]
    fn nul_target_and_boundary_errors() {
        unsafe {
            assert_eq!(unartex_edge_abi_version(), 1);
            let edge = unartex_edge_new_grammar_only(std::ptr::null(), 0);
            assert!(!edge.is_null());
            let mut out = Result {
                decision: -99,
                reason: -99,
                violation_count: 99,
                violations: [std::ptr::null(); 16],
            };
            let target = b"/a\0b";
            let code = unartex_edge_decide(
                edge,
                b"GET".as_ptr(),
                3,
                target.as_ptr(),
                target.len(),
                b"HTTP/1.1".as_ptr(),
                8,
                b"192.0.2.1".as_ptr(),
                9,
                0,
                &mut out,
            );
            assert_eq!(code, 0);
            assert_eq!(out.decision, 1); // refuse_grammar
            assert_eq!(out.violation_count, 1);
            assert_eq!(
                CStr::from_ptr(out.violations[0]).to_str().unwrap(),
                "control_character"
            );

            let bad_utf8 = [b'/', 0xFF];
            assert_eq!(
                unartex_edge_decide(
                    edge,
                    b"GET".as_ptr(),
                    3,
                    bad_utf8.as_ptr(),
                    2,
                    b"HTTP/1.1".as_ptr(),
                    8,
                    b"192.0.2.1".as_ptr(),
                    9,
                    0,
                    &mut out
                ),
                -2
            );
            assert_eq!(
                unartex_edge_decide(
                    edge,
                    b"GET".as_ptr(),
                    3,
                    b"/".as_ptr(),
                    1,
                    b"HTTP/1.1".as_ptr(),
                    8,
                    b"a-hostname".as_ptr(),
                    10,
                    0,
                    &mut out
                ),
                -3
            );
            assert_eq!(
                unartex_edge_decide(
                    std::ptr::null(),
                    b"GET".as_ptr(),
                    3,
                    b"/".as_ptr(),
                    1,
                    b"HTTP/1.1".as_ptr(),
                    8,
                    b"192.0.2.1".as_ptr(),
                    9,
                    0,
                    &mut out
                ),
                -1
            );
            unartex_edge_free(edge);
            unartex_edge_free(std::ptr::null_mut());
        }
    }
}
