// Copyright (C) 2026 The UNARTEX Project
// SPDX-License-Identifier: AGPL-3.0-only
//! The C boundary: six functions, no panics, no ownership puzzles.
//!
//! `edge/include/unartex_edge.h` is the contract a host compiles against,
//! and this file is its only implementation. The boundary stays small
//! because every function across it is a place two languages can disagree
//! about a pointer. Strings arrive as a pointer and a length, never
//! NUL-terminated -- a request target with a NUL in it is exactly the kind
//! of input the grammar exists to refuse, and C strings would truncate it
//! into something well-formed before the grammar ever saw it. Results go
//! into a struct the caller owns, and the violation codes in it point at
//! static strings, so nothing here allocates memory the caller has to
//! remember to free. The handle is the one allocation, and
//! `unartex_edge_free` is the one way it ends.
//!
//! Every entry point catches panics. A panic unwinding into Go or C isn't
//! an error report, it's undefined behavior, so the worst this boundary
//! does is return `UNARTEX_EDGE_ERR_PANIC` and let the host fail closed.

use std::ffi::{c_char, CStr};
use std::net::IpAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::slice;

use crate::{Decision, Edge, GrammarConfig, StateReason};

pub const ERR_NULL: i32 = -1;
pub const ERR_UTF8: i32 = -2;
pub const ERR_SOURCE: i32 = -3;
pub const ERR_TOO_LARGE: i32 = -4;
pub const ERR_PANIC: i32 = -5;

// Bounds, not suggestions. A request line past a megabyte is a host that
// stopped limiting headers, and a document past sixteen is not containment
// the exporter wrote (its lists cap at a hundred thousand entries each).
const MAX_FIELD: usize = 1 << 20;
const MAX_DOCUMENT: usize = 16 << 20;
const MAX_CONFIG: usize = 64 << 10;

#[repr(C)]
pub struct UnartexEdgeResult {
    pub decision: i32,
    pub reason: i32,
    pub violation_count: u32,
    pub violations: [*const c_char; 16],
}

fn decision_code(decision: &Decision) -> i32 {
    match decision {
        Decision::Allow => 0,
        Decision::RefuseGrammar(_) => 1,
        Decision::Blocked => 2,
        Decision::Throttled => 3,
        Decision::StateInvalid(_) => 4,
    }
}

fn reason_code(reason: StateReason) -> i32 {
    match reason {
        StateReason::Malformed => 1,
        StateReason::WrongSigner => 2,
        StateReason::BadSignature => 3,
        StateReason::NotYetValid => 4,
        StateReason::Expired => 5,
    }
}

fn violation_cstr(code: &str) -> &'static CStr {
    match code {
        "method_not_a_token" => c"method_not_a_token",
        "method_not_allowed" => c"method_not_allowed",
        "version_unknown" => c"version_unknown",
        "target_missing" => c"target_missing",
        "target_too_long" => c"target_too_long",
        "control_character" => c"control_character",
        "non_ascii_unencoded" => c"non_ascii_unencoded",
        "fragment_in_request" => c"fragment_in_request",
        "bad_percent_encoding" => c"bad_percent_encoding",
        "asterisk_form" => c"asterisk_form",
        "absolute_or_authority_form" => c"absolute_or_authority_form",
        "backslash_in_path" => c"backslash_in_path",
        "empty_path_segment" => c"empty_path_segment",
        "encoded_structure_in_path" => c"encoded_structure_in_path",
        "double_encoding_in_path" => c"double_encoding_in_path",
        "dot_segment" => c"dot_segment",
        // Unreachable while grammar.rs and this list agree, and a test
        // walks every vector's codes through here. A static placeholder
        // beats a panic at the boundary if they ever don't.
        _ => c"unknown_violation",
    }
}

fn write_result(out: &mut UnartexEdgeResult, decision: &Decision) {
    out.decision = decision_code(decision);
    out.reason = match decision {
        Decision::StateInvalid(reason) => reason_code(*reason),
        _ => 0,
    };
    out.violation_count = 0;
    out.violations = [std::ptr::null(); 16];
    if let Decision::RefuseGrammar(codes) = decision {
        // The grammar can name at most twelve codes for one request, so
        // sixteen slots can't truncate. The min() is belt and braces.
        let n = codes.len().min(16);
        out.violation_count = n as u32;
        for (slot, code) in out.violations.iter_mut().zip(&codes[..n]) {
            *slot = violation_cstr(code).as_ptr();
        }
    }
}

/// # Safety
/// `ptr` must be readable for `len` bytes, or null when `len` is zero.
unsafe fn bytes<'a>(ptr: *const u8, len: usize, max: usize) -> Result<&'a [u8], i32> {
    if len > max {
        return Err(ERR_TOO_LARGE);
    }
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(ERR_NULL);
    }
    Ok(slice::from_raw_parts(ptr, len))
}

/// # Safety
/// Same contract as [`bytes`].
unsafe fn text<'a>(ptr: *const u8, len: usize) -> Result<&'a str, i32> {
    std::str::from_utf8(bytes(ptr, len, MAX_FIELD)?).map_err(|_| ERR_UTF8)
}

fn config(ptr: *const u8, len: usize) -> Option<GrammarConfig> {
    let raw = unsafe { bytes(ptr, len, MAX_CONFIG) }.ok()?;
    GrammarConfig::from_json(raw).ok()
}

#[no_mangle]
pub extern "C" fn unartex_edge_abi_version() -> i32 {
    1
}

/// # Safety
/// Pointers must follow the header: readable for their length, or null
/// with a zero length.
#[no_mangle]
pub unsafe extern "C" fn unartex_edge_new_grammar_only(
    config_json: *const u8,
    config_len: usize,
) -> *mut Edge {
    catch_unwind(AssertUnwindSafe(|| {
        config(config_json, config_len)
            .map(|c| Box::into_raw(Box::new(Edge::grammar_only(c))))
            .unwrap_or(std::ptr::null_mut())
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// # Safety
/// Same pointer contract. A bad config or a bad key returns null; a bad
/// document doesn't, because invalid state is a decision, not a crash.
#[no_mangle]
pub unsafe extern "C" fn unartex_edge_new_signed(
    config_json: *const u8,
    config_len: usize,
    document: *const u8,
    document_len: usize,
    gate_public_key_hex: *const u8,
    gate_public_key_len: usize,
) -> *mut Edge {
    catch_unwind(AssertUnwindSafe(|| {
        let built = (|| {
            let config = config(config_json, config_len)?;
            let document = bytes(document, document_len, MAX_DOCUMENT).ok()?;
            let key = text(gate_public_key_hex, gate_public_key_len).ok()?;
            Edge::with_signed_state(config, document, key).ok()
        })();
        built
            .map(|e| Box::into_raw(Box::new(e)))
            .unwrap_or(std::ptr::null_mut())
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// # Safety
/// `edge` must be a handle from a constructor here, freed at most once,
/// with no call in flight on it. Null is fine.
#[no_mangle]
pub unsafe extern "C" fn unartex_edge_free(edge: *mut Edge) {
    if !edge.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| drop(Box::from_raw(edge))));
    }
}

/// # Safety
/// `edge` and `out` must be valid; string pointers follow the header.
#[no_mangle]
pub unsafe extern "C" fn unartex_edge_decide(
    edge: *const Edge,
    method: *const u8,
    method_len: usize,
    target: *const u8,
    target_len: usize,
    version: *const u8,
    version_len: usize,
    source: *const u8,
    source_len: usize,
    now: i64,
    out: *mut UnartexEdgeResult,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if edge.is_null() || out.is_null() {
            return ERR_NULL;
        }
        let fields = (|| {
            Ok::<_, i32>((
                text(method, method_len)?,
                text(target, target_len)?,
                text(version, version_len)?,
                text(source, source_len)?,
            ))
        })();
        let (method, target, version, source) = match fields {
            Ok(f) => f,
            Err(code) => return code,
        };
        let violations = (*edge).validate(method, target, version);
        if !violations.is_empty() {
            write_result(&mut *out, &Decision::RefuseGrammar(violations));
            return 0;
        }
        let source: IpAddr = match source.parse() {
            Ok(addr) => addr,
            Err(_) => return ERR_SOURCE,
        };
        let decision = (*edge).decide_well_formed(source, now);
        write_result(&mut *out, &decision);
        0
    }))
    .unwrap_or(ERR_PANIC)
}

/// # Safety
/// `edge` and `out` must be valid; string pointers follow the header.
/// The result's decision is allow or refuse_grammar; state isn't consulted.
#[no_mangle]
pub unsafe extern "C" fn unartex_edge_validate(
    edge: *const Edge,
    method: *const u8,
    method_len: usize,
    target: *const u8,
    target_len: usize,
    version: *const u8,
    version_len: usize,
    out: *mut UnartexEdgeResult,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if edge.is_null() || out.is_null() {
            return ERR_NULL;
        }
        let fields = (|| {
            Ok::<_, i32>((
                text(method, method_len)?,
                text(target, target_len)?,
                text(version, version_len)?,
            ))
        })();
        let (method, target, version) = match fields {
            Ok(f) => f,
            Err(code) => return code,
        };
        let violations = (*edge).validate(method, target, version);
        let decision = if violations.is_empty() {
            Decision::Allow
        } else {
            Decision::RefuseGrammar(violations)
        };
        write_result(&mut *out, &decision);
        0
    }))
    .unwrap_or(ERR_PANIC)
}
