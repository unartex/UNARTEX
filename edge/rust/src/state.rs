// Copyright (C) 2026 The UNARTEX Project
// SPDX-License-Identifier: AGPL-3.0-only
//! Verifying the gate's signed containment document.
//!
//! This module trusts exactly one thing: the gate public key the operator
//! supplied. The document doesn't get to name its own key, extend its own
//! life, or carry fields this code hasn't agreed to read. Structure is
//! checked before cryptography -- exact fields, exact types, bounded
//! lists, real addresses, no loopback -- and the signature is checked over
//! canonical bytes reproduced here, not over whatever formatting the file
//! arrived in. Exactness is also what keeps the gate's other signatures
//! out: a verdict's payload has a different shape, so it can't be replayed
//! as containment however valid its signature is.
//!
//! The reasons and the order they're checked in match
//! `unartex.edge_state.verify_edge_state`, because the shared vectors
//! assert both. Time is deliberately not checked at load. A document is
//! structurally sound and properly signed, or it isn't; whether it's live
//! depends on when you ask, and [`crate::Edge::decide`] asks per request,
//! so a document that expires while the process runs stops applying
//! without anyone having to notice and reload it.

use std::collections::HashMap;
use std::net::IpAddr;

use serde_json::Value;

const MAX_ENTRIES: usize = 100_000;

/// Why a document won't be applied. The host sees this; the client
/// shouldn't, because which complaint your edge has is itself information.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateReason {
    Malformed,
    WrongSigner,
    BadSignature,
    NotYetValid,
    Expired,
}

impl StateReason {
    /// The name the Python reference and the vectors use.
    pub fn as_str(&self) -> &'static str {
        match self {
            StateReason::Malformed => "malformed",
            StateReason::WrongSigner => "wrong_signer",
            StateReason::BadSignature => "bad_signature",
            StateReason::NotYetValid => "not_yet_valid",
            StateReason::Expired => "expired",
        }
    }
}

/// A document that passed structure and signature. Entries live in maps
/// keyed by address -- the latest expiry wins for a duplicate -- so a
/// decision costs the same whether the gate contained five sources or
/// fifty thousand.
#[derive(Clone, Debug)]
pub struct VerifiedState {
    pub issued_at: i64,
    pub expires_at: i64,
    pub mandate_id: String,
    pub blocks: HashMap<IpAddr, i64>,
    pub throttles: HashMap<IpAddr, i64>,
}

impl VerifiedState {
    /// Live means `issued_at <= now < expires_at`. Expiry is the instant
    /// something stops, and there's no clock-skew allowance: the exporter
    /// and the edge both need honest clocks.
    pub fn time_problem(&self, now: i64) -> Option<StateReason> {
        if now < self.issued_at {
            Some(StateReason::NotYetValid)
        } else if now >= self.expires_at {
            Some(StateReason::Expired)
        } else {
            None
        }
    }
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes = text.as_bytes();
    let digit = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in bytes.chunks_exact(2) {
        out.push(digit(pair[0])? << 4 | digit(pair[1])?);
    }
    Some(out)
}

/// An operator-supplied gate public key: 64 hex characters, and a real
/// curve point. A bad key is a configuration error, not bad state, so the
/// constructors surface it as an error the operator fixes at startup
/// rather than a decision their traffic discovers later.
pub fn parse_gate_key(hex: &str) -> Result<ed25519_dalek::VerifyingKey, String> {
    if hex.len() != 64 {
        return Err("gate public key must be 64 hex characters".to_string());
    }
    let bytes = hex_decode(hex).ok_or("gate public key must be 64 hex characters")?;
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&bytes);
    ed25519_dalek::VerifyingKey::from_bytes(&raw)
        .map_err(|_| "gate public key isn't a valid Ed25519 point".to_string())
}

// ------------------------------------------------------- canonical JSON

/// Python's `json.dumps(obj, sort_keys=True, separators=(",", ":"),
/// ensure_ascii=True)`, reproduced byte for byte for the shapes a
/// validated payload can hold: objects, lists, strings, and integers that
/// fit an `i64`. Keys sort by code point, which for UTF-8 is byte order.
/// Strings get Python's escapes, including `\u007f` for DEL and surrogate
/// pairs above the basic plane. A vector with all of those in the mandate
/// id keeps this honest; without it, a near-miss here would look like a
/// bad signature in production.
fn canonical(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => {
            // Validated payloads hold only i64 integers. Anything else
            // never reaches here, and printing it as-is keeps the function
            // total rather than panicking on a shape it wasn't promised.
            out.extend_from_slice(n.to_string().as_bytes());
        }
        Value::String(s) => canonical_string(s, out),
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                canonical(item, out);
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push(b'{');
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                canonical_string(key, out);
                out.push(b':');
                canonical(&map[*key], out);
            }
            out.push(b'}');
        }
    }
}

fn canonical_string(text: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for c in text.chars() {
        match c {
            '"' => out.extend_from_slice(br#"\""#),
            '\\' => out.extend_from_slice(br"\\"),
            '\n' => out.extend_from_slice(br"\n"),
            '\r' => out.extend_from_slice(br"\r"),
            '\t' => out.extend_from_slice(br"\t"),
            '\u{08}' => out.extend_from_slice(br"\b"),
            '\u{0c}' => out.extend_from_slice(br"\f"),
            c if (' '..='~').contains(&c) => out.push(c as u8),
            c if (c as u32) <= 0xFFFF => {
                out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes());
            }
            c => {
                // Python's ensure_ascii writes the surrogate pair.
                let v = c as u32 - 0x10000;
                out.extend_from_slice(
                    format!(
                        "\\u{:04x}\\u{:04x}",
                        0xD800 + (v >> 10),
                        0xDC00 + (v & 0x3FF)
                    )
                    .as_bytes(),
                );
            }
        }
    }
    out.push(b'"');
}

// ---------------------------------------------------------------- verify

fn exact_keys(value: &Value, keys: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|map| map.len() == keys.len() && keys.iter().all(|k| map.contains_key(*k)))
}

/// An integer timestamp. `as_i64` already refuses floats, booleans, and
/// values past an `i64`, which is the same line the Python reference draws
/// by hand.
fn timestamp(value: &Value) -> Option<i64> {
    value.as_i64().filter(|n| *n >= 0)
}

fn entries(value: &Value) -> Option<HashMap<IpAddr, i64>> {
    let list = value.as_array()?;
    if list.len() > MAX_ENTRIES {
        return None;
    }
    let mut map: HashMap<IpAddr, i64> = HashMap::with_capacity(list.len());
    for entry in list {
        if !exact_keys(entry, &["target", "expires_at"]) {
            return None;
        }
        let expires_at = timestamp(&entry["expires_at"])?;
        // The standard parser refuses zone ids, leading zeros, and
        // hostnames, and loopback is refused here because the gate refuses
        // to contain it: a signed document naming one wasn't made honestly.
        let target: IpAddr = entry["target"].as_str()?.parse().ok()?;
        if target.is_loopback() {
            return None;
        }
        map.entry(target)
            .and_modify(|e| *e = (*e).max(expires_at))
            .or_insert(expires_at);
    }
    Some(map)
}

/// Check structure and signature. Time is the caller's question; see the
/// module note.
pub fn verify_document(
    document: &[u8],
    gate_key: &ed25519_dalek::VerifyingKey,
) -> Result<VerifiedState, StateReason> {
    use StateReason::Malformed;
    let doc: Value = serde_json::from_slice(document).map_err(|_| Malformed)?;
    if !exact_keys(&doc, &["payload", "signer", "sig"]) || !doc["signer"].is_string() {
        return Err(Malformed);
    }
    let sig_hex = doc["sig"].as_str().ok_or(Malformed)?;
    if sig_hex.len() != 128 {
        return Err(Malformed);
    }
    let sig_bytes = hex_decode(sig_hex).ok_or(Malformed)?;
    let payload = &doc["payload"];
    if !exact_keys(
        payload,
        &[
            "issued_at",
            "expires_at",
            "mandate_id",
            "blocks",
            "throttles",
        ],
    ) {
        return Err(Malformed);
    }
    let issued_at = timestamp(&payload["issued_at"]).ok_or(Malformed)?;
    let expires_at = timestamp(&payload["expires_at"]).ok_or(Malformed)?;
    if expires_at <= issued_at {
        return Err(Malformed);
    }
    let mandate_id = payload["mandate_id"].as_str().ok_or(Malformed)?;
    if !(1..=128).contains(&mandate_id.chars().count()) {
        return Err(Malformed);
    }
    let blocks = entries(&payload["blocks"]).ok_or(Malformed)?;
    let throttles = entries(&payload["throttles"]).ok_or(Malformed)?;

    if doc["signer"] != "gate" {
        return Err(StateReason::WrongSigner);
    }
    let mut raw = [0u8; 64];
    raw.copy_from_slice(&sig_bytes);
    let signature = ed25519_dalek::Signature::from_bytes(&raw);
    let mut message = Vec::new();
    canonical(payload, &mut message);
    // verify_strict also refuses small-order points, which the Python
    // reference doesn't bother with. The edge being stricter than the
    // reference about keys nobody honestly generated is the safe direction
    // for a disagreement to run.
    gate_key
        .verify_strict(&message, &signature)
        .map_err(|_| StateReason::BadSignature)?;
    Ok(VerifiedState {
        issued_at,
        expires_at,
        mandate_id: mandate_id.to_string(),
        blocks,
        throttles,
    })
}
