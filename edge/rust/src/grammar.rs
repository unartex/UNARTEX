// Copyright (C) 2026 The UNARTEX Project
// SPDX-License-Identifier: AGPL-3.0-only
//! The request grammar, ported rule for rule from `unartex/denial.py`.
//!
//! The Python function is the reference and this is the same function at
//! edge speed, not a second opinion about what a request looks like. That
//! includes the corners a fresh design might have chosen differently:
//! length counts characters rather than bytes, DEL earns both
//! `control_character` and `non_ascii_unencoded`, an empty allowlist means
//! no allowlist, the query gets the length and encoding checks but not the
//! structural ones, and the early returns mean a UNC path is absolute form
//! before it's ever a backslash problem. Violation names and their order
//! are part of the contract. `edge/vectors.json` pins all of it, generated
//! from the Python code, and a rule change belongs in Python first.

/// The methods the Python grammar allows by default.
pub const DEFAULT_METHODS: [&str; 7] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

const VERSIONS: [&str; 6] = [
    "HTTP/1.0", "HTTP/1.1", "HTTP/2", "HTTP/2.0", "HTTP/3", "HTTP/3.0",
];

/// Grammar settings. The default is the Python default, exactly.
///
/// `allowed_methods` of `None`, or of an empty list, means no allowlist
/// check -- that's what a falsy allowlist does in Python, and matching it
/// beats being tidier than the reference.
#[derive(Clone, Debug)]
pub struct GrammarConfig {
    pub allowed_methods: Option<Vec<String>>,
    pub max_target: usize,
}

impl Default for GrammarConfig {
    fn default() -> Self {
        GrammarConfig {
            allowed_methods: Some(DEFAULT_METHODS.iter().map(|m| m.to_string()).collect()),
            max_target: 2048,
        }
    }
}

impl GrammarConfig {
    /// Parse the small JSON object the C boundary accepts:
    /// `{"allowed_methods": ["GET", ...] | null, "max_target": 2048}`.
    /// Missing fields keep their defaults; unknown fields are refused,
    /// because a typo'd setting that silently does nothing is how an
    /// operator ends up believing in a limit that isn't there.
    pub fn from_json(text: &[u8]) -> Result<GrammarConfig, String> {
        if text.is_empty() {
            return Ok(GrammarConfig::default());
        }
        let value: serde_json::Value =
            serde_json::from_slice(text).map_err(|e| format!("config isn't JSON: {e}"))?;
        let obj = value.as_object().ok_or("config must be a JSON object")?;
        let mut config = GrammarConfig::default();
        for (key, field) in obj {
            match key.as_str() {
                "allowed_methods" => {
                    config.allowed_methods = if field.is_null() {
                        None
                    } else {
                        let list = field
                            .as_array()
                            .ok_or("allowed_methods must be a list or null")?;
                        let mut methods = Vec::with_capacity(list.len());
                        for m in list {
                            methods.push(
                                m.as_str()
                                    .ok_or("allowed_methods entries must be strings")?
                                    .to_string(),
                            );
                        }
                        Some(methods)
                    };
                }
                "max_target" => {
                    let n = field.as_i64().ok_or("max_target must be an integer")?;
                    if n < 0 {
                        return Err("max_target can't be negative".to_string());
                    }
                    config.max_target = n as usize;
                }
                other => return Err(format!("unknown config field: {other}")),
            }
        }
        Ok(config)
    }
}

fn is_hex(b: u8) -> bool {
    b.is_ascii_hexdigit()
}

/// `%` not followed by two hex digits. Working on bytes is safe here and
/// below: every byte the patterns name is ASCII, and no UTF-8 continuation
/// byte can impersonate one.
fn bad_percent(bytes: &[u8]) -> bool {
    bytes.iter().enumerate().any(|(i, &b)| {
        b == b'%' && !(i + 2 < bytes.len() && is_hex(bytes[i + 1]) && is_hex(bytes[i + 2]))
    })
}

/// Does `bytes` contain `%` followed by one of `codes`, case-insensitively?
fn percent_code(bytes: &[u8], codes: &[&[u8; 2]]) -> bool {
    bytes.windows(3).any(|w| {
        w[0] == b'%'
            && codes
                .iter()
                .any(|c| w[1].eq_ignore_ascii_case(&c[0]) && w[2].eq_ignore_ascii_case(&c[1]))
    })
}

/// `%25` followed by one of the structural codes: an encoding of an encoding.
fn double_encoded(bytes: &[u8]) -> bool {
    bytes.windows(5).any(|w| {
        &w[..3] == b"%25"
            && [b"00", b"2e", b"2f", b"5c"]
                .iter()
                .any(|c| w[3].eq_ignore_ascii_case(&c[0]) && w[4].eq_ignore_ascii_case(&c[1]))
    })
}

/// Replace `%2e` with `.`, left to right and non-overlapping, the way
/// Python's `re.sub` does it.
fn decode_dots(path: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(path.len());
    let mut i = 0;
    while i < path.len() {
        if i + 2 < path.len()
            && path[i] == b'%'
            && path[i + 1] == b'2'
            && path[i + 2].eq_ignore_ascii_case(&b'e')
        {
            out.push(b'.');
            i += 3;
        } else {
            out.push(path[i]);
            i += 1;
        }
    }
    out
}

/// A deterministic grammar for one request line. Returns violation codes,
/// in the reference's order; empty means well-formed.
///
/// Well-formed doesn't mean friendly, authorized, or safe for application
/// logic to trust. Grammar is the first gate, not the only one -- but it's
/// the gate that decides whether a probe gets an answer worth chaining,
/// and a request that isn't a sentence in this grammar shouldn't get one.
pub fn validate_request(
    config: &GrammarConfig,
    method: &str,
    target: &str,
    version: &str,
) -> Vec<&'static str> {
    let mut out = Vec::new();
    let method_chars = method.chars().count();
    if !(2..=10).contains(&method_chars) || !method.chars().all(|c| c.is_ascii_uppercase()) {
        out.push("method_not_a_token");
    } else if let Some(allowed) = &config.allowed_methods {
        if !allowed.is_empty() && !allowed.iter().any(|m| m == method) {
            out.push("method_not_allowed");
        }
    }
    if !version.is_empty() && !VERSIONS.contains(&version) {
        out.push("version_unknown");
    }
    if target.is_empty() {
        out.push("target_missing");
        return out;
    }
    if target.chars().count() > config.max_target {
        out.push("target_too_long");
    }
    if target
        .chars()
        .any(|c| (c as u32) < 0x21 || c as u32 == 0x7F)
    {
        out.push("control_character");
    }
    if target.chars().any(|c| (c as u32) > 0x7E) {
        out.push("non_ascii_unencoded");
    }
    if target.contains('#') {
        out.push("fragment_in_request");
    }
    if bad_percent(target.as_bytes()) {
        out.push("bad_percent_encoding");
    }
    if target == "*" {
        if method != "OPTIONS" {
            out.push("asterisk_form");
        }
        return out;
    }
    if !target.starts_with('/') {
        out.push("absolute_or_authority_form");
        return out;
    }
    // Only the path is held to the structural rules. Query strings
    // legitimately carry encoded slashes and the like.
    let path = target.split('?').next().unwrap_or(target);
    let bytes = path.as_bytes();
    if path.contains('\\') {
        out.push("backslash_in_path");
    }
    if path.contains("//") {
        out.push("empty_path_segment");
    }
    if percent_code(bytes, &[b"00", b"2f", b"5c"]) {
        out.push("encoded_structure_in_path");
    }
    if double_encoded(bytes) {
        out.push("double_encoding_in_path");
    }
    if decode_dots(bytes)
        .split(|&b| b == b'/')
        .any(|seg| seg == b"." || seg == b"..")
    {
        out.push("dot_segment");
    }
    out
}
