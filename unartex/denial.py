# Copyright (C) 2026 The UNARTEX Project
# SPDX-License-Identifier: AGPL-3.0-only
"""Information denial at the point of origin.

A probe is a question. Most of what it learns, the system volunteered: a
version in a header, a 403 where a 404 would have said less, a stack trace
that names paths, a grammar loose enough that malformed requests reach
application logic and teach the prober where the edges are. This module is
about answering less.

Be plain about the boundary, because it matters:

- **Enforced by UNARTEX itself:** the request grammar in `validate_request`
  is real code, but UNARTEX doesn't sit in your request path. It enforces
  something only if you call it from your own edge or application, before
  application logic runs. The first-touch watcher also uses the same grammar
  after the fact, to recognize violations in logs you own.
- **Generated, not enforced:** `denial_config` writes a server snippet
  (uniform refusals, no version tokens, method and size limits, honeypot
  locations that answer exactly like nothing). Nothing changes until an
  operator reviews it, installs it, and reloads their own server.
- **Verified only:** `check_server_config` and `check_responses` read a
  config file and response samples the operator captured from their own
  system, and report pass, fail, or unproven. UNARTEX never fetches a URL
  to check it; there's no network code in this tool at all.

Canaries and honeypots live here too. A canary is a token that exists
nowhere legitimate -- a username in a decoy file, a recipient that was
never published, a path only a decoy page links to -- so any touch is by
definition hostile. A honeypot path is the opposite shape: guessable,
unused, and answering with the same uniform refusal as everything else,
while the log line it produces is unambiguous. UNARTEX registers both and
generates the surfaces; your server serves (or refuses) them, and the
first-touch watcher reads the touch out of your logs.
"""

from __future__ import annotations

import json
import re
import secrets
import time
from pathlib import Path

# ------------------------------------------------------------------- grammar

DEFAULT_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
_VERSIONS = {"HTTP/1.0", "HTTP/1.1", "HTTP/2", "HTTP/2.0", "HTTP/3", "HTTP/3.0"}
_BAD_PERCENT = re.compile(r"%(?![0-9A-Fa-f]{2})")
_ENCODED_STRUCTURE = re.compile(r"%(?:00|2f|5c)", re.I)       # NUL, /, backslash
_DOUBLE_ENCODED = re.compile(r"%25(?:00|2e|2f|5c)", re.I)    # %25.. = encoded %..
_ENCODED_DOT = re.compile(r"%2e", re.I)


def validate_request(method, target, version, allowed_methods=DEFAULT_METHODS,
                     max_target=2048):
    """A deterministic grammar for one request line. Returns violation codes.

    This is rejection, not a blocklist: the grammar describes what a request
    your system speaks looks like, and anything else isn't a sentence in it,
    including variants nobody has seen before. An empty list means the
    request line is well-formed. It does not mean the request is friendly,
    authorized, or safe for application logic to trust -- grammar is the
    first gate, not the only one.

    Only the path is held to the strict encoding rules. Query strings
    legitimately carry encoded slashes and the like, so the query gets the
    length, control-character, and bad-percent checks and no more.
    """
    out = []
    if not method or not re.fullmatch(r"[A-Z]{2,10}", method):
        out.append("method_not_a_token")
    elif allowed_methods and method not in allowed_methods:
        out.append("method_not_allowed")
    if version and version not in _VERSIONS:
        out.append("version_unknown")
    if not target:
        return out + ["target_missing"]
    if len(target) > max_target:
        out.append("target_too_long")
    if any(ord(c) < 0x21 or ord(c) == 0x7F for c in target):
        out.append("control_character")
    if any(ord(c) > 0x7E for c in target):
        out.append("non_ascii_unencoded")
    if "#" in target:
        out.append("fragment_in_request")
    if _BAD_PERCENT.search(target):
        out.append("bad_percent_encoding")
    if target == "*":
        return out + ([] if method == "OPTIONS" else ["asterisk_form"])
    if not target.startswith("/"):
        out.append("absolute_or_authority_form")
        return out
    path = target.split("?", 1)[0]
    if "\\" in path:
        out.append("backslash_in_path")
    if "//" in path:
        out.append("empty_path_segment")
    if _ENCODED_STRUCTURE.search(path):
        out.append("encoded_structure_in_path")
    if _DOUBLE_ENCODED.search(path):
        out.append("double_encoding_in_path")
    decoded_dots = _ENCODED_DOT.sub(".", path)
    if any(seg in (".", "..") for seg in decoded_dots.split("/")):
        out.append("dot_segment")
    return out


def parse_request_line(line):
    """Split a logged request line. Malformed lines are evidence, not errors."""
    parts = (line or "").split(" ")
    if len(parts) != 3:
        return {"method": "", "target": "", "version": "",
                "violations": ["malformed_request_line"]}
    method, target, version = parts
    return {"method": method, "target": target, "version": version,
            "violations": validate_request(method, target, version)}


# ------------------------------------------------------------- canaries etc.

CANARY_KINDS = ("http_path", "dns_name", "mail_recipient", "username",
                "file_token", "honeypot_path")

# Guessable and, on most systems, unused. The operator must confirm none of
# these is real on their system before installing anything; the CLI says so.
DEFAULT_HONEYPOT_PATHS = ("/admin-old/", "/backup/", "/internal/", "/.hidden-admin/")


def _slug(text, fallback):
    s = re.sub(r"[^a-z0-9]+", "-", (text or "").lower()).strip("-")
    return s[:32] or fallback


def load_canaries(st):
    return st._read("canaries.json", {"canaries": []})["canaries"]


def register_canary(st, kind, label="", value=None, domain="example.com"):
    """Create (or register) one canary or honeypot surface in the state.

    Random tokens aren't discovered by scanning alone, and that's the point
    of a canary: you plant it where only an intruder would read it -- a
    decoy config file, a decoy page, a comment in a file no legitimate
    client fetches -- and a touch then proves someone read the decoy.
    Honeypot paths are the guessable complement; pass `value` for those.
    """
    if kind not in CANARY_KINDS:
        raise ValueError(f"canary kind must be one of {', '.join(CANARY_KINDS)}")
    token = secrets.token_hex(8)
    if value is None:
        value = {
            "http_path": f"/{_slug(label, 'assets')}/{token}",
            "dns_name": f"{token}.{domain}",
            "mail_recipient": f"{_slug(label, 'svc')}-{token[:10]}@{domain}",
            "username": f"svc-{token[:10]}",
            "file_token": f"unartex-canary-{token}",
            "honeypot_path": DEFAULT_HONEYPOT_PATHS[0],
        }[kind]
    canaries = load_canaries(st)
    for c in canaries:
        if c["kind"] == kind and c["value"] == value:
            return c
    entry = {"id": "canary-" + secrets.token_hex(4), "kind": kind,
             "value": value, "label": str(label)[:80],
             "created_at": int(time.time())}
    canaries.append(entry)
    st._write("canaries.json", {"canaries": canaries})
    return entry


def plant_decoy_file(st, path, label="decoy"):
    """Write a decoy config file holding a canary username and file token.

    The credentials in it authenticate nowhere; they were generated for this
    file and registered as canaries, so the username showing up in an auth
    log, or the token showing up in any log, proves the decoy was read.
    Nothing here is a real secret, and the file shouldn't be placed where a
    legitimate process will try to use it.
    """
    user = register_canary(st, "username", label=label)
    token = register_canary(st, "file_token", label=label)
    p = Path(path).expanduser()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(
        "# legacy service configuration -- superseded, kept for reference\n"
        "[service]\n"
        f"username = {user['value']}\n"
        f"password = {secrets.token_hex(12)}\n"
        f"api_token = {token['value']}\n"
        "endpoint = https://localhost/\n")
    return {"path": str(p), "username_canary": user, "file_token_canary": token}


def make_honeypot(st, out_dir, paths=None):
    """Register honeypot paths and write the operator-facing surfaces.

    The surfaces are deliberately boring: a README that says what these are,
    a decoy file with canaries in it, and config snippets that make every
    honeypot path answer with the same uniform refusal as any other missing
    path. A honeypot that answers 200 with a fake login page teaches the
    prober it's special and invites interaction UNARTEX can't supervise.
    This one teaches nothing; the log line is the whole product.
    """
    paths = list(paths or DEFAULT_HONEYPOT_PATHS)
    registered = [register_canary(st, "honeypot_path", label="honeypot", value=p)
                  for p in paths]
    out = Path(out_dir).expanduser()
    out.mkdir(parents=True, exist_ok=True)
    decoy = plant_decoy_file(st, out / "decoy-service.conf", label="honeypot")
    for server in ("nginx", "apache", "caddy"):
        (out / f"unartex-denial.{server}.conf").write_text(
            denial_config(server, honeypot_paths=paths))
    (out / "README.md").write_text(
        "# UNARTEX honeypot surfaces\n\n"
        "These paths are registered in UNARTEX state as honeypots:\n\n"
        + "".join(f"- `{p}`\n" for p in paths)
        + "\nBefore installing a snippet, confirm none of these paths is real "
          "on your system and no legitimate client, health checker, or "
          "crawler you want touches them. Any touch after that is treated as "
          "hostile by definition, which is only fair if it's true.\n\n"
          "The snippets make each path answer with the same uniform refusal "
          "as any missing path. UNARTEX doesn't serve anything itself and "
          "doesn't run a listener; your server logs the touch, and the "
          "first-touch watcher reads it from the log. `decoy-service.conf` "
          "holds canary credentials that authenticate nowhere -- plant it "
          "where only an intruder would read it, never where a real process "
          "will try to use it.\n")
    return {"out": str(out), "paths": paths, "registered": registered,
            "decoy": decoy["path"]}


# ---------------------------------------------------------- config generator

_REFUSAL_BODY = "Not found.\n"


def denial_config(server="nginx", honeypot_paths=(), methods=("GET", "HEAD", "POST"),
                  max_body="1m"):
    """Generate a server snippet. Generated, not enforced -- see module note.

    The snippet aims at one property: a prober learns the same thing from a
    missing path, a forbidden path, a dotfile, a honeypot, and a malformed
    method, which is nothing beyond "not found", in the same bytes, with no
    version attached. A server config can't express the full request grammar
    in `validate_request`; it covers methods, sizes, timeouts, and dotfiles,
    and the grammar function covers the rest if you call it at your edge.
    """
    honeypots = [p for p in honeypot_paths if p.startswith("/")]
    header = (
        "# Generated by UNARTEX. Review before installing; UNARTEX does not\n"
        "# apply this, reload your server, or know whether you ever did.\n"
        "# Uniform refusal: missing, forbidden, dotfile, honeypot, and bad\n"
        "# method all answer the same bytes with no version attached.\n")
    if server == "nginx":
        lines = [header,
                 "server_tokens off;",
                 f"client_max_body_size {max_body};",
                 "client_header_timeout 10s;",
                 "client_body_timeout 10s;",
                 "send_timeout 10s;",
                 "large_client_header_buffers 4 8k;",
                 "",
                 "# One refusal for everything. `=404` also rewrites the status,",
                 "# so a forbidden path doesn't confirm it exists.",
                 "error_page 400 401 403 404 405 410 =404 /__unartex_refusal;",
                 "location = /__unartex_refusal {",
                 "    internal;",
                 "    default_type text/plain;",
                 f'    return 404 "{_REFUSAL_BODY.strip()}";',
                 "}",
                 "",
                 "# Dotfiles are missing, not forbidden. well-known stays public.",
                 r"location ~ /\.(?!well-known(?:/|$)) { return 404; }",
                 "",
                 "# Methods your system doesn't speak aren't sentences in it.",
                 "# `if` with return is the safe use of if; adjust methods to your app.",
                 f"if ($request_method !~ ^({'|'.join(methods)})$) {{ return 404; }}",
                 ]
        if honeypots:
            lines += ["", "# Honeypots: registered in UNARTEX, indistinguishable here."]
            for p in honeypots:
                lines.append(f"location = {p} {{ return 404; }}")
                if p.endswith("/"):
                    lines.append(f"location = {p.rstrip('/')} {{ return 404; }}")
        return "\n".join(lines) + "\n"
    if server == "apache":
        lines = [header.replace("#", "#", 1),
                 "ServerTokens Prod",
                 "ServerSignature Off",
                 "TraceEnable Off",
                 "FileETag None",
                 "Options -Indexes -Includes",
                 "Timeout 10",
                 "LimitRequestBody 1048576",
                 "LimitRequestFields 50",
                 "LimitRequestFieldSize 8190",
                 "",
                 '# One refusal body. Apache keeps the original status here, so',
                 '# check_responses will still flag a 403/404 split if you have one;',
                 '# prefer "Redirect 404" rules below for paths that must not exist.',
                 'ErrorDocument 400 "Not found."',
                 'ErrorDocument 403 "Not found."',
                 'ErrorDocument 404 "Not found."',
                 'ErrorDocument 405 "Not found."',
                 "",
                 r'<FilesMatch "^\.(?!well-known)">',
                 "    Require all denied",
                 "</FilesMatch>",
                 "",
                 "<LimitExcept " + " ".join(methods) + ">",
                 "    Require all denied",
                 "</LimitExcept>",
                 ]
        if honeypots:
            lines += ["", "# Honeypots: registered in UNARTEX, indistinguishable here."]
            lines += [f'Redirect 404 "{p}"' for p in honeypots]
        return "\n".join(lines) + "\n"
    if server == "caddy":
        lines = [header,
                 "# Timeouts belong in the global options block; the rest goes",
                 "# inside your site block. Split at the marker below.",
                 "{",
                 "\tservers {",
                 "\t\ttimeouts {",
                 "\t\t\tread_header 10s",
                 "\t\t\tread_body 10s",
                 "\t\t\twrite 10s",
                 "\t\t}",
                 "\t}",
                 "}",
                 "",
                 "# --- inside your site block ---",
                 "header {",
                 "\t-Server",
                 "\t-X-Powered-By",
                 "}",
                 "request_body {",
                 f"\tmax_size {max_body}",
                 "}",
                 "",
                 "# Dotfiles and unused methods get the same refusal as missing.",
                 r"@unartex_dotfile path_regexp /\.(?!well-known(?:/|$))",
                 f"@unartex_method not method {' '.join(methods)}",
                 'respond @unartex_dotfile "Not found." 404',
                 'respond @unartex_method "Not found." 404',
                 "handle_errors {",
                 '\trespond "Not found." 404',
                 "}",
                 ]
        if honeypots:
            lines += ["", "# Honeypots: registered in UNARTEX, indistinguishable here.",
                      "@unartex_honeypot path " + " ".join(honeypots),
                      'respond @unartex_honeypot "Not found." 404']
        return "\n".join(lines) + "\n"
    raise ValueError("server must be nginx, apache, or caddy")


# ------------------------------------------------------------------- checks

def _check(name, status, detail):
    return {"check": name, "status": status, "detail": detail}


_CONFIG_RULES = {
    "nginx": [
        ("version_tokens", r"\bserver_tokens\s+off\s*;",
         "server_tokens off, so headers and error pages carry no version"),
        ("body_size_cap", r"\bclient_max_body_size\s+\S+;",
         "client_max_body_size set"),
        ("header_timeout", r"\bclient_header_timeout\s+\S+;",
         "client_header_timeout set (slow-loris bound)"),
        ("uniform_refusal", r"error_page[^;]*404[^;]*=404|error_page\s+[\d ]*404",
         "error_page routes refusals to one body"),
        ("no_autoindex", None, "autoindex is not turned on"),
        ("dotfiles", r"location\s+~[^}]*\\\.", "a dotfile location rule exists"),
    ],
    "apache": [
        ("version_tokens", r"\bServerTokens\s+Prod\b", "ServerTokens Prod"),
        ("server_signature", r"\bServerSignature\s+Off\b", "ServerSignature Off"),
        ("trace_off", r"\bTraceEnable\s+Off\b", "TraceEnable Off"),
        ("body_size_cap", r"\bLimitRequestBody\s+\d+", "LimitRequestBody set"),
        ("uniform_refusal", r"\bErrorDocument\s+404\b", "ErrorDocument 404 set"),
        ("no_indexes", r"Options[^#\n]*-Indexes", "Options -Indexes"),
    ],
    "caddy": [
        ("version_tokens", r"^\s*-Server\b", "Server header removed"),
        ("body_size_cap", r"max_size\s+\S+", "request_body max_size set"),
        ("header_timeout", r"read_header\s+\S+", "read_header timeout set"),
        ("uniform_refusal", r"handle_errors\s*\{", "handle_errors gives one refusal"),
        ("no_autoindex", None, "file_server browse is not enabled"),
    ],
}


def check_server_config(text, server):
    """Verify-only: read a config the operator owns and report what's there.

    Text matching can't prove a running server loaded this file, that a
    later include didn't override it, or that the edge in front of it doesn't
    add the version back. That's why response samples exist as a second
    check, and why missing evidence reports unproven rather than passing.
    """
    if server not in _CONFIG_RULES:
        return [_check("server_known", "unproven",
                       f"no rule set for {server!r}; nginx, apache, and caddy are covered")]
    out = []
    uncommented = "\n".join(l for l in text.splitlines()
                            if not l.lstrip().startswith("#"))
    for name, pattern, detail in _CONFIG_RULES[server]:
        if pattern is None:
            bad = (re.search(r"\bautoindex\s+on\s*;", uncommented, re.M) if server == "nginx"
                   else re.search(r"file_server[^}\n]*\bbrowse\b", uncommented))
            out.append(_check(name, "fail" if bad else "pass",
                              "directory listing is enabled" if bad else detail))
            continue
        out.append(_check(name, "pass" if re.search(pattern, uncommented, re.M) else "fail",
                          detail if re.search(pattern, uncommented, re.M)
                          else f"not found in this file: {detail}"))
    if server == "nginx" and re.search(r"\bserver_tokens\s+on\s*;", uncommented, re.M):
        out = [_check(c["check"], "fail", "server_tokens is explicitly on")
               if c["check"] == "version_tokens" else c for c in out]
    return out


_LEAK_HEADERS = ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version",
                 "x-generator", "x-drupal-cache", "x-backend", "x-upstream",
                 "x-served-by", "x-host")
_BODY_LEAKS = [
    ("stack_trace", re.compile(r"Traceback \(most recent call last\)|^\s*at [\w.$]+\([\w.]+:\d+\)|Stack trace:", re.M)),
    ("filesystem_path", re.compile(r"/(?:home|var/www|srv|opt|usr/local)/[\w./-]+|[A-Z]:\\(?:inetpub|Users|www)\\")),
    ("sql_error", re.compile(r"SQL syntax|SQLSTATE|ORA-\d{5}|psycopg|sqlite3\.|You have an error in your SQL", re.I)),
    ("version_in_body", re.compile(r"\b(?:nginx|Apache|PHP|Node\.js|Express|Django|Rails|Tomcat|IIS)/\d", re.I)),
    ("internal_address", re.compile(r"\b(?:10\.\d+|192\.168\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+)\.\d+\b")),
]


def check_responses(samples):
    """Verify-only: judge response samples the operator captured themselves.

    Each sample is `{"label": ..., "kind": "missing"|"forbidden"|"dotfile"|
    "honeypot"|"ok"|..., "status": 404, "headers": {...}, "body": "..."}`.
    Capture them however you like from systems you own; UNARTEX won't fetch
    them, because a tool with no network code can't be talked into probing
    somebody else.

    The check that matters most is the existence oracle: if a missing path
    and an existing-but-forbidden path answer differently, every probe is a
    yes/no question about your topology, answered for free.
    """
    if not samples:
        return [_check("responses_present", "unproven", "no samples supplied")]
    out = []
    leaks = []
    for s in samples:
        headers = {str(k).lower(): str(v) for k, v in (s.get("headers") or {}).items()}
        label = str(s.get("label", "?"))[:60]
        server = headers.get("server", "")
        if re.search(r"/\d|\(\w+\)", server):
            leaks.append(f"{label}: Server header carries a version or platform")
        for h in _LEAK_HEADERS:
            if h in headers:
                leaks.append(f"{label}: {h} present")
        for name, pat in _BODY_LEAKS:
            if pat.search(s.get("body") or ""):
                leaks.append(f"{label}: body shows {name}")
    out.append(_check("no_version_or_topology_leakage",
                      "fail" if leaks else "pass",
                      "; ".join(leaks[:8]) if leaks else
                      f"{len(samples)} sample(s), no version, stack, path, SQL, or internal-address leakage found"))

    refusals = [s for s in samples if s.get("kind") in
                ("missing", "forbidden", "dotfile", "honeypot", "bad_method")]
    if len(refusals) < 2:
        out.append(_check("uniform_refusal", "unproven",
                          "needs at least two refusal samples (missing plus forbidden, dotfile, or honeypot)"))
        out.append(_check("existence_oracle", "unproven", "same samples decide this"))
        return out
    shapes = {(s.get("status"), s.get("body") or "") for s in refusals}
    kinds = sorted({s.get("kind") for s in refusals})
    out.append(_check("uniform_refusal", "pass" if len(shapes) == 1 else "fail",
                      f"{len(refusals)} refusal sample(s) across {', '.join(kinds)} "
                      + ("all answer identical status and body" if len(shapes) == 1
                         else f"answer {len(shapes)} different status/body combinations")))
    by_kind = {}
    for s in refusals:
        by_kind.setdefault(s.get("kind"), set()).add((s.get("status"), s.get("body") or ""))
    oracle = len(by_kind) > 1 and len({next(iter(v)) for v in by_kind.values() if len(v) == 1}) > 1
    out.append(_check("existence_oracle", "fail" if oracle else "pass",
                      "a prober can tell these kinds apart, so each probe answers a "
                      "yes/no question about what exists" if oracle else
                      "refusal kinds are indistinguishable in these samples"))
    return out


def load_samples(path):
    data = json.loads(Path(path).expanduser().read_text())
    return data["samples"] if isinstance(data, dict) else data
