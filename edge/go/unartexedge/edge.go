// Copyright (C) 2026 The UNARTEX Project
// SPDX-License-Identifier: AGPL-3.0-only

// Package unartexedge puts the UNARTEX request grammar and signed
// containment in front of a Go server, by wrapping the Rust edge core
// rather than reimplementing it.
//
// The thinness is the design. Rust is our choice for the core, where the
// grammar runs on every request and strict parsing of hostile input is the
// job; Go gets this binding over a six-function C boundary, so there's one
// implementation deciding what a well-formed request is. A second grammar
// in Go would drift from the first, and whoever is probing would find the
// drift before we did. The tests here run the shared vectors, which come
// out of the Python reference, through this binding to prove the wrapping
// didn't bend anything.
//
// Nothing in this package decides authorization. The Python core holds the
// mandate and the gate key; this side holds a gate public key and a
// short-lived document the gate signed, and it applies only what that
// signature covers, only while it's live.
//
// Building needs cgo and the Rust archive:
//
//	cargo build --release --manifest-path edge/rust/Cargo.toml
//	cd edge/go && go test ./...
package unartexedge

/*
#cgo CFLAGS: -I${SRCDIR}/../../include
#cgo LDFLAGS: ${SRCDIR}/../../rust/target/release/libunartex_edge.a -ldl -lpthread -lm

#include "unartex_edge.h"
*/
import "C"

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"sync"
	"time"
	"unsafe"
)

// Decision is what the edge says about one request. The values stay distinct
// so your logs can tell them apart even when your responses, correctly,
// don't.
type Decision int

const (
	Allow Decision = iota
	// RefuseGrammar means the request isn't a sentence in the grammar.
	RefuseGrammar
	Blocked
	// Throttled carries the tier and its expiry, not a rate. What slowing a
	// source down means is your wiring.
	Throttled
	// StateInvalid means the request is well-formed but the containment
	// document is malformed, tampered with, or out of its time. Its blocks
	// weren't applied -- an expired mandate stops applying -- and the
	// request wasn't quietly allowed either. The host chooses what happens
	// to live traffic; the middleware here fails closed unless told not to.
	StateInvalid
)

func (d Decision) String() string {
	switch d {
	case Allow:
		return "allow"
	case RefuseGrammar:
		return "refuse_grammar"
	case Blocked:
		return "blocked"
	case Throttled:
		return "throttled"
	case StateInvalid:
		return "state_invalid"
	}
	return fmt.Sprintf("decision(%d)", int(d))
}

// StateReason says why a document won't be applied. It's for your logs, not
// the response: which complaint your edge has is itself information.
type StateReason int

const (
	ReasonNone StateReason = iota
	ReasonMalformed
	ReasonWrongSigner
	ReasonBadSignature
	ReasonNotYetValid
	ReasonExpired
)

func (r StateReason) String() string {
	switch r {
	case ReasonNone:
		return ""
	case ReasonMalformed:
		return "malformed"
	case ReasonWrongSigner:
		return "wrong_signer"
	case ReasonBadSignature:
		return "bad_signature"
	case ReasonNotYetValid:
		return "not_yet_valid"
	case ReasonExpired:
		return "expired"
	}
	return fmt.Sprintf("reason(%d)", int(r))
}

// Result is one decision with its evidence. Violations is set only for
// RefuseGrammar, in the Python reference's order; Reason only for
// StateInvalid.
type Result struct {
	Decision   Decision
	Reason     StateReason
	Violations []string
}

// Config is the grammar's settings. A nil *Config means the Python
// defaults -- the seven usual methods, a 2048-character target. A non-nil
// one means exactly what it says, so AllowedMethods left nil or empty
// turns the allowlist check off, the same as a falsy allowlist does in
// Python, and MaxTarget of zero refuses every target. Start from
// DefaultConfig when you only want to change one thing.
type Config struct {
	AllowedMethods []string
	MaxTarget      int
}

func DefaultConfig() *Config {
	return &Config{
		AllowedMethods: []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
		MaxTarget:      2048,
	}
}

// Request is one request line and where it came from. Target should be the
// raw request target, not r.URL.Path: net/http has already percent-decoded
// that by the time you see it, so the encoding the grammar judges is gone.
// A zero Now means the current time.
type Request struct {
	Method  string
	Target  string
	Version string
	Source  netip.Addr
	Now     time.Time
}

var ErrClosed = errors.New("unartexedge: edge is closed")

// Edge is a grammar plus containment that's verified, invalid, or absent.
// It doesn't change after construction, so one Edge serves every goroutine
// a server has. Refreshing containment means building a new Edge and
// swapping it in (see Current); expiry needs no refresh, because Decide
// checks the clock on every request.
type Edge struct {
	mu  sync.RWMutex
	ptr *C.unartex_edge
}

func configJSON(config *Config) ([]byte, error) {
	if config == nil {
		return nil, nil
	}
	return json.Marshal(struct {
		AllowedMethods []string `json:"allowed_methods"`
		MaxTarget      int      `json:"max_target"`
	}{config.AllowedMethods, config.MaxTarget})
}

func bytesPtr(b []byte) (*C.uint8_t, C.size_t) {
	if len(b) == 0 {
		return nil, 0
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0])), C.size_t(len(b))
}

func stringPtr(s string) (*C.uint8_t, C.size_t) {
	if len(s) == 0 {
		return nil, 0
	}
	// Pointer and length, never a C string. A target with a NUL in it is
	// exactly what the grammar exists to refuse, and C string handling
	// would truncate it into something well-formed first.
	return (*C.uint8_t)(unsafe.Pointer(unsafe.StringData(s))), C.size_t(len(s))
}

func wrap(ptr *C.unartex_edge, err error) (*Edge, error) {
	if ptr == nil {
		return nil, err
	}
	edge := &Edge{ptr: ptr}
	// A backstop, not the plan: Current swaps Edges without closing the old
	// one, because a request may still be holding it, and the finalizer
	// runs once nobody is.
	runtime.SetFinalizer(edge, func(e *Edge) { e.Close() })
	return edge, nil
}

// NewGrammarOnly builds an Edge with no containment document, so a
// well-formed request is allowed. Useful before the refresh job exists, and
// honest about what it is.
func NewGrammarOnly(config *Config) (*Edge, error) {
	raw, err := configJSON(config)
	if err != nil {
		return nil, err
	}
	ptr, length := bytesPtr(raw)
	return wrap(C.unartex_edge_new_grammar_only(ptr, length),
		errors.New("unartexedge: config didn't parse"))
}

// NewSigned builds an Edge from a document the gate signed, verified
// against the gate public key you supply as 64 hex characters. The key
// comes from you, never from the document.
//
// A bad config or a bad key is an error, because those are yours to fix at
// startup. A malformed or tampered document isn't: it's kept as invalid
// state, so requests get StateInvalid and your chosen failure mode applies
// to real traffic instead of the process refusing to start.
func NewSigned(config *Config, document []byte, gatePublicKeyHex string) (*Edge, error) {
	raw, err := configJSON(config)
	if err != nil {
		return nil, err
	}
	configPtr, configLen := bytesPtr(raw)
	docPtr, docLen := bytesPtr(document)
	keyPtr, keyLen := stringPtr(gatePublicKeyHex)
	return wrap(C.unartex_edge_new_signed(configPtr, configLen, docPtr, docLen, keyPtr, keyLen),
		errors.New("unartexedge: config or gate public key didn't parse, or the document is past 16 MiB"))
}

// Close frees the Rust handle. Calls after Close return ErrClosed; Close
// itself is safe to call twice, and it waits for decisions in flight.
func (e *Edge) Close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ptr != nil {
		C.unartex_edge_free(e.ptr)
		e.ptr = nil
		runtime.SetFinalizer(e, nil)
	}
}

func boundaryError(code C.int32_t) error {
	switch code {
	case C.UNARTEX_EDGE_ERR_UTF8:
		return errors.New("unartexedge: a request field wasn't UTF-8")
	case C.UNARTEX_EDGE_ERR_SOURCE:
		return errors.New("unartexedge: the source wasn't an IP address")
	case C.UNARTEX_EDGE_ERR_TOO_LARGE:
		return errors.New("unartexedge: a request field is past 1 MiB")
	case C.UNARTEX_EDGE_ERR_PANIC:
		return errors.New("unartexedge: the core panicked and the boundary caught it; that's a bug in UNARTEX")
	}
	return fmt.Errorf("unartexedge: boundary error %d", int(code))
}

func convert(out *C.unartex_edge_result) Result {
	result := Result{
		Decision: Decision(out.decision),
		Reason:   StateReason(out.reason),
	}
	for i := 0; i < int(out.violation_count); i++ {
		result.Violations = append(result.Violations, C.GoString(out.violations[i]))
	}
	return result
}

// Decide answers for one request. Grammar goes first, so a malformed
// request is refused whatever the state looks like; only live state gets to
// block or throttle, with blocks winning and each entry's own expiry honored.
//
// An error here is a boundary problem, not a decision -- a field that isn't
// UTF-8, a source that isn't an address. Fail closed on it. Invalid UTF-8
// in a request line is hostile or broken, and neither earns an allow.
func (e *Edge) Decide(req Request) (Result, error) {
	now := req.Now
	if now.IsZero() {
		now = time.Now()
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.ptr == nil {
		return Result{}, ErrClosed
	}
	method, methodLen := stringPtr(req.Method)
	target, targetLen := stringPtr(req.Target)
	version, versionLen := stringPtr(req.Version)
	source, sourceLen := stringPtr(req.Source.String())
	var out C.unartex_edge_result
	code := C.unartex_edge_decide(e.ptr, method, methodLen, target, targetLen,
		version, versionLen, source, sourceLen, C.int64_t(now.Unix()), &out)
	if code != 0 {
		return Result{}, boundaryError(code)
	}
	return convert(&out), nil
}

// Validate runs the grammar alone and returns its violation codes, in the
// Python reference's order. Empty means well-formed, which doesn't mean
// friendly or authorized.
func (e *Edge) Validate(method, target, version string) ([]string, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.ptr == nil {
		return nil, ErrClosed
	}
	m, mLen := stringPtr(method)
	t, tLen := stringPtr(target)
	v, vLen := stringPtr(version)
	var out C.unartex_edge_result
	code := C.unartex_edge_validate(e.ptr, m, mLen, t, tLen, v, vLen, &out)
	if code != 0 {
		return nil, boundaryError(code)
	}
	return convert(&out).Violations, nil
}

// ABIVersion reports the linked core's boundary version, for hosts that link
// an archive they didn't build.
func ABIVersion() int {
	return int(C.unartex_edge_abi_version())
}
