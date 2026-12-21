// Copyright (C) 2026 The UNARTEX Project
// SPDX-License-Identifier: AGPL-3.0-only

package unartexedge

import (
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"time"
)

// MiddlewareOptions is where the host's policy lives, because the core
// isn't allowed to have any. The zero value is the cautious reading of
// every choice.
type MiddlewareOptions struct {
	// AllowInvalidState lets well-formed traffic through when the
	// containment document is malformed, tampered with, or expired. The
	// default is to fail closed, and it's worth being sure before changing
	// it: an expired document usually means the refresh job died, and
	// failing open turns that into an edge that silently stopped containing
	// anyone while still looking installed. A host that would rather serve
	// than contain can say so here, out loud, in its own code.
	AllowInvalidState bool

	// OnThrottle handles a throttled source. Nil means the same uniform
	// refusal as everything else, because the signed document carries a
	// tier and an expiry rather than a rate, and inventing a rate here would
	// be policy the mandate never signed. A host with a rate limiter, or one
	// willing to hold the connection briefly before calling next, puts that
	// here.
	OnThrottle func(w http.ResponseWriter, r *http.Request, next http.Handler)

	// SourceIP says where a request came from. Nil means RemoteAddr, with
	// IPv4-mapped IPv6 peers folded back to IPv4 so they match the blocks
	// the gate signed. Forwarded headers are deliberately not consulted:
	// X-Forwarded-For is a claim the client wrote, and trusting it by
	// default would let a blocked source rename itself. Behind a proxy you
	// control, supply a function that reads the header that proxy sets and
	// only from that proxy.
	SourceIP func(r *http.Request) (netip.Addr, error)

	// Now is the clock, for tests and replays. Nil means time.Now.
	Now func() time.Time

	// Observe sees every decision before the response, for logs and
	// metrics. The distinction between a grammar refusal, a block, and
	// invalid state belongs in your logs. It doesn't belong in the response.
	Observe func(r *http.Request, result Result, err error)
}

// refusal is the one answer. A missing path, a malformed request, a blocked
// source, and a dead refresh job all produce these bytes, because every
// difference between them is a yes/no question about your system answered
// for free. It matches the body the Python denial snippets generate.
func refusal(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	io.WriteString(w, "Not found.\n")
}

func remoteIP(r *http.Request) (netip.Addr, error) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, err
	}
	return addr.Unmap(), nil
}

func handler(get func() *Edge, next http.Handler, opts *MiddlewareOptions) http.Handler {
	if opts == nil {
		opts = &MiddlewareOptions{}
	}
	source := opts.SourceIP
	if source == nil {
		source = remoteIP
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addr, err := source(r)
		var result Result
		if err == nil {
			// RequestURI is what the client sent, percent-encoding and all.
			// Under HTTP/2 net/http reconstructs it from the parsed request,
			// so the grammar sees Go's rendering rather than the raw :path;
			// that's a real narrowing, and it's Go's to close, not ours to
			// paper over.
			result, err = get().Decide(Request{
				Method:  r.Method,
				Target:  r.RequestURI,
				Version: r.Proto,
				Source:  addr,
				Now:     now(),
			})
		}
		if opts.Observe != nil {
			opts.Observe(r, result, err)
		}
		if err != nil {
			refusal(w)
			return
		}
		switch result.Decision {
		case Allow:
			next.ServeHTTP(w, r)
		case Throttled:
			if opts.OnThrottle != nil {
				opts.OnThrottle(w, r, next)
			} else {
				refusal(w)
			}
		case StateInvalid:
			if opts.AllowInvalidState {
				next.ServeHTTP(w, r)
			} else {
				refusal(w)
			}
		default: // RefuseGrammar, Blocked
			refusal(w)
		}
	})
}

// Middleware wraps next with this Edge. The Edge doesn't change, so a host
// that refreshes containment wants Current instead.
func (e *Edge) Middleware(next http.Handler, opts *MiddlewareOptions) http.Handler {
	return handler(func() *Edge { return e }, next, opts)
}

// Current holds the Edge a server is using now, so a refresh job can swap
// in a newly signed document without restarting anything.
type Current struct {
	edge atomic.Pointer[Edge]
}

func NewCurrent(edge *Edge) *Current {
	current := &Current{}
	current.edge.Store(edge)
	return current
}

// Swap installs edge. The old one isn't closed here, because a request may
// still be holding it; it becomes unreachable when that request finishes,
// and its finalizer frees the handle then. A refresh that fails to build a
// new Edge should simply not call Swap: the old document keeps applying
// until its own expiry, and then StateInvalid tells the truth about the
// refresh job instead of a stale blocklist covering for it.
func (c *Current) Swap(edge *Edge) { c.edge.Store(edge) }

func (c *Current) Load() *Edge { return c.edge.Load() }

func (c *Current) Middleware(next http.Handler, opts *MiddlewareOptions) http.Handler {
	return handler(c.Load, next, opts)
}
