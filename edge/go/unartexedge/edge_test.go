// Copyright (C) 2026 The UNARTEX Project
// SPDX-License-Identifier: AGPL-3.0-only

package unartexedge_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/unartex/UNARTEX/edge/go/unartexedge"
)

// The shared vectors, through the binding. They come out of the Python
// implementation, so passing them here is the claim that cgo, the config
// JSON, and the result struct didn't bend the Rust core's answers on the
// way into Go -- including the NUL in a target, which a C string anywhere
// in the path would have truncated into something well-formed.

type vectors struct {
	GatePublicKeyHex string `json:"gate_public_key_hex"`
	Grammar          []struct {
		Name           string   `json:"name"`
		Method         string   `json:"method"`
		Target         string   `json:"target"`
		Version        string   `json:"version"`
		AllowedMethods []string `json:"allowed_methods"`
		MaxTarget      int      `json:"max_target"`
		Violations     []string `json:"violations"`
	} `json:"grammar"`
	Containment []struct {
		Name             string          `json:"name"`
		Document         json.RawMessage `json:"document"`
		DocumentJSON     *string         `json:"document_json"`
		GatePublicKeyHex *string         `json:"gate_public_key_hex"`
		Method           string          `json:"method"`
		Target           string          `json:"target"`
		Version          string          `json:"version"`
		Source           string          `json:"source"`
		Now              int64           `json:"now"`
		AllowedMethods   []string        `json:"allowed_methods"`
		MaxTarget        int             `json:"max_target"`
		Expected         struct {
			Decision   string   `json:"decision"`
			Violations []string `json:"violations"`
			Reason     *string  `json:"reason"`
		} `json:"expected"`
	} `json:"containment"`
}

func load(t *testing.T) vectors {
	t.Helper()
	raw, err := os.ReadFile("../../vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestGrammarVectors(t *testing.T) {
	v := load(t)
	if len(v.Grammar) < 100 {
		t.Fatalf("the vector file lost cases: %d", len(v.Grammar))
	}
	for _, c := range v.Grammar {
		edge, err := unartexedge.NewGrammarOnly(&unartexedge.Config{
			AllowedMethods: c.AllowedMethods, MaxTarget: c.MaxTarget})
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		got, err := edge.Validate(c.Method, c.Target, c.Version)
		edge.Close()
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if len(got) == 0 && len(c.Violations) == 0 {
			continue
		}
		if !reflect.DeepEqual(got, c.Violations) {
			t.Errorf("%s: got %v, Python says %v", c.Name, got, c.Violations)
		}
	}
}

func TestContainmentVectors(t *testing.T) {
	v := load(t)
	if len(v.Containment) < 30 {
		t.Fatalf("the vector file lost cases: %d", len(v.Containment))
	}
	for _, c := range v.Containment {
		config := &unartexedge.Config{AllowedMethods: c.AllowedMethods, MaxTarget: c.MaxTarget}
		key := v.GatePublicKeyHex
		if c.GatePublicKeyHex != nil {
			key = *c.GatePublicKeyHex
		}
		var edge *unartexedge.Edge
		var err error
		switch {
		case c.DocumentJSON != nil:
			edge, err = unartexedge.NewSigned(config, []byte(*c.DocumentJSON), key)
		case string(c.Document) == "null":
			edge, err = unartexedge.NewGrammarOnly(config)
		default:
			edge, err = unartexedge.NewSigned(config, c.Document, key)
		}
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		got, err := edge.Decide(unartexedge.Request{
			Method: c.Method, Target: c.Target, Version: c.Version,
			Source: netip.MustParseAddr(c.Source), Now: time.Unix(c.Now, 0),
		})
		edge.Close()
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if got.Decision.String() != c.Expected.Decision {
			t.Errorf("%s: got %s, Python says %s", c.Name, got.Decision, c.Expected.Decision)
		}
		reason := ""
		if c.Expected.Reason != nil {
			reason = *c.Expected.Reason
		}
		if got.Reason.String() != reason {
			t.Errorf("%s: reason %q, Python says %q", c.Name, got.Reason, reason)
		}
		if len(got.Violations) != 0 || len(c.Expected.Violations) != 0 {
			if !reflect.DeepEqual(got.Violations, c.Expected.Violations) {
				t.Errorf("%s: violations %v, Python says %v", c.Name, got.Violations, c.Expected.Violations)
			}
		}
	}
}

func TestBoundaryErrorsAndClose(t *testing.T) {
	if unartexedge.ABIVersion() != 1 {
		t.Fatal("abi version")
	}
	if _, err := unartexedge.NewSigned(nil, []byte("{}"), "zz"); err == nil {
		t.Fatal("a bad key should be a startup error")
	}
	edge, err := unartexedge.NewGrammarOnly(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := edge.Validate("GET", "/\xff", "HTTP/1.1"); err == nil {
		t.Fatal("invalid UTF-8 should be an error, not an allow")
	}
	edge.Close()
	edge.Close()
	if _, err := edge.Validate("GET", "/", "HTTP/1.1"); err == nil {
		t.Fatal("a closed edge should say so")
	}
}

func TestMiddlewareRefusesUniformlyAndFailsClosed(t *testing.T) {
	v := load(t)
	base := v.Containment[0] // the signed document most cases share
	now := func() time.Time { return time.Unix(base.Now, 0) }
	edge, err := unartexedge.NewSigned(nil, base.Document, v.GatePublicKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	defer edge.Close()
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("the application\n"))
	})

	serve := func(handler http.Handler, target, remote string, headers map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "http://example.com/", nil)
		req.RequestURI = target
		req.RemoteAddr = remote
		for k, value := range headers {
			req.Header.Set(k, value)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	closed := edge.Middleware(next, &unartexedge.MiddlewareOptions{Now: now})
	if rec := serve(closed, "/", "192.0.2.1:1234", nil); rec.Code != 200 {
		t.Fatalf("clean request: %d", rec.Code)
	}
	// Grammar, block, throttle, a mapped peer, and a forwarded header trying
	// to rename a blocked source: one answer for all of them.
	refusals := []*httptest.ResponseRecorder{
		serve(closed, "/a/%2e%2e/admin", "192.0.2.1:1234", nil),
		serve(closed, "/", "203.0.113.7:1234", nil),
		serve(closed, "/", "203.0.113.99:1234", nil),
		serve(closed, "/", "[::ffff:203.0.113.7]:1234", nil),
		serve(closed, "/", "203.0.113.7:1234", map[string]string{"X-Forwarded-For": "192.0.2.1"}),
	}
	for i, rec := range refusals {
		if rec.Code != 404 || rec.Body.String() != "Not found.\n" {
			t.Errorf("refusal %d: %d %q", i, rec.Code, rec.Body.String())
		}
		if rec.Header().Get("Content-Type") != refusals[0].Header().Get("Content-Type") {
			t.Errorf("refusal %d: headers differ", i)
		}
	}

	// Past the document's expiry the stale block doesn't apply, and the
	// default doesn't quietly serve either.
	late := func() time.Time { return time.Unix(base.Now+3600, 0) }
	expired := edge.Middleware(next, &unartexedge.MiddlewareOptions{Now: late})
	if rec := serve(expired, "/", "192.0.2.1:1234", nil); rec.Code != 404 {
		t.Fatalf("expired state should fail closed by default: %d", rec.Code)
	}
	open := edge.Middleware(next, &unartexedge.MiddlewareOptions{Now: late, AllowInvalidState: true})
	if rec := serve(open, "/", "192.0.2.1:1234", nil); rec.Code != 200 {
		t.Fatalf("explicit fail-open: %d", rec.Code)
	}
	if rec := serve(open, "/a/../b", "192.0.2.1:1234", nil); rec.Code != 404 {
		t.Fatalf("grammar refuses even when state is allowed through: %d", rec.Code)
	}

	// A host that would rather slow a throttled source than refuse it says so.
	slowed := edge.Middleware(next, &unartexedge.MiddlewareOptions{
		Now: now,
		OnThrottle: func(w http.ResponseWriter, r *http.Request, next http.Handler) {
			w.Header().Set("X-Slowed", "1")
			next.ServeHTTP(w, r)
		},
	})
	if rec := serve(slowed, "/", "203.0.113.99:1234", nil); rec.Code != 200 || rec.Header().Get("X-Slowed") != "1" {
		t.Fatalf("throttle handler: %d", rec.Code)
	}

	// Swapping in a fresh document doesn't restart anything.
	current := unartexedge.NewCurrent(edge)
	grammarOnly, _ := unartexedge.NewGrammarOnly(nil)
	current.Swap(grammarOnly)
	if rec := serve(current.Middleware(next, &unartexedge.MiddlewareOptions{Now: now}),
		"/", "203.0.113.7:1234", nil); rec.Code != 200 {
		t.Fatalf("after swap: %d", rec.Code)
	}
}
