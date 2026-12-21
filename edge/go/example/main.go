// Copyright (C) 2026 The UNARTEX Project
// SPDX-License-Identifier: AGPL-3.0-only

// A small server with the edge in front of it, and the refresh loop that
// keeps the signed document live.
//
// The Python core exports the document on the host that holds the gate key;
// however you ship that file here -- rsync, a config management run, a
// shared read-only mount -- this program re-reads it once a minute and
// swaps in whatever verifies. A refresh that can't build a new Edge leaves
// the old one in place, and the old document's own expiry is what eventually
// tells the truth: past it, requests get the uniform refusal and the log
// says state_invalid/expired, instead of a stale blocklist quietly covering
// for a dead job.
//
//	cargo build --release --manifest-path edge/rust/Cargo.toml
//	cd edge/go && go run ./example -document ../../edge-state.json -gate-key <64 hex>
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/unartex/UNARTEX/edge/go/unartexedge"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8080", "address to serve on")
	document := flag.String("document", "", "signed containment document from the Python core; empty means grammar only")
	gateKey := flag.String("gate-key", "", "gate public key, 64 hex characters, from your state directory's keys/gate.pub")
	flag.Parse()

	build := func() (*unartexedge.Edge, error) {
		if *document == "" {
			return unartexedge.NewGrammarOnly(nil)
		}
		raw, err := os.ReadFile(*document)
		if err != nil {
			return nil, err
		}
		return unartexedge.NewSigned(nil, raw, *gateKey)
	}
	edge, err := build()
	if err != nil {
		log.Fatalf("edge: %v", err)
	}
	current := unartexedge.NewCurrent(edge)

	if *document != "" {
		go func() {
			for range time.Tick(time.Minute) {
				fresh, err := build()
				if err != nil {
					log.Printf("refresh failed, keeping the current document: %v", err)
					continue
				}
				current.Swap(fresh)
			}
		}()
	}

	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "the application, reached only by well-formed requests")
	})
	handler := current.Middleware(app, &unartexedge.MiddlewareOptions{
		// The distinction goes in the log. The client got "Not found."
		// either way, which is the point.
		Observe: func(r *http.Request, result unartexedge.Result, err error) {
			if err != nil {
				log.Printf("%s %s: %v", r.Method, r.RequestURI, err)
			} else if result.Decision != unartexedge.Allow {
				log.Printf("%s %s from %s: %s %v %s", r.Method, r.RequestURI,
					r.RemoteAddr, result.Decision, result.Violations, result.Reason)
			}
		},
		// Throttled sources wait briefly and then get served. Holding a
		// connection costs a goroutine, so a busy host wants a real rate
		// limiter here, or the default uniform refusal.
		OnThrottle: func(w http.ResponseWriter, r *http.Request, next http.Handler) {
			time.Sleep(250 * time.Millisecond)
			next.ServeHTTP(w, r)
		},
	})

	server := &http.Server{
		Addr:              *listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("serving on %s", *listen)
	log.Fatal(server.ListenAndServe())
}
