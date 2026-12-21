/* Copyright (C) 2026 The UNARTEX Project
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * The UNARTEX edge core, as C. The Go binding is the first consumer; a C
 * or C++ host can link the same static archive and get the same grammar,
 * because there's only one implementation to get.
 *
 * Ownership is small on purpose. A handle is the one allocation, freed by
 * unartex_edge_free. Results go into a struct the caller owns, and the
 * violation codes in it point at static strings that outlive everything.
 * Strings go in as a pointer and a length -- a target with a NUL in it is
 * exactly what the grammar exists to refuse, so nothing here truncates at
 * one. A null pointer is fine when its length is zero.
 *
 * A handle doesn't change after construction, so decide and validate may
 * run on it from any number of threads at once. Refreshing containment
 * means building a new handle and swapping it in; free the old one when no
 * call can still be in flight on it. Expiry needs no refresh: decide checks
 * the clock it's given on every request.
 */
#ifndef UNARTEX_EDGE_H
#define UNARTEX_EDGE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct unartex_edge unartex_edge;

/* Decisions. Keep them distinct in your logs even if your responses don't:
 * the client should see one uniform refusal, and you should see why. */
enum {
    UNARTEX_EDGE_ALLOW = 0,
    UNARTEX_EDGE_REFUSE_GRAMMAR = 1,
    UNARTEX_EDGE_BLOCKED = 2,
    UNARTEX_EDGE_THROTTLED = 3,
    /* The request is well-formed, but the containment document is
     * malformed, tampered with, or out of its time. Its blocks weren't
     * applied -- an expired mandate stops applying -- and the request
     * wasn't quietly allowed either. What happens to live traffic is the
     * host's choice; the example host fails closed. */
    UNARTEX_EDGE_STATE_INVALID = 4
};

/* Why state is invalid, when it is. For your logs, not the response. */
enum {
    UNARTEX_EDGE_REASON_NONE = 0,
    UNARTEX_EDGE_REASON_MALFORMED = 1,
    UNARTEX_EDGE_REASON_WRONG_SIGNER = 2,
    UNARTEX_EDGE_REASON_BAD_SIGNATURE = 3,
    UNARTEX_EDGE_REASON_NOT_YET_VALID = 4,
    UNARTEX_EDGE_REASON_EXPIRED = 5
};

/* Boundary errors, as opposed to decisions. A host should fail closed on
 * any of them: invalid UTF-8 in a request line is hostile or broken, and
 * neither reading earns an allow. */
enum {
    UNARTEX_EDGE_ERR_NULL = -1,
    UNARTEX_EDGE_ERR_UTF8 = -2,      /* a field wasn't UTF-8 */
    UNARTEX_EDGE_ERR_SOURCE = -3,    /* the source wasn't an IP address */
    UNARTEX_EDGE_ERR_TOO_LARGE = -4, /* a field past 1 MiB */
    UNARTEX_EDGE_ERR_PANIC = -5      /* caught at the boundary; a bug, ours */
};

typedef struct {
    int32_t decision;
    int32_t reason;             /* set only for STATE_INVALID */
    uint32_t violation_count;   /* set only for REFUSE_GRAMMAR */
    const char *violations[16]; /* static strings, reference order */
} unartex_edge_result;

/* 1. Check it if you link an archive you didn't build. */
int32_t unartex_edge_abi_version(void);

/* Grammar only. config_json is {"allowed_methods": [...] | null,
 * "max_target": 2048} with either field optional, or empty for the Python
 * defaults. Null comes back for a config that doesn't parse, including one
 * with a field nobody agreed to read. */
unartex_edge *unartex_edge_new_grammar_only(const uint8_t *config_json,
                                            size_t config_len);

/* Grammar plus a signed containment document, verified against the gate
 * public key you supply as 64 hex characters. A bad config, a bad key, or
 * a document past 16 MiB returns null, because those are yours to fix. A
 * malformed or tampered document doesn't: it's kept as invalid state, so
 * requests get STATE_INVALID and your chosen failure mode applies to real
 * traffic. */
unartex_edge *unartex_edge_new_signed(const uint8_t *config_json, size_t config_len,
                                      const uint8_t *document, size_t document_len,
                                      const uint8_t *gate_public_key_hex,
                                      size_t gate_public_key_len);

void unartex_edge_free(unartex_edge *edge); /* null is fine */

/* Decide one request. now is Unix seconds. Grammar goes first, so a
 * malformed request is refused before the source is even parsed. Returns
 * 0 with *out written, or a boundary error with *out untouched. */
int32_t unartex_edge_decide(const unartex_edge *edge,
                            const uint8_t *method, size_t method_len,
                            const uint8_t *target, size_t target_len,
                            const uint8_t *version, size_t version_len,
                            const uint8_t *source, size_t source_len,
                            int64_t now, unartex_edge_result *out);

/* The grammar alone; state isn't consulted, and the decision is ALLOW or
 * REFUSE_GRAMMAR. */
int32_t unartex_edge_validate(const unartex_edge *edge,
                              const uint8_t *method, size_t method_len,
                              const uint8_t *target, size_t target_len,
                              const uint8_t *version, size_t version_len,
                              unartex_edge_result *out);

#ifdef __cplusplus
}
#endif

#endif /* UNARTEX_EDGE_H */
