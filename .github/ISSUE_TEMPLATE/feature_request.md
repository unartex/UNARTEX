---
name: Feature request
about: A watcher, adapter, or capability UNARTEX doesn't have
title: ""
labels: enhancement
assignees: ""
---

<!--
Two ground rules shape what can land here, and it's kinder to say them up
front: UNARTEX is defensive only (no scanning, probing, or hack-back, ever),
and authorization is never a model. Requests that need either line moved won't
be built, however useful they'd be. Everything inside those lines is a real
conversation.
-->

## The problem you're actually having

<!--
Start here rather than with the feature. What happened on a system you
operate, or what are you afraid will, that v0.1 doesn't see or can't contain?
Shapes and counts help; raw production logs don't belong in an issue.
-->

## What you'd like UNARTEX to do

<!-- The capability, as concretely as you can put it. -->

## Where it would live

<!--
If you have a view: a new watcher, a correlation rule, a containment action,
an adapter, a reporting improvement. For a new containment action, note its
TTL and how it reverses — actions without an automatic reversal don't fit the
design.
-->

## What it could get wrong

<!--
False positives, new attack surface, ways a hijacked component could abuse
it. Every capability has this section in the threat model eventually; starting
it here makes the feature more likely to ship, not less.
-->

## Alternatives you've considered

<!-- Including "my own script consumes the state files," which is often the right answer. -->
