# 2026-12-13: Request context ownership and retained erasure evidence

## Request context ownership

The recorded causer or credential holder owns the request's top-level IP
address and user agent. Export withholds those values from a subject who
did not make the request, and the subject's erasure preserves them as
evidence of the other person's action. This keeps the source of a security
event available for the full retention period. Erasure scrubs the context
on eligible rows without a causer because the request may have happened
before authentication identified the subject. Export still requires
positive attribution before disclosing the context.

## Retained erasure evidence

Erasure destroys the salt for the original personal digest. Releasing that
digest would otherwise leave the retained morph references, principal UUIDs,
description and JSON evidence open to undetected changes. Before the RC
freezes the format, the erasure transaction records a digest of the stored
post-scrub fields for each affected public row UUID, using the audit signing
key in keyed mode. `audit:verify` checks the digest from the latest
authenticated erasure record for that row. This supports a later erasure by
another person on the same row without preserving discarded data.
The proof authenticates its own database ID so changing proof order cannot
make an older state valid again.

The [reference schema](../reference-schema.md#hash-chain) defines the byte
format and its limits. UUID-only beta proofs lack a digest of what erasure
left in storage. Disposable beta databases can be rebuilt. Retained beta
evidence requires a separate transition that preserves its original chain.
