# 0007 batch_uuid reserved null-only at 1.0

## Status

Accepted

## Date

2026-12-03

## Context

Batching related activity rows is useful, but the semantics were not ready to freeze. Adding the column after 1.0 would mean altering the largest table in every product.

## Decision

`batch_uuid` exists at 1.0 as nullable, indexed, never mass-assigned and unused (null-only). Batch semantics can ship later without a schema change. Hash tag formats stay additive after freeze; existing tag meanings do not change.

## Alternatives considered

- Omit the column until batching ships: rejected; a later ALTER on `activity_log` is expensive.
- Invent batch semantics just to fill the column: rejected; an unfinished public meaning is worse than null.

## Consequences

Writers leave `batch_uuid` null until a later minor defines it. Readers must not assume batch grouping in 1.0.

## Links

- Related: [0004 Hash chain and schema headroom before RC](0004-hash-chain-and-schema-headroom-before-rc.md)
