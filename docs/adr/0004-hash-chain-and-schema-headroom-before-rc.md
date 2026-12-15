# 0004 Hash chain and schema headroom before RC

## Status

Accepted

## Date

2026-12-01

## Context

`activity_log` is large and freezes at 1.0. Columns that are cheap now would otherwise require ALTER on every product later: holds, hash tags, per-tenant chains and principal attribution for delegated actors.

## Decision

Before RC the schema includes `retain_until`, tagged hash fields, nullable `chain_key`, and principal public-id attribution columns. Rows write unsealed; `audit:seal` links rows older than a short delay without blocking writers. Personal fields enter the chain through a salted digest so erasure can delete the salt. Default chain MAC is keyed HMAC-SHA-256 with a version tag; unknown tags fail closed.

## Alternatives considered

- Reserve columns without shipping the sealer: rejected; empty columns without writers help nobody.
- Soft-delete activity rows: rejected; prune and erasure already define removal and anonymisation.

## Consequences

`audit:verify` reports the first break per chain and documents the unsealed window. External checkpoints remain a later upgrade path.

## Links

- [Reference schema](https://github.com/qiick-io/laravel-audit/blob/develop/docs/reference-schema.md)
