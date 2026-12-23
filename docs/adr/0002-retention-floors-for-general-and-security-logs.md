# 0002 Retention floors for general and security logs

## Status

Accepted

## Date

2026-11-23

## Context

A single retention timer either deletes security evidence too early or keeps
ordinary activity too long. Age alone also removes the history of quiet
installations and gives busy installations no row budget.

## Decision

Default retention is 365 days for general activity and 730 days for security
log names (including `auth`). Products can explicitly change the general
floor. The security floor can only increase from the package default and
must be at least the general floor.

Each log can set a longer age limit, a newest-row allowance (10,000 by
default), and a row cap. A table-wide row cap is also available. The prune
applies age expiry, then per-log caps, then the table cap. Caps remove the
oldest eligible rows. Floors, newest rows, active legal holds and persisted
erasure proof take precedence. Deletions stay in the window where the
current chain verifier can recognise a retention gap.

Since 2026-12-23, a row that only the newest-row allowance keeps loses its
identifying request context (IP address, user agent, typed identifiers) once
it is past its age limit and the security floor. The change is recorded as an
erasure, so the chain stays verifiable.

## Alternatives considered

- One retention for every log name: rejected; security investigations need a longer floor.
- Age-only retention: rejected as the only policy because quiet and busy
  installations need different controls.
- Hard row limits: rejected because the oldest row may be evidence still
  within a retention floor or on legal hold.

## Consequences

Scheduled prune is on by default. Quiet logs can retain a configured amount
of history past their age limits. Legal holds use `retain_until` to lengthen
retention per row. An unmet cap produces an event and command warning.
Operators can preview policy changes. The existing indexes and chain
verification mechanism support the policy without a migration.

## Links

- Fleet: [Security and release defaults](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0010-security-and-release-defaults.md)
