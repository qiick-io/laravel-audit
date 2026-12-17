# 0002 Retention floors for general and security logs

## Status

Accepted

## Date

2026-11-23

## Context

A single retention timer either deletes security evidence too early or keeps ordinary activity too long.

## Decision

Default retention is 365 days for general activity and 730 days for security log names (including `auth`). Prune runs separate passes so the floors cannot be conflated. Products may raise floors; they must not silently lower security retention below the package default without an explicit configuration choice.

## Alternatives considered

- One retention for every log name: rejected; security investigations need a longer floor.
- Unlimited retention: rejected; personal data in logs needs a bound.

## Consequences

Scheduled prune is on by default. Legal holds use `retain_until` to lengthen retention per row without rewriting the floors.

## Links

- Fleet: [Security and release defaults](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0010-security-and-release-defaults.md)
