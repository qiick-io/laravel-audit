# 0001 Extract shared activity-log package

## Status

Accepted

## Date

2026-11-23

## Context

Products needed one redaction, retention and anonymisation story for activity logs. Authorization stays separate; audit is evidence, not an access engine.

## Decision

`qiick/laravel-audit` owns the shared activity-log writer, sensitive-attribute redaction, prune schedule, anonymiser and related checks. It is extracted before package 1.0.0 alongside the other pre-stable shared stores. Products keep calling it from domain actions; the package does not decide authorization outcomes.

## Alternatives considered

- Fold audit into `qiick/laravel-access`: rejected; evidence and authorization change for different reasons.
- Keep Spatie activitylog forks per product: rejected; redaction and erasure rules were already diverging.

## Consequences

Products adopt the package migration or the documented adopted-table path. Settings change recording plugs in through a contract when both packages are installed.

## Links

- Fleet: [Shared packages](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0007-shared-packages-cross-cutting.md)
