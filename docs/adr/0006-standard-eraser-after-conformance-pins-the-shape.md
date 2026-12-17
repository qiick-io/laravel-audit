# 0006 Standard eraser after conformance pins the shape

## Status

Accepted

## Date

2026-11-25

## Context

The fleet eraser signature had to settle in conformance before becoming a public package API. Shipping `AuditEraser` too early risked a second break.

## Decision

`AuditAnonymiser` shipped first and remains the worker underneath. `AuditEraser` lands for 1.0 with the fleet eraser signature and report shape once the erasure conformance suite pins that contract. Erasure always anonymises activity rows used as evidence; legal holds can keep rows untouched.

## Alternatives considered

- Ship a bespoke audit-only erase API forever: rejected; orchestrators need one shape across packages.
- Freeze `AuditEraser` before conformance: rejected; the public signature could still move.

## Consequences

Product orchestrators call `AuditEraser` last so earlier steps can still write audit rows that the anonymiser then scrubs.

## Links

- Fleet: [Shared packages](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0007-shared-packages-cross-cutting.md)
