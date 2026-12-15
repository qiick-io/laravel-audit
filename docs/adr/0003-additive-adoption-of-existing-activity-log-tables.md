# 0003 Additive adoption of existing activity_log tables

## Status

Accepted

## Date

2026-11-23

## Context

Released products already have `activity_log` data. Widening columns in place or rewriting legacy rows would risk downtime and irreversible migration pain.

## Decision

Adoption is additive: new columns, guarded defaults and a `schema_version` meaning that distinguishes legacy rows from the current UUID-oriented format. Free-text `description` is inside the anonymiser's scrub surface. No in-place widening of existing legacy columns; headroom columns land before the RC freeze instead.

## Alternatives considered

- Force a rebuild of activity_log on adopt: rejected for released databases.
- Skip `schema_version` and guess row shape: rejected; readers must know which format they see.

## Consequences

Adopted-table instructions stay in `UPGRADING.md`. Package-loaded migrations remain available for greenfield products.

## Links

- Fleet: [Migrations freeze](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0006-core-hardening-and-migrations-freeze.md)
