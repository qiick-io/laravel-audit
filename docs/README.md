# Docs

`qiick/laravel-audit` is the shared audit log for qiick Laravel products, on
top of spatie/laravel-activitylog v5: the common `activity_log` table, a
logging trait with a secret floor, server-side attribution, a GDPR anonymisation
contract and a two-floor retention purge.

## Tutorials

- [Installation and quick start](../README.md) — install the package, register
  its logging trait and verify with `php artisan audit:check`.

## How-to guides

- [Security checklist](security-checklist.md) — harden an audit deployment.
- [Export the security logs to separate storage](runbooks/security-log-export.md)
  — set up and verify a copy the application cannot change.

## Reference

- [Public API](public-api.md) — the `@api` surface and the deprecation policy.
- [Reference schema](reference-schema.md) — the package tables and columns.
- [Dependencies](dependencies.md) — the `composer.json` require tree.

## Explanation

- [Design decisions](decisions/) — dated decisions about scope and the 1.0 gaps.
- [Standards traceability](standards-traceability.md) — how the package meets
  the fleet standards.
