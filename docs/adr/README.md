# Architecture Decision Records

Package-specific architecture decisions for `qiick/laravel-audit`. Fleet-wide decisions (shared packages, migrations freeze, conventions, security defaults) live once in [`qiick-io/app-ui` `docs/adr/`](https://github.com/qiick-io/app-ui/tree/develop/docs/adr) and are linked from here when useful, not copied.

Format: [MADR-light](https://github.com/adr/madr/blob/main/docs/madr-light/template.md).

## Index

| # | Title | Date | Status |
|---|-------|------|--------|
| 0001 | Extract shared activity-log package | 2026-11-23 | Accepted |
| 0002 | Retention floors for general and security logs | 2026-11-23 | Accepted |
| 0003 | Additive adoption of existing activity_log tables | 2026-11-23 | Accepted |
| 0004 | Hash chain and schema headroom before RC | 2026-12-01 | Accepted |
| 0005 | Causer-only erasure preserves other subjects | 2026-11-27 | Accepted |
| 0006 | Standard eraser after conformance pins the shape | 2026-11-25 | Accepted |
| 0007 | batch_uuid reserved null-only at 1.0 | 2026-12-03 | Accepted |
| 0008 | Ship Laravel Boost guidance in the package | 2026-12-16 | Accepted |

## Fleet decisions this package implements

- [Shared packages for cross-cutting concerns](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0007-shared-packages-cross-cutting.md)
- [Core hardening and migrations freeze](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0006-core-hardening-and-migrations-freeze.md)
- [Security and release defaults](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0010-security-and-release-defaults.md)

## How to add a new ADR

1. Add `NNNN-kebab-title.md` with the next number.
2. Use Status, Date, Context, Decision, Alternatives considered, Consequences, Links.
3. Keep the record to one screen; link fleet ADRs in app-ui instead of restating them.
4. Update this index.
