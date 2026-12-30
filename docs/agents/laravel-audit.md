# Laravel Audit repository rules

Read before changing audit attribution, reserved properties, redaction, schema, public API, anonymisation, retention or tests.

- The package namespace is `Qiick\Audit\`. The auto-discovered provider is `Qiick\Audit\Laravel\AuditServiceProvider` and the config publish tag is `audit-config`.
- Follow the binding design in the knowledge base at `projects/qiick/packages/laravel-audit-design.md` and `decisions/2026-11-23-pre-1-0-extractions.md`. The schema (§3), reserved property keys (§3.1), public API (§4), anonymisation (§5), security tests A1–A14 (§7) and retention (§10) are normative. Where the design is silent, follow `qiick/laravel-access` and `qiick/laravel-http-basics`.
- This package writes the security event log and holds personal data. Add a failing test before implementing every behaviour change and name each test for the corresponding design item where applicable. See the [security checklist](../security-checklist.md) and [contribution rules](../../CONTRIBUTING.md).
- Before the package migration freeze, change the original `create_` migration. Freeze published migrations at the first release candidate or stable release, whichever comes first, under the [fleet code rules](code.md#contracts-never-break-them). The stable public API contract is listed in the [public API](../public-api.md).
- The mutation targets in `scripts/mutate-per-class.sh` each require at least 95% without `@pest-mutate-ignore`. Run individual classes locally and let CI run the shards.
- When the package writes a new `activity_log.event`, add it to `PackageWrittenActivityEventInventory` and the table in `docs/public-api.md` ("Activity log event labels") before merge. Adopters mirror those keys under `activity.events.*` in every locale; `tests/Arch/PackageActivityEventTest.php` fails when the inventory and table diverge.
