# Public API

Everything listed here is the public API of `qiick/laravel-audit`. In `0.x` it
may change between minors, each break recorded in `UPGRADING.md`; from `1.0.0`
it changes only as the deprecation policy in the README allows. Everything else
in `src/` is marked `@internal` and may change in any release.
`tests/Arch/PublicApiTest.php` fails when a declaration in `src/` is neither
`@api` nor `@internal`, when an `@api` one is missing from this page, or when a
config key is missing below.

## Classes, interfaces and traits

Public means the name, the public methods and constructor, public constants
and the public properties of readonly value objects. Internal on purpose:
`AuditBootChecks`, `PurgeActivityLogCommand` (the command name is public, not
the class), `StringKeyedMorphMany`, `ActivityAttributionService`,
`ActivityLoggerService`, `RetentionPurgeService` and
`SecretAttributeFloorService`. `AuditContext::rememberHttpRequest()`
and `AuditContext::httpRequest()` are `@internal` methods of a public class.

`Qiick\Audit\Audit` is this package's organisation stamp; it is unrelated to
the `Qiick\ApiKeys\Audit` helper, so import it by its full name where both
packages are installed. `AuditAnonymiser` and the traits without the `Trait`
suffix are deprecated 0.x names; use the canonical name in new code.

- `Qiick\Audit\Actions\CleanActivityLogAction` (class)
- `Qiick\Audit\Actions\LogActivityAction` (class)
- `Qiick\Audit\Anonymisation\ActivityAnonymiser` (class)
- `Qiick\Audit\Audit` (class)
- `Qiick\Audit\AuditContext` (class)
- `Qiick\Audit\Concerns\CausesActivity` (trait)
- `Qiick\Audit\Concerns\CausesActivityTrait` (trait)
- `Qiick\Audit\Concerns\HasActivity` (trait)
- `Qiick\Audit\Concerns\HasActivityTrait` (trait)
- `Qiick\Audit\Concerns\LogsActivity` (trait)
- `Qiick\Audit\Concerns\LogsActivityTrait` (trait)
- `Qiick\Audit\Contracts\AuditActorResolverContract` (interface)
- `Qiick\Audit\Contracts\AuditAnonymiser` (interface)
- `Qiick\Audit\Contracts\AuditAnonymiserContract` (interface)
- `Qiick\Audit\Contracts\OrganisationResolverContract` (interface)
- `Qiick\Audit\Data\AnonymisationReportData` (class)
- `Qiick\Audit\Data\AuditActorData` (class)
- `Qiick\Audit\Data\ErasureSubjectData` (class)
- `Qiick\Audit\Data\MorphReferenceData` (class)
- `Qiick\Audit\Erasure\AuditEraser` (class)
- `Qiick\Audit\Erasure\ErasureReport` (class)
- `Qiick\Audit\Erasure\OrganisationScopeUnsupportedException` (class)
- `Qiick\Audit\Events\ActivityAnonymisedEvent` (class)
- `Qiick\Audit\Events\SubjectErasedEvent` (class)
- `Qiick\Audit\Laravel\AuditServiceProvider` (class)
- `Qiick\Audit\Models\Activity` (class)
- `Qiick\Audit\Resolvers\NullOrganisationResolver` (class)
- `Qiick\Audit\Resolvers\RequestAttributeActorResolver` (class)

Deprecated 0.x aliases, registered with `class_alias()` from `aliases.php`
(Composer loads it eagerly). Each is the same type as its canonical name, so a
type hint, an `instanceof` or a beta implementation's signature written with
the old name keeps working:

| 0.x name | Canonical name |
| --- | --- |
| `Qiick\Audit\Contracts\AnonymisationReport` | `Qiick\Audit\Data\AnonymisationReportData` |
| `Qiick\Audit\Contracts\AuditActor` | `Qiick\Audit\Data\AuditActorData` |
| `Qiick\Audit\Contracts\ErasureSubject` | `Qiick\Audit\Data\ErasureSubjectData` |
| `Qiick\Audit\Contracts\MorphRef` | `Qiick\Audit\Data\MorphReferenceData` |
| `Qiick\Audit\Contracts\AuditActorResolver` | `Qiick\Audit\Contracts\AuditActorResolverContract` |
| `Qiick\Audit\Contracts\OrganisationResolver` | `Qiick\Audit\Contracts\OrganisationResolverContract` |
| `Qiick\Audit\Contracts\FleetAuditAnonymiserContract` | `Qiick\Audit\Contracts\AuditAnonymiserContract` |

The internal `Qiick\Audit\Support\*` classes are aliased to their
`Qiick\Audit\Services\*` names the same way.

Container bindings the provider registers with `bindIf` (a product binding
wins): `AuditActorResolver` → `RequestAttributeActorResolver`,
`OrganisationResolver` → `NullOrganisationResolver`, `AuditAnonymiser` →
`ActivityAnonymiser`. Each canonical contract name resolves through that 0.x
binding unless the product binds the canonical name itself. Products bind the
canonical name: aliases do not merge container keys, so a binding under
`FleetAuditAnonymiserContract` is never read. `AuditEraser` is built with the
`AuditAnonymiserContract` binding. `AuditContext` is scoped.

## Config keys

Every key sits in `config/audit.php`, which documents each one:

- `audit.sensitive_attributes`
- `audit.sensitive_parts`
- `audit.personal_keys`
- `audit.erasure_tombstone`
- `audit.user_agent_max_length`
- `audit.retention_days`
- `audit.security_log_names`
- `audit.security_retention_days`
- `audit.purge.schedule`
- `audit.purge.time`
- `audit.purge.chunk_size`
- `audit.migrations.load`
- `audit.columns`

The package also sets and checks Spatie's keys: it fills
`activitylog.activity_model`, `activitylog.actions.log_activity` and
`activitylog.actions.clean_log` unless the product configured subclasses,
writes `activitylog.clean_after_days` from `audit.retention_days`, and boot
checks `activitylog.enabled`, `activitylog.buffer.enabled` (production) and
`app.timezone`.

## Environment variables

None of its own. Spatie's `ACTIVITYLOG_ENABLED` and
`ACTIVITYLOG_BUFFER_ENABLED` must stay `true` / `false` in production, or boot
fails.

## Reserved property keys

Written by the package on every row, never by callers (design §3.1): `ip`,
`user_agent`, `actor_kind`, `api_key_id`, `api_key_prefix`,
`api_key_created_by`, `oauth_client_id`, `impersonator_id`.

`impersonator_id` is reserved for impersonation, which lands after 1.0: the
package removes a caller's value and writes none yet. When it does, it will be
the impersonating principal's public id, and erasure will clear it like
`api_key_created_by`.

## Events

- `Qiick\Audit\Events\ActivityAnonymisedEvent` after a direct `AuditAnonymiser::anonymise()` call commits.
- `Qiick\Audit\Events\SubjectErasedEvent` after a real `AuditEraser::erase()` call commits, with an `ErasureReport` containing counts and retention reasons.

## Artisan commands

- `audit:purge` (scheduled daily by the provider unless `audit.purge.schedule`
  is false). Spatie's `activitylog:clean` stays available and goes through the
  same retention floors.
- `audit:check` (the deploy check: exits non-zero when the retention floors,
  the purge time of the package schedule or the `activity_log` columns, under
  the configured morph names, are wrong).

## Publish tags

- `audit-config`

## Migrations

- `2026_11_24_000000_create_activity_log_table.php`, loaded unless
  `audit.migrations.load` is false. The columns are in
  `docs/reference-schema.md`.

## Wire and storage formats

- `activity_log.schema_version`: `1` is the current row format, `0` the legacy
  externa shape; readers branch on it.
- `[redacted]` is the value of a secret in `attribute_changes`.
- Log names are stored trimmed and lower-cased.

## Frozen at 1.0.0

From `1.0.0` these change only through the deprecation policy and a new
migration, never in place:

- **Morph columns.** `audit.columns` names exactly two columns, `subject_id`
  and `causer_id`, each a nullable `string(64)` holding a bigint, UUID or ULID
  key as a string. Every read and write path (model relations, scopes,
  `ActivityLogger`, the anonymiser, the eraser) uses the configured names. No
  other column is configurable, and widening a column in place is excluded
  (design §6.2).
- **Row formats.** `schema_version` `0` (legacy externa shape: bigint
  `api_key_id`, attribution keys not guaranteed) and `1` (current: the
  reserved attribution keys, UUID `api_key_id`, string morph refs). A value above `1` is a
  future additive format; readers branch on the value and fail closed on one
  they do not know. Rows are never rewritten from `0` to `1`.
- **Retention.** Two floors (`audit.retention_days`, default 365;
  `audit.security_retention_days`, default 730, never shorter) on `created_at`,
  the security logs named by `audit.security_log_names` (trimmed, lower case),
  `audit:purge` as the deleting command, scheduled daily by the package unless
  `audit.purge.schedule` is false, and `activitylog:clean` bound to the same
  floors.
- **Erasure interfaces.** `AuditEraser::erase()` with its named arguments and
  `DELETE` / `ANONYMISE` modes and the optional organisation scope,
  `AuditAnonymiserContract`, `ErasureReport` and its counts,
  `SubjectErasedEvent` (counts only, after the outermost commit),
  `anonymise()` with `ErasureSubjectData` and `AnonymisationReportData`, the
  erasure event for direct anonymiser calls, and the constant
  `audit.erasure_tombstone`. The deprecated `AuditAnonymiser` interface and
  the 0.x aliases above are not part of the frozen surface.
