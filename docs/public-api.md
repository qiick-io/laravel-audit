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
`AuditBootChecks`, `PruneActivityLogCommand` (the command name is public, not
the class), `StringKeyedMorphMany`, `ActivityAttributionService`,
`ActivityLoggerService`, `RetentionPurgeService`, `SettingsChangeLogService` (bound for laravel-settings, see the README) and
`SecretAttributeFloorService`. A method marked `@internal` in a public class is
not public either: `AuditContext::rememberHttpRequest()` and `httpRequest()`,
`ActivityAnonymiser::requestContextKeys()`, `assertSafeTombstone()` and
`rowOwnership()`, `ErasureSubjectData::identifierForms()`, `tokenPattern()` and
`sameToken()`, `CleanActivityLogAction::executeWithResult()`,
`LogActivityAction::prepareForWrite()`, `Activity::reservedColumns()` and
`lookupUuid()`, `MorphReferenceData::assertValidId()` and
`AuditWriteException::fromDatabaseException()`.

`Qiick\Audit\Audit` is this package's organisation stamp; it is unrelated to
the `Qiick\ApiKeys\Audit` helper, so import it by its full name where both
packages are installed. The 29/11 aliases and wrapper names were removed before
the RC; `UPGRADING.md` has the beta-to-1.0 rename table.

- `Qiick\Audit\Actions\CleanActivityLogAction` (class)
- `Qiick\Audit\Actions\LogActivityAction` (class)
- `Qiick\Audit\Anonymisation\ActivityAnonymiser` (class)
- `Qiick\Audit\Audit` (class)
- `Qiick\Audit\AuditContext` (class)
- `Qiick\Audit\Concerns\CausesActivityTrait` (trait)
- `Qiick\Audit\Concerns\HasActivityTrait` (trait)
- `Qiick\Audit\Concerns\LogsActivityTrait` (trait)
- `Qiick\Audit\Contracts\AuditActorResolverContract` (interface)
- `Qiick\Audit\Contracts\AuditAnonymiserContract` (interface)
- `Qiick\Audit\Contracts\OrganisationResolverContract` (interface)
- `Qiick\Audit\Data\AnonymisationReportData` (class)
- `Qiick\Audit\Data\AuditActorData` (class)
- `Qiick\Audit\Data\AuditReadinessData` (class)
- `Qiick\Audit\Data\ErasureBatchData` (class)
- `Qiick\Audit\Data\ErasureSubjectData` (class)
- `Qiick\Audit\Data\MorphReferenceData` (class)
- `Qiick\Audit\Data\RetentionPolicyData` (class)
- `Qiick\Audit\Data\RetentionPurgeResultData` (class)
- `Qiick\Audit\Enums\AuditReadinessProblemEnum` (enum)
- `Qiick\Audit\Erasure\AuditEraser` (class)
- `Qiick\Audit\Erasure\ErasureReport` (class)
- `Qiick\Audit\Erasure\OrganisationScopeUnsupportedException` (class)
- `Qiick\Audit\Events\ActivityAnonymisedEvent` (class)
- `Qiick\Audit\Events\RetentionCapExceededEvent` (class)
- `Qiick\Audit\Events\SubjectErasedEvent` (class)
- `Qiick\Audit\Exceptions\AuditExportException` (class)
- `Qiick\Audit\Exceptions\AuditWriteException` (class)
- `Qiick\Audit\Exceptions\InvalidMorphIdException` (class)
- `Qiick\Audit\Export\AuditExporter` (class)
- `Qiick\Audit\Laravel\AuditServiceProvider` (class)
- `Qiick\Audit\Models\Activity` (class)
- `Qiick\Audit\Resolvers\NullOrganisationResolver` (class)
- `Qiick\Audit\Resolvers\RequestAttributeActorResolver` (class)

Container bindings the provider registers with `bindIf` (a product binding
wins): `AuditActorResolverContract` → `RequestAttributeActorResolver`,
`OrganisationResolverContract` → `NullOrganisationResolver`,
`AuditAnonymiserContract` → `ActivityAnonymiser`, `AuditEraser` → an eraser
built with that anonymiser, and `AuditExporter` → an exporter built with the
same contract. `AuditContext` is scoped. A product that replaces an
anonymiser binds the one contract, which declares `anonymise()`,
`anonymiseForErasure()` and `ownedRowsForExport()` (the exporter's selection).
Adding a method to a contract implemented by products is a breaking change and
requires a major version.

The audit logging action accepts nullable subject and causer IDs. A non-null
ID must be an integer or string of 1–64 characters when represented as text.
An invalid ID raises `InvalidMorphIdException` before the action writes or
buffers the row. A database write failure raises `AuditWriteException`.
Its `context()` returns the SQLSTATE (`sql_state`) and native driver code
(`driver_error_code`), with `null` for unavailable codes. Laravel adds these
fields to its exception log. The message and exception chain omit SQL,
bindings and the driver's original message. After a deadlock or a lock wait
timeout the message contains `deadlock detected`, so `DB::transaction()` with
`attempts` runs again as it does for Laravel's own exception.

`Audit::retentionPolicy(?string $logName = null): RetentionPolicyData`
returns the effective `keepLatest`, `minimumAgeDays`, `maxAgeDays`,
`maxRows` and `totalMaxRows`. A null name reads the policy for unnamed
activity. The method reads validated config without querying the audit table.

`Audit::prune(bool $isDryRun = false): RetentionPurgeResultData` runs one
bounded purge or returns its preview. `generalRows` and `securityRows` are
the removed or previewed counts. `hasRemainingWork` signals an incomplete
pass due to the run budget. `unmetCaps` contains the cap reports measured
in the run. `clearedContextRows` counts the retained entries that lost their
expired context. Callers can run another purge to reevaluate remaining rows.
`failedChains` lists partitions skipped after a verification failure. The
commands report those partitions and return exit code 1 after finishing work
on the other partitions.
Live pruning also authenticates the retention state and ranking of sealed
entries before deletion. A preview uses the current candidate selection.
A database error, including a reached session limit, is thrown as is.

`Audit::placeLegalHold(array $publicIds, DateTimeInterface $until): void` places
or extends a signed legal hold on sealed rows in one transaction. The calling
product supplies authorised activity UUIDs and a future expiration. If a row
awaits sealing, the product can retry the batch after the seal succeeds.

`Audit::acknowledgeHistoricalGap(?string $organisationId, int $firstPosition, string $reason, Model $reviewer): void`
signs the review of one gap inventoried by the evidence migration. Call it from
trusted maintenance code after checking the range against protected evidence.

`Audit::acknowledgeHistoricalGaps(?string $organisationId, array $firstPositions, string $reason, Model $reviewer): void`
signs the review of the listed gaps of one chain in one transaction. Pass the
first seal positions that `audit:verify --json` listed under `reviews`, each a
positive integer, a non-empty reason and the stored model of the person who
reviewed them. It acknowledges only those gaps and fails without changes if one
of them does not await review.

Both methods write an audit entry with the event `historical-gaps-acknowledged`
in the same transaction. The entry holds the gaps and the reason, and names the
reviewer as causer. It goes into the reviewed chain: the organisation's chain, or
the instance chain for `null`. Logging settings, a bound credential and the
organisation resolver do not change it. If the entry cannot be written, the
acknowledgement rolls back.

`Audit::acknowledgeHistoricalBreak(?string $organisationId, int $position, string $reason, Model $reviewer): void`
signs the review of one damaged position recorded by the evidence migration.
Like the gap methods, it requires a non-blank reason and a stored reviewer, and
writes an audit entry with the event `historical-break-acknowledged` in the same
transaction. The entry holds the position and the reason, and names the reviewer
as causer. The original row stays in place. Once all recorded breaks in the partition are
acknowledged, sealing can continue. At a damaged tail the signed acknowledgement
provides the new checkpoint anchor. Verification reports the acknowledged break
and continues checking the surrounding history and new entries.

`Audit::acknowledgeChainInitialisation(?string $organisationId, int $sequence, string $reason, Model $reviewer): void`
signs the review of one evidence initialisation that `audit:verify --json`
listed under `initialisations` with that `sequence`. It requires a non-blank
reason and a stored reviewer, and writes a `chain-initialisation-acknowledged`
audit entry in the same transaction. It fails without changes when the record
does not await review or does not verify.

`Audit::withStatementLimits(Closure $work): mixed` runs a product's own purge
step with the lock and statement timeouts of `audit.prune` and returns its result.

`Audit::clearExpiredContext(Builder $expired, array $ids, array $contextKeys): int`
permanently removes top-level properties from a batch of old entries, records the
change in the chain and returns the number of entries changed. It never touches
entries under a legal hold, erasure proofs or entries within the security minimum.

`Audit::recordErasure(array $publicIds): void` proves in the audit chain that the
product removed personal data from these entries. It runs in the caller's
transaction, sets `anonymised_at`, deletes the personal salts and refuses entries
that are missing, under a legal hold or proofs themselves (`LogicException`), and
values that are not UUIDs (`InvalidArgumentException`).

`Audit::erasureTombstone(): string` returns the validated `audit.erasure_tombstone`.

`ActivityAnonymiser::anonymiseBatch(ErasureSubjectData $subject, array $publicIds, int $afterId = 0, int $limit = 500): ErasureBatchData`
erases at most `$limit` (1 to 1,000) entries in ascending id order and records
their proof in the same transaction. It selects linked rows and scrubs the
supplied public UUIDs, verified email addresses and recorded IP literals as
whole tokens. `ErasureSubjectData` takes verified emails and recorded IPs in
`identifiers`. For direct `anonymise()` calls, its optional `publicIds` argument
supplies the public UUIDs to scrub. `lastId`, `anonymisedRows`, `heldUntil` and
`hasMoreRows` tell the product how to continue. It dispatches no event.

`ActivityAnonymiser::concernsPerson(stdClass $row, ErasureSubjectData $subject, array $publicIds): bool`
says whether erasure and export treat a full activity row as one of the person's.
`rowOwnership()` of the same class is `@internal`.

`Audit::readiness(): AuditReadinessData` returns `isReady` and diagnostic
`problems`. It checks configuration, schema metadata and the retention lock
without scanning stored hash formats. `codes` holds one
`AuditReadinessProblemEnum` per problem, in the same order. The text of a
problem can change in any release; these backing values cannot:

| Code | Meaning | `isSchemaProblem()` |
| --- | --- | --- |
| `invalid_configuration` | a retention, schedule, signing or column setting is invalid | no |
| `unsafe_lock_store` | the cache store has no shared atomic locks | no |
| `lock_store_unavailable` | the lock probe failed | no |
| `database_unavailable` | the schema could not be read | no |
| `missing_columns` | the table or one of its columns is missing | yes |
| `invalid_column` | a column has the wrong type or is too narrow | yes |
| `missing_index` | a required index is missing | yes |
| `unknown_hash_format` | a stored hash cannot be verified (`audit:check` only) | no |
| `schema_fix_hint` | advice that follows problems with the table | yes |

New cases can be added in a minor release.

## Naming exceptions

The fleet code standard gives every class a role suffix. These public names
keep their shape at `1.0.0`; renaming them at the release candidate would break
every adopter's bindings and imports for no behaviour change:

- `Qiick\Audit\Erasure\AuditEraser`: the fleet erasure contract prescribes this name.
- `Qiick\Audit\Erasure\ErasureReport`: the fleet erasure contract prescribes this name.
- `Qiick\Audit\Export\AuditExporter`: the fleet export contract prescribes this name.
- `Qiick\Audit\Anonymisation\ActivityAnonymiser`: the package role `Anonymiser`, after `AuditAnonymiserContract`.
- `Qiick\Audit\Resolvers\NullOrganisationResolver`: the package role `Resolver`, after `OrganisationResolverContract`.
- `Qiick\Audit\Resolvers\RequestAttributeActorResolver`: the package role `Resolver`, after `AuditActorResolverContract`.
- `Qiick\Audit\Audit`: static entry point, named for what callers write (`Audit::inOrganisation()`).
- `Qiick\Audit\AuditContext`: static entry point for the verified credential.
- `Qiick\Audit\Testing\FakeAuditActorResolver`: the fleet `Fake*` prefix for test fakes (F14).
- `Qiick\Audit\Testing\FakeAuditAnonymiser`: the fleet `Fake*` prefix for test fakes (F14).
- `Qiick\Audit\Testing\FakeOrganisationResolver`: the fleet `Fake*` prefix for test fakes (F14).

`tests/Arch/PublicApiTest.php` fails when a public class without a fleet role
suffix is missing from this list, or when a listed name no longer needs its
exception. The architecture test also enforces the `Resolver` suffix on
`Qiick\Audit\Resolvers`.

- The boolean config keys `audit.chain.schedule`, `audit.prune.schedule`,
  `audit.migrations.load` and `audit.chain.keyed` keep the fleet's config
  switch names instead of an `is` / `should` prefix.

## Product test fakes

- `Qiick\Audit\Testing\FakeAuditActorResolver` (class)
- `Qiick\Audit\Testing\FakeAuditAnonymiser` (class)
- `Qiick\Audit\Testing\FakeOrganisationResolver` (class)

Bind a fake to its contract in the test container. Supply an actor or a
nullable organisation ID to the resolver fakes. The organisation fake records
the subject and causer in `calls`. The anonymiser accepts a direct row count,
fleet erasure store counts and raw export rows. Its default results are empty.

## Config keys

Every key sits in `config/audit.php`, which documents each one:

- `audit.sensitive_attributes`
- `audit.sensitive_parts`
- `audit.personal_keys`
- `audit.erasure_tombstone`
- `audit.user_agent_max_length`
- `audit.retention_days`
- `audit.security_log_names` (extends the built-in `auth` security log)
- `audit.security_retention_days`
- `audit.retention.keep_latest`
- `audit.retention.max_age_days`
- `audit.retention.max_rows`
- `audit.retention.logs`
- `audit.retention.context_keys`
- `audit.chain.schedule`
- `audit.chain.keyed` (default `true`, explicit `false` enables unkeyed mode)
- `audit.chain.key` (optional dedicated key from `AUDIT_CHAIN_KEY`)
- `audit.chain.previous_keys` (verification-only dedicated keys from `AUDIT_CHAIN_PREVIOUS_KEYS`; each a key string or `['key' => ..., 'valid_until' => <ISO 8601 date>]`)
- `audit.prune.schedule`
- `audit.prune.time`
- `audit.prune.chunk_size`
- `audit.prune.max_rows_per_run`
- `audit.prune.max_seconds_per_run`
- `audit.prune.lock_timeout_seconds`
- `audit.prune.statement_timeout_seconds`
- `audit.migrations.load` (env `AUDIT_MIGRATIONS_LOAD`)
- `audit.columns`

The package also sets and checks Spatie's keys: it fills
`activitylog.activity_model`, `activitylog.actions.log_activity` and
`activitylog.actions.clean_log` unless the product configured subclasses,
writes `activitylog.clean_after_days` from `audit.retention_days`, and boot
checks `activitylog.enabled` and `activitylog.buffer.enabled` in production.

## Environment variables

`AUDIT_MIGRATIONS_LOAD` controls the package migration and defaults to true.
`AUDIT_CHAIN_KEY` accepts a dedicated 32-byte key, raw or with a `base64:`
prefix. `AUDIT_CHAIN_PREVIOUS_KEYS` accepts a comma-separated list in the
same format. Surrounding whitespace and blank entries are ignored. Without
a dedicated key, the chain derives keys from Laravel’s
`APP_KEY` and `APP_PREVIOUS_KEYS`.
Spatie's `ACTIVITYLOG_ENABLED` and
`ACTIVITYLOG_BUFFER_ENABLED` must stay `true` / `false` in production, or boot
fails.

## Reserved property keys

Written by the package on every row, never by callers: `ip`,
`user_agent`, `actor_kind`, `api_key_id`, `api_key_prefix`,
`api_key_created_by`, `oauth_client_id`, `impersonator_id`,
`anonymised_rows`, `erasure_organisation_id`. The erasure recorder writes
the proof fields.
The beta key `anonymised_public_ids` is reserved for historical records.

The acting and owning principals are columns, not property keys:
`AuditActorData` takes them as `actorPrincipalPublicId` and
`ownerPrincipalPublicId` (public UUIDs, stored lower case) and the package
writes them to `actor_principal_public_id` and `owner_principal_public_id`
(`docs/reference-schema.md`, "Principal columns").

`impersonator_id` is reserved for impersonation, which lands after 1.0: the
package removes a caller's value and writes none yet. When it does, it will be
the impersonating principal's public id, and erasure will clear it like
`api_key_created_by`.

## Activity log event labels

Fleet products label every `activity_log.event` for the UI and enforce coverage
with `ActivityEventLabelsTest` and the Feature-suite label guard (app-ui
`standards/rules/backend.md`, "Logging and audit"). Adopters must ship a
human-readable `activity.events.<event>` string in **every** shipped locale
(`en`, `de`, `it`, and any others the product exposes). Use the same spelling
as the stored `event` value.

This package writes the event names in the table below. When
`qiick/laravel-settings` is installed, `SettingsChangeLogService` records each
settings write in log `settings` with the operation name from
`SettingsWriter` (`created`, `updated`, `cleared`).

| `event` value | When the package writes it |
| --- | --- |
| `anonymised` | An erasure proof row in log `audit` after batch or direct anonymisation. |
| `historical-gaps-acknowledged` | A trusted review of inventoried chain gaps (`Audit::acknowledgeHistoricalGap(s)`). |
| `historical-break-acknowledged` | A trusted review of a recorded chain break (`Audit::acknowledgeHistoricalBreak`). |
| `chain-evidence-initialised` | The evidence migration signed the existing rows of a chain, once per chain. |
| `chain-initialisation-acknowledged` | A trusted review of a chain evidence initialisation (`Audit::acknowledgeChainInitialisation`). |
| `created` | A new setting value through `SettingsChangeLogService` (default settings integration). |
| `updated` | A changed setting value through `SettingsChangeLogService`. |
| `cleared` | A removed setting value through `SettingsChangeLogService`. |

## Events

- `Qiick\Audit\Events\ActivityAnonymisedEvent` after a direct `AuditAnonymiserContract::anonymise()` call commits, with the anonymised row count `rows`.
- `Qiick\Audit\Events\SubjectErasedEvent` after a real `AuditEraser::erase()` call commits, with an `ErasureReport` containing counts and retention reasons. Export dispatches neither event.
- `Qiick\Audit\Events\RetentionCapExceededEvent` when a live prune leaves a
  log or the table above its configured cap. It carries the log name (null
  for the table), the configured cap and the excess row count. The event can
  also fire when the run budget stopped a cap with a measured excess.

## Artisan commands

- `audit:prune` (scheduled daily by the provider unless `audit.prune.schedule`
  is false). `--dry-run` previews general and security deletion counts and
  any caps the prune would leave over budget. Spatie's `activitylog:clean`
  uses the same policy within the selected scope and also warns when the
  run budget leaves work pending. Both report the entries whose expired
  context they cleared.
- `audit:check` exits non-zero if the retention floors, scheduled purge time
  or retention lock store are invalid. It also checks the `activity_log`
  table under the configured morph names, including the columns the package
  reads or writes, their required widths, query indexes, and the format and
  key tags of stored hashes. `--quick` skips the stored hash scan and still
  performs the other checks, including the lock acquisition and release probe.
- `audit:seal` (scheduled hourly by the provider unless `audit.chain.schedule`
  is false): links rows older than five minutes into the hash chain of their
  organisation (`docs/reference-schema.md`, "Hash chain"). It seals healthy
  chains, reports each chain blocked by a failed head check and exits non-zero
  if any head check fails.
- `audit:verify`: walks every chain end to end; exits 1 on the first break of
  any chain or a gap awaiting review, exits 2 when the chains verify but an
  evidence initialisation awaits review, and warns about unsealed rows older
  than 65 minutes.
  `--json` emits the report documented in the [verification runbook](runbooks/audit-verification.md).

## Publish tags

- `audit-config`

## Migrations

- `2026_11_24_000000_create_activity_log_table.php`, loaded unless
  `audit.migrations.load` is false. The columns are in
  `docs/reference-schema.md`. The first RC freezes the migration as described
  in the [upgrade guide](../UPGRADING.md#after-the-rc).
- `2026_12_23_000000_widen_activity_log_description.php` widens MySQL and
  MariaDB `description` from `TEXT` to `MEDIUMTEXT`.

## Wire and storage formats

- `activity_log.schema_version`: `2` is the format with indexed ownership.
  Historical formats `0` (externa) and `1` use the legacy read path. Export
  raises `AuditExportException` when the stored value is missing or is invalid as
  a non-negative integer.
- `[redacted]` is the stored value of a secret in `attribute_changes` or
  `properties`.
- An exported secret the person set is `{"value":null,"secret":true}`: its
  existence is visible, its value never is. Internal security material —
  token and key hashes (`*_hash`), replay keys, nonces, signatures and signing
  keys — is omitted from the export entirely (fleet F37).
- Log names are stored trimmed and lower-cased.
- Activity route binding and route generation use `public_id`. The internal
  bigint `id` is never exported. It is the tie-breaker for cursor
  pagination (`ORDER BY created_at, id`) and for the hash chain, so two rows
  with the same timestamp have one stable order on every engine.
- `AuditExporter::export()` returns
  `['activity_log' => ['basis' => 'observed', 'rows' => …]]`. `rows` is a
  `LazyCollection` that reads one row at a time when iterated, so a large
  subject stays within bounded memory; consume it before erasing the person. The
  store basis is the conservative floor for a mixed store; every row carries a
  scalar `basis` that overrides it: `provided` when the person caused or
  created the activity, `observed` when somebody else did.
- Scope follows the same ownership decision as erasure. Both attribute the
  top-level IP address and user agent to the causer or credential holder, with
  one privacy exception. When an eligible row has no causer, erasure also
  scrubs that context because it may belong to the subject. Export still
  requires positive attribution to include it. A row with `scope: own` is about the
  person (their subject ref or public id), or one they caused (as causer or
  through their credential) with no other subject; it has every column of
  `docs/reference-schema.md` except `id`, in that document's order. When
  somebody else made the request behind an own row, that actor's data is
  removed: `causer_id`, `actor_principal_public_id` and
  `owner_principal_public_id` are null (a delegated row is the owner's: an
  agent shared by several people never makes one owner's row another's) and the reserved request-context properties
  (`ip`, `ip_address`, `user_agent`, `api_key_id`, `api_key_prefix`,
  `api_key_created_by`, `oauth_client_id`, `impersonator_id`) are absent;
  `causer_type` and `actor_kind` stay. A row with `scope: reference` is one
  they only caused for another subject (as causer or through their API key),
  or whose credential they only created: it carries `public_id`, `log_name`,
  `event`, `subject_type`, `causer_type`, `schema_version` and `created_at` —
  the type, public id, action and time — and never the other person's
  `description`, `properties`, `attribute_changes`, morph ids, organisation or
  request identifiers. Every cell is a scalar or null (the fleet export
  contract): JSON columns are re-encoded strings, dates are RFC 3339 UTC
  (`…Z`), and a plain column a product anonymiser returns in another shape is
  exported as null. The selection is the same one erasure uses: subject and
  causer morph refs, supplied public UUIDs, credential keys in properties and
  the optional organisation scope. `AuditExporter` reads only, writes nothing
  and dispatches no event.

## Frozen at 1.0.0

From `1.0.0` these change only through the deprecation policy and a new
migration, never in place:

- **Morph columns.** `audit.columns` names exactly two columns, `subject_id`
  and `causer_id`, each a nullable `string(64)` holding a bigint, UUID or ULID
  key as a string. Every read and write path (model relations, scopes,
  `ActivityLogger`, the anonymiser, the eraser) uses the configured names. No
  other column is configurable, and widening a column in place is excluded.
- **Row formats.** `schema_version` `0` (legacy externa shape: bigint
  `api_key_id`, attribution keys not guaranteed), `1` (historical audit
  shape with reserved attribution keys, UUID `api_key_id` and string morph
  refs) and `2` (current, with indexed ownership fields). Values above `2`
  represent future additive formats. Consumers must reject unknown formats.
  Historical rows keep their original version.
- **Retention.** The general and security age floors on `created_at`, per-log
  age and newest-row settings, optional per-log and table caps, and the
  expiry of the identifying context of retained rows.
  `audit:prune` applies the configured policy for every log and
  `audit:prune --dry-run` previews that policy.
- **Erasure and export interfaces.** `AuditEraser::erase()` with its named
  arguments and `DELETE` / `ANONYMISE` modes and the optional organisation
  scope, `AuditExporter::export()` with its named arguments and JSON shape,
  `AuditAnonymiserContract`, `ErasureReport` and its counts,
  `SubjectErasedEvent` (counts only, after the outermost commit),
  `anonymise()` with `ErasureSubjectData` and `AnonymisationReportData`, the
  erasure event for direct anonymiser calls, and the constant
  `audit.erasure_tombstone`. A method added to a product-implemented contract
  is breaking, so it lands only in a major version. The removed 0.x aliases
  are not part of the frozen surface.

## Deprecation policy

See the [README deprecation policy](../README.md#deprecation-policy) for
the support window and how removals are announced.
