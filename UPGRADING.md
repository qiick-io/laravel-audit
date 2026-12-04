# Upgrading

This package is **pre-release** (`0.x`). Breaking changes are allowed between
minor versions while the major is `0`, and each break is recorded here before a
tagged release.

## Upgrading from a beta

Published betas used disposable databases. Laravel records migration file
names, so `php artisan migrate` will not replay a create migration that ran
on a beta.

1. Select the disposable beta database in the application's configuration.
   `php artisan migrate:fresh --seed` drops **every** table on that connection.
2. Run `php artisan migrate:fresh --seed` with the new package installed.
3. Run `php artisan audit:check` before serving traffic. It checks the live
   columns, widths and indexes and verifies the format of stored hashes.

If the product owns a populated audit table, keep the data and follow the
[adopted table instructions](#adopted-tables-externa-1x).

### Schema changes in the release candidate

The `create_` migration changed in place: `content_hash`, `previous_hash` and
`batch_uuid` are now indexed, and every case-exact identifier uses a NO PAD
binary collation on MySQL 8 / MariaDB. The RC also adds the pre-1.0 schema
headroom (decision 2026-12-01): `content_hash` and `previous_hash` become
string(160) for format-tagged hashes (`sha256:v1:<hex>`), `chain_key`
(string(64)) partitions the hash chain per organisation, `personal_digest`
(string(160)) and `personal_salt` (char(32)) keep it verifiable after erasure,
`actor_principal_public_id` and `owner_principal_public_id` (uuid, indexed)
record "agent acting on behalf of", and `retain_until` (dateTime, indexed) is
a per-row legal hold that `audit:prune` and erasure honour. Dates remain
DATETIME (never MySQL `TIMESTAMP`), and `created_at` still has no database
default because the package writes it from PHP in UTC.

### Beta name → 1.0 name

The 29/11 aliases and wrapper names are gone. Update imports, type hints,
`instanceof` checks, container bindings and model traits:

| Removed beta name | Use instead |
| --- | --- |
| `Qiick\Audit\Contracts\AnonymisationReport` | `Qiick\Audit\Data\AnonymisationReportData` |
| `Qiick\Audit\Contracts\AuditActor` | `Qiick\Audit\Data\AuditActorData` |
| `Qiick\Audit\Contracts\ErasureSubject` | `Qiick\Audit\Data\ErasureSubjectData` |
| `Qiick\Audit\Contracts\MorphRef` | `Qiick\Audit\Data\MorphReferenceData` |
| `Qiick\Audit\Contracts\AuditActorResolver` | `Qiick\Audit\Contracts\AuditActorResolverContract` |
| `Qiick\Audit\Contracts\OrganisationResolver` | `Qiick\Audit\Contracts\OrganisationResolverContract` |
| `Qiick\Audit\Contracts\FleetAuditAnonymiserContract` | `Qiick\Audit\Contracts\AuditAnonymiserContract` |
| `Qiick\Audit\Contracts\AuditAnonymiser` | `Qiick\Audit\Contracts\AuditAnonymiserContract` |
| `Qiick\Audit\Support\ActivityAttributor` | `Qiick\Audit\Services\ActivityAttributionService` |
| `Qiick\Audit\Support\ActivityLogger` | `Qiick\Audit\Services\ActivityLoggerService` |
| `Qiick\Audit\Support\AuditCommitService` | `Qiick\Audit\Services\AuditCommitService` |
| `Qiick\Audit\Support\RetentionPurger` | `Qiick\Audit\Services\RetentionPurgeService` |
| `Qiick\Audit\Support\SecretAttributeFloor` | `Qiick\Audit\Services\SecretAttributeFloorService` |
| `Qiick\Audit\Concerns\CausesActivity` | `Qiick\Audit\Concerns\CausesActivityTrait` |
| `Qiick\Audit\Concerns\HasActivity` | `Qiick\Audit\Concerns\HasActivityTrait` |
| `Qiick\Audit\Concerns\LogsActivity` | `Qiick\Audit\Concerns\LogsActivityTrait` |

`AuditAnonymiserContract` is now the one anonymiser contract: it declares
`anonymise()`, `anonymiseForErasure()` and `ownedRowsForExport()`, the read-only
selection the exporter shares with erasure. A product replacement written
against the old direct-only interface must implement all three. Add a method to
a product-implemented contract only in a major version: every product that
implements it must change with it.

`audit.user_agent_max` is renamed `audit.user_agent_max_length` in a published
`config/audit.php`; boot stops while the old key is present. `aliases.php` is
deleted and Composer no longer loads it.

### `audit:purge` is now `audit:prune`

The retention command takes the fleet `prune` verb. No alias ships, so
`php artisan audit:purge` fails with "command not defined". The package
schedule switches by itself; update any cron entry, deploy script or
`$schedule->command('audit:purge')` in the product (only needed when
`audit.prune.schedule` is false), and imports of
`Qiick\Audit\Console\Commands\PurgeActivityLogCommand`, now
`PruneActivityLogCommand`. The `--dry-run` option and the output are
unchanged.

The config block is renamed with it: in a published `config/audit.php`,
rename `'purge' => [...]` to `'prune' => [...]` (`audit.purge.schedule` →
`audit.prune.schedule`, `audit.purge.time` → `audit.prune.time`,
`audit.purge.chunk_size` → `audit.prune.chunk_size`). No alias ships: boot
stops with "audit.purge was renamed to audit.prune" while the old block is
present, so a product that had turned the package schedule off cannot end up
with a second, package-scheduled prune.

### `AUDIT_MIGRATIONS_LOAD`

`audit.migrations.load` now reads `AUDIT_MIGRATIONS_LOAD` (default `true`). A
published `config/audit.php` keeps its literal; replace it with
`env('AUDIT_MIGRATIONS_LOAD', true)` to switch it per environment. A value that
is not a boolean still stops the boot.

### Adopted tables (externa 1.x)

A table the product owns (`audit.migrations.load` false) adds, in its own
additive migration, every column and index of `docs/reference-schema.md` it
lacks: `actor_principal_public_id` and `owner_principal_public_id` (nullable
uuid, each indexed), `retain_until` (nullable dateTime, indexed),
`chain_key` (nullable string(64)) with the index (`chain_key`, `id`),
`personal_digest` (nullable string(160)), `personal_salt` (nullable
char(32)), and `content_hash` / `previous_hash` as nullable string(160),
each indexed. The first write fills `chain_key`, so a missing column fails
every audit write: `audit:check` now verifies the real columns, their widths,
the indexes the package queries by and the format tag of every stored hash,
and fails the deploy until they are right.

### New in the RC

- `Qiick\Audit\Export\AuditExporter` exposes the GDPR Art. 15 / 20 export of
  the same store erasure selects, read-only, with the same JSON shape described
  in `docs/public-api.md`.
- `audit:prune --dry-run` previews both retention passes without deleting rows.
- `AuditActorData` takes `actorPrincipalPublicId` and `ownerPrincipalPublicId`
  (optional, public UUIDs); the attributor writes them to the new principal
  columns. Export and erasure find a person's rows through them, and the
  erasure report gains `cleartext:activity_log.actor_principal_public_id` and
  `cleartext:activity_log.owner_principal_public_id` counts. An export row
  gains `actor_principal_public_id`, `owner_principal_public_id`, `chain_key`
  and `retain_until`.
- Legal hold: set `retain_until` on stored rows to keep them from the prune
  and from erasure until that instant (UTC), and check the affected-row
  count: a prune that won the race leaves it short. See
  `docs/reference-schema.md`.
- Hash chain: `audit:seal` is scheduled hourly (`audit.chain.schedule`, on
  one server); rows written before the upgrade are sealed by its first run.
  Run `audit:verify` from monitoring: it exits non-zero on the first break
  of any chain and warns about unsealed rows older than 65 minutes. The
  newest five to 65 minutes of rows are not yet sealed.
- Erasure adds one `audit` / `anonymised` row per 1,000 scrubbed rows to the
  instance chain (no personal data). Tests that count `activity_log` rows
  after an erasure see it.
- A product anonymiser (`AuditAnonymiserContract`) must leave rows under legal
  hold unchanged: `AuditEraser` now rolls the erasure back with a
  `LogicException` when a held row changed. Rows it scrubs must get
  `anonymised_at`; the eraser deletes their personal salt and records them in
  the chain. A direct `anonymise()` replacement must do both itself.
- Delegated rows: export and erasure give a row with an
  `owner_principal_public_id` to that owner only, never to another owner of
  the same acting agent.
- `CleanActivityLogAction::execute()` is final. A product subclass that
  overrode it must drop the override: the floors and the legal hold apply to
  every clean.

## From 0.1.0-beta.1 to 0.1.0-beta.2

No schema change: the `activity_log` migration is unchanged, so no database
refresh is needed.

- **Erasure.** `Qiick\Audit\Erasure\AuditEraser` is new: call it from the
  product's erasure orchestrator instead of `AuditAnonymiser::anonymise()`
  (step 7 of "Adopting the package in a product" below), and listen to
  `SubjectErasedEvent` (counts only) for reporting. A product that bound its
  own `AuditAnonymiser` implements `AuditAnonymiserContract` first.
- **Deploy.** Add `php artisan audit:check` after `migrate`.
- **Config.** An older published `config/audit.php` keeps working: missing
  nested keys take the package defaults. A `purge`, `migrations` or `columns`
  block that is not an array, or an `audit.purge.schedule` /
  `audit.migrations.load` that is not a boolean, now fails at boot. New key
  `audit.erasure_tombstone` (default `erased`): the one replacement fleet
  erasure writes for everyone.
- **Erasure scope.** In a row the erased person only caused about another
  subject, the subject's `attribute_changes` now keep their keys (a project's
  `name` stays); only the person's identifiers, email addresses and phone
  numbers are replaced there. A product that relied on those attributes being
  blanked passes the values it must remove as `identifiers`.
- `Qiick\Audit\Events\ActivityAnonymised` is renamed
  `Qiick\Audit\Events\ActivityAnonymisedEvent`, with the same `rows` and
  `refs` payload. Update `Event::listen()` registrations, listener type hints
  and `Event::fake()` / assertions, then rebuild the event cache if the app
  caches discovered listeners. Drain queued listeners that hold the old class
  before deploying.
- In a row the erased person only caused about another subject, the
  subject's `attribute_changes` now keep their keys (a project's `name`
  stays); only the person's identifiers, email addresses and phone numbers
  are replaced. A product that relied on those attributes being blanked
  passes the values it must remove as `identifiers`.

- `activity_log` gains `trace_id` (char(32), indexed), `content_hash`,
  `previous_hash` (char(64)) and `batch_uuid` (uuid), all nullable and unused
  until their features land after 1.0. The `create_` migration was edited in
  place under the same name, so `migrate` alone does nothing: the
  `migrations` table already records it, and dropping `activity_log` by hand
  only leaves the table missing. Pick one:
  - **Audit rows you can lose** (local, staging): `php artisan migrate:fresh`,
    or remove the record and the table, then migrate:

    ```sql
    DROP TABLE activity_log;
    DELETE FROM migrations WHERE migration = '2026_11_24_000000_create_activity_log_table';
    ```

    and run `php artisan migrate`, which creates the table with the new
    columns.
  - **Rows you must keep:** leave the migration record alone and add the
    columns in a product migration, nullable, with the `trace_id` index:

    ```php
    Schema::table('activity_log', function (Blueprint $table): void {
        $table->char('trace_id', 32)->nullable()->index();
        $table->char('content_hash', 64)->nullable();
        $table->char('previous_hash', 64)->nullable();
        $table->uuid('batch_uuid')->nullable();
    });
    ```

    Existing rows keep null in all four. The 1.0 schema is the one in
    `docs/reference-schema.md`.
- `impersonator_id` is a reserved property key: a value a caller puts there
  is now removed.

## Migrations before 1.0.0

Migrations freeze at the first stable release (`1.0.0`). Until then, schema
changes are made directly in the package's `create_` migration: an app that
ran an earlier pre-release schema recreates the table (`migrate:fresh`).

## Adopting the package in a product (pre-release products)

For excubia-app, signaculum-core and instituta-core (design §6.1). externa
1.x adopts the table through its own additive migrations once the package is
`1.0.0` (design §6.2) and sets `audit.migrations.load` to `false`.

1. Delete the product's `create_activity_log_table` migration and recreate the
   database: the package migration creates `activity_log`.
2. Delete `config/activitylog.php` unless it overrides something on purpose:
   the package fills `activity_model` and `actions.log_activity`. A product
   model or action must extend `Qiick\Audit\Models\Activity` /
   `Qiick\Audit\Actions\LogActivityAction`, or boot fails.
3. Replace `LogsApplicationActivityTrait` with `Qiick\Audit\Concerns\LogsActivityTrait`,
   and Spatie's `CausesActivity` / `HasActivity` with the package traits
   `CausesActivityTrait` / `HasActivityTrait`.
   Per-model `logExcept()` lists of secrets can go: the floor covers
   `encrypted*` / `hashed` casts and `audit.sensitive_attributes`.
4. Remove the `Activity::beforeLogging` blocks that add `ip`, `user_agent`,
   `api_key_*` or `organisation_id`: the package writes them, and a product
   value for a reserved key is removed.
5. In the API key or OAuth middleware, once the credential is verified, call
   `AuditContext::bindCredential()` with the owner principal as causer and the
   key's public UUID, prefix and creator's public id.
6. Bind `Qiick\Audit\Contracts\OrganisationResolverContract` to the product's
   resolver: the organisation of the current team context, never a user's
   first membership.
7. Call `Qiick\Audit\Erasure\AuditEraser` from the product orchestrator with
   the snapshot captured before deletion or principal deactivation. The
   eraser joins any transaction on the activity model's connection. Update
   fleet erasure listeners to use the counts-only `SubjectErasedEvent`. If the
   product replaces the anonymiser, its binding must implement
   `AuditAnonymiserContract`, which declares `anonymise()`,
   `anonymiseForErasure()` and `ownedRowsForExport()`. Use
   `Qiick\Audit\Export\AuditExporter` for the Art. 15 / 20 export step of the
   same orchestrator; it reads only the rows that contract selects. Its wire
   shape changed before the RC: the store basis stays `observed`, each row has
   a scalar `basis` (`provided` when the person caused or created it,
   `observed` otherwise) and a `scope` (`own` for the person's rows,
   `reference` for rows they only caused or created for somebody else, without
   the other person's morph ids or values). A person's secret is
   `{"value":null,"secret":true}` and internal digests and signing material
   are absent. Update any consumer of the beta export shape.
8. `activitylog:clean` can be removed from the schedule: the package
   schedules `audit:prune` daily (365 days, 730 for the security logs `auth`,
   `security`, `access` and `api-keys`). If it
   stays, it goes through the same two floors. Product prune commands that
   delete activity rows (for example after 90 days) must go: no row may leave
   before its floor.
9. Keep `app.timezone` at `UTC`. In production, `ACTIVITYLOG_ENABLED` must
   stay true and `ACTIVITYLOG_BUFFER_ENABLED` false, or boot fails.
