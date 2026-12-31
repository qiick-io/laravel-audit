<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/header-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/header-light.svg">
    <img alt="laravel-audit: Audit log core for Laravel products" src=".github/assets/header-light.svg" width="100%">
  </picture>
</p>

# qiick/laravel-audit

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/qiick-io/laravel-audit/badge)](https://scorecard.dev/viewer/?uri=github.com/qiick-io/laravel-audit)
[![Packagist](https://img.shields.io/packagist/v/qiick/laravel-audit?include_prereleases)](https://packagist.org/packages/qiick/laravel-audit)

PHPStan at `max` and the existing CI checks cover PHP. CodeQL covers GitHub Actions and JavaScript/TypeScript.

> **Pre-release.** This package is a 1.0 release candidate. See [CHANGELOG.md](./CHANGELOG.md).

Shared audit log for qiick Laravel products: the activity_log table, a secret-safe logging trait, server-side attribution, GDPR anonymisation and two-floor retention.

## What it is / who it is for / not for

**What it is.** A shared `activity_log` on top of [`spatie/laravel-activitylog`](https://github.com/spatie/laravel-activitylog) v5, with string morph ids, `public_id`, optional `organisation_id`, a secret-safe logging trait, server-side attribution, a GDPR anonymisation contract, a two-floor retention purge, and an authenticated hash chain (`audit:seal` / `audit:verify`, on by default).

**Who it is for.** qiick Laravel 12–13 products that need one audit log, one attribution model and one erasure/retention contract.

**Who it is not for.** Not an audit UI. Product-specific audit tables stay in the products. It is not a replacement for application logs (`Log::`), and it is not a drop-in for apps that only want Spatie's logger without fleet attribution, redaction or purge.

Part of the qiick fleet.

## Status

`1.0.0-rc.1` freezes the published migrations. The
[public API](./docs/public-api.md#frozen-at-100) lists the contract for stable
`1.0.0`. See the [upgrade guide](./UPGRADING.md#from-010-beta2-to-100-rc1)
before upgrading from `0.1.0-beta.2`.

## Requirements

- PHP `^8.4`. `spatie/laravel-activitylog` v5, which the design and every
  product build on, requires PHP 8.4, so the package cannot support 8.3.
- PHP `intl` and `mbstring`, and the Composer 2 runtime API.
- Illuminate console / contracts / http / support `^12.0 || ^13.0`, Illuminate database `^12.10 || ^13.0`
  (never `laravel/framework`)
- `spatie/laravel-activitylog` `^5.1.3`: earlier 5.x releases write `causer_id`
  by name in the logger (`causedByAnonymous()`, the default causer), which
  `audit.columns` cannot follow
- Optional: `qiick/laravel-access`, which fills `actor_kind` from its actor
  context.

## Install

```bash
composer require qiick/laravel-audit:^1.0@rc
php artisan vendor:publish --tag=audit-config
php artisan migrate
```

A product that already has its own `activity_log` table follows the
[adopted-table instructions](./UPGRADING.md#adopted-tables-externa-1x).

In an application with Laravel Boost, run `php artisan boost:install` and select the package when prompted to install its [guidelines](resources/boost/guidelines/core.blade.php) and [skill](resources/boost/skills/qiick-audit-add-model-logging/SKILL.md).

## Configuration

| Key | Default | Meaning |
| --- | --- | --- |
| `audit.sensitive_attributes` | `password`, `remember_token`, `two_factor_secret`, `two_factor_recovery_codes`, `key_hash`, `previous_key_hash`, `secret`, `token_hash`, `private_key` | logged as `[redacted]`, on top of the built-in names and parts and `encrypted*` / `hashed` casts |
| `audit.sensitive_parts` | `[]` | extra name parts that make a value secret (other languages) |
| `audit.personal_keys` | `[]` | extra property keys the anonymiser scrubs |
| `audit.erasure_tombstone` | `erased` | one fleet erasure replacement shared by all people |
| `audit.user_agent_max_length` | `512` | stored user agent length |
| `audit.retention_days` | `365` | general retention floor |
| `audit.security_log_names` | `auth`, `security`, `access`, `api-keys` | the security logs, kept longer, on top of the built-in `auth` log |
| `audit.security_retention_days` | `730` | security logs retention floor |
| `audit.retention.keep_latest` | `10000` | newest activity rows protected per log |
| `audit.retention.max_age_days` | `null` | default age limit for all logs. `null` uses each log's floor |
| `audit.retention.max_rows` | `null` | optional row cap for the whole table |
| `audit.retention.logs` | `[]` | per-log overrides for `keep_latest`, `max_age_days` and `max_rows` |
| `audit.retention.context_keys` | `ip`, `ip_address`, `user_agent`, `identifier`, `identifier_hash` | properties cleared from expired entries that `keep_latest` keeps |
| `audit.prune.schedule` | `true` | the provider schedules the purge daily |
| `audit.prune.time` | `03:00` | when the scheduled purge runs, UTC |
| `audit.prune.chunk_size` | `1000` | rows deleted per statement |
| `audit.prune.max_rows_per_run` | `20000` | shared row budget across all passes |
| `audit.prune.max_seconds_per_run` | `30` | elapsed-time budget, checked before every statement on the activity table after the first batch |
| `audit.prune.lock_timeout_seconds` | `5` | longest lock wait of a purge statement, `null` for no limit |
| `audit.prune.statement_timeout_seconds` | `10` | longest run of a purge statement, `null` for no limit. MySQL applies it to reads only |
| `audit.migrations.load` | `true` (`AUDIT_MIGRATIONS_LOAD`) | load the package's `activity_log` migration |
| `audit.columns` | `subject_id` / `causer_id` | morph id columns (externa 1.x only changes them) |

## Schema

The package owns the `activity_log` migration (Spatie's table name and
columns, so Spatie keeps working):

| Column | Type | Notes |
| --- | --- | --- |
| `id` | bigint | internal, never leaves the database |
| `public_id` | uuid, unique | UUID v7, generated by the model; the id resources and exports use |
| `log_name`, `event` | string; `event` indexed, `log_name` indexed with `created_at` | Spatie |
| `description` | text | Spatie |
| `subject_type` / `subject_id`, `causer_type` / `causer_id` | string / `string(64)` | morphs for bigint, UUID and ULID keys, indexed by `activity_log_subject` and `activity_log_causer` |
| `organisation_id` | uuid, nullable, indexed with `created_at` | tenant perimeter |
| `attribute_changes`, `properties` | json | Spatie v5 |
| `schema_version` | unsigned small int, default `1` | row format: `2` current, `1` historical audit, `0` legacy externa |
| `request_id` | `string(128)`, indexed | correlation with application logs (http-basics accepts up to 128 characters) |
| `anonymised_at` | datetime | set by the anonymiser |
| `created_at`, `updated_at` | datetime (never MySQL `TIMESTAMP`, which ends in 2038); `created_at` NOT NULL, indexed | UTC |

There are no foreign keys: activity morphs never cascade, and audit rows are
anonymised, never deleted on erasure. In production the migration's `down()`
refuses to drop a table that has rows; `migrate:fresh` and `db:wipe` drop
tables without `down()`, so never run them against a production database. The package sets
`activitylog.activity_model` to `Qiick\Audit\Models\Activity` and
`activitylog.actions.log_activity` to `Qiick\Audit\Actions\LogActivityAction`
unless the product configured subclasses of its own.

## Logging trait

```php
use Qiick\Audit\Concerns\LogsActivityTrait;

final class Project extends Model
{
    use LogsActivityTrait;

    // Optional: a log name or extra excludes. The secret floor still applies.
    public function getActivitylogOptions(): LogOptions
    {
        return $this->auditActivityLogOptions()->useLogName('projects')->logExcept(['notes']);
    }
}
```

The trait never logs a secret value, but it logs that a secret changed: the
value becomes `[redacted]` and the key stays, so "the password changed" is in
the log. A value is secret when the model casts it as `encrypted*` or
`hashed`, when its name (in any spelling: `privateKey`, `remember-token`,
`X-Api-Key`) is on the floor (the built-in names, `audit.sensitive_attributes`),
or when its name contains a secret part: `password`, `secret`, `token`,
`private_key`, `api_key`, `two_factor`, `recovery_code`, `remember`,
`passphrase`, `passwd`, `credential`, `authorization`, `cookie`, `session`,
`segreto`, the one-time codes `passcode`, `totp`, `otp_code`,
`verification_code`, `security_code`, `backup_code`, `mfa_code`, `2fa_code`,
`sms_code` and `one_time_code`, the keys `encryption_key`,
`decryption_key`, `access_key`, `license_key`, `ssh_key`, `hmac_key` and
`webhook_signing_key`, `code_verifier`, `client_assertion`, `card_number`,
`card_cvc`, `card_cvv` and `cvv2`, plus
`audit.sensitive_parts` (for names in other languages). Separators are removed
before a part is compared, so `totp` also matches `tot_price`. A
name with a secret part is not redacted when the name ends in `_at` / `_on`
or the cast is a date, a boolean or an integer: `two_factor_confirmed_at`
records who turned two-factor on, and its value is a time. Short
abbreviations (`pwd`, `pass`, `otp`, `pin`, `cvv`, `cvc`, `salt`, `iban`,
`dsn`) are exact names only. A code or a card number is often a number, so
the exact names `passcode`, `otp_code`, `totp`, `totp_code`, `verification_code`,
`security_code`, `backup_code(s)`, `mfa_code`, `2fa_code`, `login_code`,
`sms_code`, `one_time_code`, `card_number`, `card_cvc`, `card_cvv` and `cvv2`
are redacted whatever the value or the cast. `code` and `key` alone are never
secret. A
built-in name cannot be taken off the floor: a field that must stay readable
needs a name the floor does not match.

This holds by name, by JSON path (`settings->secret`), through a relation
(`owner.password`) and at any depth inside a logged JSON value. A relation
logged by name (`owner`, `owner.owner`) and any value that holds a model are
not logged at all. Description placeholders read only attributes and
relations already loaded on the model, never call a model method, and stay as
written for a secret or a non-scalar value.

The trait logs every changed attribute, also those in the model's `$hidden`.
Hiding an attribute from serialisation does not keep it out of the log. Leave
it out with `logExcept()`, or add its name to `audit.sensitive_attributes` to
store `[redacted]`.

The write path also applies the floor to caller-supplied `properties` before
adding server attribution. A key containing a secret name part can still hold
a number, boolean or null. Strings such as a `token_id` or `token_name` are
redacted by that rule. Exact floor names such as `otp` redact every value.
Credential-shaped strings, including compact JWTs,
Bearer and Basic credentials, `whsec_` secrets, PEM private keys and URLs
with passwords, are redacted even under ordinary keys. Callers must still
keep arbitrary secrets out of descriptions and other log inputs.

Audit rows are written once: the model refuses to update or delete a stored
row, also through `increment()` and `decrement()`, with or without model events
(`saveQuietly()`, `deleteQuietly()`, `Model::withoutEvents()`), and the package columns are not mass-assignable,
even inside `Model::unguarded()`. This guards against
mistakes, not against product code: `Activity::query()->update()` and
`->delete()` go through the query builder, which the anonymiser and the purge
use, and the model cannot stop them. Never write to `activity_log` that way.

### Trust boundary

The model guards normal writes. By default, the hash chain authenticates
sealed evidence with an HMAC key kept outside the audit database. Give the web and queue processes a database
role with `INSERT` and `SELECT` on `activity_log`. Run sealing, pruning and
erasure with the privileges each operation needs. Independent checkpoints are required to establish completeness.

For models that cause activity, use `Qiick\Audit\Concerns\CausesActivityTrait`
(or `HasActivityTrait` for both): their `activitiesAsCauser()` / `activities()`
relations work on PostgreSQL for bigint keys and follow `audit.columns`.
Never use Spatie's `HasActivity`: it brings Spatie's `LogsActivity` without
the secret floor.

## Attribution

Every row the package logs carries server-side attribution, written after
every `beforeLogging` callback, so a caller can never forge it:

| `properties` key | Value |
| --- | --- |
| `ip`, `user_agent` | the routed HTTP request (user agent cut to `audit.user_agent_max_length`); absent in console commands and jobs |
| `actor_kind` | `web_session`, `api_key`, `oauth_grant`, `public_api` or `unattended` |
| `api_key_id`, `api_key_prefix`, `api_key_created_by` | the bound API key: public UUID, display prefix, creator's public id |
| `oauth_client_id` | the bound OAuth grant's client UUID |
| `impersonator_id` | reserved for impersonation (after 1.0); never written yet |
| `anonymised_rows` | pairs of public audit row UUIDs and post-scrub digests written by the erasure recorder |
| `erasure_organisation_id` | the organisation UUID authenticated by a scoped erasure proof |

A caller's value for any of these keys is removed.

An entry with the event `erasure_completed` or `erasure.completed` is the
exception: it is stored without a causer, IP address, user agent, actor kind,
principals, credential or request id, however it is written. A person who
erases their own account would otherwise leave that data behind after the
erasure. Give the entry that closes an erasure one of these two events, keep
personal data out of its `properties`, and record who asked for the erasure
before the erasure runs. Every other entry written during the request still
carries its attribution, so write none about the person after the audit step.

The causer: when a credential acts, its owner principal replaces any causer
the caller chose. Otherwise the caller's choice stands: an explicit
`causedBy($admin)` (an admin stopping an impersonation) or
`causedByAnonymous()` is kept, and the signed-in user is the causer when none
was chosen. Description placeholders are resolved before this rule, so under
a credential `:causer.name` names the caller's causer, not the owner.

The key or OAuth middleware
binds the credential once it is verified:

```php
use Qiick\Audit\AuditContext;
use Qiick\Audit\Data\AuditActorData;

AuditContext::bindCredential(new AuditActorData(
    causer: $apiKey->ownerPrincipal,   // the credential's owner is the causer
    actorKind: 'api_key',
    apiKeyId: $apiKey->public_id,      // UUID, never the bigint
    apiKeyPrefix: $apiKey->prefix,
    apiKeyCreatedBy: $apiKey->creator->public_id,
));
```

Products that wrote `api_key_id` through `Qiick\ApiKeys\Audit::withApiKeyId()`
bind the credential instead: the reserved key is the server's.

The organisation goes in the `organisation_id` column, never in
`properties`: either explicitly,
`activity()->tap(Audit::inOrganisation($organisationUuid))->log(...)`, or from
the product's `OrganisationResolverContract` binding (default: none). `request_id`
comes from the `request_id` key of Laravel's context, which
`qiick/laravel-http-basics` sets.

## Settings history

With `qiick/laravel-settings` installed, the provider binds
`SettingsChangeRecorderContract` (with `bind`, so it replaces the settings
no-op in either provider order; a product binding registered later still
wins). Every settings write then adds one row per key, inside the settings
transaction, so the row commits or rolls back with the setting:

| Field | Value |
| --- | --- |
| `log_name` | `settings` |
| `event` | `created`, `updated` or `cleared` |
| `description` | `settings.<event>` |
| `attribute_changes` | `{"attributes": {"<key>": new}, "old": {"<key>": old}}`; a secret is `[redacted]` (settings masks it, and the secret floor applies too) |
| `properties.setting` | `scope`, `scope_id` (null for a user scope), `organisation_id`, `group`, `key`, `revision`, `is_secret` |
| `organisation_id` | the setting's organisation, through `Audit::inOrganisation()` |
| `subject` | for a user's setting, that user (resolved through the default guard's provider), so erasure scrubs the row as theirs |

The causer and actor come from the usual attribution. Query a setting's
history with `Activity::inLog('settings')` and `properties->setting->key`.

## Transactions

- **A logged row joins the ambient transaction**, as Spatie's does: the row is
  written with the business change it describes, and it rolls back with it.
  The log never says that a change happened when it did not. This coupling
  holds only on one connection: the activity model's connection (by default
  the application's default connection) must be the one the business write
  uses. A transaction on another connection commits and rolls back on its
  own.
- **Evidence of an attempt that fails** (a rejected privilege change, a
  refused delete) is therefore lost if it is logged inside the transaction
  that rolls back. Log such attempts outside it: before `DB::transaction()`
  starts, or in the failure path after it has rolled back
  (`catch (Throwable $exception) { activity('security')->...->log(...); throw $exception; }`).
- **Buffered logging** (`activitylog.buffer.enabled`), which writes after the
  response, is refused in production by a boot check: buffered security
  events are lost when the process dies. Elsewhere, buffered entries follow
  the transaction they were logged in: a rollback drops them, and a retry
  writes them once.
  An entry the database refuses stays in the buffer, so every later flush of
  that process fails with the same `AuditWriteException` until it ends.
- **Erasure joins the caller's transaction** as a savepoint on the activity
  model's connection. The erasure event is dispatched after the outermost
  commit of that connection. Rolling back the audit transaction undoes the
  scrubbing and discards the event.
- **Concurrent erasures** lock the rows they read (`SELECT … FOR UPDATE` on
  PostgreSQL, MySQL and MariaDB), so two erasures of people who share a row
  (one causer, the other subject) run one after the other on that row and
  neither writes back a name the other scrubbed.
- **The retention purge** deletes in chunks, each its own statement, without
  a transaction of its own: a run that stops halfway leaves only rows that
  the next run deletes.

## Erasure (GDPR)

The product orchestrator calls `AuditEraser` after account deletion on a full
erasure, or after deactivating the principal on an organisation erasure. It
collects the account's verified email addresses and the IP addresses the system
recorded before removing the account data. Supply those values as
`identifiers` and omit values the product does not have.

```php
use Qiick\Audit\Erasure\AuditEraser;

$report = app(AuditEraser::class)->erase(
    userId: $userId,
    userPublicId: $userPublicId,
    mode: AuditEraser::DELETE,
    publicIds: [$principalPublicId, $apiKeyPublicId],
    identifiers: $verifiedEmailsAndRecordedIps,
    organisationId: $organisationId, // null for a full erasure
);
```

Both modes retain audit evidence and scrub the personal data. The report
counts anonymised and kept rows, with separate counts for the subject and
causer IDs, their indexed UUID copies and the acting and owning principal
UUIDs retained in cleartext
for `legal_obligation`. A row under legal hold (`retain_until` in the future)
is counted as kept and left unchanged until the hold passes; run the erasure
again then. A repeat run reports
`changed() === 0`. Set `dryRun: true` for a preview without writes or events.
A report uses `legal_obligation` for the whole evidence store, including
security logs. Log-specific retention periods still apply.
A real run dispatches `SubjectErasedEvent` with the report after the
outermost commit on the configured activity model's connection.

Direct calls to `AuditAnonymiserContract::anonymise()` take an explicit
`ErasureSubjectData` and dispatch `ActivityAnonymisedEvent` with the row count. A replacement
binding implements `AuditAnonymiserContract`, which declares `anonymise()`,
`anonymiseForErasure()` and `ownedRowsForExport()`.

New rows use indexed ownership lookups. Historical rows can require a
chunked JSON scan within the erasure transaction. A replacement anonymiser
also triggers a check of held rows in scope. Pages are limited to 1,000 rows
and 8 MiB; a single larger row is read as a whole. `audit:seal`, `audit:verify`,
context expiry and the export read in the same pages. Run large erasures through the
product’s queue. Queue the erasure request’s public ID and resolve the
identifiers inside the job. For a long history, [erase in batches](#erasing-in-batches).

For the Art. 15 / 20 export step of the same orchestrator:

```php
use Qiick\Audit\Export\AuditExporter;

$export = app(AuditExporter::class)->export(
    userId: $userId,
    userPublicId: $userPublicId,
    publicIds: [$principalPublicId, $apiKeyPublicId],
    organisationId: $organisationId, // null for a full export
);
```

It reads the same rows the eraser selects, with the same organisation scope,
and writes nothing. The store basis is `observed`; each row overrides it with
`basis: provided` when the person caused or created it, otherwise
`basis: observed`. Rows about the person, and rows they caused with no other
subject, carry full data (`scope: own`), without another actor's IP address,
user agent, credential links or causer id; rows they only acted on for
somebody else, also through their API key, carry a reference
(`scope: reference`) with no other person's values or morph ids. Scope uses
the eraser's ownership rule, so export and erasure agree row by row. The internal bigint id is omitted,
secrets the person set are exported as `{"value":null,"secret":true}`, secret
hashes, replay keys and signing material inside `properties` and
`attribute_changes` are omitted, own rows still carry `content_hash`,
`previous_hash` and `chain_key`, and dates are RFC 3339 UTC. Stream `rows`
rather than collecting them: a large subject does not fit in a list. See
`docs/public-api.md` for the exact JSON shape.

### Erasing in batches

`AuditEraser::erase()` runs in one transaction. With tens of thousands of
entries it can hold its locks long enough to make other writers time out.
`ActivityAnonymiser::anonymiseBatch()` erases a bounded number of entries with
the same rules. Each call commits the entries together with their proof, so
`audit:verify` passes between two batches:

```php
use Qiick\Audit\Anonymisation\ActivityAnonymiser;
use Qiick\Audit\Audit;
use Qiick\Audit\Data\ErasureSubjectData;
use Qiick\Audit\Data\MorphReferenceData;

$subject = new ErasureSubjectData(
    refs: [new MorphReferenceData((new User)->getMorphClass(), $userId), new MorphReferenceData(User::class, $userId)],
    tombstone: Audit::erasureTombstone(),
    identifiers: $verifiedEmailsAndRecordedIps,
);
$batch = app(ActivityAnonymiser::class)->anonymiseBatch($subject, [$userPublicId, $principalPublicId, $apiKeyPublicId], $afterId, limit: 500);
```

The package does not drive the batches. Your product does the rest:

- Store `$batch->lastId` and pass it as `$afterId` of the next batch, until
  `$batch->hasMoreRows` is false.
- Keep the earliest `$batch->heldUntil` of the pass. Entries under a legal hold
  were left alone: start again from 0 at that time.
- Dispatch your own event when the last pass ends. A batch dispatches none.
- Pass both morph types of the user, as above. `AuditEraser` does this for you,
  a batch does not. The public UUIDs are scrubbed as identifiers in both.
- Do not log a `QueryException` of a batch: its message can contain the
  person's data. It is thrown as it is, so you can retry a deadlock.

It covers every organisation. A batch always uses the package's own rules, also
when your product binds another `AuditAnonymiserContract`.

Until an erasure ends, use `ActivityAnonymiser::concernsPerson($row, $subject, $publicIds)`
to hide the entries it has not reached. Pass a row with all its columns.

### Recording an erasure of your own

If your product removes personal data from audit entries itself, select
candidates by their stored link to the person and apply the organisation scope.
Apply the package's audit attribution rules with
`ActivityAnonymiser::concernsPerson()` on the locked row. Construct `$subject`
with the verified emails and recorded IPs in `identifiers` and the person's
UUIDs in `publicIds`. The product's `$scrubProperties` callback receives the
locked row and its validated search keys. It respects the personal-key ownership
rules and returns updated JSON or `null` when the properties need no change.
Record each change so `audit:verify` can verify it.

```php
use Qiick\Audit\Anonymisation\ActivityAnonymiser;
use Qiick\Audit\Audit;
use Qiick\Audit\Models\Activity;

$activity = Activity::newConfiguredModel();
$connection = $activity->getConnection();
$connection->transaction(function () use ($connection, $activity, $candidateId, $organisationId, $subject, $publicIds, $scrubProperties): void {
    $query = $connection->table($activity->getTable())->where('id', $candidateId);
    if ($organisationId !== null) {
        $query->where('organisation_id', $organisationId);
    }

    $row = $query->where('is_erasure_record', false)
        ->where(function ($query): void {
            $query->whereNull('retain_until')->orWhere('retain_until', '<=', now('UTC'));
        })
        ->lockForUpdate()->first();
    if ($row === null || ! ActivityAnonymiser::concernsPerson($row, $subject, $publicIds)) {
        return;
    }

    $properties = $scrubProperties($row, $subject->identifiers);
    if ($properties !== null) {
        $query->update(['properties' => $properties]);
        Audit::recordErasure([$row->public_id]);
    }
});
```

`Audit::recordErasure()` marks the entries as anonymised, deletes their personal
salts and writes a signed proof of their content. Call it after the change and
in the same transaction on the audit connection. It throws a `LogicException`,
which rolls the change back, when there is no transaction or when an entry does
not exist, is under a legal hold or is itself a proof. A value that is not a UUID
is an `InvalidArgumentException`. It proves whatever the
entries contain at that moment, so call it only for an erasure.

A replacement `AuditAnonymiserContract` needs it in `anonymise()`. In
`anonymiseForErasure()` the eraser records the proof itself.

### Erasure perimeter and caller duties

Audit erasure is one step of the product's Art. 17 erasure.

**What it covers**

- Rows where the user, one of their principals or one of their keys is the
  **causer or the subject**, or where one of their keys is the recorded
  **API credential**, or that one of their principals acted on or owns
  (`actor_principal_public_id`, `owner_principal_public_id`). A delegated row
  belongs to its owner only, so an agent several people share never links
  one owner's rows to another. The eraser uses the alias and class name of
  `auth.providers.users.model` for the user, and matches principal and key
  morphs by their supplied UUIDs. It honours `audit.columns` and confines a
  scoped run to the given `organisation_id`, excluding rows with no organisation.
  A null organisation covers rows linked to the person across organisations.
- In those rows: the personal keys at any depth of `properties`, and of
  `attribute_changes` unless the person only caused a row about another
  subject (that subject's attributes stay; decision
  `docs/decisions/2026-11-27-causer-only-erasure.md`), in any spelling (`ip`, `ip_address`, `user_agent`,
  `email`, `username`, `name`, `first_name`, `last_name`, plus
  `audit.personal_keys`). The eraser matches the person's public UUIDs,
  verified emails and recorded IP literals as whole tokens, ignoring case.
  The existing email and phone-pattern rules also apply to descriptions and
  fields attributable to the person.
- Top-level `ip`, `ip_address` and `user_agent` describe the causer or the
  holder of the credential. Erasure preserves them on rows caused by
  somebody else. If there is no causer, erasure scrubs them on rows about the
  person because the request may have been theirs. Export still requires the
  person to be the causer or credential holder before it can include them.
- When a matched API key was used, the eraser also scrubs its display prefix.
  When key creation is the only link, it scrubs the supplied identifiers
  and UUIDs while preserving the other person's request details.

**What it does not cover**

- **Free text without attribution.** A row solely linked to another person can
  still mention this person in `description` or a property.
- **Free text the patterns do not recognise.** A postal address, a date of
  birth, a name, a username, or a phone number stored as a JSON number survives
  unless its key is a personal key. Verified-email matching covers named URL
  query values. An email in a URL path segment can remain when the field is
  outside the generic email scrub.
- **Unlisted property keys.** A personal value under a key that is not a
  personal key and is not email- or phone-shaped stays.
- **Rows written after the run** (the anonymiser is one pass over the rows it
  finds); run it after the account is deactivated, and run it again if needed:
  it is idempotent.
- Application logs, queues and backups.

**What the product must do**

1. Keep personal data out of `description`: put it in properties under keys
   the anonymiser knows, or add the product's keys to `audit.personal_keys`.
2. Pass every principal and API key UUID. Supply verified email addresses and
   recorded IP literals as `identifiers`. The package checks their format and
   ignores other non-empty strings. Your product checks their provenance and
   documents the limits of free-text erasure on its privacy page.
3. Deactivate the account first, then anonymise, so no new row about the
   person is written during the erasure.
4. Erase or anonymise the product's own tables, logs and backups.

## Hash chain

The hourly `audit:seal` appends committed rows to their organisation’s
chain, or to the instance chain. The seal waits five minutes after the
server records a row and can append a row whose transaction commits after a
later row. `php artisan audit:verify --json` reports breaks and sealing
warnings for monitoring. Erasure deletes the personal salt and records a
digest of the retained evidence for each affected row, keeping the links
and remaining data verifiable. See the [reference
schema](docs/reference-schema.md#hash-chain) for the hash payload and trust
limits, and the [verification runbook](docs/runbooks/audit-verification.md)
for handling alerts.

The chain derives a signing key from Laravel’s `APP_KEY` using HKDF-SHA-256
and the fixed context `qiick/laravel-audit/chain/v1`. Set `AUDIT_CHAIN_KEY`
to isolate audit signing with 32 bytes from a cryptographically secure random
source. Both sources accept
Laravel’s `base64:` representation. During rotation, retain previous
application keys in `APP_PREVIOUS_KEYS` or previous dedicated keys in
`AUDIT_CHAIN_PREVIOUS_KEYS`, respectively. Keep them available as long as
any retained row or erasure proof uses them. A previous dedicated key can carry
a `valid_until` date (`base64:<key>@<ISO 8601 date>`), after which it verifies
no newer entry. See the [verification
runbook](docs/runbooks/audit-verification.md#key-rotation) for the rotation order.

`audit.chain.keyed = false` explicitly selects the weaker unkeyed format.
A database writer can recompute unkeyed digests. Plan a beta reset before
changing the mode on a table with sealed evidence.

## Retention

`php artisan audit:prune` keeps the newest 10,000 activity rows per log by
default, even after they pass the age limit. Rows are ranked by `created_at`,
with the higher ID first on ties. Unnamed activity has its own allowance.
Use `keep_latest = 0` to disable the allowance.

The default age limits and minimum ages are 365 days for general activity
(`audit.retention_days`) and 730 days for security activity
(`audit.security_retention_days`). The security log names are `auth`,
`security`, `access` and `api-keys` by default. Names are trimmed and stored
in lower case. The general minimum can be explicitly configured. The
security minimum must be at least 730 days and at least the general minimum.

Configure optional caps and overrides in `config/audit.php`.

```php
'retention' => [
    'keep_latest' => 10000,
    'max_rows' => 150000,
    'logs' => [
        'projects' => ['keep_latest' => 2000, 'max_age_days' => 500, 'max_rows' => 25000],
        'auth' => ['max_age_days' => 900],
    ],
],
```

An override inherits any omitted settings. `max_age_days` must be at
least the applicable minimum. Age settings accept up to 365,000 days.
The prune first removes eligible expired rows, then works toward each log
cap and finally the table cap, oldest eligible rows first. A cap counts all
rows in its scope, including protected activity and erasure proofs. The age floors, newest-row
allowance, future `retain_until` holds and erasure proofs take precedence.
`audit:prune --dry-run` shows general and security deletion counts and
any projected cap excess. Live runs dispatch
`Qiick\Audit\Events\RetentionCapExceededEvent` for each unmet cap.

Verification accepts a gap only with a retention receipt or a recorded
review. It reports a gap that the evidence migration inventoried under
`reviews` until a trusted operator acknowledges it, and the retention job
skips that chain until then. See the [verification runbook](docs/runbooks/audit-verification.md#historical-gaps-awaiting-review).

Use `Qiick\Audit\Audit::retentionPolicy('projects')` to read the effective
settings for a log without querying the audit table.

Set `audit.retention.max_age_days` to apply one default age limit across
legacy unnamed rows and logs without an explicit age override. The value
must meet the general floor, and security logs inherit at least their
security floor. An explicit per-log age takes precedence.

The provider schedules the prune at `audit.prune.time` (03:00 UTC by
default) on one server without overlapping itself. Scheduled and manual
prunes and Spatie cleans use the same atomic lock in the default cache.
Set `cache.default` (usually through `CACHE_STORE`) to a cache store with shared
atomic locks, such as Redis or a database cache with the lock table migrated.
Every purge process must use the same backend and cache prefix, including
across hosts. A failover cache requires every backing store to support shared
atomic locks. Failing over between separate backends can split the lock,
even when both support shared locks. Use one shared backend for retention.
Detection of process-local and no-op locks is limited to known Laravel lock
types. For custom stores, verify that `lock()` uses the same shared backend
in every process.

An overlapping live run fails before reading the audit table.
The purge releases its lock when it finishes or throws, and when a PHP fatal
error such as the memory limit ends it. If the process is killed, or runs out of
memory again while PHP reports that error, the lock remains held until its lease
expires, 24 hours after acquisition.
Set `audit.prune.schedule` to `false` when you schedule it yourself. Deletes run
in chunks on the write connection and recheck the age and hold guards.

Each run can delete up to `audit.prune.max_rows_per_run` rows (20,000 by
default) and has a time budget of `audit.prune.max_seconds_per_run` (30
seconds by default). Age and cap passes share the budget and can reclaim
unused shares. After an incomplete live run, the shared cache records where
the next run should start so busy logs cannot keep the other passes from
running. A preview starts from the same pass, reports what the next live run
would do on unchanged data, and leaves that position untouched.

The table-cap pass waits while any per-log cap can still delete eligible
rows. A per-log cap blocked by retention floors, protected rows or legal
holds does not prevent the table cap from deleting other eligible rows.

The time budget allows one guarded batch even when the first reads take longer
than the configured time, so slow reads cannot stall every purge. After that
batch, the purge checks the budget before every statement on the activity
table, and none starts past it. Such a run ends normally with its counts and
`hasRemainingWork`, and the next run starts at the next pass. A batch deletes
rows or checks entries for expired context, and the session limits below apply to it too.

On MySQL, MariaDB and PostgreSQL, each of those statements also has short
session limits: `audit.prune.lock_timeout_seconds` (5) for a lock wait and
`audit.prune.statement_timeout_seconds` (10) for the statement. The purge
restores the previous values before any statement on another table and when it
ends. If it cannot restore them, it closes the connection. A statement that
reaches a limit fails the run with its `QueryException`, and the next run
starts at the next pass. Three cases have no session limit: a running `DELETE`
or `UPDATE` on MySQL (only its lock waits), a statement Laravel retries on a
new connection, and a purge inside a transaction of the caller. Set both
limits to `null` behind a transaction-pooling proxy such as PgBouncer.

### Context expiry

`keep_latest` can keep an entry for years. Once such an entry is older than
its maximum age and the security minimum, the purge removes the properties in
`audit.retention.context_keys` from it: by default the IP address, the user
agent, and the identifier typed at a failed sign-in or its hash. This applies
to every log. The entry itself stays. **The removal cannot be undone.** Set
`context_keys` to an empty list to turn it off.

- Only keys at the top level of `properties` are removed. The description and
  `attribute_changes` stay as they are.
- Properties that PHP cannot read as JSON, such as a key that starts with a
  null byte, are left untouched, so they keep their context.
- Entries under a legal hold are not touched until the hold ends.
- Each change sets `anonymised_at` and is recorded like an erasure, so
  `audit:verify` accepts it.
- `api_key_id` and `api_key_created_by` cannot be listed. Only an erasure
  clears them.

The expiry shares the row and time budget of the run. Every entry it reads
counts toward the row budget, also one it leaves unchanged because the key is
only nested. If the budget ends first, the next run continues behind the last
entry read.

### Purge steps of your own

`audit:prune` limits only its own statements. If your product adds a step to the
purge, or writes an entry with its result, run that work with the same limits.
Otherwise a locked table can hold your scheduler:

```php
use Qiick\Audit\Audit;

$result = Audit::prune();
Audit::withStatementLimits(fn () => activity()->event('activity_purged')->log('Activity log purged'));
```

The [session limits](#retention) apply to statements on the activity table and
to no other. The method returns what the closure returns, and a statement that
reaches a limit throws its `QueryException`. There is no time budget: bound the
number of batches in your own code. Inside a transaction of the caller the
limits do not apply.

`audit.retention.context_keys` applies to every entry. Use
`Audit::clearExpiredContext()` to remove a key from some entries only, such as
the email of an invitation:

```php
$expired = DB::table('activity_log')
    ->where('event', 'invitation_created')
    ->where('created_at', '<', now('UTC')->subDays(Audit::retentionPolicy('auth')->maxAgeDays))
    ->whereNotNull('properties->email');
$ids = (clone $expired)->orderBy('id')->limit(500)->pluck('id')->all();

$cleared = Audit::withStatementLimits(fn () => Audit::clearExpiredContext($expired, $ids, ['email']));
```

**The removal cannot be undone.** The method checks the conditions of the query
again under a row lock and returns the number of entries it changed. Only the
where conditions of the query count: joins, limits and orders are ignored. It
never changes entries under a legal hold, erasure proofs or entries younger than
`audit.security_retention_days`, whatever the query selects. The rules for keys
and the proof in the chain are those of [context expiry](#context-expiry). Keep
a batch to at most 1,000 entries.

### Purge results and tests

Products can call `Qiick\Audit\Audit::prune()` or
`Audit::prune(isDryRun: true)` to record a `RetentionPurgeResultData` with
`generalRows`, `securityRows`, `hasRemainingWork`, `unmetCaps` and
`clearedContextRows`. The
remaining-work flag can be true when the deadline stopped the run before it
could finish checking candidates. The cap list covers caps measured during
that run. The `audit:prune` and `activitylog:clean` commands also report when
the budget stopped the run.

In product tests, `CACHE_STORE=array` causes live purges and `audit:check` to
fail. Set `CACHE_STORE=file` in the test environment or set
`config(['cache.default' => 'file'])` for the affected tests. Point the file
store's cache and lock paths to a dedicated test directory, shared by any
processes testing the same purge.

Capped live purges require a fresh view of the audit database. If a
`RefreshDatabase` test wraps the audit connection in a transaction, a capped
live purge throws a `LogicException`. Use `DatabaseMigrations` or
`DatabaseTruncation` on an isolated test database to test live capped deletes
outside a transaction. Use `audit:prune --dry-run` inside `RefreshDatabase`
to assert the preview counts.

Spatie's `activitylog:clean` uses the same policy. Its requested age can
lengthen retention. A named clean applies only to its log and its log cap.
Run `audit:prune` to apply the table cap across all logs.

## Deploy check

Run `php artisan audit:check` in every deploy, after `migrate`. It exits
non-zero when the retention floors, `audit.prune.time` or retention lock
store are invalid, or when
the `activity_log` table (on the activity model's connection)
lacks a column the package writes, purges or erases by, under the configured
morph id names. Boot checks validate the model, actions, package purge time
and production logging switches. The package writes timestamps in UTC even
when the application uses a local time zone. Personal-data exports use RFC 3339
timestamps with a `Z` suffix.

For a settings page, cache the typed result of `Audit::readiness()`. It validates
retention configuration, prune time, signing configuration, the activity
table's columns, widths, generated chain partition and indexes, and acquires
and releases a short retention lock probe. It skips the stored hash format
scan, as does `audit:check --quick`. `codes` holds an
`AuditReadinessProblemEnum` for each entry of `problems`, in the same order:
branch on the code, because the text can change. An upgrade command that checks
before its migrations can ignore the codes for which `isSchemaProblem()` is
true. Use the full check at deploy time and
`audit:verify` to verify chain integrity.

## Querying

`Activity::query()->causedBy($user)`, `->forSubject($model)` and
`->forOrganisation($organisationUuid)` bind ids as strings. `forOrganisation`
never returns rows without an organisation: those are for the instance
super-admin, through an unscoped query the product guards. `causedBy`,
`forSubject` and `activitiesAsSubject()` do not filter by organisation: a
tenant page always adds `forOrganisation()`.

## Boot checks

The application does not boot when:

- `activitylog.activity_model` does not extend `Qiick\Audit\Models\Activity`,
  `activitylog.actions.log_activity` does not extend
  `Qiick\Audit\Actions\LogActivityAction` (it writes the attribution), or
  `activitylog.actions.clean_log` does not extend
  `Qiick\Audit\Actions\CleanActivityLogAction` (it applies the retention
  floors);
- in production, `activitylog.enabled` is not `true` or
  `activitylog.buffer.enabled` is not `false` (security events must not be
  turned off or lost by one env variable).

Serialised rows never carry the bigint `id`; timestamps are RFC 3339 UTC.
The security checklist maps every design risk to its tests:
[docs/security-checklist.md](./docs/security-checklist.md). Adopting the
package in a product: [UPGRADING.md](./UPGRADING.md).

## Threat model

**Assets.** The security event log every qiick product writes (who did what,
through which credential, in which organisation), and the personal data those
rows hold (names, emails, IP addresses, user agents).

**Trust boundaries.** Callers of the logging API (product code, often fed by
user input) are untrusted for attribution: the package writes the reserved
keys, the organisation and the credential itself. The product's resolvers
(`OrganisationResolverContract`, `AuditActorResolverContract`) and the erasure orchestrator are
trusted. The application's database credentials are trusted with the table.

| Threat | Control | Test |
| --- | --- | --- |
| Secrets reach the log | secret floor: built-in names and parts, `encrypted*` / `hashed` casts, `audit.sensitive_attributes`; a model can add excludes, never remove these | A1 |
| Forged attribution (`api_key_id`, `ip`, `actor_kind`, organisation) | reserved keys always carry server values; `properties.organisation_id` never sets the column | A2, A3, A4 |
| Cross-tenant reads | `forOrganisation()` excludes rows of other and of no organisation | A5 |
| Internal ids leak | `public_id` UUID v7; bigint `id` and key ids never serialised | A6 |
| Erasure misses rows or deletes evidence | one pass over causer, subject and credential rows; rows scrubbed with a constant tombstone, never deleted; idempotent | A7, A8, A14, E1–E14 |
| The log is turned off or loses events | boot fails in production with the log off or buffered | A9 |
| Log injection | stored as is; the product escapes when rendering | A10 |
| Wrong time zone or 2038 overflow | server-side UTC timestamps; `datetime` storage; RFC 3339 `Z` export | A13 |
| Retention deletes early or never | two floors in one purger used by every delete path; scheduled daily by the package; invalid floors fail before any delete | retention tests |
| Concurrent writers corrupt erasure or purge | row locks during erasure; purge deletes are idempotent and recheck the cutoff | `AnonymiserConcurrencyTest`, `PurgeConcurrencyTest` |

**Out of scope, owned by the product.**

- **Independent audit evidence.** Keep protected checkpoints or a separate
  copy of the log to check the database evidence against an independent
  record. Products that need protected security logs (ASVS 5.0 V16.4) export
  `audit.security_log_names` to separate storage. See the
  [export runbook](./docs/runbooks/security-log-export.md).
- Free text the anonymiser cannot recognise, rows written after an erasure
  run, application logs, queues, replicas and backups ("Erasure perimeter").
- Authorization of who may read the log, and escaping when it is rendered.
- Externa 1.x's backfill and dual write (A12).

**Known limits.**

- **Deleted sealed entries.** With the keyed chain (the default),
  `audit:verify` reports a deleted sealed entry whatever its log and age: it
  accepts a gap only with a retention receipt that the purge signed after it
  checked the entry's signed log name and retention inputs. A security entry
  deleted between `audit.retention_days` and `audit.security_retention_days`
  is therefore a break. With `audit.chain.keyed = false` a database writer can
  recompute every digest and receipt, so verification proves nothing against
  that writer.
- **Rollback.** A database writer who puts a chain and its rows in
  `audit_chain_evidence` back to an earlier signed state passes
  `audit:verify`, because every signature of that state is valid. The entries
  sealed after it are then missing without a break. Only evidence kept outside
  the database shows it (see "Independent audit evidence" above).
- **Entries before sealing.** An entry is protected from the moment
  `audit:seal` links it, five minutes to one hour after it was written. The
  seal signs the entry as stored, with its `created_at`. An entry that a
  database writer inserts with an old date is sealed at the end of its chain.
- **Buffered logging outside production.** An entry the database refuses
  stays in the activity buffer, and every later flush of that process fails
  with the same `AuditWriteException` until the process ends. Production
  refuses the buffer at boot, so this affects only local, test and staging
  processes that turn it on.
- **Verification memory.** `audit:verify` keeps one digest per erased entry
  in memory, about 0.65 KiB each. See the
  [verification runbook](./docs/runbooks/audit-verification.md) for the
  measured numbers and how to raise the limit.

How each standard the design names is met: [docs/standards-traceability.md](./docs/standards-traceability.md).

## Deprecation policy

This package follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (SemVer):

- **Deprecation in minor releases:** When a public API (class, method, interface, config key,
  or environment variable) is deprecated, it is marked with `@deprecated` docblocks, documented
  in `CHANGELOG.md` and `UPGRADING.md`, and triggers a runtime notice or warning where appropriate.
  The deprecated feature remains functional and supported for at least one minor release.
- **Removal in major releases only:** Deprecated APIs are never removed within the same major
  version (`0.x` or `1.x`). Breaking removals occur exclusively at the next major release
  boundary (e.g. `2.0.0`).
- **Pre-1.0 stability:** In `0.x`, breaking changes are documented in `UPGRADING.md` before
  each tagged release. The first release candidate or stable tag freezes published migrations.
  Once `1.0.0` ships, public contracts follow strict SemVer forward compatibility.

## Documentation

- [Dependency register](./docs/dependencies.md)
- [Security checklist](./docs/security-checklist.md)
- [Export the security logs to separate storage](./docs/runbooks/security-log-export.md)

## Security

Private vulnerability reporting: see [SECURITY.md](./SECURITY.md).

## License

MIT. See [LICENSE](./LICENSE).
