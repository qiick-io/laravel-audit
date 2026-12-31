# Upgrading

This guide covers the pre-release sequence and the transition to the first
release candidate. See the [changelog](./CHANGELOG.md) for all changes.

## From 1.0.0-rc.16 to 1.0.0-rc.17

The package has no new migration. The evidence migration of 1.0.0-rc.14 changed
its behaviour, and two settings changed their shape or meaning.

### Breaking: break acknowledgement requires a reason and a reviewer

`Audit::acknowledgeHistoricalBreak()` now takes a required reason and the stored
model of the reviewer, like the gap acknowledgement since 1.0.0-rc.16:

```php
// Before
Audit::acknowledgeHistoricalBreak($organisationId, $position);

// After
Audit::acknowledgeHistoricalBreak($organisationId, $position, $reason, $reviewer);
```

The call writes an audit entry with the event `historical-break-acknowledged`,
the position, the reason and the reviewer as causer in the same transaction, or
rolls back. Update product maintenance commands and runbooks that call it, and
add the event label `activity.events.historical-break-acknowledged` in every
locale.

### The evidence migration records each initialisation, and it awaits review

When the evidence migration signs existing sealed rows, it now writes a signed
initialisation record for each chain into `audit_chain_evidence` and covers it
with the chain's checkpoint, in the same transaction. It also seals one audit
entry with the event `chain-evidence-initialised` onto the chain, holding the
number of rows it signed and the position of the old head. If the head was
damaged, that entry waits unsealed until the reviewed acknowledgement of the
break; the signed record is written either way.

`audit:verify` lists every record under a new `initialisations` key of
`--json`, with its `sequence`, date and `is_acknowledged`. While one awaits
review and nothing else fails, `audit:verify` exits **2** and prints a warning.
Breaks and gaps awaiting review still exit 1. After comparing the chain with
protected backups or exports, record the review once per record:

```php
Audit::acknowledgeChainInitialisation($organisationId, $sequence, $reason, $reviewer);
```

The call requires a reason and a stored reviewer, re-signs the record and writes
a `chain-initialisation-acknowledged` audit entry in the same transaction.

- An install that upgrades from 1.0.0-rc.13 or earlier gets one record per chain
  that has sealed rows. A retry after a failed first run, for example when MySQL
  committed the schema change and the data step rolled back, also leaves one.
  Review and acknowledge them after the deploy. A product with many
  organisations can record the reviews from the report in one maintenance
  command, once the operator has compared the chains:

  ```php
  Artisan::call('audit:verify', ['--json' => true]);
  $report = json_decode(Artisan::output(), true, flags: JSON_THROW_ON_ERROR);

  foreach ($report['initialisations'] as $records) {
      foreach ($records as $record) {
          if (! $record['is_acknowledged']) {
              Audit::acknowledgeChainInitialisation($record['organisation_id'], $record['sequence'], $reason, $reviewer);
          }
      }
  }
  ```

  Acknowledge only records dated at that deploy.
- An install that already ran the migration in 1.0.0-rc.14 to 1.0.0-rc.16 gets
  none, because the migration does not run again.
- Any other record means the migration signed the chain again. Treat it as an
  incident: compare the chain with protected backups or exports, and check the
  deploy log and the `migrations` table before acknowledging it.

Update monitoring that treats every non-zero exit of `audit:verify` alike if it
should tell the two apart. Add the event labels
`activity.events.chain-evidence-initialised` and
`activity.events.chain-initialisation-acknowledged` in every locale.

### The first seal of a chain leaves a signed start record

The first `audit:seal` of a new chain writes a signed start record that the
checkpoint covers. `audit:verify --json` lists it under a new `starts` key with
its date. When the oldest entry of that first seal is more than 65 minutes old,
for example after a scheduler outage, the record is an initialisation instead:
it awaits review like one from the migration, with exit 2, until
`Audit::acknowledgeChainInitialisation()` records the review. A later seal that
signs an entry dated more than 65 minutes before the chain's first seal, such as
a backdated import, records one pending initialisation the same way. Chains that
already existed have no start record.

### The retention job waits for initialisation reviews

`audit:prune`, `activitylog:clean` and `Audit::clearExpiredContext()` leave a
chain alone while an initialisation of it awaits review, as they already do for
historical gaps and breaks, and report it as a failed chain. After an upgrade
from 1.0.0-rc.13 or earlier, the purge of each chain resumes with its
acknowledgement.

### `audit.security_log_names` extends the built-in `auth` log

The `auth` log is always a security log now. `audit.security_log_names` adds
logs to it instead of replacing it, like `audit.sensitive_attributes`. An empty
list is valid and keeps `auth` alone. A config that listed other logs without
`auth` now keeps `auth` entries for `audit.security_retention_days` too, so the
purge removes fewer rows.

### Retired chain keys can carry a valid-until date

An entry of `audit.chain.previous_keys` can now be an array with `key` and
`valid_until`, an ISO 8601 date with an explicit offset. The retired key then
verifies only entries whose signed date is not after that moment. A plain key
string keeps working and verifies without a limit. In the environment, append
the date to a `base64:` key:

```dotenv
AUDIT_CHAIN_PREVIOUS_KEYS=base64:<old key>@2026-12-31T12:00:00Z
```

Boot refuses a malformed entry or a date that does not exist, such as
`2026-02-31`. A key listed twice keeps its earliest date. Use the moment the key stopped signing, after
the last seal and receipt with that key. See the
[key rotation runbook](docs/runbooks/audit-verification.md#key-rotation). If you
published the configuration, copy the new parsing of `AUDIT_CHAIN_PREVIOUS_KEYS`.

## From 1.0.0-rc.15 to 1.0.0-rc.16

The package has no new migration and no configuration change.

### Breaking: gap acknowledgement requires a reason and a reviewer

`Audit::acknowledgeHistoricalGap()` now takes a required reason and the stored
model of the reviewer:

```php
// Before
Audit::acknowledgeHistoricalGap($organisationId, $firstPosition);

// After
Audit::acknowledgeHistoricalGap($organisationId, $firstPosition, $reason, $reviewer);
```

The call writes an audit entry with the gap, the reason and the reviewer as
causer in the same transaction, or rolls back. The entry stays in the reviewed
chain: the organisation's chain, or the instance chain for `null`. Logging
settings, a bound credential and the organisation resolver do not change it.
Update product maintenance commands and runbooks that call the method or show
it in examples.

### Historical gaps await review

Installs that purged audit rows before 1.0.0-rc.14 have gaps without retention
receipts. The evidence migration recorded them as historical gaps. The record
does not show which logs or legal holds the missing rows had, so verification
accepts such a gap only after a trusted review. `audit:verify --json` now lists
these gaps under a separate `reviews` key, apart from `breaks`. Each entry has
`organisation_id`, `first_position`, `last_position` and a
`predates_retention_floors` hint. Verification checks the rest of the chain
past them and exits 1 until they are acknowledged. The report counts gaps
covered by this inventoried evidence as `historical_gaps`, apart from the
retention `gaps`. The retention job skips these chains, including the
expired-context pass and `Audit::clearExpiredContext()`, and lists them in
`RetentionPurgeResultData::$failedChains`.

A product upgrade command can treat a report whose only findings are under
`reviews` as a completed upgrade with a pending review step. It should print
that step instead of aborting. Treat any entry under `breaks` as a failure.

To complete the review, compare each listed range with protected backups,
exports or the purge records of the earlier release. Then record one
acknowledgement per chain from trusted maintenance code:

```php
Audit::acknowledgeHistoricalGaps($organisationId, $firstPositions, $reason, $reviewer);
```

Use `null` for the instance chain. Pass the first positions, as integers, from
the report you reviewed, so a gap that appears later needs its own review.
Acknowledgements recorded earlier stay valid. Run `php artisan audit:verify --json`
again afterwards.

## From 1.0.0-rc.14 to 1.0.0-rc.15

The package has no new migration and no configuration change. Entries can now
be logged before `2026_12_27_000000_create_audit_chain_evidence_table.php` has
run, so a fresh install no longer fails when a product migration dated between
`2026_11_24` and `2026_12_27` writes activity. Products that renamed or
reordered the package migration to work around this can keep that change.

The evidence migration can now be run again after its backfill has committed,
for example when the insert into the migrations table failed. If the evidence
already exists, the migration runs the same verification as `audit:verify`
over every partition with activity or evidence. The signed historical gaps and
breaks recorded by the migration are allowed. If the verification passes, the
migration completes without changes. Otherwise it stops with “Audit chain
evidence is already initialised but does not verify against the activity
rows” followed by the findings. In that case, run `php artisan audit:verify --json`
and investigate before you migrate again.
Run every package migration and `php artisan audit:check --quick` before
serving requests, as before: sealing, holds and verification need the column
and the evidence table.

## From 1.0.0-rc.13 to 1.0.0-rc.14

### Audit maintenance

Pause seal, prune and legal-hold writes during deployment. Apply the package
migrations on the audit connection before serving requests with the new code.
Products that manage their own audit schema should invoke the package’s
`2026_12_27_000000_create_audit_chain_evidence_table.php` migration from a
product migration. It adds `retention_digest` to the activity table and
creates `audit_chain_evidence` on the same connection. Give the maintenance
roles access to that table and include it in audit backups and restores. Keep
the signing keys used by retained entries available during the migration.

The migration records checkpoints and retention signatures for existing sealed
rows while preserving their content hashes. Replace query-builder writes to
`retain_until` with `Audit::placeLegalHold($publicIds, $until)`. Pass activity
`public_id` values of sealed rows and a future date. The new method records
the date and its signature in the same transaction. Retry holds on newly
logged rows after they have been sealed.

Run `php artisan audit:check --quick`, `php artisan audit:seal` and then
`php artisan audit:verify --json`. The migration inventories gaps in existing
chains. Compare each historical gap with protected backup or export evidence.
After confirming the range, a trusted maintenance process records the review.
On rc.14 and rc.15 the call was `Audit::acknowledgeHistoricalGap($organisationId, $firstPosition)`.
From rc.16 it requires a reason and the reviewer. When you upgrade to rc.16 or
later, follow the [current acknowledgement steps](#from-100-rc15-to-100-rc16). Use
`null` for the instance chain and the first missing seal position from the
inventoried range. Verification treats a signed acknowledgement as one gap and
continues checking the remaining entries. Rows that fail the migration’s seal
check stay in place as historical breaks for investigation. The retention job
reports those partitions and continues with healthy ones. After preserving and
reviewing the damaged evidence, trusted maintenance code can call
`Audit::acknowledgeHistoricalBreak($organisationId, $position)` for each recorded
break. This lets sealing resume. At a damaged tail, the acknowledgement supplies
a fresh checkpoint anchor. Verification reports each signed acknowledgement
and skips the damaged row itself. The retention job leaves that row in the audit
table for investigation, even after its normal retention period ends.

`Audit::prune()` reports skipped partitions in `RetentionPurgeResultData::$failedChains`.
`audit:prune` and `activitylog:clean` print those partitions and return exit code
`1` after processing healthy partitions. Use the reported deletion and context
counts when handling a partial result. Audit statement limits also cover the
evidence table.

### Credential redaction

The audit log redacts more credential property names across JSON value types.
Callers that log statistics next to credentials should use explicit metadata
names such as `token_count` for numbers and `token_present` for flags.

## From 1.0.0-rc.12 to 1.0.0-rc.13

The package has no new migration and no configuration change. What a product
passes to an erasure changes, so check these points before you upgrade:

- **Your erasure orchestrator** passes only verified email addresses and IP
  addresses the system recorded: see
  [Pass only verified identifiers](#pass-only-verified-identifiers).
- **An adapter copied from the erasure reference, or written after it,** must
  change too, because the upgrade does not reach your own code: see
  [Updating a copied audit erasure adapter](#updating-a-copied-audit-erasure-adapter).
- **More code names are redacted, also as numbers:** see
  [More code names are redacted](#more-code-names-are-redacted).

### Pass only verified identifiers

The signature of `AuditEraser::erase()` is unchanged. In `identifiers`, pass:

- the email addresses of the account that your product has verified, not an
  address that is still waiting for confirmation;
- the IP addresses your system recorded for the person, one plain IPv4 or IPv6
  address per entry, without a port or a network prefix.

Collect both before you delete the account data, and leave out what you do not
have: an empty list is valid. The package checks only the format. Your product
checks where the values come from.

Remove names, usernames and phone numbers from the list. The package ignores any
other non-empty string without an error, so an orchestrator that still passes
them keeps running, but they are no longer replaced in free text. Names and
usernames are erased where they stand under a personal key. If your product logs
them under a key of its own, add that key to `audit.personal_keys`. State on your
privacy page that a name written in free text can remain, and update tests that
expect it to disappear from a description.

If you bind your own `AuditAnonymiserContract`, follow the same rules: select
rows by their stored links to the person, and match free text by whole tokens.

### Updating a copied audit erasure adapter

Update any product adapter copied from the previous erasure reference.
Delete text-based row selectors and free-text replacements for names,
usernames, phone numbers and other values outside the supported identifiers.
Select rows by their stored links to the person within the requested
organisation scope. A null organisation covers the person's linked rows
across organisations.

Pass only verified email addresses and recorded IP literals in `identifiers`.
Pass the person's public UUIDs through the existing public ID arguments.
For `ErasureSubjectData` passed directly to `anonymise()`, move public UUIDs
from `identifiers` to its optional `publicIds` argument: a UUID in `identifiers`
is ignored, and a value in `publicIds` that is not a UUID throws an
`InvalidArgumentException`. Keep structured name and username scrubbing in
built-in personal fields and `audit.personal_keys`. The
[current reference examples](./README.md#erasure-gdpr) show the updated
integration.

### More code names are redacted

New audit entries redact `totp`, `two_factor_code`, `recovery_code` and
`recovery_codes` as exact names, including numeric values and attributes cast
as integers. A flag named exactly `totp` is also redacted. Name it `totp_enabled`
to keep it readable. Boolean `two_factor_enabled` and numeric
`recovery_codes_count` values stay readable. This applies to newly written entries.

## From 1.0.0-rc.11 to 1.0.0-rc.12

The package has no new migration and no configuration change. Check these points
before you upgrade:

- **More names are redacted by default, and no setting turns this off.** Search
  your logged fields first: see [More names are redacted](#more-names-are-redacted).
- Erasures by an earlier release can have left personal data in two cases:
  [people who had an API key](#repeat-batched-erasures-of-people-who-had-an-api-key),
  when you erase in batches, and
  [entries that PHP cannot decode](#find-erased-entries-that-php-cannot-decode).

`$activity->increment()` and `decrement()` on a stored entry now throw a
`LogicException`, and `Audit::recordErasure()` throws an
`InvalidArgumentException` for a value that is not a UUID. An erasure that cannot
read a stored JSON column now stops with a `RuntimeException` and is rolled back.
Before, it recorded the entry as erased and left the column as it was.

**After large entries stopped a run.** `audit:seal` continues by itself with the
next run. If `audit:prune` reported a fatal memory error on the old release and
now answers "An audit purge is already running", its lock ends 24 hours after
that run started.

### Repeat batched erasures of people who had an API key

With `ActivityAnonymiser::anonymiseBatch()` in rc.10 and rc.11, the UUID of the
person's API key stayed in the `api_key_id` column and property of an entry,
unless your product passed it among the identifiers too, as `AuditEraser::erase()`
does. Run the batches again from `$afterId` 0 with the same `$publicIds`: entries
that still hold a UUID are scrubbed and proved again, the others are left as they
are. `audit:verify` does not report this. From this release a batch scrubs the
`$publicIds` itself, so you can remove them from the identifiers.

If your product deleted the key and no longer knows its UUID, read it from the
entries: the `api_key_id` column of the entries the person caused still holds
it. Pass only the UUIDs of keys that belonged to this person.

### Find erased entries that PHP cannot decode

This is rare. PHP cannot decode stored JSON with a key that starts with `\u0000`,
half of a surrogate pair such as `\ud800`, or more than 512 levels. When such a
column also held a string of about 10 kB or more, an erasure in any earlier
release left the column as it was and still marked the entry as erased. This
lists the erased entries with such a column, long strings or not:

```php
use Illuminate\Support\Facades\DB;

DB::table('activity_log')
    ->whereNotNull('anonymised_at')
    ->select(['id', 'properties', 'attribute_changes'])
    ->lazyById(100)
    ->filter(function (object $entry): bool {
        foreach ([$entry->properties, $entry->attribute_changes] as $json) {
            json_decode($json ?? 'null');

            if (json_last_error() !== JSON_ERROR_NONE) {
                return true;
            }
        }

        return false;
    })
    ->each(fn (object $entry) => dump($entry->id));
```

If it lists an entry of a person you erased, repeat that erasure on this release
with the same identifiers. The list can also name entries that only lost their
expired context in `audit:prune`: they need nothing. The erasure scrubs and proves the entry again, and leaves the entries
that are already clean as they are.

### More names are redacted

Entries already stored do not change: a secret that one of them holds in clear
text stays until the retention purge deletes the entry, so replace a key that was
logged.

The floor matches a name after it removes `_`, `-`, `.` and whitespace and
lowers the case, so `accessKey`, `access-key` and `access_key` are one name.

- **Always redacted, whatever the value or the cast,** when the whole name is
  one of: `passcode`, `otp_code`, `totp_code`, `verification_code`,
  `security_code`, `backup_code`, `backup_codes`, `mfa_code`, `2fa_code`,
  `login_code`, `sms_code`, `one_time_code`, `card_number`, `card_cvc`,
  `card_cvv`, `cvv2`, `cvc`, `salt`, `decryption_key`, `webhook_signing_key`.
  `verification_code => 123456` and a `card_number` cast as an integer are
  stored as `[redacted]`.
- **Redacted when the name contains one of these parts:** the names above
  except `cvc`, `salt` and `login_code`, and `totp`, `encryption_key`, `access_key`,
  `license_key` (or `licence_key`), `ssh_key`, `hmac_key`, `code_verifier`,
  `client_assertion`. So `email_verification_code` and `stripe_access_key`
  are redacted too. As for the other built-in parts, a part alone keeps the
  value when the name ends in `_at` or `_on`, when the model casts it as a
  date, a boolean or an integer, and for a boolean or a number in
  `properties`: `totp_enabled`, `backup_codes_count` and
  `email_verification_code => 123456` stay readable. Give a numeric code one
  of the exact names above, or add its name to `audit.sensitive_attributes`.

Because separators are removed first, a part also matches across two words.
`totp` matches `tot_price`, `tot_paid` and `tot_pages`, and `passcode` matches
`bypass_code` and `compass_code`: a text value under such a name is now
`[redacted]`. `code`, `key`, `key_id` and `pin_code` are logged as before.

No setting takes a built-in name off the floor. If your product logs one of
these fields on purpose, for example the public id of an access key as
`access_key_id` or a total as `tot_price`, log it under a name the floor does
not match (`key_id`, `total_price`). Search your models that use
`LogsActivityTrait` and your `withProperties()` calls for these names before
you upgrade. The floor also applies to the keys of `laravel-settings` changes in
the log.

## From 1.0.0-rc.10 to 1.0.0-rc.11

The package has no new migration. Check these points before you upgrade:

- **Laravel 12 needs `illuminate/database` 12.10 or newer.** In an application
  that is `laravel/framework` 12.10 or newer. Composer refuses rc.11 on an
  older version. Laravel 13 is unchanged.
- A product that loads its own table may need a migration that blocks writes:
  see [Widen `description` in your own table](#widen-description-in-your-own-table).
- Entries that closed an erasure before rc.11 keep the data they hold until you
  clean them: see [Clean erasure entries stored before rc.11](#clean-erasure-entries-stored-before-rc11).

Entries with the event `erasure_completed` or `erasure.completed`
no longer store a causer, IP address, user agent, actor kind, principals,
credential or request id, whether you write them with `activity()->log()`,
`Activity::create()` or `save()`. If your product closes an erasure with
another event name, rename it to one of these two.

On a table whose `organisation_id` is NOT NULL, `audit:prune`, a full erasure
and `Audit::recordErasure()` now write one proof per organisation, in the chain
of the changed entries. Since rc.8 the prune failed there as soon as it had
expired context to clear (error 1048 on MySQL and MariaDB). Nothing changes on
the package's own table, where the column is nullable.

After a deadlock or a lock wait timeout on the insert of an entry,
`DB::transaction()` with `attempts` now runs its callback again. Before, the
whole change failed at once. Keep effects outside the database, such as mail
and HTTP calls, out of that callback or dispatch them after the commit.

### Widen `description` in your own table

This applies only on MySQL and MariaDB, when your product loads its own table
(`audit.migrations.load` = false) and `audit:check` reports a narrow
`description`. Call the package migration from a new migration of your own. It
keeps the collation, nullability and comment of the column, and leaves a column
that is already `MEDIUMTEXT` or `LONGTEXT` as it is.

```php
public function up(): void
{
    (require base_path('vendor/qiick/laravel-audit/database/migrations/2026_12_23_000000_widen_activity_log_description.php'))->up();
}
```

**It copies the whole table, and every write to `activity_log` waits until the
copy ends.** Requests and jobs that log an event wait with it. Externa measured
85 seconds on MySQL with 1.9 million entries. Try it on a copy of your data
first, and run it in a quiet period.

### Clean erasure entries stored before rc.11

The upgrade does not change stored entries. An entry that rc.10, or
`activity()->log()` in any earlier release, stored for a self-service erasure
can still hold the person's IP address and user agent. Run this once, for
example in a console command, after all servers and workers run rc.11:

```php
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;
use Qiick\Audit\Audit;

DB::table('activity_log')
    ->whereIn('event', ['erasure_completed', 'erasure.completed'])
    ->where(fn ($holds) => $holds->whereNull('retain_until')->orWhere('retain_until', '<=', now('UTC')))
    ->chunkById(500, function (Collection $entries): void {
        DB::transaction(function () use ($entries): void {
            $cleanedPublicIds = [];

            foreach ($entries as $entry) {
                $properties = json_decode($entry->properties ?? '{}', flags: JSON_THROW_ON_ERROR);

                if (! isset($properties->ip) && ! isset($properties->user_agent)) {
                    continue;
                }

                unset($properties->ip, $properties->user_agent);
                DB::table('activity_log')->where('id', $entry->id)->update(['properties' => json_encode($properties, JSON_THROW_ON_ERROR)]);
                $cleanedPublicIds[] = $entry->public_id;
            }

            Audit::recordErasure($cleanedPublicIds);
        });
    });
```

- **This cannot be undone.** It also cleans the entries of erasures that an
  administrator ran. Narrow the query first if you must keep those.
- Add the event name your product used, if it was another one.
- It skips entries under a legal hold. Run it again when the hold ends; entries
  that are already clean are not changed.
- It leaves the causer, principals, credential and request id. If an entry still
  names the erased person there, clear those values in the same `update()`, and
  make sure the `continue` above does not skip that entry.
- `Audit::recordErasure()` stores the proof of the change. Without it,
  `audit:verify` reports the entries as tampered with. Run `audit:verify` at the end.
- Backups made before the cleaning still hold the data.

## From 1.0.0-rc.9 to 1.0.0-rc.10

If you upgrade from rc.9 directly to rc.11, the paragraph below about
`ErasureOrchestratorService::close()` no longer applies.

This release has a migration and changes behaviour. Read all of this section.

Run the package migrations. MySQL and MariaDB widen `activity_log.description`
from `TEXT` to `MEDIUMTEXT`. This copies the whole table and blocks writes to
`activity_log` until it ends, so every request or job that logs an event waits.
Run it in a quiet period when the table is large. A product that loads its own table
(`audit.migrations.load` = false) must run the same `ALTER` itself, repeating
its own collation, nullability and comment, which `MODIFY` otherwise resets.
A `MEDIUMTEXT` or `LONGTEXT` column is left as it is.
`audit:check` fails on MySQL and MariaDB until that column is `MEDIUMTEXT`
or `LONGTEXT`.

`Activity::create()` and `saveQuietly()` now apply the same write path as
`activity()->log()`: secret floor, server attribution, current
`schema_version`, UTC timestamps and normalised `log_name`. The call stays the
same, but the stored row changes:

- It now carries `actor_kind`, the principals, the organisation and the request
  id, and inside an HTTP request also the IP address and user agent. With an API
  key or OAuth grant, the credential's owner becomes the causer. A signed-in web
  user does not: name them with `causer()->associate()` if you want that.
- Your own values for `id`, `public_id`, `created_at`, `updated_at`,
  `schema_version`, `retain_until` and `anonymised_at` are replaced or cleared.

**Review every direct insert that was plain on purpose.** Excubia's
`ErasureOrchestratorService::close()` writes "User erased" this way to leave out
the causer, IP address and user agent. When the erasure runs inside the request
that asked for it, the row now records that request's IP address and user agent;
if people delete their own account, that is their data, written after the
erasure. Run such a step in a console command or on a queue worker, which has no
request to record. The `sync` queue driver still runs inside the request.

**Change your export code before taking this release.**

- `AuditExporter::export()` returns `rows` as a `LazyCollection`, not an array.
  Iterate it and write one row at a time. `json_encode()` and `->all()` still
  work, but they hold the whole export in memory: 50,000 entries can exceed 128 MB.
- `ownedRowsForExport()` on the anonymiser now returns a generator, not an
  array. `array_column()`, `count()`, an `array` type or an index on its result
  fails: iterate it once, or wrap it in `iterator_to_array($rows, false)`. An
  anonymiser of your own may keep returning an array, but code that decorates
  the package's must accept an `iterable`.
- Both read their rows when you iterate them, not when you call the method.
  Consume or store the export **before** you erase the person: rows read after
  the erasure are already anonymised or gone. A failed read also throws during
  the iteration, so keep that inside your `try` block.

An empty entry in `audit.sensitive_parts` or `audit.sensitive_attributes`,
and a tombstone that looks like an email address or a phone number, now fail
boot and `audit:check`. `AuditActorData` refuses an `apiKeyPrefix` longer
than 32 characters and trims `apiKeyCreatedBy` before the internal-id check.

### Public erasure methods

If your product uses these internal classes and methods, switch to the public
ones. They stop being safe to use at 1.0.0, because an internal name can change
in any release.

| Internal | Public |
| --- | --- |
| private methods of `ActivityAnonymiser` through a bound closure | `ActivityAnonymiser::anonymiseBatch($subject, $publicIds, $afterId, $limit)` |
| `ActivityAnonymiser::rowOwnership(...) !== null` | `ActivityAnonymiser::concernsPerson($row, $subject, $publicIds)` |
| `ActivityChainService::recordErasure($connection, $table, $config, $publicIds)` | `Audit::recordErasure($publicIds)` |
| `AuditConfigService::erasureTombstone(config())` | `Audit::erasureTombstone()` |
| `AuditCommitService::afterCommit($connection, $dispatch)` | `$connection->afterCommit($dispatch)` of Laravel |

Two differences to check:

- `Audit::recordErasure()` also sets `anonymised_at` and deletes the personal
  salt. It refuses to run outside a transaction, and refuses entries under a
  legal hold.
- With an empty list of UUIDs, `concernsPerson()` matches only the refs of the
  subject. `rowOwnership()` matched every entry then.

[Erasing in batches](README.md#erasing-in-batches)

## From 1.0.0-rc.8 to 1.0.0-rc.9

No migration and no change of behaviour. If your product uses these internal
classes, switch to the public methods. Internal classes can change in any
release.

| Internal | Public |
| --- | --- |
| `new RetentionStatementLimitService(...)->run($work)` | `Audit::withStatementLimits($work)` |
| `new ClearExpiredContextAction($config, $keys)->execute($expired, $ids)` | `Audit::clearExpiredContext($expired, $ids, $keys)` |

`Audit::clearExpiredContext()` also refuses entries under a legal hold, erasure
proofs and entries younger than `audit.security_retention_days`, even when your
query selects them. [Purge steps of your own](README.md#purge-steps-of-your-own)

## From 1.0.0-rc.7 to 1.0.0-rc.8

No migration is needed. Existing published configs inherit the new settings.

### Context expiry is irreversible: decide before upgrading

**The first purge after the upgrade permanently removes data from old entries.
Only a database backup can bring it back.** The purge runs daily at 03:00 UTC
by default.

`keep_latest` can keep an entry for years. Once such an entry is older than
its maximum age and `audit.security_retention_days`, the purge now removes the
properties `ip`, `ip_address`, `user_agent`, `identifier` and
`identifier_hash` from it, in every log. The entry stays, and entries under a
legal hold are not touched.

To turn the expiry off, set an empty list in `config/audit.php` in the same
deployment that installs rc.8, so that it is active before the first purge.
Do not deploy it earlier: rc.7 refuses to boot with this key.

```php
'retention' => [
    // ...
    'context_keys' => [],
],
```

If the expiry stays on:

- If one of the default names means something else in your entries, remove it
  from the list. `identifier` in particular applies to every log.
- If your product stores typed identifiers under other property names, add
  them. Your list replaces the default, so name every key.
- Check the effect without changing anything: with the scheduled purge off
  (`audit.prune.schedule = false`), deploy, then run
  `php artisan audit:prune --dry-run`. It prints how many entries one run
  would change. Turn the schedule on again afterwards.

Each run writes `audit` / `anonymised` proof records for the changed entries,
so `audit:verify` keeps passing. Every entry the expiry reads
counts toward `audit.prune.max_rows_per_run`.

### Purge limits

**Purge statements have time limits.** On MySQL, MariaDB and PostgreSQL, a
purge statement on the activity table now waits at most 5 seconds for a lock
and runs for at most 10. A statement that reaches a limit fails the run with
its `QueryException`. Deleted rows stay deleted, and the next run starts at
the next pass. If a large table needs longer reads, raise
`audit.prune.statement_timeout_seconds`. Set both limits to `null` behind a
transaction-pooling proxy such as PgBouncer, where session settings can reach
other clients.

**The time budget is checked more often.** A run still completes one batch when
its first reads used up the budget. After that, no statement on the activity
table starts past `audit.prune.max_seconds_per_run`.

### Products with their own copies

Products with their own copies of these limits, or of the context expiry, can
remove them. Until then both work together. Replace any match on the text
of a readiness problem with its code:

```php
$readiness = Audit::readiness();
$blockingCodes = array_filter(
    $readiness->codes,
    fn (AuditReadinessProblemEnum $code): bool => ! $code->isSchemaProblem(),
);
```

## From 1.0.0-rc.6 to 1.0.0-rc.7

Set `audit.retention.max_age_days` for one default age limit across unnamed
entries and logs without an explicit override. A missing or null value
preserves the previous default of using the applicable retention floor.

The default daily schedule runs once at 03:00 UTC and can remove at most
20,000 rows per day. Each run also has a 30-second budget, with one guarded
candidate batch allowed even if setup consumed that time. Age and cap
passes share the budget and rotate after incomplete runs. Tune
`audit.prune.max_rows_per_run` and `audit.prune.max_seconds_per_run` for the
deployment. Additional manual purges have their own run budgets.

The table cap waits for per-log cap deletions that can still proceed. If a
capped log receives as many rows eligible for pruning per run as the whole
run budget, the table cap can keep waiting. Age limits still apply, and the
prune reports unmet caps it can measure.

Products can record the typed result of `Audit::prune()` and cache
`Audit::readiness()` for settings pages. Keep the full `audit:check` in
deployments.

## From 1.0.0-rc.5 to 1.0.0-rc.6

The retention policy adds no migration. Existing published configs inherit
`audit.retention.keep_latest = 10000` and have no row caps by default.
Set `audit.retention.keep_latest = 0` to keep age-only pruning, or set it
per log under `audit.retention.logs`. Add opt-in row caps and longer per-log
age limits as needed. [Retention settings](README.md#retention)

Live retention purges, including age-only daily prunes and Spatie cleans,
now require a cache store with shared atomic locks. This rules out the
`null` and `array` stores, including Laravel's stock `failover` store with
`['database', 'array']` because its array fallback holds locks only within
one process. Set `cache.default` to a shared lock store, such as
`CACHE_STORE=database` with the cache lock table migrated or
`CACHE_STORE=redis` on a shared Redis backend. Use the same backend and
cache prefix on every host that can run a purge.

While a live purge holds the lock, a second live `audit:prune` or
`activitylog:clean` run fails before reading the audit table. A capped live
purge throws a `LogicException` if the audit database connection is already
in a transaction.

In product tests, `CACHE_STORE=array` causes every live purge and
`audit:check` to fail. Set `CACHE_STORE=file` in the test environment or set
`cache.default` to `file` for the affected tests. Use a dedicated test
directory for the cache and lock files. Dry runs can still use the array
store. [Retention testing](README.md#retention)

Set `audit.security_retention_days` to at least 730 if an older config
explicitly uses a shorter value. The security minimum also needs to cover
the configured general minimum. Run `php artisan audit:check` and
`php artisan audit:prune --dry-run` before the next scheduled prune. The
dry run reports expected deletions and any remaining cap excess.

## From 1.0.0-rc.4 to 1.0.0-rc.5

Review the published configuration before updating. These values now stop
application boot, including when a configured audit setting is unused.

- A blank `AUDIT_CHAIN_KEY=` is invalid. For Laravel-key mode, unset the
  variable. For dedicated-key mode, supply the existing 32-byte dedicated key.
- In keyed mode without a dedicated key, a configured `APP_KEY` must supply
  16 or 32 bytes after decoding a `base64:` prefix. Keep the existing valid
  key or follow the [key rotation runbook](docs/runbooks/audit-verification.md).
- `audit.chain.previous_keys` must be a list of 32-byte dedicated keys. Use
  an empty list when there are no previous dedicated keys.
- `audit.personal_keys` must be a list of strings, such as `['email']`.
- `audit.erasure_tombstone` must be a non-blank string, such as `'erased'`.
- `audit.prune.time` must be a 24-hour `HH:MM` value, such as `03:00`.
- `audit.columns.subject_id` and `audit.columns.causer_id` must name columns.

Run `composer update qiick/laravel-audit`, then `php artisan audit:check`.
This update uses the existing schema and preserves existing chains.

Cached or queued payloads containing audit models serialised by rc.4 or
earlier may still hold the personal salt. After upgrading, clear affected
cache entries and purge affected queue payloads. Requeue work from the
source records where needed.

## From 1.0.0-rc.3 to 1.0.0-rc.4

Run `composer update qiick/laravel-audit`. The package ships no new
migration.

Audit writes reject non-null subject or causer IDs outside 1–64 characters
with `Qiick\Audit\Exceptions\InvalidMorphIdException`. The same limit applies
to renamed morph columns. Correct unsupported keys at the source. When a
write fails in the database, catch
`Qiick\Audit\Exceptions\AuditWriteException`. Its `context()` and Laravel's
exception log include `sql_state` and `driver_error_code` when available.
The exception omits SQL, bindings, the driver's message and the original
exception.

Validate published configuration before deployment. Retention and sensitive
attribute settings are now checked at application boot. Use positive integers
for the retention days and `audit.user_agent_max_length`, a boolean for
`audit.chain.keyed`, and lists of strings for `audit.sensitive_attributes`
and `audit.sensitive_parts`.

Organisation-scoped erasures now write proof rows in the organisation's chain.
Verification checks the organisation in the proof against the proof row and
the linked evidence. Historical instance proofs remain readable.

Export now fails with `Qiick\Audit\Exceptions\AuditExportException` on an
invalid or missing stored `schema_version`. Catch it to handle an invalid row
format. Version `0` remains the explicit legacy format. Correct invalid
versions from the source record before retrying an export.

## From 1.0.0-rc.2 to 1.0.0-rc.3

Run `composer update qiick/laravel-audit`, then `php artisan audit:check`.
The package ships no new migration or config key.

Audit relation existence and count queries such as `whereHas()` and
`withCount()` now compare the parent key as text. `audit:check` rejects
integer-backed subject and causer ID columns. If the check reports a custom
morph ID column, back up the audit table and use an application-owned migration
to convert the column to a string of at least 64 characters. Preserve existing
IDs and indexes, then rerun the check. The shipped schema already uses string
columns.

## From 1.0.0-rc.1 to 1.0.0-rc.2

Run `composer update qiick/laravel-audit`. There is no config or schema
change, and `audit:check` needs no new step.

**Export row shape.** `AuditExporter::export()` now guarantees that every cell
of a row is a scalar or `null`. A plain column that a product's
`AuditAnonymiserContract::ownedRowsForExport()` returns as an array or object
is exported as `null` instead of passed through; the default anonymiser already
returned scalars, so its output is unchanged. If the product's anonymiser
returns nested values for a column, flatten them to a scalar there before
upgrading, or read them from the product's own store. The row keys and the
`basis` value are unchanged.

## From 0.1.0-beta.2 to 1.0.0-rc.1

The RC folds schema changes into the original create migration. Laravel
records migration file names, so `php artisan migrate` will skip a create
migration that ran on a beta. The following reset is only for a database
whose entire contents are disposable.

1. Verify the application's configured connection and database. Confirm that
   every table on that connection is disposable.
2. Install `qiick/laravel-audit:1.0.0-rc.1`, apply the configuration changes
   below, and run `php artisan migrate:fresh --seed`. This drops **every**
   table on the selected connection.
3. Run `php artisan audit:check` before serving traffic. It checks the live
   columns, widths and indexes and verifies the format of stored hashes.

Keep any beta store that contains records you need. The beta reset does not
provide an in-place upgrade for that store. For a table the product owns,
follow the [adopted-table instructions](#adopted-tables-externa-1x).

### Transition to keyed audit chains

The package now signs new chains and erasure proofs with HMAC by default.
The existing hash columns have room for the format, so this change adds no
migration. Existing unkeyed sealed rows do not pass keyed verification.
Reset a disposable beta database using the steps above before deploying
keyed mode. UUID-only beta erasure records cannot verify the retained data on
erased rows. New evidence includes a digest per scrubbed row, as explained in
the [pre-RC erasure decision](docs/decisions/2026-12-13-erasure-request-context-and-chain-evidence.md).
Preserve any populated audit store that must be retained and plan its
transition separately. Avoid re-sealing historical evidence in place or
signing existing erased rows as if the digest had been captured at erasure.
If you supply a replacement anonymiser, stamp `anonymised_at` on every row
the run scrubs. The package eraser records a proof even if an earlier run
already removed the row's salt.

Before the first seal, configure the signing key and run `audit:check`.
The [verification runbook](docs/runbooks/audit-verification.md#key-rotation)
explains how to keep evidence verifiable when keys rotate.
If you published the beta configuration, copy the new parsing of
`AUDIT_CHAIN_PREVIOUS_KEYS` so a blank value resolves to an empty list.

### Schema changes in the release candidate

The `create_` migration changed in place. The [reference schema](docs/reference-schema.md)
records all columns and indexes. This includes 255-character tagged hashes,
64-character salt capacity, unique positions within a chain, indexed
ownership UUIDs, and an erasure marker. Fresh package writes use schema
version 2. Run the beta reset above for a disposable database.

Use the activity `public_id` in links and route parameters. The package uses
it for implicit route binding. The package migration names the morph indexes
`activity_log_subject` and `activity_log_causer`. Composer declares `ext-intl`,
`ext-mbstring` and `composer-runtime-api` explicitly.

Erasure now keeps the IP address and user agent on rows caused by another
actor. A row without a causer can still carry the erased person's context,
so erasure continues to scrub it. These rules apply to future erasure runs.
See the [ownership decision](docs/decisions/2026-12-13-erasure-request-context-and-chain-evidence.md).

The logging action supplies `created_at` and `updated_at` in UTC. Remove
`createdAt()` and timestamp overrides from package logging calls. Existing
products may continue to use UTC or configure a local application time zone.
Listeners for `ActivityAnonymisedEvent` receive its `rows` count and should
remove any reads of the previous beta `$refs` property.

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

For a table the product owns (`audit.migrations.load` false), add the
columns and indexes in the [reference schema](docs/reference-schema.md)
through the product’s own additive migration. Keep historical rows in their
original `schema_version` 0 or 1. Confirm that the generated `chain_partition`
works with the product’s schema and that configured morph column names will
remain stable after sealing. Run `php artisan audit:check` before sending
writes to the adopted table.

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
  Run `audit:verify --json` from monitoring. It exits non-zero on a chain
  break and warns about unsealed rows older than 65 minutes. The
  newest five to 65 minutes of rows are not yet sealed.
- Erasure adds one `audit` / `anonymised` row per 1,000 scrubbed rows to the
  instance chain. These records survive pruning and carry public audit row
  IDs with their post-scrub digests.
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

Beta.2 added nullable `trace_id`, `content_hash`, `previous_hash` and
`batch_uuid` columns to the original `activity_log` migration. To upgrade
straight to the RC, follow the [RC upgrade guide](#from-010-beta2-to-100-rc1).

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

## After the RC

Starting with `1.0.0-rc.1`, published migrations are immutable. Use new,
additive migrations and safe backfills for later schema changes. Test the
upgrade from a populated database of the previous release on SQLite, MySQL,
MariaDB and PostgreSQL. Verify that every existing row and its stored evidence
survives and that the previous release can still read and write during the
upgrade.

## Adopting the package in a product (pre-release products)

For excubia-app, signaculum-core and instituta-core. externa
1.x adopts the table through its own additive migrations once the package is
`1.0.0` and sets `audit.migrations.load` to `false`.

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
