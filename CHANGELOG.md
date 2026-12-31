# Changelog

All notable changes to **laravel-audit** (`qiick/laravel-audit`) are
documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0-rc.17] - 2026-12-31

### Added

- **Retired chain keys.** An entry of `audit.chain.previous_keys` can carry a `valid_until` date (`['key' => ..., 'valid_until' => '2026-12-31T12:00:00Z']`, or `base64:<key>@<date>` in `AUDIT_CHAIN_PREVIOUS_KEYS`). The retired key then verifies only entries whose signed date is not after it. Boot refuses a malformed entry or a date that does not exist, and a key listed twice keeps its earliest date (#174).
- **Evidence initialisations.** `audit:verify --json` lists the signed initialisation records of the evidence migration under a new `initialisations` key. While one awaits review, `audit:verify` exits 2. `Audit::acknowledgeChainInitialisation($organisationId, $sequence, $reason, $reviewer)` records the review and writes a `chain-initialisation-acknowledged` audit entry (#174).
- **Chain starts.** The first seal of a chain leaves a signed start record, listed under `starts` in `audit:verify --json`. When the oldest entry of that first seal is more than 65 minutes old, or a later seal signs an entry dated more than 65 minutes before the first seal, an initialisation record awaits review instead (#174).

### Changed

- **Breaking: required reviewer.** `Audit::acknowledgeHistoricalBreak()` now requires a reason and the stored reviewer model, and writes a `historical-break-acknowledged` audit entry in the same transaction, like the gap acknowledgement (#174).
- **Project governance.** The governance and contribution guides document maintainer responsibilities and private reporting. The code of conduct includes the full Contributor Covenant 2.1 (#167).
- **Security logs.** `audit.security_log_names` extends the built-in `auth` log instead of replacing it, like `audit.sensitive_attributes`. An empty list is valid (#174).
- **Instituta indexing.** Pin app-ui to the standards release with visible managed-file markers (app-ui #526), re-sync fleet-managed agent and check files, and replace HTML comment placeholders in `SECURITY.md` and `CODE_OF_CONDUCT.md` (#168).
- **Known limits in the threat model.** The README threat model now lists the known limits: a deleted sealed entry is reported in the keyed chain whatever its log, while the unkeyed mode proves nothing against a database writer; outside production, one entry the database refuses blocks the activity buffer of that process; and `audit:verify` keeps one digest per erased entry in memory (#171).
- **Measured verification memory.** The [verification runbook](docs/runbooks/audit-verification.md) replaces the memory estimate with measured numbers (8.7 MiB for 10,000 erased entries, 67.7 MiB for 100,000, 649 MiB for 1,000,000, on MySQL and SQLite) and the command to measure your own database (#171).
- Document every activity log `event` value this package writes, including default `qiick/laravel-settings` operations (`created`, `updated`, `cleared`), and add an architecture test that keeps the inventory and `docs/public-api.md` in sync for adopters shipping `activity.events.*` labels in every locale (#169).
- **More known limits in the threat model.** The README now says that `audit:verify` cannot see a rollback of a chain together with its evidence table, that an entry is protected only once `audit:seal` has linked it, and that `LogsActivityTrait` also logs attributes in a model's `$hidden`. The [verification runbook](docs/runbooks/audit-verification.md#key-rotation) says that rotating a key does not revoke it (#173).

### Fixed

- **Export with renamed morph columns.** With `audit.columns` pointing at other columns, `AuditExporter::export()` now reads `subject_id` and `causer_id` of a person's own entries from the configured columns. It read the columns of those names, so the export held the values of the old columns, or nothing (#172).

### Security

- **Evidence migration.** When the evidence migration signs existing sealed rows, it writes a signed initialisation record for each chain that the checkpoint covers, and seals a `chain-evidence-initialised` audit entry onto the chain, in the same transaction, so every initialisation stays visible and awaits review. The retention job leaves a chain alone while an initialisation of it awaits review. See [UPGRADING.md](UPGRADING.md#from-100-rc16-to-100-rc17) (#174).

### Upgrade notes

- Add the event labels `activity.events.chain-evidence-initialised`, `activity.events.chain-initialisation-acknowledged` and `activity.events.historical-break-acknowledged` in every locale. After an upgrade from 1.0.0-rc.13 or earlier, review and acknowledge each listed initialisation; `audit:verify` exits 2 until then (#174).

## [1.0.0-rc.16] - 2026-12-28

### Added

- **Reviewed gap acknowledgement.** `Audit::acknowledgeHistoricalGaps($organisationId, $firstPositions, $reason, $reviewer)` acknowledges the listed historical gaps of one chain in one reviewed step. It and `Audit::acknowledgeHistoricalGap()` write an audit entry with the gaps, the reason and the reviewer in the same transaction, in the reviewed chain (#163).
- **Historical gap count.** `audit:verify --json` reports gaps covered by inventoried evidence as `historical_gaps`, apart from the retention `gaps` (#163).

### Changed

- **Gaps awaiting review.** `audit:verify` reports a historical gap that the evidence migration inventoried under the new `reviews` key, with its seal positions and a `predates_retention_floors` hint, instead of a missing chain start or a broken link. Verification continues past it, so later problems in the chain are still found, and the exit code stays 1 until the gap is acknowledged (#163).
- **Breaking: required reviewer.** `Audit::acknowledgeHistoricalGap()` now requires a reason and the stored reviewer model: `acknowledgeHistoricalGap($organisationId, $firstPosition, $reason, $reviewer)` (#163).

### Fixed

- **Retention purge.** The purge skips a chain with an unacknowledged historical gap, as it already did for historical breaks, and reports it in `failedChains`. The expired-context pass and `Audit::clearExpiredContext()` leave these chains unchanged too (#163).

### Upgrade notes

- No new migration and no configuration change. Installs that purged audit rows before 1.0.0-rc.14 must review and acknowledge their historical gaps, and callers of `Audit::acknowledgeHistoricalGap()` must pass a reason and the reviewer. See [UPGRADING](./UPGRADING.md#from-100-rc15-to-100-rc16).

## [1.0.0-rc.15] - 2026-12-27

### Fixed

- **Fresh installs.** Logging no longer fails when a product migration dated before `2026_12_27_000000_create_audit_chain_evidence_table.php` writes activity. New entries leave the reserved and chain columns out of the INSERT, and the database stores them as null (#159).
- **Evidence migration.** `2026_12_27_000000_create_audit_chain_evidence_table.php` can run again after its backfill has committed. It completes when the full `audit:verify` check passes over every partition, with the migration's own signed historical gaps and breaks allowed, and otherwise stops with the verification findings (#159).

### Upgrade notes

- No new migration and no configuration change. See [UPGRADING](./UPGRADING.md#from-100-rc14-to-100-rc15).

## [1.0.0-rc.14] - 2026-12-27

### Security

- **Audit evidence and redaction.** Strengthen audit verification, retention evidence and credential redaction.

### Upgrade notes

- Apply the audit migration and update legal-hold writes before resuming scheduled maintenance. See [UPGRADING](UPGRADING.md#from-100-rc13-to-100-rc14) for the signed acknowledgement and partial purge workflows.

## [1.0.0-rc.13] - 2026-12-27

### Security

- **Audit erasure.** Free-text search keys are limited to verified email addresses, recorded IP literals and the person's public UUIDs on linked entries. Names and usernames are erased through structured personal keys.
- **Secret floor.** A `totp` that is a number, or that the model casts as an integer, is now stored as `[redacted]`. `1.0.0-rc.12` redacted it only as a string, so `withProperties(['totp' => 123456])` kept the code readable.
- **Secret floor.** `two_factor_code`, `recovery_code` and `recovery_codes` are now redacted even when passed as numbers or cast as integers. A flag named exactly `totp` is redacted too; name it `totp_enabled` to keep it readable.

### Upgrade notes

- `totp`, `two_factor_code`, `recovery_code` and `recovery_codes` are now stored as `[redacted]` also when they are numbers: see [UPGRADING](UPGRADING.md#more-code-names-are-redacted).
- Your erasure orchestrator must pass only verified email addresses and IP addresses the system recorded as `identifiers`. Other values are ignored: see [UPGRADING](UPGRADING.md#pass-only-verified-identifiers).
- Update adapters copied from the previous erasure reference. Remove text-based row selectors and name, username and phone substitutions. Pass verified emails and recorded IPs as `identifiers` and keep public UUIDs in the public ID arguments. See [UPGRADING.md](UPGRADING.md#updating-a-copied-audit-erasure-adapter).

## [1.0.0-rc.12] - 2026-12-26

### Added

- **Runbook for a protected copy of the security logs.** [Export the security logs to separate storage](docs/runbooks/security-log-export.md) describes a collector with its own database role, a store the application cannot change, and how to verify both (ASVS 5.0.0, 16.4.3) (#24).

### Changed

- **Public API.** `ActivityAnonymiser::requestContextKeys()`, `ErasureSubjectData::identifierForms()` and `CleanActivityLogAction::executeWithResult()` are marked `@internal`: only the package calls them. `docs/public-api.md` lists every `@internal` method of a public class.
- **Threat model.** The README says that `audit:verify` does not report a deleted security entry that is older than `audit.retention_days`.
- **Verification runbook.** `audit:verify` keeps about 1 kB per erased entry in memory. The runbook says when to raise PHP's memory limit.
- **Buffered logging.** The README says that an entry the database refuses blocks the buffer of its process. Production refuses the buffer.
- **Support policy.** `SECURITY.md` says how long a major version is supported. The current major version gets every fix. The previous one gets security fixes for 6 months after the next one ships, and never past the end of security support of the newest Laravel version it supports. New Laravel versions are added in minor releases.

### Fixed

- **Erasure of long values.** The address pattern of the anonymiser started again after every dot, so erasing an entry with a long value of dotted words (100 kB and more) took seconds to minutes inside the erasure transaction. It now reads each value once. The addresses it matches are the same.
- **Erasure of stored JSON that PHP cannot decode.** When such a column held a string of about 10 kB or more, the pattern that reads one string failed and the column kept every string as it was, while the entry was recorded as erased. Strings of any length are now read. If a pattern still cannot read a column, the erasure stops with a `RuntimeException` and is rolled back.
- **Long scans on MySQL and MariaDB.** Since the size-bounded pages, an erasure or export read every remaining matching entry again for each 1,000 entries, so the time grew with the square of the history: 400,000 entries took 38 seconds for the keys alone. The keys of 50 pages are now read at a time, which takes 1 second.
- **Large entries.** A few hundred entries of 1 MB made `audit:seal`, `audit:verify`, `audit:prune` and `AuditExporter::export()` exceed PHP's memory limit, so sealing and retention stopped. They now read at most 1,000 entries or 8 MiB at a time, as the erasure does. A single larger entry is still read as a whole.
- **MySQL sort memory.** On MySQL, one entry larger than the sort buffer (256 KiB by default) could stop context expiry in `audit:prune`, `AuditEraser::erase()`, `ActivityAnonymiser::anonymiseBatch()` and the export with error 1038, "Out of sort memory".
- **Purge lock.** `audit:prune` also releases its lock when a PHP fatal error, such as the memory limit, ends the run. The lock stayed for 24 hours.
- **Retried writes.** `AuditWriteException` takes only the driver's own message for a deadlock. A description that said "deadlock detected" made `DB::transaction()` run its callback again for any failed write.
- **`Audit::recordErasure()`** refuses a value that is not a UUID with an `InvalidArgumentException` on every engine. PostgreSQL threw a `QueryException` that held the value.
- **Stored entries.** The model also refuses `increment()` and `decrement()` on an entry.

### Security

- **Batched erasure.** `ActivityAnonymiser::anonymiseBatch()` left the UUID of the person's API key in their entries when the product followed the README. It now scrubs the public ids it is given, as `AuditEraser::erase()` does.
- **Secret floor.** More names are redacted by default. One-time codes: `passcode`, `totp`, `otp_code`, `verification_code`, `security_code`, `backup_code`, `mfa_code`, `2fa_code`, `login_code`, `sms_code`, `one_time_code`. Keys: `encryption_key`, `decryption_key`, `access_key`, `license_key`, `licence_key`, `ssh_key`, `hmac_key`, `webhook_signing_key`, and `code_verifier`, `client_assertion`, `salt`. Card data: `card_number`, `card_cvc`, `card_cvv`, `cvv2`, `cvc`. A model that logged such an attribute stored its value in clear text unless the cast or `audit.sensitive_parts` covered it. The codes and card names are also redacted when the value is a number.

### Upgrade notes

- Repeat the batched erasures of people who had an API key: see [UPGRADING](UPGRADING.md#repeat-batched-erasures-of-people-who-had-an-api-key).
- If your product deleted the API key of an erased person, [UPGRADING](UPGRADING.md#repeat-batched-erasures-of-people-who-had-an-api-key) says where to find its UUID.
- An erasure by an earlier release can have left personal data in an entry whose stored JSON PHP cannot decode. This is rare: [UPGRADING](UPGRADING.md#find-erased-entries-that-php-cannot-decode) lists such entries.
- The values of the names added to the secret floor are now stored as `[redacted]`, also under names that only contain one of them (`totp` matches `tot_price`), and no setting takes a built-in name off the floor: see [UPGRADING](UPGRADING.md#more-names-are-redacted).

## [1.0.0-rc.11] - 2026-12-25

### Changed

- The package needs `illuminate/database` 12.10 or newer on Laravel 12. That release added the rollback callbacks the activity buffer uses.

### Fixed

- **Activity buffer and rollbacks.** With `activitylog.buffer.enabled`, which production refuses, an entry logged in a transaction that rolled back stayed in the buffer. It was written although the change was undone, and twice when the transaction was tried again. An entry now rolls back with its transaction. An older entry that was flushed in that transaction is written by the next flush.
- **Deadlock on the activity log.** `DB::transaction()` with `attempts` tries again when the deadlock or lock wait timeout happens on the insert of an activity entry. `AuditWriteException` hid it from Laravel, so the whole change failed. The exception still leaves out SQL, bindings and the driver's message.
- **Proofs on a NOT NULL organisation.** On a table whose `organisation_id` is NOT NULL, `audit:prune`, a full erasure and `Audit::recordErasure()` write their proof in the chain of the entries' own organisation. Since 1.0.0-rc.8, `audit:prune` failed there once it had expired context to clear.
- **`audit:check` advice.** For a `description` narrower than `MEDIUMTEXT`, the command names the package migration to run, also for products that load their own table. It suggested recreating the database.

### Security

- **Activity buffer and deadlocks.** A deadlock while the buffer was flushed inside a transaction threw an exception with the SQL and its values. It now throws `AuditWriteException`, which leaves them out.
- **Erasure entries.** An entry with the event `erasure_completed` or `erasure.completed` is stored without a causer, IP address, user agent, actor kind, principals, credential or request id. In 1.0.0-rc.10, a person who deleted their own account left their IP address and browser in the entry that closes the erasure when the product wrote it with `Activity::create()`; with `activity()->log()` this happened in earlier releases too. See [UPGRADING](UPGRADING.md#from-100-rc10-to-100-rc11).

### Upgrade notes

- On Laravel 12, update to 12.10 or newer first.
- Products with `audit.migrations.load` false on MySQL or MariaDB: if `audit:check` reports a narrow `description`, widen it with a migration of your own. It copies the table and blocks writes while it runs.
- Entries that closed an erasure before this release are not cleaned. [UPGRADING](UPGRADING.md#clean-erasure-entries-stored-before-rc11) shows how to remove the IP address and user agent from them.

## [1.0.0-rc.10] - 2026-12-24

### Added

- `ActivityAnonymiser::anonymiseBatch()` erases a bounded number of a person's entries and commits them with their proof, for products that erase a long history in steps. The product keeps the cursor and drives the batches.
- `ActivityAnonymiser::concernsPerson()` says whether an entry belongs to a person, with the rule that erasure and export use.
- `Audit::recordErasure()` proves in the audit chain that the product itself removed personal data from entries. `Audit::erasureTombstone()` returns the configured tombstone.

### Fixed

- **Erasure memory.** An erasure read up to 1,000 whole audit entries at a time, so a history with many oversized entries could exceed PHP's memory limit. The scan (also of `ActivityAnonymiser::anonymiseBatch()`), the erasure proof and the legal-hold check of a replacement anonymiser now read at most 1,000 entries or 8 MiB at a time. A single larger entry is still read as a whole. Reports, scrubbed entries and proofs are unchanged.
- **Eloquent inserts.** `Activity::create()` and `saveQuietly()` apply the
  secret floor, server attribution and current row format.
- **Export memory.** `AuditExporter::export()` streams rows instead of
  holding every stored row in memory.
- **NUL bytes and malformed UTF-8.** Descriptions, log names, events and
  property strings are stored in a form every engine keeps in full; a bad
  property, also inside an object, no longer drops the event.
- **Infinite numbers.** `INF` and `NAN` in a property or change (a request body
  with `1e999` is enough) are stored as text instead of dropping the event.
- **MySQL descriptions.** `activity_log.description` is `MEDIUMTEXT`, so a
  description longer than 65,535 bytes is stored. `audit:check` fails until
  that column is widened.
- **Concurrent seal.** A MySQL deadlock during `audit:seal` stops that run
  the same way a unique-position conflict does.
- **Empty secret names.** An empty `audit.sensitive_parts` or
  `audit.sensitive_attributes` entry is refused at boot.
- **Tombstone at boot.** A tombstone erasure would refuse now fails boot
  and `audit:check`.
- **`tap()` columns.** A caller can no longer set `id` or `anonymised_at`
  on a new row.
- **Internationalised emails.** Erasure scrubs addresses whose domain is
  not ASCII.
- **Actor prefixes.** `AuditActorData` refuses a prefix long enough to be
  the whole key and treats a padded numeric creator as an internal id.
- **README export wording.** Own rows still export `content_hash`,
  `previous_hash` and `chain_key`.

### Upgrade notes

- Run the package migrations. Products with `audit.migrations.load` false
  widen `activity_log.description` to `MEDIUMTEXT` on MySQL and MariaDB. The
  change blocks writes to the table while it runs.
- Direct `Activity::create()` calls now record the actor and, in a request, the
  IP address and user agent. Review inserts that left them out on purpose.
- `AuditExporter::export()['activity_log']['rows']` is a `LazyCollection` and
  `ownedRowsForExport()` returns a generator: adapt code that expects an array,
  and consume the export before erasing the person. See `UPGRADING.md`.
- Remove empty entries from `audit.sensitive_parts` and
  `audit.sensitive_attributes`, and use a tombstone that is not an email
  address or a phone number.
- Products that erase through `ActivityChainService`, `AuditConfigService`, `AuditCommitService` or non-public methods of `ActivityAnonymiser` should switch to the public methods before 1.0.0. See [UPGRADING](UPGRADING.md#from-100-rc9-to-100-rc10).

## [1.0.0-rc.9] - 2026-12-23

### Added

- `Audit::withStatementLimits()` runs a product's own purge step, or the entry with its result, with the lock and statement timeouts of `audit.prune`.
- `Audit::clearExpiredContext()` removes chosen properties from a batch of old entries and records the change in the audit chain. It never changes entries under a legal hold, erasure proofs or entries younger than `audit.security_retention_days`.

### Changed

- **Contributing:** a pull request now records its changes in its own file in `changelog.d/` instead of `CHANGELOG.md`. The release pull request folds the files into the new version section. CI fails when a pull request adds lines under `[Unreleased]`.

### Upgrade notes

- No migration. Products that use `RetentionStatementLimitService` or `ClearExpiredContextAction` should switch to the two methods above, because internal classes can change in any release. See [UPGRADING](UPGRADING.md#from-100-rc8-to-100-rc9).

## [1.0.0-rc.8] - 2026-12-23

### Upgrade notes

- The first purge after the upgrade clears IP addresses, user agents and
  typed sign-in identifiers from old entries that `keep_latest` keeps. **This
  cannot be undone.** To keep them, set `audit.retention.context_keys` to an
  empty list in the same deployment. See [UPGRADING](UPGRADING.md#from-100-rc7-to-100-rc8).

### Added

- Machine-readable readiness problems: `AuditReadinessData::$codes` holds one
  `AuditReadinessProblemEnum` per problem, and `isSchemaProblem()` tells which
  ones pending migrations may solve (#111).
- Database session limits for purge statements on the activity table, on
  MySQL, MariaDB and PostgreSQL: `audit.prune.lock_timeout_seconds` (5) and
  `audit.prune.statement_timeout_seconds` (10). They also apply to
  `audit:prune` and `activitylog:clean` run by hand (#111).
- Context expiry: past the maximum age and the security floor, entries that
  `keep_latest` keeps lose the properties in `audit.retention.context_keys`.
  Legal holds are respected and `audit:verify` accepts the change.
  `RetentionPurgeResultData::$clearedContextRows` reports the count (#111).

### Changed

- README and install docs no longer pin the current release candidate. Install
  with `qiick/laravel-audit:^1.0@rc` until `1.0.0`. The Packagist badge
  includes prereleases (#109).
- After its first batch, the purge checks its time budget before every
  statement on the activity table (#111).

### Fixed

- A preview starts from the same pass as the next live run and reports the
  same counts on unchanged data (#111).
- `audit:verify` reads the proofs and the rows from one snapshot, so an
  erasure or a context expiry that commits meanwhile is no longer reported as
  a chain break (#111).
- The next purge starts at the next pass after a run stopped by its deadline
  at any point, or by an error (#111).
- A failed lock release or cache write no longer replaces the error that
  stopped a purge (#111).

## [1.0.0-rc.7] - 2026-12-23

### Upgrade notes

- Review the default purge limits of 20,000 rows and 30 seconds per run.
  See [UPGRADING](UPGRADING.md#from-100-rc6-to-100-rc7).

### Added

- A default maximum retention age for all logs, including unnamed and
  newly appearing logs. Explicit per-log overrides and retention floors
  still apply (#103).
- Shared row and time budgets for each purge, with fair rotation among
  age and cap passes after incomplete runs. `Audit::prune()` returns a typed
  result with deletion counts, remaining work and measured unmet caps (#103).
- `Audit::readiness()` returns typed readiness for settings pages.
  Both it and `audit:check --quick` skip scanning stored hashes (#103).

## [1.0.0-rc.6] - 2026-12-22

### Upgrade notes

- Configure a shared cache lock store before deploying, then run
  `php artisan audit:check`. See [UPGRADING](UPGRADING.md#from-100-rc5-to-100-rc6).

### Added

- Configurable audit retention with newest-row protection per log, per-log
  age limits and optional log and table row caps. Dry runs preview counts
  and cap excess. Live runs dispatch `RetentionCapExceededEvent` when floors,
  holds or protected rows keep a cap over budget. Products can read effective
  settings with `Audit::retentionPolicy()` (#96).

### Changed

- Security retention requires at least 730 days. Published configs inherit
  `audit.retention.keep_latest = 10000`.

### Fixed

- `audit:check` and live retention purges reject cache stores that cannot
  provide shared atomic locks, including known process-local or no-op locks
  returned through cache wrappers (#98).
- `audit:check` acquires and releases a separate short-lived lock to detect
  missing cache lock tables and reports backend exceptions to Laravel's
  exception handler (#100).

## [1.0.0-rc.5] - 2026-12-22

### Upgrade notes

- Check the audit configuration before deploying and clear caches and queue
  payloads that contain audit models serialised by earlier versions. See
  [UPGRADING](UPGRADING.md#from-100-rc4-to-100-rc5).

### Security

- Security: fixes GHSA-qj3x-j89x-fcwg

### Changed

- `conventions.adopted` drops F38 until `SECURITY.md` records the 2028-03-17 support date at the 1.0.0 tag. The tag-push `signed-tag` job moved from `security-release.yml` into `.github/workflows/signed-tag.yml`, so a `v*` tag push reports one `signed-tag / verified` check. Release-time verification stays in `release-sbom.yml`.

## [1.0.0-rc.4] - 2026-12-22

### Upgrade notes

- Writes reject non-null subject or causer IDs outside 1–64 characters with
  `InvalidMorphIdException`. Catch `AuditWriteException` when a database write
  fails. Validate retention and sensitive-attribute config at boot. See
  [UPGRADING](UPGRADING.md#from-100-rc3-to-100-rc4).

### Added

- Public exceptions `InvalidMorphIdException`, `AuditWriteException` and
  `AuditExportException`.
- Reserved property `erasure_organisation_id` on organisation-scoped erasure
  proofs.

### Changed

- Non-null subject and causer IDs must be an integer or string of 1–64
  characters. Direct and buffered writes raise the new exceptions.
- Retention days, `audit.user_agent_max_length`, `audit.chain.keyed`,
  `audit.sensitive_attributes` and `audit.sensitive_parts` are checked at
  application boot. Missing keys on an older published config still take the
  shipped defaults.
- Organisation-scoped erasure writes proof rows in that organisation's chain.
  Verification checks the organisation in the proof against the proof row and
  the linked evidence. Historical instance proofs remain readable.
- Export raises `AuditExportException` when stored `schema_version` is missing
  or invalid. Version `0` remains the explicit legacy format.

### Security

- `AuditWriteException` omits SQL, bindings, the driver's message and the
  original exception. `context()` returns `sql_state` and
  `driver_error_code` when those codes are available.

## [1.0.0-rc.3] - 2026-12-21

### Upgrade notes

- Run `php artisan audit:check`. Installations with custom integer morph ID columns must convert them to string columns. See [UPGRADING](UPGRADING.md#from-100-rc2-to-100-rc3).

### Fixed

- Audit relation existence and count queries compare parent keys as strings, including integer model IDs. `audit:check` now reports integer-backed audit morph ID columns.

## [1.0.0-rc.2] - 2026-12-17

### Upgrade notes

- **Export rows hold only scalars or null.** `AuditExporter::export()` exports
  a plain column that a product anonymiser returns as an array or object as
  `null`. A product that reads such a nested cell from the export must read it
  from its own store. No config or schema change. See
  [UPGRADING](UPGRADING.md#from-100-rc1-to-100-rc2).

### Added

- Root `llms.txt` and a README "what / who / not for" section so agents, GitHub and Packagist share one description.

### Changed

- `AuditExporter::export()` now guarantees the fleet export row shape: every
  cell is a scalar or null. A plain column that a product anonymiser returns as
  an array or object is exported as null instead of being passed through. The
  default anonymiser already returned scalars, so its output is unchanged.
- `SECURITY.md` names `1.x` as the first supported line, with its end date set
  at the `1.0.0` release, and states the free, separate security releases, the
  CVE ID on every advisory and how operators are told.
- The standards check now enforces F37, F38 and F45 next to F36, F41 and F44,
  and the pull request title check accepts the `security` commit type.
- `docs/public-api.md` records the public names that keep their shape at
  `1.0.0` as naming exceptions, and the architecture test fails on a new
  unlisted name; source comments no longer cite private design
  documents.

## [1.0.0-rc.1] - 2026-12-13

### Upgrade notes

- Follow [the beta.2 upgrade guide](./UPGRADING.md#from-010-beta2-to-100-rc1).
  Rebuild only a disposable beta database, then run `php artisan audit:check`.
  Preserve retained audit history and use the adopted-table guidance for a
  product-owned table.
- The first RC freezes its published migrations. Later schema changes use
  new, additive migrations and require a tested upgrade that preserves rows
  and their evidence.

### Added

- Public test fakes for the actor resolver, organisation resolver and audit
  anonymiser in `Qiick\Audit\Testing`.
- Pre-1.0 schema headroom on `activity_log` (decision
  `docs/decisions/2026-12-01-schema-headroom.md`), so these features need no
  ALTER on the table frozen at the first RC:
  - `retain_until`, a per-row legal hold (nullable UTC dateTime, indexed):
    `audit:prune` and Spatie's clean action skip a held row until the hold
    has passed, and erasure counts it as kept and leaves it unchanged. A
    value set at write time is cleared.
  - `actor_principal_public_id` and `owner_principal_public_id` (nullable
    uuid, indexed), written from the new `AuditActorData`
    `actorPrincipalPublicId` / `ownerPrincipalPublicId` for "agent acting on
    behalf of" and ownership. Export and erasure select a person's rows
    through these indexes; the erasure report counts the UUIDs kept.
  - A tamper-evident hash chain per organisation (`chain_key`, null = the
    instance, index (`chain_key`, `id`)): the hourly `audit:seal` links rows
    older than five minutes with tagged hashes (`hmac-sha256:v1:<key id>:<hex>` by default,
    `ActivityHashFormatEnum`), and `audit:verify` walks every chain end to
    end, exits non-zero on the first break and warns about unsealed rows
    older than 65 minutes. Personal columns enter through a salted
    `personal_digest`; erasure deletes the salt and records itself in the
    chain, so every link stays verifiable after erasure. New config key
    `audit.chain.schedule`.
- Settings history: when `qiick/laravel-settings` is installed, its `SettingsChangeRecorderContract` is bound to `SettingsChangeLogService`, which logs every settings write in the `settings` log inside the write transaction (operation, old and new value with secrets masked, natural key, organisation, and the user as subject for a user's setting).

- `blank_line_before_statement` in `pint.json`, so the fleet blank-line rule
  is enforced by the formatter instead of being left to review.
- `Qiick\Audit\Export\AuditExporter`, the fleet F37 GDPR Art. 15 / 20 export of
  the one store the package holds. It selects the same rows as erasure, is
  read-only, never exposes the internal bigint id and returns JSON-encodable
  UTC rows. The store basis is `observed`; each row overrides it with a scalar
  `basis` (`provided` when the person caused or created it, `observed`
  otherwise). Scope uses the eraser's ownership rule: rows about the person,
  and rows they caused with no other subject, are `scope: own` with full data,
  minus another actor's request context (IP address, user agent, credential
  and impersonator links) and causer id; rows the person only caused for
  another subject (also through their API key) or whose credential they only
  created are `scope: reference` with only the type, public id, action and
  time, never another person's morph ids or values.
  Secrets the person set are exported as
  `{"value":null,"secret":true}`; internal digests and signing material are
  omitted. Package-owned conformance checks cover the store, selection,
  organisation scope, ownership, secret handling, validation and failure path.
- `audit:prune --dry-run` previews both retention passes without deleting any
  row, with the same floors and chunked read as the real run.
- Indexes on `content_hash`, `previous_hash` and `batch_uuid` for the planned
  hash-chain and batch lookups, and case-exact NO PAD binary collations on
  MySQL 8 and MariaDB, with a per-engine schema test. The internal `id` is
  documented as the tie-breaker for cursor pagination.

### Changed

- Erasure keeps another causer's IP address and user agent on rows about the
  person, matching the ownership rule used by export. Rows without a causer
  are scrubbed as a privacy precaution. The [pre-RC erasure decision](docs/decisions/2026-12-13-erasure-request-context-and-chain-evidence.md)
  records the reason for the exception.
- Authenticated erasure records now include a post-scrub digest for each row.
  Verification checks the retained evidence without preserving the original
  personal salt. See the [pre-RC erasure decision](docs/decisions/2026-12-13-erasure-request-context-and-chain-evidence.md).
- Activity URLs and implicit route binding use `public_id`. The original
  migration now gives both morph indexes table-specific names.
- The write path redacts sensitive keys and credential-shaped strings in
  `properties`, including buffered writes.
- `audit:seal` reports failed heads, continues sealing healthy chains and
  exits non-zero after the run. Blank previous-key entries are ignored.
- Composer declares the `intl` and `mbstring` extensions and Composer runtime API.

- **Beta reset for keyed verification.** New chains use tagged HMAC-SHA-256.
  The signer derives its key from `APP_KEY` using HKDF unless a dedicated
  key is configured. Previous keys verify older evidence during rotation.
  Erasure evidence is authenticated in its own transaction. Unkeyed mode
  requires explicit configuration. Follow `UPGRADING.md` to reset disposable
  beta databases before enabling keyed verification.
- **Beta table reset required.** The original `activity_log` migration now
  includes seal positions, indexed ownership in schema version 2,
  255-character tagged hashes and 64-character salt storage. Reset disposable
  beta databases using the steps in `UPGRADING.md`. Products with retained
  evidence add the columns in their own adoption migration. `audit:check`
  validates the resulting schema and hash tags.
- `audit:seal` appends late commits in seal order. New activity timestamps
  come from the server in UTC, including in applications using another time
  zone. UTC writes replace the beta's time-zone boot check. Personal-data
  exports use RFC 3339 timestamps with a `Z` suffix. `audit:verify --json`
  reports breaks and warnings for monitoring.
- Erasure records are reserved to the package and survive retention pruning.
  The direct `ActivityAnonymisedEvent` payload now contains only `rows`.
- **Breaking before the RC:** `CleanActivityLogAction::execute()` is final,
  and `AuditEraser` rolls back an erasure whose anonymiser changed a row
  under legal hold.
- A delegated row (`owner_principal_public_id` set) is exported to and erased
  for its owner only; a row the person acted on through their own principal
  exports with `basis: provided`.

- **Breaking before the RC:** the retention command is renamed `audit:purge` →
  `audit:prune` (class `PurgeActivityLogCommand` → `PruneActivityLogCommand`),
  the fleet `prune` verb. No alias ships: a product that schedules or calls
  `audit:purge` itself must switch to `audit:prune`.
- **Breaking before the RC:** the `audit.purge.*` config keys are renamed
  `audit.prune.*` (`schedule`, `time`, `chunk_size`), so the config matches the
  command. No alias: boot stops while a published config still has an
  `audit.purge` block, instead of ignoring it.
- `audit.migrations.load` reads `AUDIT_MIGRATIONS_LOAD` (default `true`).
- **Breaking before the RC:** all 29/11 deprecated aliases and trait wrappers
  are removed. `AuditAnonymiserContract` is the one anonymiser contract and
  declares `anonymise()`, `anonymiseForErasure()` and `ownedRowsForExport()`.
  `UPGRADING.md` has the beta-to-1.0 rename table and the contract-evolution
  policy.
- **Breaking export shape before the RC:** rows now carry `scope` (`own` or
  `reference`); a person's secrets use a marker instead of `[redacted]`, and
  internal security digests are absent. Consumers must read the new wire shape
  before 1.0 freezes it.
- **Breaking schema change before the RC:** edit the create migration in
  place and recreate beta databases; there is no `alter_` migration. Every
  date column is DATETIME (never MySQL `TIMESTAMP`) and `created_at` is
  written in UTC from PHP with no database default.
- **Breaking before 1.0:** the published config key `audit.user_agent_max` is
  now `audit.user_agent_max_length`, which names the unit. Boot stops with a
  message naming both keys while a published config still has the old one, so
  a changed length is never silently replaced by the default.
- Public names now follow the fleet role suffixes, with no behaviour change.
  `Support/` classes moved to `Services/` (`ActivityAttributionService`,
  `ActivityLoggerService`, `AuditCommitService`, `RetentionPurgeService` and
  `SecretAttributeFloorService`); the value objects moved from `Contracts/`
  to `Data/` (`AuditActorData`, `AnonymisationReportData`,
  `MorphReferenceData` and `ErasureSubjectData`); interfaces gained
  `Contract`; and the three Spatie-compatible traits gained `Trait`.
- The service provider binds only the canonical contracts. An alias does not
  merge container keys, so a product binding under a removed 0.x name is no
  longer read; `UPGRADING.md` lists every rename.
- The service provider's `register()` and `boot()` are split into one private
  method per feature. `ActivityAnonymiser::scrubRows()` is split into query
  and per-row helpers so the scan can be read and tested in pieces. Comments
  moved with the code they describe.

### Fixed

- Restored compatibility with optional `qiick/laravel-access` attribution.
  `RequestAttributeActorResolver` uses its `ActorResolverContract` to resolve
  the actor and fails explicitly if the installed package has no resolver
  binding. [#63](https://github.com/qiick-io/laravel-audit/pull/63)

## [0.1.0-beta.2] - 2026-11-27

Second pre-release, the 1.0 release candidate contract: what freezes at
`1.0.0` is listed in `docs/public-api.md`.

### Upgrade notes

- Before `1.0.0`, migrations are still editable: beta.2 folds the reserved
  `trace_id`, `content_hash`, `previous_hash` and `batch_uuid` columns into
  the existing `create_activity_log_table` migration. A product already on
  `0.1.0-beta.1` should review "From 0.1.0-beta.1 to 0.1.0-beta.2" in
  `UPGRADING.md`; adopting the new schema may require a fresh database in a
  beta environment.
- Rename listeners and fakes of `ActivityAnonymised` to
  `ActivityAnonymisedEvent`, wire `AuditEraser` into the product's erasure
  orchestrator, and add `php artisan audit:check` to the deploy: see
  "From 0.1.0-beta.1 to 0.1.0-beta.2" in `UPGRADING.md`.

### Added

- Reserved, nullable `activity_log` columns for features after 1.0:
  `trace_id` (W3C Trace Context, indexed), and `content_hash`,
  `previous_hash` and `batch_uuid` for the hash chain and batches (#34).
- `impersonator_id` is a reserved property key: the package removes a
  caller's value.
- Fleet-standard `AuditEraser` for full and organisation-scoped erasure, with
  dry-run counts and a counts-only event after the audit transaction commits.
- `php artisan audit:check`, the deploy check (F2): it fails on invalid
  retention floors, on an invalid purge time while the package schedules the
  purge, and on an `activity_log` table that lacks a column the package
  writes, purges or erases by.
- README threat model, `docs/standards-traceability.md` (MUST / SHOULD /
  LATER mapping) and the "Frozen at 1.0.0" contract in `docs/public-api.md`.
- CI on app-ui's shared package matrix, without PHP 8.3 (Spatie activitylog
  v5 requires 8.4), and a whole-source mutation gate.

### Changed

- **Breaking:** `Events\ActivityAnonymised` is now `Events\ActivityAnonymisedEvent`
  (fleet convention F5: event classes end in `Event`). The payload is the
  same. See UPGRADING.md.
- Erasure keeps another subject's attributes in a row the person only caused
  (a project they renamed keeps its name): `attribute_changes` lose only the
  person's identifiers (including encoded emails and numeric phones); generic
  email/phone patterns are not applied there so the other subject's contacts
  stay; `properties` still lose every personal key.
- `activity_log` reserves the nullable package columns `trace_id`
  (W3C Trace Context, indexed), `content_hash`, `previous_hash` and
  `batch_uuid`, and `impersonator_id` is now a reserved property key whose
  caller-supplied value is dropped.

### Fixed

- A `config/audit.php` published before a nested key existed no longer loses
  it: every key left out of `purge`, `migrations` or `columns` takes the
  package default, so an older file cannot silently stop the scheduled purge
  or skip the `activity_log` migration. A block that is not an array, or an
  `audit.purge.schedule` / `audit.migrations.load` that is not a boolean (a
  string `'true'` from an env file), fails at boot with its key name (F1, #11).

### Security

- Fleet security checks now run in CI, and `actions/checkout` is bumped to
  `v7.0.1`.

## [0.1.0-beta.1] - 2026-11-26

First pre-release. Before `1.0.0` any minor version may break the public API
(see `UPGRADING.md`).

### Upgrade notes

- New install: `composer require qiick/laravel-audit:^0.1@beta`, then
  `php artisan vendor:publish --tag=audit-config` and `php artisan migrate`.
  Adopting it in a product replaces the product's own `activity_log`
  migration and Spatie configuration: follow "Adopting the package in a
  product" in `UPGRADING.md`.
- Migrations are not frozen before `1.0.0`: a later beta may change the
  `create_activity_log_table` migration, and upgrading to it may need a fresh
  database (`migrate:fresh`).
- The scheduled `audit:purge` uses `withoutOverlapping()->onOneServer()`: the
  servers must share a cache store that supports locks.

### Fixed

- `ActivityAnonymised` is dispatched after the outermost transaction of the
  audit connection commits: an erasure the product's transaction rolled back
  is no longer reported, even when another connection opens a transaction
  during the erasure and commits first (RC review M1).
- Concurrent erasures of two people who share a row no longer write back a
  name the other one scrubbed: the anonymiser locks the rows it reads. The README documents the transaction behaviour of logging,
  erasure and the purge (M2).
- The scheduled purge runs on one server and without overlapping itself
  (`withoutOverlapping()->onOneServer()`, 24-hour lock), and each chunk delete
  checks the cutoff again, so overlapping purges (a manual run during the
  scheduled one) still delete every old row once and never a row inside its
  floor (RC review M5).
- The purge reads the ids to delete from the write connection: with a read
  replica that lags, it kept reading rows already deleted and never finished
  (both `audit:purge` and `activitylog:clean`). Each chunk also starts after
  the last id read, so a purge inside a MySQL `REPEATABLE READ` transaction
  finishes when another session deletes the rows its snapshot still shows.

### Added

- `docs/public-api.md` lists the public API (classes, config keys, commands,
  events, migrations, formats), with an architecture test that every
  declaration is `@api` or `@internal` and every `@api` one is listed;
  `docs/reference-schema.md` documents the `activity_log` columns and indexes;
  the dependency register describes the purge command it now ships; the README
  states the erasure perimeter and the caller's duties;
  `docs/decisions/2026-11-25-standard-eraser-after-conformance.md` records that
  the fleet-standard `AuditEraser` lands after the conformance suite, before
  1.0 (beta.1 ships `AuditAnonymiser` only).
- Boot checks (design §4): the activity model, the logging action and the
  clean action must extend the package's. In production the log must be
  enabled and unbuffered (A9). The beta's time-zone boot check was replaced
  by UTC writes in 1.0.0-rc.1 (A13). `Models\Activity` never
  serialises its bigint `id`. An architecture test allows query-builder
  writes to `activity_log` only in the anonymiser and the purge, and the
  README states the trust boundary (a database role without UPDATE /
  DELETE). `Concerns\CausesActivity` (string-safe
  `activitiesAsCauser()`, A11) and `Concerns\HasActivity` replace Spatie's
  traits, whose eager loads fail on PostgreSQL for bigint keys and whose
  HasActivity would bring LogsActivity without the secret floor. Adoption steps in UPGRADING.md and the A1–A14
  test map in docs/security-checklist.md.
- Spatie's `activitylog:clean` goes through the two retention floors: the
  package's `Actions\CleanActivityLogAction` is the configured clean action,
  so no path (not even `--days=1`) deletes a row younger than its floor; the
  warning on `activitylog:clean` is gone (analysis AU-l).
- Security logs are a list, `audit.security_log_names` (default `auth`,
  `security`, `access`, `api-keys`), all kept 730 days; it replaces
  `audit.security_log_name`. Log names are stored trimmed and lower-cased, so
  the floors match on every engine.
- Retention (Luca, 2026-11-23): `audit:purge` deletes rows outside the
  security logs older than `audit.retention_days` (365), then security log
  rows older than `audit.security_retention_days` (730), in chunks of
  `audit.purge.chunk_size` ids. The provider schedules it daily at
  `audit.purge.time` (03:00 UTC) unless `audit.purge.schedule` is false,
  and feeds `audit.retention_days` to `activitylog.clean_after_days`. Misconfigured floors (zero, negative, a
  security floor shorter than the general one) fail the command and delete
  nothing.
- Erasure replaces identifiers as whole words only (`Al` no longer corrupts
  `Alarm`) and scrubs `ip_address` by default.
- Erasure matches personal keys in any spelling (`firstName`, `last-name`,
  `Phone Number`), normalised like the secret floor (analysis AU-j).
- GDPR erasure (design §5): `Contracts\AuditAnonymiser` with `ErasureSubject`,
  `MorphRef` and `AnonymisationReport`, and the default
  `Anonymisation\ActivityAnonymiser`. For every row whose causer or subject
  is one of the person's refs (through `getMorphClass()`, so a morph map is
  honoured), it puts the tombstone on every personal key of `properties` and
  `attribute_changes` at any depth (`ip`, `user_agent`, `email`, `username`,
  `name`, `first_name`, `last_name`, `audit.personal_keys`), replaces the
  person's identifiers and every email address or phone-like sequence in
  every string and in `description`, and sets `anonymised_at`. It never
  deletes a row or changes its event, log, timestamps or morphs; a second run
  reports 0 rows (A7, A8, A14). `Events\ActivityAnonymised` reports each run.
- Server-side attribution on every logged row (design §3.1, §4), written by
  the package logging action after every product `beforeLogging` callback:
  the reserved property keys `ip`, `user_agent` (cut to
  `audit.user_agent_max`), `actor_kind`, `api_key_id`, `api_key_prefix`,
  `api_key_created_by` and `oauth_client_id` (caller values removed, A2); the
  causer rule (a bound credential's owner principal replaces the caller's
  causer; otherwise an explicit `causedBy()` / `causedByAnonymous()` is kept
  and the signed-in user is the default); `organisation_id` from
  `Audit::inOrganisation()` or the `OrganisationResolver`, never from
  properties (A3); `request_id` from the `request_id` key of Laravel's
  context. The ip and user agent come only from a routed HTTP request.
- Contracts `AuditActorResolver`, `AuditActor` (public UUIDs and public ids
  only, A6) and `OrganisationResolver`; `AuditContext::bindCredential()` for
  the key / OAuth middleware; defaults `RequestAttributeActorResolver` (reads
  `qiick/laravel-access`'s actor context when it is installed) and
  `NullOrganisationResolver`.
- Schema (analysis of 2026-11-24): composite indexes
  `activity_log_organisation_created_at` and `activity_log_log_name_created_at`
  for the tenant page and the retention passes (they replace the single
  `organisation_id` and `log_name` indexes), and `request_id` widened to 128
  characters, the length qiick/laravel-http-basics accepts.
- Second re-review of #3: a secret value is logged as `[redacted]` instead of
  dropping its key, so a password or two-factor change is still recorded; a
  name with a secret part is not secret when it ends in `_at` / `_on` or is
  cast as a date, boolean or integer (`two_factor_confirmed_at` is logged
  with its time). New built-in names (`pwd`, `pass`, `otp`, `pin`, `cvv`,
  `iban`, `signing_key`, `dsn`) and parts (`passphrase`, `passwd`,
  `credential`, `authorization`, `cookie`, `session`, `segreto`), and
  `audit.sensitive_parts`. The write-once model refuses updates and deletes
  where Eloquent performs them, so `Model::withoutEvents()` no longer gets
  around it.
- Re-review of #3: description placeholders read only loaded attributes and
  relations and never call a model method (`:subject.delete.x` deleted the
  subject); floor names match in any spelling and by secret part
  (`privateKey`, `apiSecret`, `X-Api-Key`); `saveQuietly()`,
  `deleteQuietly()` and `Model::unguarded()` no longer get around the
  write-once model; `created_at` has no database default (the code writes it
  in UTC).
- Review of #2/#3: relations logged by name and models nested in a value are
  dropped, floor keys nested in JSON values are removed at any depth, and
  description placeholders never resolve a secret or a non-scalar. The
  activity_log timestamps are DATETIME (no 2038 limit) with a NOT NULL
  `created_at`, `down()` refuses to drop rows in production, and audit rows
  are written once (no model update or delete, package columns guarded, a
  caller's `public_id` replaced). `auditActivityLogOptions()` returns the
  trait defaults for models that add a log name or excludes.
- `Concerns\LogsActivity` (replaces each product's `LogsApplicationActivityTrait`):
  Spatie's trait with the fleet defaults (every dirty attribute, no empty
  changes, the `default` log) and a secret floor that drops every
  `encrypted*` / `hashed` cast and every `audit.sensitive_attributes` name from
  `attribute_changes`, including JSON paths and relation paths (A1). A product
  can add names; the built-in floor cannot be removed.
- String-safe `causedBy` / `forSubject` scopes and trait relation
  `activitiesAsSubject()` (PostgreSQL never compares `varchar = integer`,
  MySQL never compares the column as a number, A11), and the `forOrganisation`
  scope, which never shows rows without an organisation (A5).
- `audit.columns`: the morph relations, the scopes, the trait relation and the
  logger read and write the configured id columns (design §6.3). The package
  binds its `Support\ActivityLogger` in place of Spatie's, which reads
  `causer_id` by name. This needs `spatie/laravel-activitylog` `^5.1.3`.
- The `activity_log` migration (design §3, final for 1.0): Spatie's columns
  with `string(64)` morph ids, `public_id` (UUID v7, unique), `organisation_id`
  (uuid), `schema_version` (default 1), `request_id`, `anonymised_at`, the
  `subject` / `causer` / `created_at` / `event` / `log_name` /
  `organisation_id` / `request_id` indexes and no foreign keys. Loaded unless
  `audit.migrations.load` is false.
- `Models\Activity` (extends Spatie's, generates `public_id`) and
  `Actions\LogActivityAction` (fills `public_id` and writes `schema_version = 1`
  on the direct and the buffered path), set as Spatie's model and logging
  action unless the product configured its own.
- Package scaffold: auto-discovered `AuditServiceProvider`, the `audit` config
  with the design defaults (secret floor, retention 365 days and 730 days for
  the `auth` log), CI on PHP 8.4 / 8.5 × Laravel 12 / 13 (lowest and stable),
  the suite on SQLite, PostgreSQL, MySQL and MariaDB, sharded per-class
  mutation, and the qiick standards pack.

### Documentation

- Dependency register `docs/dependencies.md`: one row per runtime
  `composer.json` `require` entry with constraint rationale, usage,
  maintainer, license, known risk and an in-package exit plan.

[Unreleased]: https://github.com/qiick-io/laravel-audit/compare/v1.0.0-rc.17...HEAD
[1.0.0-rc.17]: https://github.com/qiick-io/laravel-audit/compare/v1.0.0-rc.16...v1.0.0-rc.17
[1.0.0-rc.16]: https://github.com/qiick-io/laravel-audit/compare/v1.0.0-rc.15...v1.0.0-rc.16
[1.0.0-rc.15]: https://github.com/qiick-io/laravel-audit/compare/v1.0.0-rc.14...v1.0.0-rc.15
[1.0.0-rc.14]: https://github.com/qiick-io/laravel-audit/compare/v1.0.0-rc.13...v1.0.0-rc.14
[1.0.0-rc.13]: https://github.com/qiick-io/laravel-audit/compare/v1.0.0-rc.12...v1.0.0-rc.13
[1.0.0-rc.12]: https://github.com/qiick-io/laravel-audit/compare/v1.0.0-rc.11...v1.0.0-rc.12
[1.0.0-rc.11]: https://github.com/qiick-io/laravel-audit/compare/v1.0.0-rc.10...v1.0.0-rc.11
[1.0.0-rc.10]: https://github.com/qiick-io/laravel-audit/compare/v1.0.0-rc.9...v1.0.0-rc.10
[1.0.0-rc.9]: https://github.com/qiick-io/laravel-audit/compare/v1.0.0-rc.8...v1.0.0-rc.9
[1.0.0-rc.8]: https://github.com/qiick-io/laravel-audit/compare/v1.0.0-rc.7...v1.0.0-rc.8
[1.0.0-rc.7]: https://github.com/qiick-io/laravel-audit/compare/v1.0.0-rc.6...v1.0.0-rc.7
[1.0.0-rc.6]: https://github.com/qiick-io/laravel-audit/compare/v1.0.0-rc.5...v1.0.0-rc.6
[1.0.0-rc.5]: https://github.com/qiick-io/laravel-audit/compare/v1.0.0-rc.4...v1.0.0-rc.5
[1.0.0-rc.4]: https://github.com/qiick-io/laravel-audit/compare/v1.0.0-rc.3...v1.0.0-rc.4
[1.0.0-rc.3]: https://github.com/qiick-io/laravel-audit/compare/v1.0.0-rc.2...v1.0.0-rc.3
[1.0.0-rc.2]: https://github.com/qiick-io/laravel-audit/compare/v1.0.0-rc.1...v1.0.0-rc.2
[1.0.0-rc.1]: https://github.com/qiick-io/laravel-audit/compare/v0.1.0-beta.2...v1.0.0-rc.1
[0.1.0-beta.2]: https://github.com/qiick-io/laravel-audit/compare/v0.1.0-beta.1...v0.1.0-beta.2
[0.1.0-beta.1]: https://github.com/qiick-io/laravel-audit/releases/tag/v0.1.0-beta.1
