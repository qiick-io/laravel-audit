# Verify the audit chain

Run `php artisan audit:verify --json` from monitoring against the audit
write connection after the hourly seal. It emits one JSON object. `verified`
is the number of verified rows, `gaps` is the number of gaps covered by
retention receipts, `historical_gaps` is the number of gaps covered by evidence
the migration inventoried (reviewed or awaiting review), `breaks` maps each affected organisation UUID or `instance` to
its first verification problem, `reviews` maps each chain to the historical gaps
that await review, `initialisations` maps each chain to the signed records the
evidence migration left when it signed existing rows, `starts` maps each chain
to the signed record of its first seal, and `warnings` lists overdue unsealed
rows, acknowledged historical breaks, initialisations awaiting review and late
first seals. Empty `breaks` and `reviews` objects yield exit 0. A chain break
or a gap awaiting review yields exit 1. Otherwise an initialisation awaiting
review yields exit 2. Alert on non-empty warnings independently of
the exit code. Treat an absent or
invalid report as a failed monitoring run.

The whole run reads one database snapshot in a read-only pass, so writes that
commit meanwhile do not affect the report. On a large log, run it outside the
busiest hours: the open snapshot delays the cleanup of old row versions on
MySQL, MariaDB and PostgreSQL, and can make writers wait on SQLite without WAL.
Inside a transaction of the caller, that transaction's isolation level applies.

The run keeps the proof of every erased entry in memory, about 0.65 KiB each.
That counts every entry an erasure anonymised or the purge cleared of its
expired context, for as long as its proof exists. Measured peak memory of the
run above the application's own, the same on MySQL 8.4 and SQLite:

| Erased entries | Peak memory |
| --- | --- |
| 10,000 | 8.7 MiB |
| 100,000 | 67.7 MiB |
| 1,000,000 | 649 MiB |

With the default PHP memory limit of 128 MB, plan for about 150,000 erased
entries, less what the application itself uses. Beyond that, run it with a
higher limit, for example `php -d memory_limit=1G artisan audit:verify --json`
for about 1.5 million. To measure on your own database, run the package's
opt-in test from a checkout of this repository:

```bash
AUDIT_MEASURE_ERASED_ROWS=100000 php -d memory_limit=-1 vendor/bin/pest tests/Feature/VerifyErasedDigestMemoryTest.php
```

Add `DB_CONNECTION`, `DB_DATABASE` and the other connection variables of the
test suite to run it on MySQL, MariaDB or PostgreSQL. The test writes the
entries to that database, so use a disposable test database.

## Historical gaps awaiting review

The evidence migration inventories missing seal positions that no retention
receipt covers, for example rows a purge removed before the evidence table
existed. Verification lists each one under `reviews` with its
`organisation_id`, `first_position` and `last_position`, and keeps checking
the rest of the chain. `predates_retention_floors` is true when the gap's
signed predecessor date is older than the longest minimum retention. That is
a hint only: the inventory does not record which logs or legal holds the
missing rows had. The retention job skips the chain until the review.

Compare each listed range with protected backups, exports or the purge
records of the earlier release. After the review, trusted maintenance code
records it once per chain with
`Audit::acknowledgeHistoricalGaps($organisationId, $firstPositions, $reason, $reviewer)`.
A recorded break takes
`Audit::acknowledgeHistoricalBreak($organisationId, $position, $reason, $reviewer)`
with the same requirements.
Pass the first positions from the report you reviewed. A gap that appears
later needs its own review. The reason and the reviewer, a stored model, are
required. The call writes an audit entry with the gaps, the reason and the
reviewer in the same transaction. A product's own `Audit::clearExpiredContext()`
call also leaves these chains unchanged until the review.

## Evidence initialisations

The evidence migration leaves one signed initialisation record for each chain
whose existing rows it signs. Each record under `initialisations` has the
`organisation_id`, a `sequence`, its `created_at` date and `is_acknowledged`.
An upgrade from 1.0.0-rc.13 or earlier leaves one per chain, dated at that
deploy. Any other record means the migration signed the chain again: treat it
as a chain break, preserve the deploy log and the `migrations` table, and
compare the chain with protected backups or exports.

After the review, trusted maintenance code records it once per record with
`Audit::acknowledgeChainInitialisation($organisationId, $sequence, $reason, $reviewer)`.
Verification then lists the record as acknowledged and no longer exits 2.

## Chain starts

The first seal of a chain leaves a signed start record, listed under `starts`
with its date. When the oldest entry of that first seal is more than 65 minutes
old, the record is an initialisation instead and awaits review, with exit 2.
A later seal that signs an entry dated more than 65 minutes before the chain's
first seal records one too.
That happens when the scheduler did not run for a while, and also when the seal
state of a chain was rebuilt. Compare such a chain with protected backups or
exports and with the scheduler logs, then acknowledge it as above.

While an initialisation of a chain awaits review, the retention job leaves that
chain alone and reports it as a failed chain.

Keep the dates of the start records as a monitoring baseline, and treat a new
start record for a chain that already existed as an incident.

## Overdue unsealed rows

Check whether `audit:seal` ran successfully in the last hour. Confirm the
scheduler is active and only one host owns the scheduled run. Check the
scheduler lock, database connection and recent transaction failures. Once
any active seal finishes, run `php artisan audit:seal` using the sealing role,
then run verification again. Escalate persistent warnings with the affected
chain and the times and results of the last successful seal and verification.

## Chain break or unexpected gaps

When a chain head fails verification, `audit:seal` leaves that chain alone
and continues sealing healthy chains. It lists blocked chains and exits 1.

When `audit:seal` encounters an unauthenticated erasure record, it leaves the
record unsealed and continues sealing eligible rows. It warns on the console
and logs the number of skipped records. `audit:verify` identifies the affected
chains and reports the first invalid proof per chain as a break.

Preserve the report, scheduler and deploy logs, and a protected database
snapshot. Check for pruning, erasure or schema changes around the reported
chain and public row UUID. Re-run verification after any active maintenance
finishes. Follow the product’s incident runbook if the break persists or the
recorded retention runs do not explain the gaps. Compare the affected chain
with protected backups or externally retained evidence. Keep the original
rows and hashes intact while investigating.

The [reference schema](../reference-schema.md#hash-chain) describes what the
in-database chain can verify and where independent evidence is required.


## Key rotation

The active key signs new links, erasure proofs, seal checkpoints and retention receipts. Verification uses the
key ID in each stored tag to select the active or a previous key.

1. Provision the next key in the application’s secret store. Add it to the
   verification list on every host before it starts signing. Use
   `APP_PREVIOUS_KEYS` for an APP_KEY-derived chain, or
   `AUDIT_CHAIN_PREVIOUS_KEYS` for a dedicated chain. Rebuild cached config
   and restart processes that retain configuration.
2. Promote the next key to `APP_KEY` or `AUDIT_CHAIN_KEY` and move the
   outgoing key into the respective previous list. Refresh configuration on
   each host. Hosts can verify both generations during the rollout.
3. Run `php artisan audit:check` and `php artisan audit:verify --json`.
   Resolve missing verification keys before running the next seal.
4. Keep each previous key while its tags remain in retained links, personal
   digests, erasure proofs, checkpoints or retention receipts. Erasure records are excluded from pruning.
   Treat old signing keys as sensitive for the lifetime of those records.
5. Retire the previous dedicated key once the new key has sealed and the next
   purge has run: give it the moment it stopped signing as `valid_until`, an
   ISO 8601 date with an offset. In `AUDIT_CHAIN_PREVIOUS_KEYS` write
   `base64:<key>@2026-12-31T12:00:00Z`; in a published config write
   `['key' => ..., 'valid_until' => '2026-12-31T12:00:00Z']`. Boot refuses a
   date that does not exist, and a key listed twice keeps its earliest date. The key then
   verifies only entries whose signed date is not after that moment, so a copy
   of it cannot sign entries dated later. The date compares with the date the
   entry signs, so it does not stop an entry backdated before it. APP_KEY-derived
   previous keys take no date.

Rotation does not revoke a key. A previous key without `valid_until` verifies
every tag that carries its key ID, whenever the tag was written; with
`valid_until` it still verifies every entry dated up to that moment. After a key
leak, whoever holds the key and can write to the audit database can sign
entries that verify. Rotate,
then compare the entries signed with the leaked key against independent
evidence before relying on them.

Switching from APP_KEY derivation to a dedicated key changes the key source.
To preserve verified history, include the former **derived signing keys** as
previous dedicated keys. Dedicated mode takes its verification keys only
from the dedicated settings.
