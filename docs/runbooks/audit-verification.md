# Verify the audit chain

Run `php artisan audit:verify --json` from monitoring against the audit
write connection after the hourly seal. It emits one JSON object. `verified`
is the number of verified rows, `gaps` is the number of gaps consistent with
retention, `breaks` maps each affected organisation UUID or `instance` to
its first verification problem, and `warnings` lists overdue unsealed rows.
An empty `breaks` object yields exit 0. A chain break yields exit 1. Alert
on non-empty warnings independently of the exit code. Treat an absent or
invalid report as a failed monitoring run.

## Overdue unsealed rows

Check whether `audit:seal` ran successfully in the last hour. Confirm the
scheduler is active and only one host owns the scheduled run. Check the
scheduler lock, database connection and recent transaction failures. Once
any active seal finishes, run `php artisan audit:seal` using the sealing role,
then run verification again. Escalate persistent warnings with the affected
chain and the times and results of the last successful seal and verification.

## Chain break or unexpected gaps

Preserve the report, scheduler and deploy logs, and a protected database
snapshot. Check for pruning, erasure or schema changes around the reported
chain and public row UUID. Re-run verification after any active maintenance
finishes. Follow the product’s incident runbook if the break persists or the
recorded retention runs do not explain the gaps. Compare the affected chain
with protected backups or externally retained evidence. Keep the original
rows and hashes intact while investigating.

The [reference schema](../reference-schema.md#hash-chain) describes what the
in-database chain can verify and where independent evidence is required.
