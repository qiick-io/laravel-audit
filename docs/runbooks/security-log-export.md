# Export the security logs to separate storage

[ASVS 5.0.0 requirement 16.4.3](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md#v164-log-protection)
asks for security logs on a logically separate, protected system, so that
someone who takes over the application cannot also rewrite its history. The
package marks and protects the entries. The product runs the export described
here: a collector outside the application copies the entries to a store that the
application cannot change.

| Part | Runs as | May do | Must not have |
| --- | --- | --- | --- |
| Application | its web, queue and scheduler processes | write `activity_log` | any credential of the collector or of the store |
| Collector | its own account, outside the application's hosts and deployment | read the columns below, append to the store | write access to the database, change or delete access to the store |
| Store | a separate account or project | keep what it receives | a delete or overwrite permission for the two above |

A command or a queued job of the application cannot be the collector: whoever
controls the application would then hold the credential of the store.

## What to export

The logs in `audit.security_log_names` (`auth`, `security`, `access` and
`api-keys` by default), and the erasure proofs, which say which entries an
erasure or the context expiry changed. When you change that setting, change the
collector's list too.

Give the collector a database role that reads these columns only. They leave out
`id`, which is internal, and `personal_salt`, which an erasure must be able to
destroy. PostgreSQL:

```sql
CREATE ROLE audit_collector LOGIN PASSWORD '<from your secret store>';
GRANT SELECT (
    public_id, log_name, description, event, subject_type, subject_id,
    causer_type, causer_id, actor_principal_public_id, owner_principal_public_id,
    organisation_id, attribute_changes, properties, schema_version, request_id,
    content_hash, previous_hash, chain_key, chain_position, is_erasure_record,
    retain_until, anonymised_at, created_at
) ON activity_log TO audit_collector;
```

On MySQL and MariaDB, create the user with `CREATE USER` and `REQUIRE SSL`, and
grant the same columns to `'audit_collector'@'<collector host>'`. If your product names its own columns in `audit.columns`,
use those names. The role needs `USAGE` on the schema on PostgreSQL if the table
is not in `public`.

Copy the values as they are:

- Secrets are already `[redacted]` when the entry is written. Do not join other
  tables to fill them in.
- `public_id` identifies an entry on both sides and never changes.
- The dates are UTC, without an offset in the column.

## Collect

Run this every few minutes, over a connection that verifies the server's
certificate:

```sql
SELECT public_id, log_name, description, event, subject_type, subject_id,
    causer_type, causer_id, actor_principal_public_id, owner_principal_public_id,
    organisation_id, attribute_changes, properties, schema_version, request_id,
    content_hash, previous_hash, chain_key, chain_position, is_erasure_record,
    retain_until, anonymised_at, created_at
FROM activity_log
WHERE created_at >= :since
  AND (log_name IN ('auth', 'security', 'access', 'api-keys') OR is_erasure_record)
ORDER BY created_at, public_id;
```

`:since` is the start of the last run that succeeded, in UTC, minus 24 hours. The
overlap matters: an entry becomes visible when its transaction commits, which can
be after a later entry was copied. It also brings back entries that `audit:seal`
has completed since. Move the time forward only after the store has confirmed the
whole run.

Send each entry over TLS, with the collector's own credential. The store:

- accepts new records only, for example with object lock or an append-only
  ingest key;
- keeps an entry that arrives again with other values as a further version of the
  same `public_id`, and drops an exact repeat;
- adds its own time of receipt.

Alert when no run has succeeded for an hour. The security logs stay in the
database for at least 730 days, so a collector that was down can catch up: set
`:since` to before the outage.

## Personal data

The copy holds IP addresses, user agents and identifiers of people. An erasure in
the application does not reach it. Decide before you start how long the store
keeps the entries and on which legal basis, and record it. The erasure proofs list
the changed entries in `properties.anonymised_rows`, as pairs of `public_id` and
digest. If a copy
has to go too, an administrator of the store removes it. Neither the application
nor the collector can.

## Verify

Run this after the setup, after each change to the collector or the store, and at
least once a year. Keep the result with its date as evidence.

1. **An entry arrives.** Write one from the application, with
   `php artisan tinker`, and note its `public_id`:

   ```php
   activity('security')
       ->event('export_check')
       ->withProperties(['check' => 'export-2026-01-15', 'password' => 'not-a-real-one'])
       ->log('Security log export check')
       ->public_id;
   ```

   After the next run, find that `public_id` in the store. `event`, `created_at`
   and `properties.check` match the database, and `properties.password` is
   `[redacted]`.
2. **The application cannot change the copy.** On an application host, with every
   credential the application has, try to overwrite and to delete that record in
   the store. Both are refused. Look at the record again: it is unchanged.
3. **The collector cannot change the copy or the source.** Repeat step 2 with the
   collector's credential. Then, with its database role, run
   `UPDATE activity_log SET description = 'x' WHERE public_id = '<public_id>'`
   and `SELECT personal_salt FROM activity_log`. All are refused.
4. **An outage is noticed.** Stop the collector until the alert fires. Start it
   again and check that an entry written meanwhile arrives.

If a step fails, treat the copy as unprotected until it passes.
