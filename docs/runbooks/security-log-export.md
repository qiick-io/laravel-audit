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
| Collector | its own account, outside the application's hosts and deployment | read the view below, append to the store | write access to the database, change or delete access to the store |
| Store | a separate account or project | keep what it receives | a delete or overwrite permission for the two above |

A command or a queued job of the application cannot be the collector: whoever
controls the application would then hold the credential of the store.

## What to export

The logs in `audit.security_log_names` (`auth`, `security`, `access` and
`api-keys` by default), and the erasure proofs, which say which entries an
erasure or the context expiry changed. When you change that setting, change the
view below too.

Give the collector a view with these entries only, and a database role that reads
the view and nothing else. A grant on the table could limit the columns but not
the rows, so the role would see every log. PostgreSQL:

```sql
CREATE VIEW security_log_export WITH (security_barrier) AS
SELECT
    public_id, log_name, description, event, subject_type, subject_id,
    causer_type, causer_id, subject_morph_uuid, causer_morph_uuid,
    actor_principal_public_id, owner_principal_public_id, api_key_id,
    api_key_created_by, organisation_id, attribute_changes, properties,
    schema_version, request_id, trace_id, batch_uuid, content_hash,
    previous_hash, chain_key, chain_position, previous_created_at,
    personal_digest, is_erasure_record, retain_until, anonymised_at,
    created_at, updated_at
FROM activity_log
WHERE log_name IN ('auth', 'security', 'access', 'api-keys') OR is_erasure_record;

CREATE ROLE audit_collector LOGIN PASSWORD '<from your secret store>';
GRANT SELECT ON security_log_export TO audit_collector;
```

The view leaves out three columns of the table: `id`, which is internal,
`chain_partition`, which the database derives from `chain_key`, and
`personal_salt`, which an erasure must be able to destroy. Every other column that
goes into `content_hash` is there.

- **MySQL and MariaDB:** leave out `WITH (security_barrier)`. Create the user with
  `CREATE USER` and `REQUIRE SSL`, and grant `SELECT` on the view to
  `'audit_collector'@'<collector host>'`.
- **Your own column names:** if `audit.columns` names other columns, select those.
- **PostgreSQL schema:** if the view is not in `public`, the role also needs
  `USAGE` on its schema.
- **Later migrations:** PostgreSQL refuses to change the type of a column that a
  view uses. Drop the view before such a migration, then create it and the grant
  again. Do the same to add a column that a later release brings.

Copy the values as they are:

- Secrets are already `[redacted]` when the entry is written. Do not join other
  tables to fill them in.
- `public_id` identifies an entry on both sides and never changes.
- The dates are UTC, without an offset in the column.

## Collect

Run this every few minutes, over a connection that verifies the server's
certificate:

```sql
SELECT
    public_id, log_name, description, event, subject_type, subject_id,
    causer_type, causer_id, subject_morph_uuid, causer_morph_uuid,
    actor_principal_public_id, owner_principal_public_id, api_key_id,
    api_key_created_by, organisation_id, attribute_changes, properties,
    schema_version, request_id, trace_id, batch_uuid, content_hash,
    previous_hash, chain_key, chain_position, previous_created_at,
    personal_digest, is_erasure_record, retain_until, anonymised_at,
    created_at, updated_at
FROM security_log_export
WHERE created_at >= :since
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
digest. If a copy has to go too, an administrator of the store removes it. Neither
the application nor the collector can.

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
       ?->public_id;
   ```

   After the next run, find that `public_id` in the store. `event`, `created_at`
   and `properties.check` match the database, and `properties.password` is
   `[redacted]`.
2. **The application cannot change the copy.** On an application host, with every
   credential the application has, try to overwrite and to delete that record in
   the store. Both are refused. Look at the record again: it is unchanged.
3. **The collector cannot change the copy or the source.** Repeat step 2 with the
   collector's credential. Then run these with its database role. All are refused:

   ```sql
   UPDATE security_log_export SET description = 'x' WHERE public_id = '<public_id>';
   DELETE FROM security_log_export WHERE public_id = '<public_id>';
   UPDATE activity_log SET description = 'x' WHERE public_id = '<public_id>';
   DELETE FROM activity_log WHERE public_id = '<public_id>';
   SELECT personal_salt FROM activity_log;
   ```
4. **An outage is noticed.** Stop the collector until the alert fires. Start it
   again and check that an entry written meanwhile arrives.

If a step fails, treat the copy as unprotected until it passes.
