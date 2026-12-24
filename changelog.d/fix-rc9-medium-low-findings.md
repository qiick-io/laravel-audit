### Fixed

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
