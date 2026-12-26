### Fixed

- **Large entries.** A few hundred entries of 1 MB made `audit:seal`, `audit:verify`, `audit:prune` and `AuditExporter::export()` exceed PHP's memory limit, so sealing and retention stopped. They now read at most 1,000 entries or 8 MiB at a time, as the erasure does. A single larger entry is still read as a whole.
- **MySQL sort memory.** On MySQL, one entry larger than the sort buffer (256 KiB by default) could stop context expiry in `audit:prune`, `AuditEraser::erase()`, `ActivityAnonymiser::anonymiseBatch()` and the export with error 1038, "Out of sort memory".
- **Purge lock.** `audit:prune` also releases its lock when a PHP fatal error, such as the memory limit, ends the run. The lock stayed for 24 hours.
- **Retried writes.** `AuditWriteException` takes only the driver's own message for a deadlock. A description that said "deadlock detected" made `DB::transaction()` run its callback again for any failed write.
- **`Audit::recordErasure()`** refuses a value that is not a UUID with an `InvalidArgumentException` on every engine. PostgreSQL threw a `QueryException` that held the value.
- **Stored entries.** The model also refuses `increment()` and `decrement()` on an entry.

### Security

- **Batched erasure.** `ActivityAnonymiser::anonymiseBatch()` left the UUID of the person's API key in their entries when the product followed the README. It now scrubs the public ids it is given, as `AuditEraser::erase()` does.

### Upgrade notes

- Repeat the batched erasures of people who had an API key: see [UPGRADING](UPGRADING.md#from-100-rc11-to-100-rc12).
