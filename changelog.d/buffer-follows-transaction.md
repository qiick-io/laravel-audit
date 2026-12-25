### Changed

- The package needs `illuminate/database` 12.10 or newer on Laravel 12. That release added the rollback callbacks the activity buffer uses.

### Fixed

- **Activity buffer and rollbacks.** With `activitylog.buffer.enabled`, which production refuses, an entry logged in a transaction that rolled back stayed in the buffer. It was written although the change was undone, and twice when the transaction was tried again. An entry now rolls back with its transaction. An older entry that was flushed in that transaction is written by the next flush.

### Security

- **Activity buffer and deadlocks.** A deadlock while the buffer was flushed inside a transaction threw an exception with the SQL and its values. It now throws `AuditWriteException`, which leaves them out.
